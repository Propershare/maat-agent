/**
 * Pilot operation-effect oracle (Stage 2C integration).
 *
 * This is NOT a parallel effect-verification system: it is the concrete
 * `EffectEvidenceContract.verify` oracle the pilot composition root supplies to
 * the accepted `Stage2CGovernedExecutionLayer`. The layer decides everything;
 * this module only OBSERVES the filesystem and reports facts.
 *
 * Authority rules encoded here (owner rulings):
 *  - A handler return / exit code / stdout is NEVER evidence of success.
 *  - Only an objective, independently observed consequence counts: the intended
 *    path exists, is a regular file, its content hash matches the declared
 *    commitment, and the file is owned by the declared principal.
 *  - Fail closed: with no content commitment, no ownership commitment, or an
 *    unreadable path, the result is `verified: false` (never "assume success").
 *
 * CAUSALITY (refusal-causality correction, KNOWN-ISSUES KI-1)
 * ------------------------------------------------------------
 * "The declared file now matches the commitment" is NOT, by itself, proof that
 * THIS attempt produced it. A stale artifact that already matched — because the
 * write was a declared idempotent overwrite, or because an earlier attempt (or
 * an operator) left the exact bytes there — used to verify an attempt whose
 * handler had refused and written nothing. That is how a refusal became a
 * `effect_verified` receipt and an `attempt_succeeded` record.
 *
 * So the oracle is now STATE-BASED and ATTEMPT-BOUND:
 *   1. `captureFilesystemPreState` records (exists, size, mtime_ns, ctime_ns,
 *      inode, sha256) BEFORE the attempt runs, together with the capture
 *      timestamp and the attempt/action identity that is capturing.
 *   2. Verification re-observes the path and requires the post-state to be
 *      DIFFERENT from the pre-state (something changed) AND to satisfy the
 *      declared commitment (it changed into the intended consequence).
 *   3. The change must be attributable to this attempt: the post mtime/ctime
 *      must not precede the capture, and the observation must be bound to the
 *      SAME attemptId/actionId that captured it.
 *   4. A path that already matched and did NOT change is `unverified`
 *      (`preexisting_artifact`); a change whose timestamps precede the capture,
 *      or an observation that cannot be bound to an attempt, is `uncertain` —
 *      an explicit THIRD state that the layer must never treat as success.
 */
import { createHash } from "node:crypto";
import { type BigIntStats, closeSync, openSync, readFileSync, readSync, type Stats, statSync } from "node:fs";
import type { EffectVerificationOutcome } from "../governance/stage2c-execution.js";

/**
 * Clock-granularity margin (1 ms) subtracted from the capture instant.
 *
 * `Date.now()` is millisecond-resolution while ext4/tmpfs stamp mtime/ctime
 * with (coarse) nanosecond values computed from the same realtime clock; a
 * legitimate write can therefore land a fraction of a millisecond "before" our
 * capture stamp. The margin only ever makes a REAL, later write acceptable; it
 * is far too small to launder an artifact that predates the attempt.
 */
const CAPTURE_CLOCK_MARGIN_NS = 1_000_000n;

/** Caller-declared intended consequence (trusted composition-root input, not the handler). */
export interface PilotEffectIntent {
	/** Absolute path whose post-state IS the intended consequence. */
	path: string;
	/** Expected exact UTF-8 content (hash is derived from it). */
	content?: string;
	/** Expected sha256 (hex, lowercase) of the file content. */
	sha256?: string;
	/** Required owning uid. */
	ownerUid?: number;
	/** Required owning account name (resolved through /etc/passwd). */
	ownerName?: string;
}

/** Identity of the attempt that captured the pre-state (never derived from model text). */
export interface PilotEffectCaptureBinding {
	/** Stage 2C attempt id minted by the layer for THIS attempt. */
	attemptId?: string;
	/** Action id of the governed request, when the caller has one. */
	actionId?: string;
}

/** One observable state of the target path (pre or post). */
export interface PilotEffectFileState {
	exists: boolean;
	isFile?: boolean;
	size?: number;
	/** mtime in nanoseconds (decimal string: exceeds float64 precision). */
	mtimeNs?: string;
	/** ctime in nanoseconds (decimal string: exceeds float64 precision). */
	ctimeNs?: string;
	/** inode number (decimal string). */
	ino?: string;
	sha256?: string;
	error?: string;
}

/** Pre-attempt state captured BEFORE the handler runs (the causal baseline). */
export interface PilotEffectPreState extends PilotEffectFileState {
	path: string;
	/** Capture instant in nanoseconds since the epoch (decimal string). */
	capturedAtNs: string;
	/** Attempt that captured this baseline; verification must match it. */
	attemptId?: string;
	/** Action that captured this baseline; verification must match it. */
	actionId?: string;
}

export interface PilotEffectSchemaFacts {
	exists: boolean;
	isFile?: boolean;
	size?: number;
	sha256?: string;
	uid?: number;
	gid?: number;
	ownerName?: string;
	mtimeNs?: string;
	ctimeNs?: string;
	ino?: string;
	contentMatches?: boolean;
	ownerMatches?: boolean;
	error?: string;
}

/** Everything the oracle actually saw on disk (recorded verbatim; never trusted as truth). */
export interface PilotEffectObservation {
	path: string;
	exists: boolean;
	intendedSha256?: string;
	ownerUid?: number;
	ownerName?: string;
	facts: PilotEffectSchemaFacts;
	/** true only when the declared consequence was objectively established. */
	verified: boolean;
	detail: string;
}

/** Resolve an account name to a uid by reading /etc/passwd (no shell, no privileged call). */
export function resolveOwnerUid(name: string): number | undefined {
	try {
		const passwd = readFileSync("/etc/passwd", "utf8");
		for (const line of passwd.split("\n")) {
			const fields = line.split(":");
			if (fields.length > 3 && fields[0] === name) {
				const uid = Number(fields[2]);
				return Number.isInteger(uid) ? uid : undefined;
			}
		}
	} catch {
		return undefined;
	}
	return undefined;
}

/** Account name for a uid, from /etc/passwd (empty when unknown). */
export function resolveOwnerName(uid: number): string | undefined {
	try {
		const passwd = readFileSync("/etc/passwd", "utf8");
		for (const line of passwd.split("\n")) {
			const fields = line.split(":");
			if (fields.length > 3 && Number(fields[2]) === uid) return fields[0];
		}
	} catch {
		return undefined;
	}
	return undefined;
}

function sha256File(path: string): string {
	const hash = createHash("sha256");
	const fd = openSync(path, "r");
	try {
		const buffer = Buffer.allocUnsafe(64 * 1024);
		let read = 0;
		do {
			read = readSync(fd, buffer, 0, buffer.length, null);
			if (read > 0) hash.update(buffer.subarray(0, read));
		} while (read > 0);
	} finally {
		closeSync(fd);
	}
	return hash.digest("hex");
}

export function sha256Text(text: string): string {
	return createHash("sha256").update(text, "utf8").digest("hex");
}

/** Observe one path's raw state. Read-only; never repairs or touches the target. */
function readFileState(path: string): PilotEffectFileState {
	let stats: BigIntStats;
	try {
		stats = statSync(path, { bigint: true });
	} catch (error) {
		const code = (error as NodeJS.ErrnoException).code;
		if (code === "ENOENT") return { exists: false };
		return { exists: false, error: code ?? String(error) };
	}
	const base: PilotEffectFileState = {
		exists: true,
		isFile: stats.isFile(),
		size: Number(stats.size),
		mtimeNs: stats.mtimeNs.toString(),
		ctimeNs: stats.ctimeNs.toString(),
		ino: stats.ino.toString(),
	};
	if (!base.isFile) return base;
	try {
		base.sha256 = sha256File(path);
	} catch (error) {
		base.error = (error as NodeJS.ErrnoException).code ?? String(error);
	}
	return base;
}

/**
 * Capture the causal baseline for one attempt, BEFORE the handler runs.
 *
 * The returned record names the exact path state that existed when the attempt
 * started plus the attempt/action identity that captured it, so a later
 * observation can only verify a change THIS attempt produced.
 */
export function captureFilesystemPreState(
	intent: PilotEffectIntent,
	binding: PilotEffectCaptureBinding = {},
): PilotEffectPreState {
	const state = readFileState(intent.path);
	return {
		path: intent.path,
		...state,
		capturedAtNs: (BigInt(Date.now()) * 1_000_000n).toString(),
		...(binding.attemptId !== undefined ? { attemptId: binding.attemptId } : {}),
		...(binding.actionId !== undefined ? { actionId: binding.actionId } : {}),
	};
}

/**
 * Observe the filesystem and report whether the declared consequence holds.
 * Read-only: never creates, repairs, or touches the target.
 */
export function observeFilesystemEffect(
	intent: PilotEffectIntent,
	defaults: { ownerUid?: number; ownerName?: string } = {},
): PilotEffectObservation {
	const expectedSha = intent.sha256?.toLowerCase() ?? (intent.content !== undefined ? sha256Text(intent.content) : undefined);
	const expectedUid = intent.ownerUid ?? defaults.ownerUid ?? (intent.ownerName ?? defaults.ownerName ? resolveOwnerUid((intent.ownerName ?? defaults.ownerName) as string) : undefined);
	const expectedOwnerName = intent.ownerName ?? defaults.ownerName;
	const base: PilotEffectObservation = {
		path: intent.path,
		exists: false,
		intendedSha256: expectedSha,
		ownerUid: expectedUid,
		ownerName: expectedOwnerName,
		facts: { exists: false },
		verified: false,
		detail: "",
	};

	// Fail closed on an unverifiable declaration before touching the disk.
	if (!expectedSha) {
		return { ...base, detail: "no content commitment (sha256) declared: external success cannot be established" };
	}
	if (expectedUid === undefined) {
		return { ...base, detail: "no owner commitment declared: external success cannot be established" };
	}

	let stats: import("node:fs").BigIntStats;
	try {
		stats = statSync(intent.path, { bigint: true });
	} catch (error) {
		const code = (error as NodeJS.ErrnoException).code;
		if (code === "ENOENT") {
			return { ...base, detail: "intended path does not exist" };
		}
		return { ...base, facts: { exists: false, error: code ?? String(error) }, detail: `intended path not observable (${code ?? "error"})` };
	}

	const observedUid = Number(stats.uid);
	const facts: PilotEffectSchemaFacts = {
		exists: true,
		isFile: stats.isFile(),
		size: Number(stats.size),
		uid: observedUid,
		gid: Number(stats.gid),
		ownerName: resolveOwnerName(observedUid),
		mtimeNs: stats.mtimeNs.toString(),
		ctimeNs: stats.ctimeNs.toString(),
		ino: stats.ino.toString(),
	};
	if (!stats.isFile()) {
		return { ...base, exists: true, facts, detail: "intended path exists but is not a regular file" };
	}
	let actualSha: string | undefined;
	try {
		actualSha = sha256File(intent.path);
	} catch (error) {
		facts.error = (error as NodeJS.ErrnoException).code ?? String(error);
		return { ...base, exists: true, facts, detail: "intended path exists but content is not readable" };
	}
	facts.sha256 = actualSha;
	facts.contentMatches = actualSha === expectedSha || (intent.content !== undefined && safeRead(intent.path) === intent.content);
	facts.ownerMatches = observedUid === expectedUid;

	const verified = facts.contentMatches === true && facts.ownerMatches === true;
	const detail = verified
		? `observed path exists, sha256 matches, owner matches (uid ${observedUid})`
		: `effect mismatch: contentMatches=${facts.contentMatches} ownerMatches=${facts.ownerMatches} (uid ${observedUid} vs expected ${expectedUid})`;
	return { ...base, exists: true, facts, verified, detail };
}

function safeRead(path: string): string | undefined {
	try {
		return readFileSync(path, "utf8");
	} catch {
		return undefined;
	}
}

/** One observed state (pre or post) rendered as the comparable fact subset. */
function comparable(state: PilotEffectFileState | PilotEffectSchemaFacts): {
	exists: boolean;
	isFile?: boolean;
	size?: number;
	sha256?: string;
	mtimeNs?: string;
	ctimeNs?: string;
	ino?: string;
} {
	return {
		exists: state.exists,
		isFile: state.isFile,
		size: state.size,
		sha256: state.sha256,
		mtimeNs: state.mtimeNs,
		ctimeNs: state.ctimeNs,
		ino: state.ino,
	};
}

/** True when nothing about the path changed: the attempt produced no observable effect. */
function unchanged(pre: PilotEffectPreState, post: PilotEffectSchemaFacts): boolean {
	const a = comparable(pre);
	const b = comparable(post);
	return (
		a.exists === b.exists &&
		a.isFile === b.isFile &&
		a.size === b.size &&
		a.sha256 === b.sha256 &&
		a.mtimeNs === b.mtimeNs &&
		a.ctimeNs === b.ctimeNs &&
		a.ino === b.ino
	);
}

/** Causal binding: the observation and the baseline describe the SAME attempt. */
function bindingVerdict(
	pre: PilotEffectPreState,
	binding: PilotEffectCaptureBinding | undefined,
): { ok: true } | { ok: false; code: string; detail: string } {
	if (!binding) {
		return { ok: false, code: "unbound_observation", detail: "no attempt binding was supplied with the pre-state" };
	}
	if (pre.attemptId === undefined || binding.attemptId === undefined) {
		return { ok: false, code: "unbound_observation", detail: "the pre-state or the verification names no attemptId" };
	}
	if (pre.attemptId !== binding.attemptId) {
		return {
			ok: false,
			code: "attempt_mismatch",
			detail: `pre-state was captured for attempt ${pre.attemptId} but verification is bound to ${binding.attemptId}`,
		};
	}
	if (pre.actionId !== undefined && binding.actionId !== undefined && pre.actionId !== binding.actionId) {
		return {
			ok: false,
			code: "action_mismatch",
			detail: `pre-state was captured for action ${pre.actionId} but verification is bound to ${binding.actionId}`,
		};
	}
	return { ok: true };
}

/**
 * Build the Stage 2C effect-evidence outcome from the observation.
 *
 * `binding` carries the pre-attempt baseline (`captureFilesystemPreState`) and
 * the attempt identity. Verified requires ALL of: the post-state differs from
 * the baseline, the post-state satisfies the declared commitment, the
 * observation is bound to the same attempt, and the post timestamps do not
 * precede the capture. Anything weaker is `unverified` or `uncertain`.
 */
export function verifyPilotEffect(
	intent: PilotEffectIntent,
	defaults: { ownerUid?: number; ownerName?: string } = {},
	binding?: { preState?: PilotEffectPreState; attemptId?: string; actionId?: string },
): EffectVerificationOutcome {
	const observation = observeFilesystemEffect(intent, defaults);
	const observed: Record<string, unknown> = {
		path: observation.path,
		exists: observation.exists,
		intendedSha256: observation.intendedSha256,
		facts: observation.facts,
		detail: observation.detail,
		...(binding?.preState ? { preState: binding.preState } : {}),
		...(binding?.attemptId !== undefined ? { attemptId: binding.attemptId } : {}),
	};
	const verdict = (outcome: "unverified" | "uncertain", code: string, detail: string): EffectVerificationOutcome => ({
		verified: false,
		outcome,
		code,
		observed,
		detail,
	});

	const pre = binding?.preState;
	if (!pre) {
		return verdict(
			"uncertain",
			"unbound_observation",
			"no pre-attempt state was captured: this observation cannot be attributed to the attempt",
		);
	}
	const bound = bindingVerdict(pre, binding);
	if (!bound.ok) return verdict("uncertain", bound.code, bound.detail);

	// The declared consequence does NOT hold after the attempt.
	if (!observation.verified) {
		return verdict(
			"unverified",
			observation.facts.exists ? "declared_consequence_mismatch" : "declared_consequence_absent",
			observation.detail,
		);
	}

	// It holds — but did THIS attempt change anything? An artifact that already
	// matched and did not change is a PRE-EXISTING artifact, not this effect.
	if (unchanged(pre, observation.facts)) {
		return verdict(
			"unverified",
			"preexisting_artifact",
			"the declared consequence already held before the attempt and the path did not change: no effect of this attempt was observed",
		);
	}

	// The change must follow the capture instant (it must be attributable to
	// this attempt), or the artifact is older than the attempt that "verified" it.
	const capturedAt = BigInt(pre.capturedAtNs) - CAPTURE_CLOCK_MARGIN_NS;
	const mtimeNs = observation.facts.mtimeNs !== undefined ? BigInt(observation.facts.mtimeNs) : undefined;
	const ctimeNs = observation.facts.ctimeNs !== undefined ? BigInt(observation.facts.ctimeNs) : undefined;
	if (mtimeNs === undefined || ctimeNs === undefined) {
		return verdict("uncertain", "timestamps_unobservable", "the post-state carries no comparable mtime/ctime");
	}
	if (ctimeNs < capturedAt || mtimeNs < capturedAt) {
		return verdict(
			"uncertain",
			"timestamps_precede_capture",
			`post mtime_ns=${mtimeNs} ctime_ns=${ctimeNs} do not follow the capture instant ${pre.capturedAtNs}: the artifact is older than this attempt`,
		);
	}

	return {
		verified: true,
		outcome: "verified",
		observed,
		detail: `${observation.detail}; changed after capture (mtime_ns=${mtimeNs} >= ${pre.capturedAtNs}) and bound to attempt ${pre.attemptId}`,
	};
}

/** Human-readable intended consequence bound to the receipt pair. */
export function describePilotConsequence(intent: PilotEffectIntent, defaults: { ownerUid?: number; ownerName?: string } = {}): string {
	const expectedSha = intent.sha256?.toLowerCase() ?? (intent.content !== undefined ? sha256Text(intent.content) : "UNCOMMITTED");
	const owner = intent.ownerName ?? defaults.ownerName ?? (intent.ownerUid ?? defaults.ownerUid)?.toString() ?? "UNCOMMITTED";
	return `file ${intent.path} exists with sha256 ${expectedSha} and is owned by ${owner}`;
}
