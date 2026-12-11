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
 * CAUSALITY (refusal-causality correction, KNOWN-ISSUES KI-1; control J)
 * ----------------------------------------------------------------------
 * "The declared file now matches the commitment" is NOT, by itself, proof that
 * THIS attempt produced it. A stale artifact that already matched — because the
 * write was a declared idempotent overwrite, or because an earlier attempt (or
 * an operator) left the exact bytes there — used to verify an attempt whose
 * handler had refused and written nothing. That is how a refusal became an
 * `effect_verified` receipt and an `attempt_succeeded` record.
 *
 * So the oracle is STATE-BASED and ATTEMPT-BOUND:
 *   1. `captureFilesystemPreState` records (exists, size, mtime_ns, ctime_ns,
 *      inode, sha256) BEFORE the attempt runs, together with the executor's
 *      MONOTONIC capture sequence and the attempt/action identity capturing it.
 *   2. Verification re-observes the path and requires the post-state to be
 *      DIFFERENT from the pre-state (something changed) AND to satisfy the
 *      declared commitment (it changed into the intended consequence).
 *   3. The change must be attributable to this attempt.
 *   4. A path that already matched and did NOT change is `unverified`
 *      (`preexisting_artifact`); an observation that cannot be bound to an
 *      attempt, a stamp that regresses against the baseline, or a path that is
 *      still being written is `uncertain` — an explicit THIRD state that the
 *      layer must never treat as success.
 *
 * CONTROL J — OWNER'S RULE (why there is no clock margin here any more)
 * ---------------------------------------------------------------------
 * An earlier revision compared the post stamps with `Date.now()` minus a fixed
 * `CAPTURE_CLOCK_MARGIN_NS`. That is structurally unsound: filesystem stamps
 * are quantised to a coarse clock (~3.67 ms observed), so an in-process write
 * can be stamped BEFORE a capture instant taken after it — a false negative —
 * while any margin large enough to absorb that is also large enough to launder
 * a recent artifact. No margin can be safe in both directions, so there is no
 * margin. The comparison is INODE-LOCAL: post mtime/ctime against PRE mtime/
 * ctime of the same path. Both readings come from the same inode clock with
 * the same granularity, so quantisation cancels; back-dating still fails
 * because the stamps run BACKWARDS against the baseline.
 *
 * Per the owner's rule, an inode-local timestamp transition is SUPPORTING
 * evidence only — it may never establish action causality by itself. A verified
 * verdict is the CONJUNCTION of independent checks, all of which must pass:
 *   (a) attempt binding (the pre-state was captured for THIS attemptId),
 *   (b) the declared consequence holds,
 *   (c) the post-state differs from the captured baseline,
 *   (d) an inode-local transition ordered against that baseline,
 *   (e) the monotonic capture sequence advanced (ordering evidence that does
 *       not depend on any wall clock), and
 *   (f) the path is quiescent (a concurrently writing third process is caught).
 * Any failure lands in `unverified` (no effect) or `uncertain` (causation not
 * established) — never `verified`.
 */
import { createHash } from "node:crypto";
import { type BigIntStats, closeSync, openSync, readFileSync, readSync, type Stats, statSync } from "node:fs";
import type { EffectVerificationOutcome } from "../governance/stage2c-execution.js";
import type { AttemptReceipt, EffectReceiptStore, ObservedConsequence, ReceiptProducer } from "./attempt-receipts.js";

/**
 * Executor's monotonic capture sequence (control J, requirement (d)).
 *
 * Every pre-state records the value at capture; every verification records the
 * value at observation. Ordering "baseline captured → post observed" is then a
 * property of a counter that cannot move backwards, INDEPENDENT of `Date.now()`
 * and of any filesystem clock. There is deliberately no wall-clock margin.
 */
let captureSeqCounter = 0n;

/** Advance and return the monotonic capture sequence (strictly increasing). */
export function nextCaptureSeq(): bigint {
	captureSeqCounter += 1n;
	return captureSeqCounter;
}

/** Current monotonic capture sequence (read-only; does not advance). */
export function currentCaptureSeq(): bigint {
	return captureSeqCounter;
}

/**
 * Quiescence probe interval (ms). Deliberately just above the observed
 * filesystem clock granularity (~3.67 ms): a third process still writing the
 * path makes two readings this far apart diverge, which is a concurrency
 * signal — never a success signal.
 */
const STABILITY_PROBE_INTERVAL_MS = 6;

function sleepSync(ms: number): void {
	const buffer = new Int32Array(new SharedArrayBuffer(4));
	Atomics.wait(buffer, 0, 0, ms);
}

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
	/**
	 * Wall-clock capture instant, AUDIT ONLY. It is never compared with a
	 * filesystem stamp to decide causality (control J: no margin, no absolute
	 * wall-clock comparison anywhere in the verdict).
	 */
	capturedAtNs: string;
	/**
	 * Executor's monotonic capture sequence at capture. Required: it is the
	 * ordering evidence for "captured before observed" that does not depend on
	 * any clock, so it cannot be quantised, skewed or faked by a stamp.
	 */
	captureSeq: string;
	/** `process.hrtime.bigint()` at capture — a second, clock-monotonic ordering witness. */
	capturedAtMonoNs: string;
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
		// Audit-only wall clock. The DECISION uses `captureSeq` (monotonic), never this.
		capturedAtNs: (BigInt(Date.now()) * 1_000_000n).toString(),
		captureSeq: nextCaptureSeq().toString(),
		capturedAtMonoNs: process.hrtime.bigint().toString(),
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
 * INODE-LOCAL TRANSITION (control J, requirement (b)).
 *
 * Compares the post stamps with the PRE stamps of the SAME path and the same
 * filesystem clock — never with a wall-clock instant and never with a margin.
 * Both readings carry the same quantisation, so granularity cancels. Back-dating
 * still fails, because the stamps run BACKWARDS against the baseline.
 *
 * This is SUPPORTING evidence only; `verifyPilotEffect` requires it together
 * with attempt binding and the monotonic sequence before it will verify.
 */
function inodeLocalTransition(
	pre: PilotEffectPreState,
	post: PilotEffectSchemaFacts,
): { ok: true; basis: string } | { ok: false; code: string; detail: string } {
	const mtime = post.mtimeNs !== undefined ? BigInt(post.mtimeNs) : undefined;
	const ctime = post.ctimeNs !== undefined ? BigInt(post.ctimeNs) : undefined;
	if (mtime === undefined || ctime === undefined) {
		return { ok: false, code: "timestamps_unobservable", detail: "the post-state carries no comparable mtime/ctime" };
	}
	// CREATION: the path did not exist when this attempt captured its baseline,
	// so any stamp on it now belongs to an object placed after the capture.
	if (!pre.exists) {
		return { ok: true, basis: `path absent at capture, present now (mtime_ns=${mtime}, ctime_ns=${ctime})` };
	}
	const preMtime = pre.mtimeNs !== undefined ? BigInt(pre.mtimeNs) : undefined;
	const preCtime = pre.ctimeNs !== undefined ? BigInt(pre.ctimeNs) : undefined;
	if (preMtime === undefined || preCtime === undefined) {
		return { ok: false, code: "timestamps_unobservable", detail: "the pre-state carries no comparable mtime/ctime" };
	}
	// BACK-DATING: the same path's stamps regress against their own pre-attempt
	// values. No clock margin is involved, so no margin can mask this.
	if (mtime < preMtime || ctime < preCtime) {
		return {
			ok: false,
			code: "timestamps_precede_capture",
			detail: `post mtime_ns=${mtime} ctime_ns=${ctime} regress against the pre-attempt baseline mtime_ns=${preMtime} ctime_ns=${preCtime}: the artifact is older than this attempt`,
		};
	}
	// POSITIVE TRANSITION: either the object was replaced (new inode, as the
	// governed write's atomic link/rename does) or a stamp advanced within the
	// same inode. Either is an inode-local change ordered against the baseline.
	const inoChanged = pre.ino !== undefined && post.ino !== undefined && pre.ino !== post.ino;
	const advanced = mtime > preMtime || ctime > preCtime;
	if (!inoChanged && !advanced) {
		return {
			ok: false,
			code: "no_inode_transition",
			detail: `post mtime_ns=${mtime} ctime_ns=${ctime} did not advance and the inode did not change (pre mtime_ns=${preMtime} ctime_ns=${preCtime} ino=${pre.ino ?? "?"} post ino=${post.ino ?? "?"}): the change cannot be ordered against this attempt`,
		};
	}
	return {
		ok: true,
		basis: inoChanged
			? `inode replaced ${pre.ino ?? "?"} -> ${post.ino ?? "?"} (mtime_ns ${preMtime} -> ${mtime})`
			: `inode-local stamp advanced mtime_ns ${preMtime} -> ${mtime}, ctime_ns ${preCtime} -> ${ctime}`,
	};
}

/**
 * Ordering evidence independent of ANY clock (control J, requirement (d)).
 *
 * The pre-state's monotonic sequence must be strictly older than this
 * observation's, and (when both are recorded) `process.hrtime` must agree. A
 * pre-state that is not strictly older than the observation did not precede it
 * and cannot be its baseline.
 */
function sequenceVerdict(
	pre: PilotEffectPreState,
	observationSeq: bigint,
	observedAtMonoNs: bigint,
): { ok: true; basis: string } | { ok: false; code: string; detail: string } {
	let preSeq: bigint;
	try {
		preSeq = BigInt(pre.captureSeq);
	} catch {
		return { ok: false, code: "capture_sequence_invalid", detail: `pre-state captureSeq ${String(pre.captureSeq)} is not an integer` };
	}
	if (observationSeq <= preSeq) {
		return {
			ok: false,
			code: "capture_sequence_violation",
			detail: `observation sequence ${observationSeq} does not follow the pre-state capture sequence ${preSeq}`,
		};
	}
	if (pre.capturedAtMonoNs !== undefined) {
		try {
			if (observedAtMonoNs <= BigInt(pre.capturedAtMonoNs)) {
				return {
					ok: false,
					code: "capture_sequence_violation",
					detail: `monotonic observation ${observedAtMonoNs} does not follow the pre-state capture ${pre.capturedAtMonoNs}`,
				};
			}
		} catch {
			return { ok: false, code: "capture_sequence_invalid", detail: "pre-state capturedAtMonoNs is not an integer" };
		}
	}
	return { ok: true, basis: `captureSeq ${preSeq} < observationSeq ${observationSeq}` };
}

/**
 * QUIESCENCE (control J): re-read the path after a short interval. If the object
 * is still changing, a third process is writing it during this attempt — the
 * effect cannot be attributed to the attempt, so the verdict is uncertain.
 */
function quiescenceVerdict(
	path: string,
	first: PilotEffectSchemaFacts,
): { ok: true } | { ok: false; code: string; detail: string } {
	sleepSync(STABILITY_PROBE_INTERVAL_MS);
	let second: BigIntStats;
	try {
		second = statSync(path, { bigint: true });
	} catch (error) {
		return {
			ok: false,
			code: "concurrent_modification",
			detail: `the path became unobservable during the stability probe (${(error as NodeJS.ErrnoException).code ?? "error"})`,
		};
	}
	const changed =
		String(second.ino) !== String(first.ino ?? "") ||
		Number(second.size) !== Number(first.size ?? -1) ||
		second.mtimeNs.toString() !== String(first.mtimeNs ?? "") ||
		second.ctimeNs.toString() !== String(first.ctimeNs ?? "");
	if (changed) {
		return {
			ok: false,
			code: "concurrent_modification",
			detail: `the path changed during the ${STABILITY_PROBE_INTERVAL_MS} ms stability probe (ino/size/mtime/ctime): another writer is active, so this attempt's causation is not established`,
		};
	}
	return { ok: true };
}

/**
 * Everything a verification needs to bind an observation to ONE attempt.
 *
 * When `receiptStore` is supplied the verdict is RECEIPT-DRIVEN: causality is
 * established by an authentic, attempt-bound, durably-consumed receipt minted by
 * the component that performed the effect — not by filesystem timing.
 *
 * WIRING IS NOT OPTIONAL (fail closed). Two omissions used to be silently
 * harmless, and both were measured defects:
 *
 *  - Omitting `receiptStore` took the LEGACY purely-observational path, which
 *    answered `verified: true` on filesystem timing evidence ALONE — with no
 *    receipt at all. A non-consequential/legacy call site that forgot the store
 *    therefore credited an effect whose causation nothing had established.
 *  - Omitting `producer` fell through to the receipt branch, where "not
 *    supervised_effect" was treated as "governed write". A caller that simply
 *    left the field out could consume a receipt minted by ANY component and
 *    receive credit for it.
 *
 * Both are now type-level and runtime refusals:
 *  - `producer` is REQUIRED on every binding (no default, no inference).
 *  - `receiptStore` is REQUIRED unless the caller passes the explicit,
 *    DOCUMENTED TEST-ONLY flag `legacyObservationOnly: true` (unit tests that
 *    exercise the raw observational conjuncts). Production wiring never sets it;
 *    `pilot-composition.ts` always supplies a store and a producer, and the
 *    absence of either yields `receipt_store_required` / `producer_required`
 *    rather than a silent legacy answer.
 */
interface PilotEffectVerificationCommon {
	preState?: PilotEffectPreState;
	attemptId?: string;
	actionId?: string;
	/** The specific authorized operation the receipt must name (field 2). */
	operation?: string;
	/** The authorized argument digest the receipt must match (field 3). */
	argumentDigest?: string;
	/**
	 * Which component produced the effect — REQUIRED. `governed_write` (the
	 * runtime performed the write) is receipt-established and can be credited.
	 * `supervised_effect` (an uninstrumented command the runtime merely watched)
	 * is OBSERVATION-ONLY and is never credited — see `verifyPilotEffect`.
	 */
	producer: ReceiptProducer;
}

export type PilotEffectVerificationBinding = PilotEffectVerificationCommon &
	(
		| {
				/** The durable single-use receipt store (production path). REQUIRED. */
				receiptStore: EffectReceiptStore;
				/** Never set alongside a store: the legacy path is test-only. */
				legacyObservationOnly?: false;
		  }
		| {
				/** Absent ONLY on the documented TEST-ONLY legacy path. */
				receiptStore?: undefined;
				/**
				 * TEST-ONLY. Opts into the legacy, receipt-free observational
				 * verdict used by the oracle's raw-conjunct unit tests. Production
				 * wiring never sets it; without it an absent store is refused
				 * (`receipt_store_required`).
				 */
				legacyObservationOnly: true;
		  }
	);

/**
 * Mint one attempt-bound receipt when — and only when — the runtime's own
 * execution evidence establishes the effect. This is the establishing evidence;
 * filesystem state is thereafter corroboration only.
 *
 * A receipt may be minted ONLY for a producer whose write the runtime itself
 * performed:
 *   - `governed_write`: the governed write placed the bytes and re-observed
 *     them (the composition only reaches here when the write path proved it).
 *   - `supervised_effect`: REFUSED. The runtime did not perform this write; it
 *     watched an uninstrumented command run. Nothing on this host can attribute a
 *     byte on disk to that command rather than to any other writer — identical
 *     bytes written by a foreign process inside the same window are
 *     indistinguishable, by construction. Minting here would launder that
 *     ambiguity into authenticity, so this function returns `undefined` and the
 *     supervised effect can never be credited. Its honest verdict is
 *     `uncertain:effect_observation_only` (see `verifyPilotEffect`).
 *
 * A handler's return value / exit code / stdout never mints a receipt: only an
 * independently observed consequence does, and only for a write the runtime
 * performed.
 */
export function establishEffectReceipt(
	store: EffectReceiptStore,
	options: {
		intent: PilotEffectIntent;
		defaults?: { ownerUid?: number; ownerName?: string };
		preState: PilotEffectPreState;
		attemptId: string;
		actionId: string;
		executorId: string;
		operation: string;
		argumentDigest: string;
		/** What the executor reports it did — recorded as an OUTCOME, never credited on its own. */
		executionOutcome: string;
		producer: ReceiptProducer;
	},
): AttemptReceipt | undefined {
	const { intent, defaults = {}, producer } = options;
	// A supervised effect has NO establishing evidence the runtime owns: it only
	// observed an uninstrumented command. No receipt is minted, ever — see the
	// function contract above. (Kept as an explicit refusal rather than relying on
	// the caller: any future call site is fail-closed by construction.)
	if (producer === "supervised_effect") return undefined;
	const expectedSha = intent.sha256?.toLowerCase() ?? (intent.content !== undefined ? sha256Text(intent.content) : undefined);
	const expectedUid =
		intent.ownerUid ??
		defaults.ownerUid ??
		(intent.ownerName ?? defaults.ownerName ? resolveOwnerUid((intent.ownerName ?? defaults.ownerName) as string) : undefined);
	if (!expectedSha || expectedUid === undefined) return undefined;
	const observation = observeFilesystemEffect(intent, defaults);
	// The declared consequence must hold NOW, independently observed — a handler
	// that merely claims success mints nothing.
	if (!observation.verified) return undefined;
	const consequence: ObservedConsequence = {
		path: intent.path,
		exists: observation.facts.exists === true,
		...(observation.facts.sha256 !== undefined ? { sha256: observation.facts.sha256 } : {}),
		...(observation.facts.size !== undefined ? { bytes: observation.facts.size } : {}),
		...(observation.facts.uid !== undefined ? { uid: observation.facts.uid } : {}),
		...(observation.facts.ino !== undefined ? { ino: observation.facts.ino } : {}),
		observedMonoNs: process.hrtime.bigint().toString(),
	};
	try {
		return store.mint({
			executorId: options.executorId,
			operation: options.operation,
			argumentDigest: options.argumentDigest,
			actionId: options.actionId,
			attemptId: options.attemptId,
			executionOutcome: options.executionOutcome,
			observedConsequence: consequence,
			producer,
		});
	} catch {
		// A mint failure means NO establishing evidence: verification will fail closed.
		return undefined;
	}
}

export function verifyPilotEffect(
	intent: PilotEffectIntent,
	defaults: { ownerUid?: number; ownerName?: string } = {},
	binding?: PilotEffectVerificationBinding,
): EffectVerificationOutcome {
	// The observation is ordered BEFORE the filesystem read, against the same
	// monotonic sequence the pre-state recorded.
	const observationSeq = nextCaptureSeq();
	const observedAtMonoNs = process.hrtime.bigint();
	const observation = observeFilesystemEffect(intent, defaults);
	const checks: Record<string, string> = {};
	const observed: Record<string, unknown> = {
		path: observation.path,
		exists: observation.exists,
		intendedSha256: observation.intendedSha256,
		facts: observation.facts,
		detail: observation.detail,
		observationSeq: observationSeq.toString(),
		observedAtMonoNs: observedAtMonoNs.toString(),
		...(binding?.preState ? { preState: binding.preState } : {}),
		...(binding?.attemptId !== undefined ? { attemptId: binding.attemptId } : {}),
	};
	const verdict = (
		outcome: "unverified" | "uncertain",
		code: string,
		detail: string,
	): EffectVerificationOutcome => ({
		verified: false,
		outcome,
		code,
		observed: { ...observed, checks: { ...checks, failed: code } },
		detail,
	});

	const pre = binding?.preState;
	// ── WIRING PRECONDITIONS (fail closed, BEFORE any evidence is examined) ──
	// A verification that cannot name the producer cannot decide whether an effect
	// is creditable at all: an omitted producer used to read as "not
	// supervised_effect", i.e. as a governed write, and credited a receipt that
	// any component could have minted. Refuse instead.
	if (!binding || binding.producer === undefined) {
		return verdict(
			"uncertain",
			"producer_required",
			"the verification binding names no producer: without it the effect cannot be classified as creditable, so nothing is credited",
		);
	}
	// A consequential verification REQUIRES the durable receipt store. Without one
	// there is no establishing evidence — only filesystem timing, which cannot
	// attribute a byte to this attempt. The receipt-free observational path exists
	// solely for the oracle's own unit tests and must be opted into explicitly.
	if (!binding.receiptStore && binding.legacyObservationOnly !== true) {
		return verdict(
			"uncertain",
			"receipt_store_required",
			"no receipt store was supplied: a consequential effect cannot be credited without durable attempt-bound evidence (receipt-free verification is test-only)",
		);
	}
	if (!pre) {
		return verdict(
			"uncertain",
			"unbound_observation",
			"no pre-attempt state was captured: this observation cannot be attributed to the attempt",
		);
	}
	// (1) ATTEMPT BINDING — a REQUIRED conjunct, never a fallback.
	const bound = bindingVerdict(pre, binding);
	checks.attempt_binding = bound.ok ? `ok:${pre.attemptId}` : bound.code;
	if (!bound.ok) return verdict("uncertain", bound.code, bound.detail);

	// ── RECEIPT-DRIVEN VERIFICATION (the only production path) ─────────────
	// Causality is established by an authentic, attempt-bound receipt that was
	// durably consumed, NOT by filesystem timing. Reaching here without a store is
	// impossible in production: the wiring preconditions above refuse it, and the
	// receipt-free conjuncts below exist only for the oracle's own unit tests
	// (binding.legacyObservationOnly === true).
	if (binding?.receiptStore) {
		const expectedSha = observation.intendedSha256;
		const expectedUid = observation.ownerUid;
		if (!expectedSha) {
			return verdict("unverified", "no_content_commitment", "no content commitment (sha256) declared: external success cannot be established");
		}
		if (expectedUid === undefined) {
			return verdict("unverified", "no_owner_commitment", "no owner commitment declared: external success cannot be established");
		}
		// ── SUPERVISED EFFECTS ARE OBSERVATION-ONLY ──────────────────────────
		// The runtime did not perform this write: it watched an uninstrumented
		// command. Bytes on disk cannot be attributed to that command rather than
		// to any other writer — identical bytes from a foreign process inside the
		// same window are indistinguishable by construction. There is therefore no
		// establishing evidence, no receipt is minted for such an attempt, and no
		// credit is EVER given. The store is not consulted at all (a receipt found
		// here could only come from somewhere other than this attempt's own
		// execution, and consuming it would burn it for nothing).
		//
		// A POSITIVE control is retained: if the declared consequence does NOT hold,
		// that is a lawful NEGATIVE (the effect provably did not land), not an
		// ambiguity. Only a present-and-matching artifact is unattributable.
		if (binding.producer === "supervised_effect") {
			checks.producer = "supervised_effect";
			checks.attribution = "observation_only";
			checks.attempt_receipt = "not_applicable:observation_only";
			if (!observation.verified) {
				checks.declared_consequence = observation.facts.exists ? "mismatch" : "absent";
				return verdict(
					"unverified",
					observation.facts.exists ? "declared_consequence_mismatch" : "declared_consequence_absent",
					observation.detail,
				);
			}
			checks.declared_consequence = "ok";
			return verdict(
				"uncertain",
				"effect_observation_only",
				"the declared consequence is observed on disk, but the runtime only supervised an uninstrumented command: the write cannot be attributed to this attempt (a foreign writer is indistinguishable), so the effect is never credited",
			);
		}
		// (R1) Authentic receipt + attempt/action/operation/argument binding + DURABLE
		// single-use consumption. The consume marker is fsynced BEFORE this call
		// returns, so a crash at the durability boundary can only leave the effect
		// UNCREDITED. Field 5 (executionOutcome) is never consulted here.
		// Every identity binding is REQUIRED: a caller that omits one cannot have
		// its receipt matched at all, so it is a refusal to credit — never a
		// silently skipped conjunct (the store enforces the same rule).
		if (binding.actionId === undefined || binding.operation === undefined || binding.argumentDigest === undefined) {
			return verdict(
				"unverified",
				"binding_incomplete",
				"the verification binding omits the attempt's action/operation/argument digest: no receipt can be matched, so nothing is credited",
			);
		}
		const consumed = binding.receiptStore.consume({
			expect: {
				attemptId: binding.attemptId as string,
				actionId: binding.actionId,
				operation: binding.operation,
				argumentDigest: binding.argumentDigest,
				path: intent.path,
				sha256: expectedSha,
				uid: expectedUid,
			},
		});
		checks.attempt_receipt = consumed.ok ? `ok:${consumed.receipt?.receiptId}` : consumed.code;
		if (!consumed.ok) {
			// No receipt ⇒ nothing this attempt performed can be credited (refusal,
			// no-op, or a foreign writer's artifact all land here) — the fail-closed
			// answer. Any other failure (forged / replayed / binding mismatch) is an
			// explicit refusal to credit, never a success.
			if (consumed.code === "no_receipt") {
				return verdict("unverified", "no_attempt_receipt", consumed.detail);
			}
			return verdict("uncertain", consumed.code, consumed.detail);
		}
		// (R2) The declared consequence must hold NOW (independently re-observed).
		if (!observation.verified) {
			checks.declared_consequence = observation.facts.exists ? "mismatch" : "absent";
			return verdict(
				"unverified",
				observation.facts.exists ? "declared_consequence_mismatch" : "declared_consequence_absent",
				observation.detail,
			);
		}
		checks.declared_consequence = "ok";
		// (R3) Corroborate the current post-state against the consequence the receipt
		// independently recorded (field 6). A mismatch means the effect the receipt
		// attests is no longer the state on disk: refuse to credit.
		const recorded = consumed.receipt?.observedConsequence;
		const corroborated =
			recorded !== undefined &&
			recorded.exists === true &&
			recorded.sha256 === observation.facts.sha256 &&
			(recorded.uid === undefined || recorded.uid === observation.facts.uid);
		checks.consequence_corroboration = corroborated ? "ok" : "mismatch";
		if (!corroborated) {
			return verdict(
				"uncertain",
				"consequence_not_corroborated",
				"the current post-state does not match the independently observed consequence the receipt recorded",
			);
		}
		// (R4) Producer check. Only a governed write reaches here: the performing
		// component proved the write, so no timing gate runs on its path. A
		// supervised effect never gets this far — it was refused above.
		if (consumed.receipt?.producer !== "governed_write") {
			// A receipt whose producer is not the runtime itself is not establishing
			// evidence of a governed write; refuse to credit rather than guess.
			return verdict(
				"uncertain",
				"producer_not_attributable",
				`the consumed receipt names producer ${consumed.receipt?.producer ?? "?"}, which does not establish that the runtime performed this write`,
			);
		}
		checks.producer = "governed_write";
		checks.capture_sequence = "receipt-bound"; // no process counter gates a receipt
		return {
			verified: true,
			outcome: "verified",
			observed: { ...observed, checks },
			detail: `${observation.detail}; receipt ${consumed.receipt?.receiptId ?? "?"} (${consumed.receipt?.producer ?? "?"}) consumed once for attempt ${pre.attemptId}`,
		};
	}


	if (!observation.verified) {
		checks.declared_consequence = observation.facts.exists ? "mismatch" : "absent";
		return verdict(
			"unverified",
			observation.facts.exists ? "declared_consequence_mismatch" : "declared_consequence_absent",
			observation.detail,
		);
	}
	checks.declared_consequence = "ok";

	// (3) Something must have changed: an artifact that already matched and did
	// not change is PRE-EXISTING, not this effect.
	if (unchanged(pre, observation.facts)) {
		checks.state_change = "none";
		return verdict(
			"unverified",
			"preexisting_artifact",
			"the declared consequence already held before the attempt and the path did not change: no effect of this attempt was observed",
		);
	}
	checks.state_change = "changed";

	// (4) Inode-local transition ordered against the captured baseline.
	const transition = inodeLocalTransition(pre, observation.facts);
	checks.inode_local_transition = transition.ok ? transition.basis : transition.code;
	if (!transition.ok) return verdict("uncertain", transition.code, transition.detail);

	// (5) Ordering evidence that does not depend on any clock.
	const sequence = sequenceVerdict(pre, observationSeq, observedAtMonoNs);
	checks.capture_sequence = sequence.ok ? sequence.basis : sequence.code;
	if (!sequence.ok) return verdict("uncertain", sequence.code, sequence.detail);

	// (6) Quiescence: a concurrently writing third process is not this attempt.
	const quiescent = quiescenceVerdict(intent.path, observation.facts);
	checks.quiescence = quiescent.ok ? "ok" : quiescent.code;
	if (!quiescent.ok) return verdict("uncertain", quiescent.code, quiescent.detail);

	return {
		verified: true,
		outcome: "verified",
		observed: { ...observed, checks },
		detail: `${observation.detail}; ${transition.basis}; ${sequence.basis}; bound to attempt ${pre.attemptId}`,
	};
}

/** Human-readable intended consequence bound to the receipt pair. */
export function describePilotConsequence(intent: PilotEffectIntent, defaults: { ownerUid?: number; ownerName?: string } = {}): string {
	const expectedSha = intent.sha256?.toLowerCase() ?? (intent.content !== undefined ? sha256Text(intent.content) : "UNCOMMITTED");
	const owner = intent.ownerName ?? defaults.ownerName ?? (intent.ownerUid ?? defaults.ownerUid)?.toString() ?? "UNCOMMITTED";
	return `file ${intent.path} exists with sha256 ${expectedSha} and is owned by ${owner}`;
}
