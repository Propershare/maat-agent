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
 */
import { createHash } from "node:crypto";
import { closeSync, openSync, readFileSync, readSync, statSync } from "node:fs";
import type { EffectVerificationOutcome } from "../governance/stage2c-execution.js";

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

export interface PilotEffectSchemaFacts {
	exists: boolean;
	isFile?: boolean;
	size?: number;
	sha256?: string;
	uid?: number;
	gid?: number;
	ownerName?: string;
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

	let stats: ReturnType<typeof statSync>;
	try {
		stats = statSync(intent.path);
	} catch (error) {
		const code = (error as NodeJS.ErrnoException).code;
		if (code === "ENOENT") {
			return { ...base, detail: "intended path does not exist" };
		}
		return { ...base, facts: { exists: false, error: code ?? String(error) }, detail: `intended path not observable (${code ?? "error"})` };
	}

	const facts: PilotEffectSchemaFacts = {
		exists: true,
		isFile: stats.isFile(),
		size: stats.size,
		uid: stats.uid,
		gid: stats.gid,
		ownerName: resolveOwnerName(stats.uid),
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
	facts.ownerMatches = stats.uid === expectedUid;

	const verified = facts.contentMatches === true && facts.ownerMatches === true;
	const detail = verified
		? `observed path exists, sha256 matches, owner matches (uid ${stats.uid})`
		: `effect mismatch: contentMatches=${facts.contentMatches} ownerMatches=${facts.ownerMatches} (uid ${stats.uid} vs expected ${expectedUid})`;
	return { ...base, exists: true, facts, verified, detail };
}

function safeRead(path: string): string | undefined {
	try {
		return readFileSync(path, "utf8");
	} catch {
		return undefined;
	}
}

/**
 * Build the Stage 2C effect-evidence outcome from the observation. The
 * observation is returned verbatim as `observed` so audit records carry the
 * facts (path, sha256, uid) the oracle actually saw.
 */
export function verifyPilotEffect(
	intent: PilotEffectIntent,
	defaults: { ownerUid?: number; ownerName?: string } = {},
): EffectVerificationOutcome {
	const observation = observeFilesystemEffect(intent, defaults);
	return {
		verified: observation.verified,
		observed: {
			path: observation.path,
			exists: observation.exists,
			intendedSha256: observation.intendedSha256,
			facts: observation.facts,
			detail: observation.detail,
		},
		detail: observation.detail,
	};
}

/** Human-readable intended consequence bound to the receipt pair. */
export function describePilotConsequence(intent: PilotEffectIntent, defaults: { ownerUid?: number; ownerName?: string } = {}): string {
	const expectedSha = intent.sha256?.toLowerCase() ?? (intent.content !== undefined ? sha256Text(intent.content) : "UNCOMMITTED");
	const owner = intent.ownerName ?? defaults.ownerName ?? (intent.ownerUid ?? defaults.ownerUid)?.toString() ?? "UNCOMMITTED";
	return `file ${intent.path} exists with sha256 ${expectedSha} and is owned by ${owner}`;
}
