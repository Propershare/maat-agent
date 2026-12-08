/**
 * Trusted D10 reconciliation authority loader.
 *
 * TRUST BOUNDARY — read before changing:
 *   The reconciler's *membership* (`reconcilerId`, `allowlist`) and its *key*
 *   (`reconciliationSecret`) may only come from operator-owned host state:
 *   a root-owned config file (default `/etc/maat/reconciler.json`, not
 *   group/world-writable) plus a root-owned secret file (default
 *   `/var/lib/maat/secrets/reconciler-secret`, never group/world-readable).
 *   Nothing a model emits — text, tool params, session state — and no
 *   agent-writable env can name a reconciler, widen the allowlist, or supply a
 *   secret. The most an agent process can do is *fail* to read the secret.
 *
 * Fail-closed (mirrors delegation-config.ts / effect-intents.ts):
 *   - config absent / unreadable / untrusted / malformed => `loaded: false`.
 *     The pilot composition then wires NO attestationVerifier, so
 *     `ExecutionOutcomeJournal.appendReconciled` stays refused
 *     ("no attestationVerifier wired") and no fence can be cleared.
 *   - an empty/duplicate/malformed allowlist, an allowlist that does not
 *     contain `reconcilerId`, or a missing/short/non-printable secret => same
 *     refusal. Never "repair" a broken declaration into a usable one.
 *
 * Secret encoding is made explicit ON PURPOSE. A raw-binary credential cannot
 * be re-encoded identically by every reader (the `utf8` + `.trim()` path in
 * `core/sdk.ts` is KNOWN LOSSY and flagged there). This loader therefore:
 *   - reads BYTES,
 *   - strips at most one trailing `\n` (POSIX text-file convention),
 *   - accepts only printable ASCII (0x20..0x7e) and >= 32 chars,
 *   - and yields `buf.toString("ascii")`, byte-identical to the file minus the
 *     newline. Anything else is refused, so a reconciler can never mint an HMAC
 *     over a silently mangled key.
 *
 * Operator provisioning (privileged host change — NOT performed by this code):
 *   sudo install -o root -g root -m 0644 ./reconciler.json /etc/maat/reconciler.json
 *   sudo install -o root -g maat-gov -m 0600 ./reconciler-secret \
 *        /var/lib/maat/secrets/reconciler-secret
 *   Rollback: sudo rm -f /etc/maat/reconciler.json /var/lib/maat/secrets/reconciler-secret
 *   Tests / single-identity rigs override with MAAT_RECONCILER_FILE and
 *   MAAT_RECONCILER_SECRET_FILE.
 */
import { readFileSync, statSync } from "node:fs";

import { RECONCILIATION_SECRET_MIN_CHARS } from "../governance/reconciliation.js";

/** Default protected operator config. Root-owned; the agent principal cannot write it. */
export const DEFAULT_RECONCILER_FILE = "/etc/maat/reconciler.json";
/** Default protected secret. Root-owned, mode 0600 — unreadable by the agent principal. */
export const DEFAULT_RECONCILER_SECRET_FILE = "/var/lib/maat/secrets/reconciler-secret";

/** Env overrides (tests; a production override must be operator-owned too). */
export const RECONCILER_FILE_ENV = "MAAT_RECONCILER_FILE";
export const RECONCILER_SECRET_FILE_ENV = "MAAT_RECONCILER_SECRET_FILE";

/** The exact shape `PilotCompositionOptions.reconciliation` accepts. */
export interface TrustedReconciliationConfig {
	reconcilerId: string;
	allowlist: readonly string[];
	secret: string;
}

export interface TrustedReconciliation {
	/** Config path consulted. */
	source: string;
	/** Secret path consulted (never the secret itself). */
	secretSource: string;
	/** True only when a validated reconciler + allowlist + secret survived. */
	loaded: boolean;
	/** Present only when `loaded`. Handed to the composition root, never to a session. */
	reconciliation?: TrustedReconciliationConfig;
	/** Human-readable notes. Never contains secret material. */
	warnings: string[];
}

export interface LoadTrustedReconciliationOptions {
	/** Explicit config path (tests). Skips the operator-ownership check. */
	path?: string;
	/** Explicit secret path (tests). Skips the operator-ownership check. */
	secretPath?: string;
	env?: NodeJS.ProcessEnv;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function resolvePath(explicit: string | undefined, envValue: string | undefined, fallback: string): string {
	const trimmed = explicit?.trim();
	if (trimmed) return trimmed;
	const override = envValue?.trim();
	return override ? override : fallback;
}

/** True when the file is owned by root and is not group/world writable. */
function operatorOwned(path: string): { ok: boolean; reason?: string } {
	try {
		const st = statSync(path);
		if ((st.mode & 0o022) !== 0) return { ok: false, reason: "group/world writable" };
		if (typeof process.getuid === "function" && st.uid !== 0) {
			return { ok: false, reason: `owner uid ${st.uid} is not root` };
		}
		return { ok: true };
	} catch (error) {
		return { ok: false, reason: (error as NodeJS.ErrnoException).code ?? "stat failed" };
	}
}

function readSecret(path: string): { secret?: string; reason?: string } {
	let bytes: Buffer;
	try {
		bytes = readFileSync(path);
	} catch (error) {
		return { reason: (error as NodeJS.ErrnoException).code ?? "read failed" };
	}
	// One trailing newline is the text-file convention; everything else is data.
	let end = bytes.length;
	if (end > 0 && bytes[end - 1] === 0x0a) end -= 1;
	if (end > 0 && bytes[end - 1] === 0x0d) end -= 1;
	const body = bytes.subarray(0, end);
	if (body.length === 0) return { reason: "empty secret" };
	for (const byte of body) {
		if (byte < 0x20 || byte > 0x7e) {
			return {
				reason: "secret contains non-printable/non-ASCII bytes (refusing a lossy re-encoding)",
			};
		}
	}
	const secret = body.toString("ascii");
	if (secret.length < RECONCILIATION_SECRET_MIN_CHARS) {
		return { reason: `secret must be >= ${RECONCILIATION_SECRET_MIN_CHARS} chars` };
	}
	return { secret };
}

function parseMembership(
	doc: Record<string, unknown>,
	warnings: string[],
): { reconcilerId?: string; allowlist?: string[] } {
	const reconcilerId = typeof doc.reconcilerId === "string" ? doc.reconcilerId.trim() : "";
	if (!reconcilerId) {
		warnings.push("reconcilerId missing");
		return {};
	}
	if (!Array.isArray(doc.allowlist) || doc.allowlist.length === 0) {
		warnings.push("allowlist must be a non-empty array (§8.5 explicit membership)");
		return {};
	}
	const allowlist: string[] = [];
	for (const [index, entry] of doc.allowlist.entries()) {
		if (typeof entry !== "string" || !entry.trim()) {
			warnings.push(`allowlist[${index}] is not a non-empty string`);
			return {};
		}
		const id = entry.trim();
		if (!allowlist.includes(id)) allowlist.push(id);
	}
	if (!allowlist.includes(reconcilerId)) {
		warnings.push(`reconcilerId ${reconcilerId} is not in the allowlist (AT-06)`);
		return {};
	}
	return { reconcilerId, allowlist };
}

/**
 * Load the trusted reconciliation authority. Never throws: any failure yields
 * `loaded: false` and no reconciliation option (fail closed).
 */
export function loadTrustedReconciliation(options: LoadTrustedReconciliationOptions = {}): TrustedReconciliation {
	const warnings: string[] = [];
	const env = options.env ?? process.env;
	const source = resolvePath(options.path, env[RECONCILER_FILE_ENV], DEFAULT_RECONCILER_FILE);
	let secretSource = resolvePath(options.secretPath, env[RECONCILER_SECRET_FILE_ENV], DEFAULT_RECONCILER_SECRET_FILE);
	const explicitConfig = Boolean(options.path?.trim());
	const explicitSecret = Boolean(options.secretPath?.trim());

	const refuse = (): TrustedReconciliation => ({ source, secretSource, loaded: false, warnings });

	if (!explicitConfig) {
		const ownership = operatorOwned(source);
		if (!ownership.ok) {
			warnings.push(`${source}: not a trusted operator file (${ownership.reason})`);
			return refuse();
		}
	}
	let raw: string;
	try {
		raw = readFileSync(source, "utf8");
	} catch (error) {
		warnings.push(`${source}: not readable (${(error as NodeJS.ErrnoException).code ?? "error"})`);
		return refuse();
	}
	let doc: unknown;
	try {
		doc = JSON.parse(raw);
	} catch {
		warnings.push(`${source}: not valid JSON`);
		return refuse();
	}
	if (!isPlainObject(doc)) {
		warnings.push(`${source}: document is not an object`);
		return refuse();
	}
	const membership = parseMembership(doc, warnings);
	if (!membership.reconcilerId || !membership.allowlist) return refuse();

	// The config may point at a non-default secret location, but only to an
	// absolute path and only when the operator declared it (never model-reachable).
	if (!explicitSecret && !env[RECONCILER_SECRET_FILE_ENV]?.trim() && typeof doc.secretFile === "string") {
		const declared = doc.secretFile.trim();
		if (!declared.startsWith("/")) {
			warnings.push(`${source}: secretFile must be absolute`);
			return refuse();
		}
		secretSource = declared;
	}
	if (!explicitSecret) {
		const ownership = operatorOwned(secretSource);
		if (!ownership.ok) {
			warnings.push(`${secretSource}: not a trusted operator secret (${ownership.reason})`);
			return refuse();
		}
	}
	const loadedSecret = readSecret(secretSource);
	if (!loadedSecret.secret) {
		warnings.push(`${secretSource}: ${loadedSecret.reason ?? "unusable secret"}`);
		return refuse();
	}
	if (
		doc.reconcilerId !== undefined &&
		typeof doc.reconcilerId === "string" &&
		loadedSecret.secret === doc.reconcilerId
	) {
		warnings.push("reconciliation secret must not equal the reconciler id");
		return refuse();
	}
	return {
		source,
		secretSource,
		loaded: true,
		warnings,
		reconciliation: {
			reconcilerId: membership.reconcilerId,
			allowlist: membership.allowlist,
			secret: loadedSecret.secret,
		},
	};
}
