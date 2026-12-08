/**
 * write-authorization — the AGENT PLANE half of Option B.
 *
 * The broker AUTHORIZES; this module performs the write. Under the owner's
 * Option B ruling the broker runs unprivileged (`systemd User=maat-*`) and
 * cannot chown, so the only owner it can enforce is the uid the caller
 * actually connects as. The artifact is therefore written by the agent's own
 * confined process, under its own uid, and the broker's whole contribution is a
 * SINGLE-USE, HMAC-signed authorization bound to
 *
 *   agent id + uid, canonical destination, the destination signature seen at
 *   authorization time, content sha256 + byte count, overwrite semantics,
 *   policy version + sha256, execution generation, attemptId and a short expiry.
 *
 * This module does three things and nothing else:
 *
 *   1. VERIFY the authorization with the caller's EXISTING broker secret
 *      material (the same `{caller}.identity` file the broker signs with — no
 *      new key store, no new capability), fail-closed and by name: schema,
 *      digest, signature, caller, agent id, process uid, expiry, generation,
 *      authorized content/overwrite, and single use (a persisted per-agent
 *      used-set, claimed atomically with `mkdir`, so a replay is refused by the
 *      filesystem and not by in-memory state).
 *
 *   2. WRITE the exact authorized bytes locally: a dirfd-relative chain walk
 *      from `/` with `O_DIRECTORY|O_NOFOLLOW` (Node exposes no `openat`, so the
 *      dirfd is reached through `/proc/self/fd/<fd>/<name>` — still a true
 *      descriptor-relative operation, immune to path re-resolution), an
 *      `lstat` FALLBACK for ancestors the confinement profile refuses to open
 *      (see below), a temp file
 *      IN THE SAME DIRECTORY, `O_CREAT|O_EXCL|O_NOFOLLOW`, exact byte count,
 *      fsync, re-hash against the authorized digest, destination signature
 *      re-check, placement (atomic no-replace `link` when creating, `rename`
 *      only when the authorization permits replacing the EXACT object that was
 *      authorized), then `fsync(dir)`.
 *
 *   3. RE-OBSERVE the final artifact independently — a fresh chain walk, a
 *      fresh `O_NOFOLLOW` open relative to the canonical directory, recomputed
 *      sha256/bytes/mode/nlink — and require the owner to be the agent uid. The
 *      settlement the caller sends to the broker is derived from THOSE facts,
 *      never from the writer's claim.
 *
 * WHAT A SUCCESSFUL WRITE MEANS: the bytes were placed, fsync'd and re-read at
 * the authorized path by the agent's own uid. It certifies NOTHING about
 * whether the authored content is correct, useful or safe to execute
 * (`certifiesEffect: false`, `contentCorrectnessCertified: false`).
 *
 * THE CONFINE-AWARE WALK (why an ancestor may be verified without an fd). A
 * deployed agent runs under an AppArmor profile that grants ITS workspace
 * (`/var/lib/maat/agents/<id>/ rw`) and deliberately grants NOTHING for the
 * directories above it (`/var/`, `/var/lib/`, `/var/lib/maat/`). The kernel
 * therefore denies `open("/var", O_DIRECTORY|O_RDONLY)` with EACCES even though
 * the same process may traverse it (search permission) and write inside the
 * workspace. A walk that insists on an fd for EVERY ancestor can never reach
 * the workspace it is allowed to use, so the write failed with
 * `local_write_failed:write_dir_unavailable` on the profile's first ancestor.
 *
 * The walk now opens each component `O_DIRECTORY|O_NOFOLLOW` where the profile
 * permits it, and falls back to `lstat` verification ONLY for an ANCESTOR whose
 * open was refused with EACCES/EPERM: the component must exist, be a directory
 * and not be a symbolic link, or the walk fails closed. Every step is recorded
 * in `walkVerification` (`opened` vs `lstat`, with the owner and permission
 * bits observed) and travels with the re-observation facts and the tool
 * details, so the weaker path is auditable rather than invisible.
 *
 * lstat-verified ancestors are INHERENTLY ONE SYSCALL WEAKER than an fd: there
 * is no descriptor to re-check and no descriptor-relative open for the next
 * component, so the remaining walk re-resolves the path by name. That is
 * acceptable ONLY because such ancestors are root-owned and cannot be swapped
 * by the agent's own uid — the confinement profile refusing the open is
 * exactly the evidence that they are outside the agent's reach. It is NOT
 * acceptable for the final directory or the destination: those are ALWAYS
 * opened with `O_DIRECTORY|O_NOFOLLOW` / `O_NOFOLLOW` and verified by `fstat`
 * on the descriptor.
 */
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
	closeSync,
	constants,
	fchmodSync,
	fstatSync,
	fsyncSync,
	linkSync,
	lstatSync,
	mkdirSync,
	openSync,
	readFileSync,
	readSync,
	renameSync,
	unlinkSync,
	writeFileSync,
	writeSync,
} from "node:fs";
import { join } from "node:path";
import { IdentityCredentialError, readIdentityKeyFile } from "../governance/identity-credential.js";
import { signDelegationDigest } from "./delegation.js";

/** Wire schema tag of the broker's authorization. */
export const WRITE_AUTHORIZATION_SCHEMA = "maat-write-authorization/1";

/**
 * Where the caller's EXISTING broker secret material lives. This is the same
 * directory the broker signs with (`MAAT_AGENT_SECRETS_DIR`), not a new store.
 */
export const DEFAULT_AGENT_SECRETS_DIR = "/var/lib/maat/secrets/agents";

/** Exact key set of a signed authorization (the broker's `core`). */
const AUTHORIZATION_KEYS = [
	"schema",
	"authorizationId",
	"caller",
	"actor",
	"agentId",
	"uid",
	"gid",
	"path",
	"contentSha256",
	"bytes",
	"overwrite",
	"overwriteDeclared",
	"overwritePermitted",
	"created",
	"mode",
	"destination",
	"attemptId",
	"actionId",
	"correlationId",
	"policyPath",
	"policySha256",
	"policyVersion",
	"generation",
	"issuedAt",
	"expiresAt",
	"expiresAtMs",
] as const;

/**
 * `O_CLOEXEC` is present at runtime on Linux but absent from the type surface
 * of `fs.constants`; fall back to 0 (Node already opens with CLOEXEC where it
 * matters) instead of inventing a numeric flag.
 */
const O_CLOEXEC: number = (constants as unknown as Record<string, number>).O_CLOEXEC ?? 0;

/** `stat.S_IFMT(st_mode)` for a regular file, as the broker records it. */
const S_IFMT_MASK = 0o170000;
const S_IFREG = 0o100000;

/** Names the broker's own temp sweeper recognises (`WRITE_TMP_RE`). */
const TEMP_NAME = (pid: number, tag: string): string => `.maat-agent.maat-write-tmp-${pid}-${tag}`;

/** Distinct, stable refusal/settlement codes. Each names ONE failed property. */
export type WriteAuthorizationCode =
	| "authorization_malformed"
	| "authorization_digest_mismatch"
	| "authorization_signature_invalid"
	| "authorization_foreign_caller"
	| "authorization_foreign_agent"
	| "authorization_uid_mismatch"
	| "authorization_uid_unavailable"
	| "authorization_expired"
	| "authorization_stale_generation"
	| "authorization_path_invalid"
	| "authorization_content_mismatch"
	| "authorization_overwrite_mismatch"
	| "authorization_replayed"
	| "verification_key_unavailable"
	| "credential_read_failed"
	| "credential_empty"
	| "credential_version_unsupported"
	| "credential_header_invalid"
	| "credential_encoding_unknown"
	| "credential_payload_invalid"
	| "credential_payload_empty"
	| "write_state_unavailable"
	| "write_dir_unavailable"
	| "write_path_ancestor_invalid"
	| "write_temp_failed"
	| "write_io_error"
	| "write_digest_mismatch"
	| "write_destination_exists"
	| "write_destination_not_regular"
	| "write_destination_substituted"
	| "write_rename_failed"
	| "write_not_observed"
	| "write_artifact_mismatch";

/** A refusal or a local write failure. Never thrown for a completed write. */
export class WriteAuthorizationError extends Error {
	readonly code: WriteAuthorizationCode;
	readonly detail: string;
	constructor(code: WriteAuthorizationCode, detail = "") {
		super(detail ? `${code}: ${detail}` : code);
		this.name = "WriteAuthorizationError";
		this.code = code;
		this.detail = detail;
	}
}

// ───────────────────────────── raw JSON (exact numbers) ──────────────────────
// The authorization is digested and HMAC-signed by the broker over its
// canonical JSON with PYTHON integers. `destination.mtimeNs` is a nanosecond
// epoch value that does not fit a double, so `JSON.parse` + `JSON.stringify`
// cannot reproduce the signed bytes. This parser keeps every numeric literal
// verbatim, which makes the canonical form byte-identical to the broker's.

class RawNumber {
	constructor(readonly raw: string) {}
}

export type RawJson = null | boolean | string | RawNumber | RawJson[] | { [key: string]: RawJson };

class RawJsonParser {
	private pos = 0;
	constructor(private readonly text: string) {}

	parse(): RawJson {
		const value = this.value();
		this.ws();
		if (this.pos !== this.text.length) throw new Error("trailing data in JSON document");
		return value;
	}

	private ws(): void {
		const text = this.text;
		while (this.pos < text.length) {
			const code = text.charCodeAt(this.pos);
			if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) this.pos += 1;
			else break;
		}
	}

	private value(): RawJson {
		this.ws();
		const ch = this.text[this.pos];
		if (ch === "{") return this.object();
		if (ch === "[") return this.array();
		if (ch === '"') return this.string();
		if (ch === "t" && this.text.startsWith("true", this.pos)) {
			this.pos += 4;
			return true;
		}
		if (ch === "f" && this.text.startsWith("false", this.pos)) {
			this.pos += 5;
			return false;
		}
		if (ch === "n" && this.text.startsWith("null", this.pos)) {
			this.pos += 4;
			return null;
		}
		return this.number();
	}

	private object(): { [key: string]: RawJson } {
		this.pos += 1; // {
		const out: { [key: string]: RawJson } = {};
		this.ws();
		if (this.text[this.pos] === "}") {
			this.pos += 1;
			return out;
		}
		for (;;) {
			this.ws();
			if (this.text[this.pos] !== '"') throw new Error(`expected object key at ${this.pos}`);
			const key = this.string();
			this.ws();
			if (this.text[this.pos] !== ":") throw new Error(`expected ':' at ${this.pos}`);
			this.pos += 1;
			out[key] = this.value();
			this.ws();
			const sep = this.text[this.pos];
			if (sep === ",") {
				this.pos += 1;
				continue;
			}
			if (sep === "}") {
				this.pos += 1;
				return out;
			}
			throw new Error(`expected ',' or '}' at ${this.pos}`);
		}
	}

	private array(): RawJson[] {
		this.pos += 1; // [
		const out: RawJson[] = [];
		this.ws();
		if (this.text[this.pos] === "]") {
			this.pos += 1;
			return out;
		}
		for (;;) {
			out.push(this.value());
			this.ws();
			const sep = this.text[this.pos];
			if (sep === ",") {
				this.pos += 1;
				continue;
			}
			if (sep === "]") {
				this.pos += 1;
				return out;
			}
			throw new Error(`expected ',' or ']' at ${this.pos}`);
		}
	}

	private string(): string {
		let out = "";
		this.pos += 1; // opening quote
		for (;;) {
			const ch = this.text[this.pos];
			if (ch === undefined) throw new Error("unterminated string");
			this.pos += 1;
			if (ch === '"') return out;
			if (ch !== "\\") {
				out += ch;
				continue;
			}
			const esc = this.text[this.pos];
			this.pos += 1;
			switch (esc) {
				case '"':
					out += '"';
					break;
				case "\\":
					out += "\\";
					break;
				case "/":
					out += "/";
					break;
				case "b":
					out += "\b";
					break;
				case "f":
					out += "\f";
					break;
				case "n":
					out += "\n";
					break;
				case "r":
					out += "\r";
					break;
				case "t":
					out += "\t";
					break;
				case "u": {
					const hex = this.text.slice(this.pos, this.pos + 4);
					this.pos += 4;
					out += String.fromCharCode(Number.parseInt(hex, 16));
					break;
				}
				default:
					throw new Error(`bad escape at ${this.pos}`);
			}
		}
	}

	private number(): RawNumber {
		const match = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(this.text.slice(this.pos));
		if (!match || !match[0]) throw new Error(`expected value at ${this.pos}`);
		this.pos += match[0].length;
		return new RawNumber(match[0]);
	}
}

/** Parse JSON keeping every numeric literal verbatim (see note above). */
export function parseRawJson(text: string): RawJson {
	return new RawJsonParser(text).parse();
}

/** Canonical form: sorted keys, no whitespace, numbers as written by the broker. */
export function canonicalRawJson(value: RawJson): string {
	if (value === null) return "null";
	if (typeof value === "boolean") return value ? "true" : "false";
	if (typeof value === "string") return JSON.stringify(value);
	if (value instanceof RawNumber) return value.raw;
	if (Array.isArray(value)) return `[${value.map(canonicalRawJson).join(",")}]`;
	const object = value as { [key: string]: RawJson };
	const keys = Object.keys(object).sort();
	return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalRawJson(object[key])}`).join(",")}}`;
}

function sha256Bytes(bytes: Buffer): string {
	return createHash("sha256").update(bytes).digest("hex");
}

function sha256Text(text: string): string {
	return createHash("sha256").update(text, "utf8").digest("hex");
}

function safeEqualHex(left: string, right: string): boolean {
	const a = Buffer.from(left, "utf8");
	const b = Buffer.from(right, "utf8");
	return a.length === b.length && timingSafeEqual(a, b);
}

// ─────────────────────────── typed authorization ─────────────────────────────

/** Destination identity captured at authorization time (exact decimal strings). */
export interface WriteDestinationSignature {
	dev: string;
	ino: string;
	size: string;
	mtimeNs: string;
	type: string;
}

/** The signed authorization, in typed form (numbers kept exact where needed). */
export interface WriteAuthorizationFacts {
	schema: string;
	authorizationId: string;
	caller: string;
	actor: string;
	agentId: string;
	uid: number;
	gid: number | null;
	path: string;
	contentSha256: string;
	bytes: number;
	overwrite: boolean;
	/**
	 * What this call DECLARED (null = it declared nothing). Distinct from
	 * `overwrite` (the effective permission) and from `overwritePermitted`
	 * (the policy cap), so "create under a permissive policy" is never
	 * misreported as a replacement.
	 */
	overwriteDeclared: boolean | null;
	/** Whether the root-owned policy permits replacement at all. */
	overwritePermitted: boolean;
	created: boolean;
	mode: string;
	destination: WriteDestinationSignature | null;
	attemptId: string;
	actionId: string | null;
	correlationId: string | null;
	policyPath: string;
	policySha256: string;
	policyVersion: string;
	generation: string;
	issuedAt: string;
	expiresAt: string;
	expiresAtMs: number;
	digest: string;
	signature: string;
}

/** Parsed `write_authorize` response, including the raw tree used for the digest. */
export interface WriteAuthorizeResponse {
	ok: boolean;
	error?: string;
	detail?: string;
	/** Present only when `ok` is true and the authorization parsed. */
	authorization?: WriteAuthorizationFacts;
	/** The exact authorization object text-as-parsed (digest input). */
	rawAuthorization?: RawJson;
	provenance?: unknown;
	certifiesEffect: boolean;
	contentCorrectnessCertified: boolean;
}

function readString(object: { [key: string]: RawJson }, key: string, where: string): string {
	const value = object[key];
	if (typeof value !== "string")
		throw new WriteAuthorizationError("authorization_malformed", `${where}.${key} must be a string`);
	return value;
}

function readNumber(object: { [key: string]: RawJson }, key: string, where: string): number {
	const value = object[key];
	if (!(value instanceof RawNumber))
		throw new WriteAuthorizationError("authorization_malformed", `${where}.${key} must be a number`);
	const parsed = Number(value.raw);
	if (!Number.isSafeInteger(parsed))
		throw new WriteAuthorizationError("authorization_malformed", `${where}.${key} is out of range`);
	return parsed;
}

function readNumberOrNull(object: { [key: string]: RawJson }, key: string, where: string): number | null {
	const value = object[key];
	if (value === null) return null;
	return readNumber(object, key, where);
}

function readBoolean(object: { [key: string]: RawJson }, key: string, where: string): boolean {
	const value = object[key];
	if (typeof value !== "boolean")
		throw new WriteAuthorizationError("authorization_malformed", `${where}.${key} must be a boolean`);
	return value;
}

function readStringOrNull(object: { [key: string]: RawJson }, key: string, where: string): string | null {
	const value = object[key];
	if (value === null) return null;
	return readString(object, key, where);
}

function readBooleanOrNull(object: { [key: string]: RawJson }, key: string, where: string): boolean | null {
	const value = object[key];
	if (value === null) return null;
	return readBoolean(object, key, where);
}

function readDestination(object: { [key: string]: RawJson }): WriteDestinationSignature | null {
	const value = object.destination;
	if (value === null) return null;
	if (typeof value !== "object" || Array.isArray(value) || value instanceof RawNumber) {
		throw new WriteAuthorizationError(
			"authorization_malformed",
			"authorization.destination must be an object or null",
		);
	}
	const signature = value as { [key: string]: RawJson };
	const raw = (key: string): string => {
		const field = signature[key];
		if (!(field instanceof RawNumber)) {
			throw new WriteAuthorizationError(
				"authorization_malformed",
				`authorization.destination.${key} must be a number`,
			);
		}
		return field.raw;
	};
	return {
		dev: raw("dev"),
		ino: raw("ino"),
		size: raw("size"),
		mtimeNs: raw("mtimeNs"),
		type: raw("type"),
	};
}

/** Convert the parsed raw authorization into its typed view (closed key set). */
export function readWriteAuthorization(raw: RawJson): WriteAuthorizationFacts {
	if (raw === null || typeof raw !== "object" || Array.isArray(raw) || raw instanceof RawNumber) {
		throw new WriteAuthorizationError("authorization_malformed", "authorization must be an object");
	}
	const object = raw as { [key: string]: RawJson };
	const actual = Object.keys(object).sort();
	const expected = [...AUTHORIZATION_KEYS, "digest", "signature"].sort();
	if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
		throw new WriteAuthorizationError(
			"authorization_malformed",
			`authorization keys must be exactly the signed set (got ${actual.join(",")})`,
		);
	}
	const where = "authorization";
	const facts: WriteAuthorizationFacts = {
		schema: readString(object, "schema", where),
		authorizationId: readString(object, "authorizationId", where),
		caller: readString(object, "caller", where),
		actor: readString(object, "actor", where),
		agentId: readString(object, "agentId", where),
		uid: readNumber(object, "uid", where),
		gid: readNumberOrNull(object, "gid", where),
		path: readString(object, "path", where),
		contentSha256: readString(object, "contentSha256", where),
		bytes: readNumber(object, "bytes", where),
		overwrite: readBoolean(object, "overwrite", where),
		overwriteDeclared: readBooleanOrNull(object, "overwriteDeclared", where),
		overwritePermitted: readBoolean(object, "overwritePermitted", where),
		created: readBoolean(object, "created", where),
		mode: readString(object, "mode", where),
		destination: readDestination(object),
		attemptId: readString(object, "attemptId", where),
		actionId: readStringOrNull(object, "actionId", where),
		correlationId: readStringOrNull(object, "correlationId", where),
		policyPath: readString(object, "policyPath", where),
		policySha256: readString(object, "policySha256", where),
		policyVersion: readString(object, "policyVersion", where),
		generation: readString(object, "generation", where),
		issuedAt: readString(object, "issuedAt", where),
		expiresAt: readString(object, "expiresAt", where),
		expiresAtMs: readNumber(object, "expiresAtMs", where),
		digest: readString(object, "digest", where),
		signature: readString(object, "signature", where),
	};
	if (facts.schema !== WRITE_AUTHORIZATION_SCHEMA) {
		throw new WriteAuthorizationError("authorization_malformed", `schema must be ${WRITE_AUTHORIZATION_SCHEMA}`);
	}
	if (!/^[0-9a-f]{64}$/.test(facts.contentSha256) || !/^[0-9a-f]{64}$/.test(facts.digest)) {
		throw new WriteAuthorizationError("authorization_malformed", "contentSha256/digest must be lowercase hex sha256");
	}
	if (facts.bytes < 1) throw new WriteAuthorizationError("authorization_malformed", "bytes must be positive");
	if (!/^[0-7]{3,4}$/.test(facts.mode))
		throw new WriteAuthorizationError("authorization_malformed", "mode must be octal text");
	return facts;
}

/** Digest of the authorization core (the same value the broker signed). */
export function writeAuthorizationDigest(raw: RawJson): string {
	if (raw === null || typeof raw !== "object" || Array.isArray(raw) || raw instanceof RawNumber) {
		throw new WriteAuthorizationError("authorization_malformed", "authorization must be an object");
	}
	const core: { [key: string]: RawJson } = {};
	for (const [key, value] of Object.entries(raw as { [key: string]: RawJson })) {
		if (key === "digest" || key === "signature") continue;
		core[key] = value;
	}
	return sha256Text(canonicalRawJson(core));
}

/** Parse one `write_authorize` response line (raw-number preserving). */
export function parseWriteAuthorizeResponse(text: string): WriteAuthorizeResponse {
	let document: RawJson;
	try {
		document = parseRawJson(text);
	} catch (error) {
		throw new WriteAuthorizationError(
			"authorization_malformed",
			`broker response is not JSON (${error instanceof Error ? error.message : String(error)})`,
		);
	}
	if (document === null || typeof document !== "object" || Array.isArray(document) || document instanceof RawNumber) {
		throw new WriteAuthorizationError("authorization_malformed", "broker response must be an object");
	}
	const response = document as { [key: string]: RawJson };
	const ok = response.ok === true;
	const result = response.result;
	const resultObject =
		result !== null && typeof result === "object" && !Array.isArray(result) && !(result instanceof RawNumber)
			? (result as { [key: string]: RawJson })
			: undefined;
	const authorizationRaw = resultObject?.authorization;
	const parsed: WriteAuthorizeResponse = {
		ok,
		certifiesEffect: false,
		contentCorrectnessCertified: false,
	};
	if (typeof response.error === "string") parsed.error = response.error;
	if (typeof response.detail === "string") parsed.detail = response.detail;
	if (ok) {
		if (authorizationRaw === undefined) {
			throw new WriteAuthorizationError("authorization_malformed", "broker response carries no authorization");
		}
		// The broker must not certify an effect or the correctness of content.
		if (resultObject?.certifiesEffect !== false || resultObject?.contentCorrectnessCertified !== false) {
			throw new WriteAuthorizationError(
				"authorization_malformed",
				"broker response must carry certifiesEffect:false and contentCorrectnessCertified:false",
			);
		}
		parsed.authorization = readWriteAuthorization(authorizationRaw);
		parsed.rawAuthorization = authorizationRaw;
		parsed.certifiesEffect = false;
		parsed.contentCorrectnessCertified = false;
		if (resultObject?.provenance !== undefined && !(resultObject.provenance instanceof RawNumber)) {
			parsed.provenance = resultObject.provenance;
		}
	}
	return parsed;
}

// ─────────────────────────────── authority ───────────────────────────────────

/**
 * The trusted, non-model configuration of the agent plane's write authority.
 *
 * `callerId`/`agentId` are this agent's own broker identity (the same pair the
 * broker's root-owned write policy declares); `secretFile` is the caller's
 * EXISTING `{caller}.identity` material the broker signs with. `stateDir` holds
 * the persisted single-use claim set and the observed execution generation.
 */
export interface WriteAuthorizationAuthority {
	callerId: string;
	agentId: string;
	secretFile?: string;
	stateDir: string;
	/** Injectable clock (tests). Defaults to `Date.now`. */
	now?: () => number;
}

/**
 * Read the caller's EXISTING broker secret material AS BYTES. Same file the
 * broker uses (`$MAAT_AGENT_SECRETS_DIR/{caller}.identity`), no fallback and no
 * invented store: an unreadable/empty/mis-encoded secret refuses the write
 * instead of guessing. The returned Buffer IS the HMAC key — no decode, no
 * trim. The rule and the on-disk format live in ONE place (`identity-credential`)
 * and are shared with the delegation plane, so the two cannot drift.
 */
export function resolveVerificationSecret(authority: WriteAuthorizationAuthority): Buffer {
	const path =
		authority.secretFile ??
		join(process.env.MAAT_AGENT_SECRETS_DIR?.trim() || DEFAULT_AGENT_SECRETS_DIR, `${authority.callerId}.identity`);
	try {
		const secret = readIdentityKeyFile(path);
		if (secret.length === 0)
			throw new WriteAuthorizationError("verification_key_unavailable", `empty secret at ${path}`);
		return secret;
	} catch (error) {
		if (error instanceof WriteAuthorizationError) throw error;
		if (error instanceof IdentityCredentialError) {
			// Precise, structural refusal: the CREDENTIAL is wrong, and the code
			// says how. The detail carries the path, never the secret.
			throw new WriteAuthorizationError(error.code, error.detail);
		}
		throw new WriteAuthorizationError(
			"verification_key_unavailable",
			`${path}: ${error instanceof Error ? error.message : String(error)}`,
		);
	}
}

// ───────────────────────────── single use ────────────────────────────────────

interface GenerationState {
	current?: string;
	retired: string[];
}

function generationFile(stateDir: string): string {
	return join(stateDir, "generation.json");
}

function readGenerationState(stateDir: string): GenerationState {
	const path = generationFile(stateDir);
	try {
		const parsed = JSON.parse(readFileSync(path, "utf8")) as GenerationState;
		return {
			...(typeof parsed.current === "string" ? { current: parsed.current } : {}),
			retired: Array.isArray(parsed.retired) ? parsed.retired.filter((value) => typeof value === "string") : [],
		};
	} catch {
		return { retired: [] };
	}
}

/**
 * GENERATION CURRENCY. An authorization minted by a broker incarnation that has
 * since been replaced belongs to a dead execution generation. The broker is the
 * absolute authority at settlement; locally the agent plane refuses an
 * authorization whose generation it has already seen RETIRED — i.e. one it
 * observed being superseded by a newer broker incarnation. A newly observed
 * generation is accepted (it is the live broker) and the previous one retires.
 */
function observeGeneration(stateDir: string, generation: string): void {
	const state = readGenerationState(stateDir);
	if (state.retired.includes(generation)) {
		throw new WriteAuthorizationError(
			"authorization_stale_generation",
			`generation ${generation} was superseded by a newer broker incarnation`,
		);
	}
	if (state.current === generation) return;
	if (state.current) state.retired.push(state.current);
	const next: GenerationState = { current: generation, retired: state.retired.slice(-32) };
	const path = generationFile(stateDir);
	const temp = `${path}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
	try {
		mkdirSync(stateDir, { recursive: true, mode: 0o700 });
		writeFileSync(temp, `${JSON.stringify(next)}\n`, { mode: 0o600 });
		renameSync(temp, path);
	} catch (error) {
		try {
			unlinkSync(temp);
		} catch {
			/* best effort */
		}
		throw new WriteAuthorizationError(
			"write_state_unavailable",
			`generation state: ${error instanceof Error ? error.message : String(error)}`,
		);
	}
}

/**
 * Stamp an authorizationId as USED. `mkdir` is the atomic primitive: exactly one
 * caller can create the claim directory, so a replay is refused by the
 * filesystem even across processes — never by in-memory state.
 */
function claimAuthorizationId(stateDir: string, authorizationId: string, facts: WriteAuthorizationFacts): void {
	if (!/^[0-9a-fA-F-]{8,64}$/.test(authorizationId)) {
		throw new WriteAuthorizationError("authorization_malformed", "authorizationId is not a bounded identifier");
	}
	const claims = join(stateDir, "claims");
	const claim = join(claims, authorizationId);
	try {
		mkdirSync(claims, { recursive: true, mode: 0o700 });
		mkdirSync(claim, { recursive: false, mode: 0o700 });
	} catch (error) {
		const code = (error as NodeJS.ErrnoException).code;
		if (code === "EEXIST") {
			throw new WriteAuthorizationError(
				"authorization_replayed",
				`authorization ${authorizationId} was already used`,
			);
		}
		throw new WriteAuthorizationError("write_state_unavailable", `claim set: ${code ?? String(error)}`);
	}
	try {
		writeFileSync(
			join(claim, "claim.json"),
			`${JSON.stringify({
				authorizationId,
				attemptId: facts.attemptId,
				path: facts.path,
				contentSha256: facts.contentSha256,
				bytes: facts.bytes,
				uid: facts.uid,
				claimedAt: new Date().toISOString(),
			})}\n`,
			{ mode: 0o600 },
		);
	} catch {
		// The claim directory is the authority; the note is best effort.
	}
}

// ─────────────────────────────── verification ────────────────────────────────

export interface WriteAuthorizationRequests {
	/** The exact content that will be written (single source of truth). */
	content: Buffer;
	/** Overwrite as the model requested it; undefined = "as the policy decides". */
	overwrite?: boolean;
	/** Verification window in ms (defaults to the authorization's own expiry). */
	now?: () => number;
}

/** A verified, claimed, not-yet-executed authorization. */
export interface VerifiedWriteAuthorization {
	facts: WriteAuthorizationFacts;
	digest: string;
	mode: number;
}

function pathComponents(canonical: string): { dir: string; name: string; parts: string[] } {
	if (!canonical.startsWith("/"))
		throw new WriteAuthorizationError("authorization_path_invalid", "path is not absolute");
	if (canonical.length > 4096) throw new WriteAuthorizationError("authorization_path_invalid", "path is too long");
	if (/[\u0000\n\r]/.test(canonical)) {
		throw new WriteAuthorizationError("authorization_path_invalid", "path contains control characters");
	}
	const parts = canonical.split("/").filter((part) => part.length > 0);
	if (parts.length === 0) throw new WriteAuthorizationError("authorization_path_invalid", "path names no file");
	for (const part of parts) {
		if (part === "." || part === "..") {
			throw new WriteAuthorizationError("authorization_path_invalid", `path has a '${part}' component`);
		}
	}
	const name = parts[parts.length - 1] as string;
	return { dir: `/${parts.slice(0, -1).join("/")}`.replace(/\/+$/, "") || "/", name, parts: parts.slice(0, -1) };
}

/**
 * Verify one authorization against THIS agent plane and claim it single-use.
 *
 * Fail-closed and by name. Nothing is written here: this only establishes that
 * the signed authorization is for this caller, this agent, this uid, this
 * destination, these exact bytes, unexpired, from a current generation, and not
 * used before.
 */
export function verifyWriteAuthorization(
	response: WriteAuthorizeResponse,
	authority: WriteAuthorizationAuthority,
	requests: WriteAuthorizationRequests,
): VerifiedWriteAuthorization {
	if (!response.ok) {
		throw new WriteAuthorizationError(
			"authorization_malformed",
			response.detail || response.error || "authorization refused",
		);
	}
	const facts = response.authorization;
	const raw = response.rawAuthorization;
	if (!facts || raw === undefined) {
		throw new WriteAuthorizationError("authorization_malformed", "no authorization in the broker response");
	}

	// 1. Digest: the signed core must be byte-identical to what the broker signed.
	const digest = writeAuthorizationDigest(raw);
	if (!safeEqualHex(digest, facts.digest)) {
		throw new WriteAuthorizationError(
			"authorization_digest_mismatch",
			"recomputed digest does not match the signed digest",
		);
	}

	// 2. Signature: HMAC over the digest with the caller's EXISTING secret,
	// used as RAW BYTES (the broker keys the same bytes; see identityKeyMaterial).
	const secret = resolveVerificationSecret(authority);
	const expectedSignature = signDelegationDigest(digest, secret);
	if (!safeEqualHex(expectedSignature, facts.signature)) {
		throw new WriteAuthorizationError(
			"authorization_signature_invalid",
			"HMAC does not verify with this caller's secret",
		);
	}

	// 3. Identity: this caller, this agent, this process.
	if (facts.caller !== authority.callerId) {
		throw new WriteAuthorizationError(
			"authorization_foreign_caller",
			`authorization is for caller ${facts.caller}, not ${authority.callerId}`,
		);
	}
	if (facts.agentId !== authority.agentId) {
		throw new WriteAuthorizationError(
			"authorization_foreign_agent",
			`authorization is for agent ${facts.agentId}, not ${authority.agentId}`,
		);
	}
	if (typeof process.getuid !== "function") {
		throw new WriteAuthorizationError("authorization_uid_unavailable", "process uid is not observable");
	}
	const selfUid = process.getuid();
	if (facts.uid !== selfUid) {
		throw new WriteAuthorizationError(
			"authorization_uid_mismatch",
			`authorization is for uid ${facts.uid}, not ${selfUid}`,
		);
	}

	// 4. Freshness.
	const now = (requests.now ?? authority.now ?? Date.now)();
	if (!(facts.expiresAtMs > now)) {
		throw new WriteAuthorizationError("authorization_expired", `authorization expired at ${facts.expiresAt}`);
	}

	// 5. The exact consequence: destination, bytes, overwrite semantics.
	const { name } = pathComponents(facts.path);
	if (!name) throw new WriteAuthorizationError("authorization_path_invalid", "path names no file");
	const contentSha = sha256Bytes(requests.content);
	if (facts.contentSha256 !== contentSha || facts.bytes !== requests.content.length) {
		throw new WriteAuthorizationError(
			"authorization_content_mismatch",
			`authorization covers ${facts.bytes}B/${facts.contentSha256}, got ${requests.content.length}B/${contentSha}`,
		);
	}
	if (requests.overwrite !== undefined && facts.overwrite !== requests.overwrite) {
		throw new WriteAuthorizationError(
			"authorization_overwrite_mismatch",
			`authorization overwrite=${facts.overwrite}, request overwrite=${requests.overwrite}`,
		);
	}
	if (facts.created !== (facts.destination === null)) {
		throw new WriteAuthorizationError(
			"authorization_malformed",
			"created contradicts the recorded destination signature",
		);
	}

	// 6. Generation currency, then 7. single use (both persisted per agent).
	mkdirSync(authority.stateDir, { recursive: true, mode: 0o700 });
	observeGeneration(authority.stateDir, facts.generation);
	claimAuthorizationId(authority.stateDir, facts.authorizationId, facts);

	const mode = Number.parseInt(facts.mode, 8);
	if (!Number.isInteger(mode)) throw new WriteAuthorizationError("authorization_malformed", "mode is not octal");
	return { facts, digest, mode };
}

// ──────────────────────────── dirfd chain walk ───────────────────────────────

/**
 * How one path component was verified on the way to the destination's
 * directory.
 *
 *   `opened` — this process held an fd on the component itself (opened
 *              `O_DIRECTORY|O_NOFOLLOW`, then `fstat`-verified), so every later
 *              step is descriptor-relative and cannot be re-resolved. The
 *              strongest proof available.
 *   `lstat`  — the confinement profile REFUSED to open the component
 *              (EACCES/EPERM) although it permits traversing it; the component
 *              was verified by `lstat` instead (exists, IS a directory, IS NOT
 *              a symbolic link) and the walk continued by absolute path.
 *
 * A `lstat` step is ONE SYSCALL WEAKER than an `opened` one — there is no fd to
 * re-check — and is acceptable only because such ancestors are root-owned and
 * outside the agent's reach. The final directory and the destination are NEVER
 * verified this way.
 */
export type WalkVerificationMode = "opened" | "lstat";

/** One component of the walk to the destination's directory. */
export interface WalkVerificationStep {
	/** Absolute path of the component exactly as walked. */
	component: string;
	/** How this component was verified. */
	mode: WalkVerificationMode;
	/** Owning uid observed (via fd when `opened`, via lstat when `lstat`). */
	uid: number;
	/** Owning gid observed. */
	gid: number;
	/** Permission bits as octal text ("755"), separate from `mode`. */
	perm: string;
}

/**
 * The audit record of the walk: which components were held as descriptors and
 * which were only `lstat`-verified, in order, from `/` to the destination's
 * directory. Carried with the write facts and the independent re-observation,
 * never inferred afterwards.
 */
export interface DirectoryChainVerification {
	/** The canonical path whose DIRECTORY was reached. */
	path: string;
	/** One step per component, `/` first, the destination's directory last. */
	components: WalkVerificationStep[];
	/** True when at least one ancestor was verified without an fd. */
	usedLstatFallback: boolean;
}

/**
 * Node exposes no `openat`, so a descriptor-relative operation is spelled
 * `/proc/self/fd/<fd>/<name>`: the parent is already an fd, so no path
 * component can be re-resolved or substituted. The walk starts at `/` and opens
 * each component with `O_DIRECTORY|O_NOFOLLOW`, so a symlinked ancestor is
 * refused with ELOOP before anything is created.
 *
 * WHERE THE PROFILE REFUSES THE OPEN (EACCES/EPERM) the component is verified by
 * `lstat` instead — an ancestor only, never the destination's own directory —
 * and the walk continues by absolute path. Every step's verification mode is
 * recorded (see `WalkVerificationStep`).
 */
interface OpenDirectory {
	fd: number;
	name: string;
	procPath: (child: string) => string;
	verification: DirectoryChainVerification;
}

/** Permission bits as octal text, the way the broker records a mode. */
function permText(mode: number): string {
	return (mode & 0o777).toString(8).padStart(3, "0");
}

function openCanonicalDirectory(canonicalPath: string): OpenDirectory {
	const { parts, name } = pathComponents(canonicalPath);
	const components: WalkVerificationStep[] = [];
	let fd: number | null;
	try {
		fd = openSync("/", constants.O_RDONLY | constants.O_DIRECTORY | O_CLOEXEC);
	} catch (error) {
		throw new WriteAuthorizationError("write_dir_unavailable", `/: ${(error as NodeJS.ErrnoException).code ?? ""}`);
	}
	{
		const stats = fstatSync(fd);
		components.push({ component: "/", mode: "opened", uid: stats.uid, gid: stats.gid, perm: permText(stats.mode) });
	}
	/** Absolute path the walk has verified so far (used once an fd is gone). */
	let verified = "/";
	/** Drop the descriptor we hold, if any (a failed open owns nothing). */
	const dropFd = (): void => {
		if (fd !== null) closeQuietly(fd);
		fd = null;
	};
	for (let index = 0; index < parts.length; index++) {
		const part = parts[index] as string;
		const component = verified === "/" ? `/${part}` : `${verified}/${part}`;
		// The lstat fallback is for ANCESTORS ONLY. The destination's own
		// directory must always be held as an fd: it is the object the temp
		// file, the link/rename and the fsync(dir) are performed against.
		const isFinalDirectory = index === parts.length - 1;
		const relative = fd === null ? component : `/proc/self/fd/${fd}/${part}`;
		let next: number;
		try {
			next = openSync(relative, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW | O_CLOEXEC);
		} catch (error) {
			const code = (error as NodeJS.ErrnoException).code;
			// A symlink (ELOOP) or a non-directory (ENOTDIR) ancestor is a
			// substitution, not an access problem: no fallback, distinct code.
			if (code === "ELOOP" || code === "ENOTDIR") {
				dropFd();
				throw new WriteAuthorizationError(
					"write_path_ancestor_invalid",
					`${component} is a symbolic link or not a directory (${code})`,
				);
			}
			if ((code === "EACCES" || code === "EPERM") && !isFinalDirectory) {
				// The confinement profile grants this agent its workspace but not
				// the ancestors above it. Verify the ancestor WITHOUT an fd and
				// fail closed on anything but a plain directory.
				let stats: ReturnType<typeof lstatSync>;
				try {
					stats = lstatSync(component);
				} catch (lstatError) {
					dropFd();
					throw new WriteAuthorizationError(
						"write_dir_unavailable",
						`${component} (${(lstatError as NodeJS.ErrnoException).code ?? "error"})`,
					);
				}
				if (stats.isSymbolicLink()) {
					dropFd();
					throw new WriteAuthorizationError("write_path_ancestor_invalid", `${component} is a symbolic link`);
				}
				if (!stats.isDirectory()) {
					dropFd();
					throw new WriteAuthorizationError("write_path_ancestor_invalid", `${component} is not a directory`);
				}
				dropFd();
				components.push({
					component,
					mode: "lstat",
					uid: stats.uid,
					gid: stats.gid,
					perm: permText(stats.mode),
				});
				verified = component;
				continue;
			}
			dropFd();
			throw new WriteAuthorizationError("write_dir_unavailable", `${component} (${code ?? "error"})`);
		}
		// The descriptor is the proof: `fstat` it before it becomes the base.
		let stats: ReturnType<typeof fstatSync>;
		try {
			stats = fstatSync(next);
		} catch (error) {
			closeQuietly(next);
			dropFd();
			throw new WriteAuthorizationError(
				"write_dir_unavailable",
				`${component} (fstat: ${(error as NodeJS.ErrnoException).code ?? "error"})`,
			);
		}
		if (fd !== null) closeQuietly(fd);
		fd = next;
		components.push({
			component,
			mode: "opened",
			uid: stats.uid,
			gid: stats.gid,
			perm: permText(stats.mode),
		});
		verified = component;
	}
	if (fd === null) {
		// Unreachable: the loop only nulls `fd` for an ancestor, and the last
		// component is never an ancestor. Refuse rather than assume.
		throw new WriteAuthorizationError("write_dir_unavailable", `${verified} (no descriptor)`);
	}
	const usedLstatFallback = components.some((step) => step.mode === "lstat");
	return {
		fd,
		name,
		procPath: (child: string) => `/proc/self/fd/${fd}/${child}`,
		verification: { path: canonicalPath, components, usedLstatFallback },
	};
}

/**
 * Walk a canonical path and report ONLY how each component was verified
 * (closing every descriptor). Exposed so the distinction between an
 * fd-verified ancestor and an lstat-verified one is observable on its own.
 */
export function verifyDirectoryChain(canonicalPath: string): DirectoryChainVerification {
	const dir = openCanonicalDirectory(canonicalPath);
	closeQuietly(dir.fd);
	return dir.verification;
}

function closeQuietly(fd: number | undefined): void {
	if (fd === undefined) return;
	try {
		closeSync(fd);
	} catch {
		/* already closed */
	}
}

function removeQuietly(path: string): void {
	try {
		unlinkSync(path);
	} catch {
		/* absent */
	}
}

/** The destination's identity right now, in the broker's exact representation. */
function destinationSignature(dir: OpenDirectory): WriteDestinationSignature | null {
	let stats: ReturnType<typeof lstatSync>;
	try {
		stats = lstatSync(dir.procPath(dir.name), { bigint: true });
	} catch (error) {
		const code = (error as NodeJS.ErrnoException).code;
		if (code === "ENOENT") return null;
		throw new WriteAuthorizationError("write_not_observed", `destination (${code ?? "error"})`);
	}
	return {
		dev: `${stats.dev}`,
		ino: `${stats.ino}`,
		size: `${stats.size}`,
		mtimeNs: `${stats.mtimeNs}`,
		type: `${stats.mode & BigInt(S_IFMT_MASK)}`,
	};
}

function sameSignature(left: WriteDestinationSignature | null, right: WriteDestinationSignature | null): boolean {
	if (left === null || right === null) return left === right;
	return (
		left.dev === right.dev &&
		left.ino === right.ino &&
		left.size === right.size &&
		left.mtimeNs === right.mtimeNs &&
		left.type === right.type
	);
}

// ───────────────────────────────── the write ─────────────────────────────────

/** Facts the independent re-observation established about the final artifact. */
export interface WriteArtifactFacts {
	path: string;
	sha256: string;
	bytes: number;
	uid: number;
	gid: number;
	mode: string;
	nlink: number;
	created: boolean;
	/**
	 * How each path component from `/` to the destination's directory was
	 * verified on THIS walk (`opened` = fd, `lstat` = the profile refused the
	 * open and an ancestor was verified without one). Recorded so the weaker
	 * path is auditable rather than indistinguishable from the strong one.
	 */
	walkVerification: DirectoryChainVerification;
}

function hashFileRelative(dir: OpenDirectory, name: string): { sha256: string; bytes: number } {
	let fd: number;
	try {
		fd = openSync(dir.procPath(name), constants.O_RDONLY | constants.O_NOFOLLOW | O_CLOEXEC);
	} catch (error) {
		throw new WriteAuthorizationError(
			"write_not_observed",
			`artifact (${(error as NodeJS.ErrnoException).code ?? ""})`,
		);
	}
	try {
		const hash = createHash("sha256");
		const buffer = Buffer.allocUnsafe(64 * 1024);
		let bytes = 0;
		for (;;) {
			const read = readSync(fd, buffer, 0, buffer.length, null);
			if (read <= 0) break;
			bytes += read;
			hash.update(buffer.subarray(0, read));
		}
		return { sha256: hash.digest("hex"), bytes };
	} finally {
		closeQuietly(fd);
	}
}

/**
 * Perform the authorized write under THIS process's uid.
 *
 * Order is the point: temp in the same directory -> exact bytes -> fsync ->
 * re-hash against the authorized digest -> destination signature re-check ->
 * placement -> fsync(dir). Any mismatch removes the temp and leaves NO final
 * file, with a distinct code naming what failed.
 */
export function performAuthorizedWrite(authorization: VerifiedWriteAuthorization, content: Buffer): WriteArtifactFacts {
	const facts = authorization.facts;
	if (content.length !== facts.bytes || sha256Bytes(content) !== facts.contentSha256) {
		throw new WriteAuthorizationError(
			"authorization_content_mismatch",
			"content no longer matches the authorization",
		);
	}
	const dir = openCanonicalDirectory(facts.path);
	let tempFd: number | undefined;
	const tempName = TEMP_NAME(process.pid, randomBytes(4).toString("hex"));
	const tempPath = dir.procPath(tempName);
	let placed = false;
	try {
		// (a) The destination must still be EXACTLY what was authorized.
		const before = destinationSignature(dir);
		if (!sameSignature(before, facts.destination)) {
			throw new WriteAuthorizationError(
				"write_destination_substituted",
				`destination changed between authorization and write (authorized ${JSON.stringify(facts.destination)}, observed ${JSON.stringify(before)})`,
			);
		}
		if (before !== null) {
			if (Number(before.type) !== S_IFREG) {
				throw new WriteAuthorizationError("write_destination_not_regular", "destination is not a regular file");
			}
			if (!facts.overwrite) {
				throw new WriteAuthorizationError(
					"write_destination_exists",
					"destination exists and the authorization does not permit replacing it",
				);
			}
		}

		// (b) Temp file IN THE SAME DIRECTORY, created exclusively, never followed.
		try {
			tempFd = openSync(
				tempPath,
				constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW | O_CLOEXEC,
				authorization.mode,
			);
		} catch (error) {
			throw new WriteAuthorizationError("write_temp_failed", `${(error as NodeJS.ErrnoException).code ?? "error"}`);
		}
		try {
			// umask may mask bits off the create mode; the policy mode is the truth.
			fchmodSync(tempFd, authorization.mode);
		} catch (error) {
			throw new WriteAuthorizationError(
				"write_temp_failed",
				`fchmod: ${(error as NodeJS.ErrnoException).code ?? ""}`,
			);
		}

		// (c) EXACTLY the authorized bytes.
		let offset = 0;
		while (offset < content.length) {
			let written: number;
			try {
				written = writeSync(tempFd, content, offset, content.length - offset, null);
			} catch (error) {
				throw new WriteAuthorizationError("write_io_error", `${(error as NodeJS.ErrnoException).code ?? "error"}`);
			}
			if (written <= 0) throw new WriteAuthorizationError("write_io_error", "short write");
			offset += written;
		}
		try {
			fsyncSync(tempFd);
		} catch (error) {
			throw new WriteAuthorizationError("write_io_error", `fsync: ${(error as NodeJS.ErrnoException).code ?? ""}`);
		}
		closeQuietly(tempFd);
		tempFd = undefined;

		// (d) Re-hash the bytes that actually landed.
		const staged = hashFileRelative(dir, tempName);
		if (staged.sha256 !== facts.contentSha256 || staged.bytes !== facts.bytes) {
			throw new WriteAuthorizationError(
				"write_digest_mismatch",
				`staged ${staged.bytes}B/${staged.sha256} != authorized ${facts.bytes}B/${facts.contentSha256}`,
			);
		}

		// (e) The destination must not have moved while we staged.
		const afterStage = destinationSignature(dir);
		if (!sameSignature(afterStage, facts.destination)) {
			throw new WriteAuthorizationError(
				"write_destination_substituted",
				"destination changed while the write was staged",
			);
		}

		// (f) Placement. Node exposes no RENAME_NOREPLACE, so a CREATE is an
		// atomic link (EEXIST => refused) and a REPLACE is a rename of an object
		// whose signature was just re-verified to be the authorized one.
		const target = dir.procPath(dir.name);
		if (facts.destination === null) {
			try {
				linkSync(tempPath, target);
			} catch (error) {
				const code = (error as NodeJS.ErrnoException).code;
				if (code === "EEXIST") {
					throw new WriteAuthorizationError("write_destination_exists", "destination appeared before placement");
				}
				throw new WriteAuthorizationError("write_rename_failed", `link: ${code ?? "error"}`);
			}
			removeQuietly(tempPath);
		} else {
			try {
				renameSync(tempPath, target);
			} catch (error) {
				throw new WriteAuthorizationError(
					"write_rename_failed",
					`${(error as NodeJS.ErrnoException).code ?? "error"}`,
				);
			}
		}
		placed = true;

		// (g) Durability of the DIRECTORY entry. A failure here is NOT a refusal:
		// the entry exists but its durability is not established, which is
		// uncertainty (never a completed write).
		try {
			fsyncSync(dir.fd);
		} catch (error) {
			throw new WriteAuthorizationError(
				"write_artifact_mismatch",
				`fsync(dir): ${(error as NodeJS.ErrnoException).code ?? ""}`,
			);
		}
	} finally {
		closeQuietly(tempFd);
		if (!placed) removeQuietly(tempPath);
		closeQuietly(dir.fd);
	}
	return {
		path: facts.path,
		sha256: facts.contentSha256,
		bytes: facts.bytes,
		uid: facts.uid,
		gid: facts.gid ?? -1,
		mode: facts.mode,
		nlink: 1,
		created: facts.destination === null,
		walkVerification: dir.verification,
	};
}

/**
 * INDEPENDENT re-observation of the final artifact: a FRESH chain walk, a fresh
 * `O_NOFOLLOW` open relative to the canonical directory, recomputed
 * sha256/bytes/mode/nlink and the required owner. The writer's own claims are
 * never consulted — the settlement is derived from THESE facts.
 */
export function reobserveWrittenArtifact(authorization: VerifiedWriteAuthorization): WriteArtifactFacts {
	const facts = authorization.facts;
	const dir = openCanonicalDirectory(facts.path);
	try {
		let fd: number;
		try {
			fd = openSync(dir.procPath(dir.name), constants.O_RDONLY | constants.O_NOFOLLOW | O_CLOEXEC);
		} catch (error) {
			const code = (error as NodeJS.ErrnoException).code;
			if (code === "ELOOP")
				throw new WriteAuthorizationError("write_artifact_mismatch", "artifact is a symbolic link");
			throw new WriteAuthorizationError("write_not_observed", `artifact (${code ?? "error"})`);
		}
		try {
			const stats = fstatSync(fd, { bigint: true });
			const hash = createHash("sha256");
			const buffer = Buffer.allocUnsafe(64 * 1024);
			let bytes = 0;
			for (;;) {
				const read = readSync(fd, buffer, 0, buffer.length, null);
				if (read <= 0) break;
				bytes += read;
				hash.update(buffer.subarray(0, read));
			}
			const sha256 = hash.digest("hex");
			const mode = (Number(stats.mode) & 0o777).toString(8).padStart(3, "0");
			const observed: WriteArtifactFacts = {
				path: facts.path,
				sha256,
				bytes,
				uid: Number(stats.uid),
				gid: Number(stats.gid),
				mode,
				nlink: Number(stats.nlink),
				created: facts.destination === null,
				walkVerification: dir.verification,
			};
			const problems: string[] = [];
			if ((Number(stats.mode) & S_IFMT_MASK) !== S_IFREG) problems.push("not_regular_file");
			if (sha256 !== facts.contentSha256) problems.push("sha256");
			if (bytes !== facts.bytes) problems.push("bytes");
			if (observed.uid !== facts.uid) problems.push(`uid(${observed.uid}!=${facts.uid})`);
			if (observed.mode !== facts.mode) problems.push(`mode(${observed.mode}!=${facts.mode})`);
			if (observed.nlink !== 1) problems.push(`nlink(${observed.nlink})`);
			if (typeof process.getuid === "function" && observed.uid !== process.getuid()) {
				problems.push(`owner(${observed.uid}!=process ${process.getuid()})`);
			}
			if (problems.length > 0) {
				throw new WriteAuthorizationError("write_artifact_mismatch", problems.join(","));
			}
			return observed;
		} finally {
			closeQuietly(fd);
		}
	} finally {
		closeQuietly(dir.fd);
	}
}
