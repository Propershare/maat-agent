/**
 * identity-credential — THE single implementation of "what bytes is this secret?".
 *
 * An identity secret (`{caller}.identity`, the pilot secret, any HMAC signing
 * credential) is KEY MATERIAL, not a text document. Every plane that signs or
 * verifies with it must key the SAME bytes or the governed-write / delegation
 * handshakes fail in the direction that looks like tampering.
 *
 * This module owns three things and every consumer imports them (no second
 * copy, so the two planes cannot drift):
 *
 *   1. `identityKeyMaterial` — the key-material rule: the file's RAW BYTES with
 *      AT MOST one trailing `\n` removed (and one `\r` before it). Nothing else
 *      is touched. Whitespace is key material, not padding.
 *
 *   2. `parseIdentityCredential` — an EXPLICIT, VALIDATED on-disk encoding.
 *      A credential may be legacy raw bytes (what exists today) or the
 *      versioned text form:
 *
 *          MAAT-KEY/1 <encoding>\n<payload>[\n]
 *
 *      where `<encoding>` is `hex` or `base64`. Anything else is REFUSED with a
 *      precise code instead of being silently mis-decoded — the whole point of
 *      a versioned header is that a provisioning mistake is loud.
 *
 *   3. `readIdentityKeyFile` — read + parse in one step, byte-exact, no decode
 *      of key material (only the ASCII payload text is decoded, and only when
 *      the header says so).
 *
 * BACKWARD COMPATIBILITY (explicit, not accidental):
 *
 *   * A file that does NOT begin with the ASCII magic is LEGACY RAW BYTES, and
 *     the key is `identityKeyMaterial(file)`. This covers the existing 32-byte
 *     random files AND the existing mojibake credential: neither is text, and
 *     anything that decodes them (utf8 + trim, String(), JSON) changes the key.
 *     U+FFFD bytes, if present ON DISK, are just bytes 0xEF 0xBF 0xBD and are
 *     used verbatim. We never MINT replacement characters; we read what is there.
 *   * A unicode-encoded `MAAT-KEY/1` header is not recognised (only ASCII bytes
 *     match); such a file is legacy raw bytes.
 *   * A raw key that happens to begin with `MAAT-KEY/` is refused
 *     (`credential_version_unsupported` / `credential_header_invalid`) rather
 *     than silently keyed: fail-closed, and the collateral risk is the bytes
 *     "MAAT-KEY/" landing at the front of a generated key (2^-80 for a random
 *     one). Provisioning tools should refuse to generate such a key.
 *
 * NO SECRET IS EVER LOGGED. Error messages carry a path, a code and structural
 * facts (payload byte length) only — never bytes, never the header token, never
 * the decoded key.
 */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

/** The versioned on-disk credential format this module reads and validates. */
export const IDENTITY_CREDENTIAL_SCHEMA = "maat-identity-credential/1";

/** ASCII magic that marks a VERSIONED credential (a legacy raw file cannot match it by accident). */
export const IDENTITY_CREDENTIAL_MAGIC = "MAAT-KEY/";

/** The only version this build understands. */
export const IDENTITY_CREDENTIAL_VERSION = "1";

/** Encodings a versioned credential may declare, plus the implicit legacy form. */
export const CREDENTIAL_ENCODINGS = ["hex", "base64"] as const;
export type CredentialEncoding = (typeof CREDENTIAL_ENCODINGS)[number] | "raw";

/**
 * Every way a credential can be refused. Each code names ONE failed property so
 * an operator can tell "wrong version" from "typo in the encoding" from "the
 * payload is not hex".
 */
export type IdentityCredentialCode =
	| "credential_read_failed"
	| "credential_empty"
	| "credential_version_unsupported"
	| "credential_header_invalid"
	| "credential_encoding_unknown"
	| "credential_payload_invalid"
	| "credential_payload_empty";

export class IdentityCredentialError extends Error {
	readonly code: IdentityCredentialCode;
	readonly detail: string;
	constructor(code: IdentityCredentialCode, detail = "") {
		super(detail ? `${code}: ${detail}` : code);
		this.name = "IdentityCredentialError";
		this.code = code;
		this.detail = detail;
	}
}

/**
 * The HMAC key, verbatim: raw bytes minus ONE trailing newline.
 *
 * Lossy alternatives that this rule exists to exclude:
 *   * `readFileSync(path, "utf8")` — a 32-byte arbitrary secret is not UTF-8;
 *     Node substitutes U+FFFD, Python raises. Either way the key changes.
 *   * `.trim()` — strips whitespace BYTES (`0x09`, `0x20`, `0x0d`, …) that are
 *     part of a legitimate key, and strips ALL of them, not one terminator.
 *   * `Buffer.toString()`/`String()`/JSON round-trips — same substitution.
 */
export function identityKeyMaterial(raw: Buffer): Buffer {
	let material = raw;
	if (material.length > 0 && material[material.length - 1] === 0x0a) {
		material = material.subarray(0, material.length - 1);
		if (material.length > 0 && material[material.length - 1] === 0x0d) {
			material = material.subarray(0, material.length - 1);
		}
	}
	return material;
}

export interface ParsedIdentityCredential {
	/** The key bytes. This IS the HMAC key — never a projection of it. */
	key: Buffer;
	encoding: CredentialEncoding;
	/** True when the versioned header was present and validated. */
	versioned: boolean;
}

const MAGIC_BYTES = Buffer.from(IDENTITY_CREDENTIAL_MAGIC, "ascii");
const HEADER_HEX = /^(?:[0-9a-fA-F]{2})+$/;
const BASE64_CANONICAL = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function startsWithMagic(raw: Buffer): boolean {
	if (raw.length < MAGIC_BYTES.length) return false;
	return raw.subarray(0, MAGIC_BYTES.length).equals(MAGIC_BYTES);
}

/**
 * Parse a credential file's bytes into the key bytes and the encoding that was
 * declared. Throws `IdentityCredentialError` (never returns a guess).
 */
export function parseIdentityCredential(raw: Buffer): ParsedIdentityCredential {
	if (!startsWithMagic(raw)) {
		// LEGACY: raw key material. Backward compatible by design and by test.
		const key = identityKeyMaterial(raw);
		if (key.length === 0) {
			throw new IdentityCredentialError(
				"credential_empty",
				"legacy raw credential holds no key material after the terminator",
			);
		}
		return { key, encoding: "raw", versioned: false };
	}

	// Versioned header. The header line MUST be ASCII text ending in LF.
	const newline = raw.indexOf(0x0a);
	if (newline < 0) {
		throw new IdentityCredentialError(
			"credential_header_invalid",
			`credential begins with ${IDENTITY_CREDENTIAL_MAGIC} but has no header line terminator`,
		);
	}
	const headerBytes = raw.subarray(0, newline);
	let header: string;
	try {
		// Strict: any non-ASCII byte in the header means this is not our format.
		header = new TextDecoder("utf-8", { fatal: true }).decode(headerBytes);
	} catch {
		throw new IdentityCredentialError(
			"credential_header_invalid",
			`credential begins with ${IDENTITY_CREDENTIAL_MAGIC} but the header line is not ASCII`,
		);
	}
	if (header !== header.trim() || /[^\x20-\x7e]/.test(header)) {
		throw new IdentityCredentialError(
			"credential_header_invalid",
			"header line has leading/trailing whitespace or non-printable bytes",
		);
	}

	const fields = header.split(" ");
	if (fields.length !== 2) {
		throw new IdentityCredentialError(
			"credential_header_invalid",
			`header must be exactly "${IDENTITY_CREDENTIAL_MAGIC}<version> <encoding>" with one space`,
		);
	}
	const [tag, encodingToken] = fields;
	if (tag !== `${IDENTITY_CREDENTIAL_MAGIC}${IDENTITY_CREDENTIAL_VERSION}`) {
		// Do NOT echo the tag: it could carry key material from a raw file that
		// merely happens to start with the magic.
		throw new IdentityCredentialError(
			"credential_version_unsupported",
			`this build reads ${IDENTITY_CREDENTIAL_MAGIC}${IDENTITY_CREDENTIAL_VERSION}; the credential declares another version`,
		);
	}
	if (!(CREDENTIAL_ENCODINGS as readonly string[]).includes(encodingToken)) {
		throw new IdentityCredentialError(
			"credential_encoding_unknown",
			`declared encoding is not one of ${CREDENTIAL_ENCODINGS.join(", ")} (token length ${encodingToken.length})`,
		);
	}
	const encoding = encodingToken as CredentialEncoding;

	// Body: everything after the header LF, with at most one trailing newline
	// (the same terminator rule as the raw form). Nothing else is stripped.
	const body = identityKeyMaterial(raw.subarray(newline + 1));
	if (body.length === 0) {
		throw new IdentityCredentialError(
			"credential_payload_empty",
			`credential declares ${encoding} but carries no payload`,
		);
	}
	// The payload alphabet is ASCII. Checked byte by byte: `TextDecoder("ascii")`
	// is windows-1252 in WHATWG and would happily map 0x80–0xFF to characters.
	for (const byte of body) {
		if (byte > 0x7f) {
			throw new IdentityCredentialError(
				"credential_payload_invalid",
				`${encoding} payload contains a non-ASCII byte`,
			);
		}
	}
	const text = body.toString("latin1");

	let key: Buffer;
	if (encoding === "hex") {
		if (!HEADER_HEX.test(text)) {
			throw new IdentityCredentialError(
				"credential_payload_invalid",
				"hex payload must be an even number of hex digits",
			);
		}
		key = Buffer.from(text, "hex");
	} else {
		// Strict canonical base64: Buffer.from(..., "base64") is lenient (it skips
		// invalid characters), so re-encode and compare before trusting it.
		if (!BASE64_CANONICAL.test(text) || Buffer.from(text, "base64").toString("base64") !== text) {
			throw new IdentityCredentialError(
				"credential_payload_invalid",
				"base64 payload is not canonical RFC 4648 text",
			);
		}
		key = Buffer.from(text, "base64");
	}
	if (key.length === 0) {
		throw new IdentityCredentialError("credential_payload_empty", `${encoding} payload decodes to zero bytes`);
	}
	return { key, encoding, versioned: true };
}

/**
 * Read an identity credential from disk AS BYTES and return the key bytes.
 *
 * The ONLY reader of key material. A malformed/unknown encoding is refused with
 * an `IdentityCredentialError` carrying a precise code; the message names the
 * path and the structural fault, never the secret.
 */
export function readIdentityKeyFile(path: string): Buffer {
	let raw: Buffer;
	try {
		raw = readFileSync(path);
	} catch (error) {
		const reason = error instanceof Error ? ((error as NodeJS.ErrnoException).code ?? error.name) : "unknown";
		throw new IdentityCredentialError("credential_read_failed", `${path}: ${reason}`);
	}
	try {
		return parseIdentityCredential(raw).key;
	} catch (error) {
		if (error instanceof IdentityCredentialError) {
			throw new IdentityCredentialError(error.code, `${path}: ${error.detail}`);
		}
		throw error;
	}
}

/**
 * Secret material as carried by the composition APIs.
 *
 * A `Buffer` is the norm and the ONLY form an identity secret takes after it is
 * read from disk. A `string` stays accepted because some trusted config values
 * (and older callers) are already text; Node encodes it once, in `createHmac`,
 * so text never round-trips through bytes and back.
 */
export type SecretMaterial = string | Buffer;

/** Do we hold any key material at all? (Never a truthiness check: `Buffer` is always truthy.) */
export function hasSecretMaterial(secret: SecretMaterial | undefined | null): boolean {
	if (secret === undefined || secret === null) return false;
	if (typeof secret === "string") return secret.length > 0;
	return secret.length > 0;
}

/** Byte view of secret material, for equality/guard checks only — NEVER for keying. */
export function secretMaterialBytes(secret: SecretMaterial): Buffer {
	return typeof secret === "string" ? Buffer.from(secret, "utf8") : secret;
}

/**
 * Constant-material comparison used only by composition GUARDS (e.g. "the
 * reconciler must not hold the identity secret"). Byte comparison, so a Buffer
 * and a string holding the same bytes are correctly seen as the same secret.
 */
export function secretMaterialEquals(left: SecretMaterial | undefined, right: SecretMaterial | undefined): boolean {
	if (left === undefined || right === undefined) return false;
	const a = secretMaterialBytes(left);
	const b = secretMaterialBytes(right);
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
	return diff === 0;
}

/** A stable, non-reversible label for logs/errors: sha256 prefix of the key bytes. */
export function secretFingerprint(secret: SecretMaterial): string {
	return createHash("sha256").update(secretMaterialBytes(secret)).digest("hex").slice(0, 16);
}
