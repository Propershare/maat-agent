/**
 * identity-credential — the AGENT plane's only reader of identity key material.
 *
 * The governed-write handshake and the delegation handshake both HMAC a digest
 * with the caller's identity secret. The broker (`native-runtime/containment/bin/
 * broker.py`) reads the same file from the same directory with the same rule, so
 * ANY divergence in "what bytes is this secret?" surfaces as an
 * indistinguishable-from-tampering signature mismatch. This file pins the agent
 * side of that contract against the SHARED golden fixture
 * (`native-runtime/containment/tests/fixtures/identity_key_vectors.json`), the
 * same one `TestIdentityCredentialFormat` in
 * `native-runtime/containment/tests/test_write_authorize_broker.py` asserts the
 * broker's parser against — one oracle read by both planes, never one plane
 * compared against the other's misreading.
 *
 * What is pinned here:
 *   1. raw, hex and base64 spellings of ONE key resolve to IDENTICAL key bytes
 *      (and produce identical signatures for one digest);
 *   2. every positive fixture vector resolves to the vector's `key_hex`, and the
 *      real Python parser agrees vector-for-vector (a genuine cross-plane check,
 *      not just a transitive inference);
 *   3. a malformed / unknown-version / unknown-encoding credential is REFUSED
 *      with its PRECISE code — the code is asserted, never "throws something";
 *   4. no refusal message and no log line ever carries key material.
 *
 * Every credential written here is a DISPOSABLE fixture value inside a fresh
 * mkdtemp; nothing reads a live secret, a journal, a lease or a model turn.
 */
import { spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	IdentityCredentialError,
	identityKeyMaterial,
	parseIdentityCredential,
	readIdentityKeyFile,
	secretFingerprint,
	secretMaterialEquals,
} from "../src/governance/identity-credential.js";

const REPO_ROOT = new URL("../../../", import.meta.url).pathname;
const FIXTURE = join(REPO_ROOT, "native-runtime/containment/tests/fixtures/identity_key_vectors.json");
const BROKER = join(REPO_ROOT, "native-runtime/containment/bin/broker.py");

/** One key, three on-disk spellings — the same shape as the live 32-byte secret. */
const KEY = Buffer.from(Array.from({ length: 32 }, (_, index) => 0x80 + index));
const KEY_HEX = KEY.toString("hex");
const KEY_B64 = KEY.toString("base64");

const RAW_FILE = Buffer.concat([KEY, Buffer.from("\n", "ascii")]);
const HEX_FILE = Buffer.from(`MAAT-KEY/1 hex\n${KEY_HEX}\n`, "ascii");
const B64_FILE = Buffer.from(`MAAT-KEY/1 base64\n${KEY_B64}\n`, "ascii");

interface CredentialVector {
	name: string;
	encoding: string;
	file_hex: string;
	key_hex: string;
	note?: string;
}

interface NegativeVector {
	name: string;
	code: string;
	file_hex: string;
	note?: string;
}

interface CredentialFixture {
	schema: string;
	codes: string[];
	vectors: CredentialVector[];
	negative_vectors: NegativeVector[];
}

const FIXTURE_DOC = JSON.parse(readFileSync(FIXTURE, "utf8")) as {
	vectors: unknown[];
	credential_format: CredentialFixture;
};
const CREDENTIALS: CredentialFixture = FIXTURE_DOC.credential_format;

/** Every spelling a leaked key could take in a message, a log line or a JSON body. */
const SECRET_SPELLINGS = [KEY_HEX, KEY_B64, KEY.toString("latin1"), KEY.toString("base64url")];

const scratchDirs: string[] = [];

function scratch(): string {
	const dir = mkdtempSync(join(tmpdir(), "maat-identity-cred-"));
	scratchDirs.push(dir);
	return dir;
}

/** Write one disposable credential file and return its path. */
function credentialFile(bytes: Buffer, name = "agent.identity"): string {
	const path = join(scratch(), name);
	writeFileSync(path, bytes, { mode: 0o600 });
	return path;
}

function codeOf(run: () => unknown): { code: string; message: string; detail: string } {
	try {
		run();
	} catch (error) {
		if (!(error instanceof IdentityCredentialError)) throw error;
		return { code: error.code, message: error.message, detail: error.detail };
	}
	throw new Error("expected an IdentityCredentialError; nothing was refused");
}

afterAll(() => {
	for (const dir of scratchDirs) rmSync(dir, { recursive: true, force: true });
});

describe("one key, three on-disk spellings", () => {
	it("raw, hex and base64 credentials resolve to IDENTICAL key bytes", () => {
		const parsed = {
			raw: parseIdentityCredential(RAW_FILE),
			hex: parseIdentityCredential(HEX_FILE),
			base64: parseIdentityCredential(B64_FILE),
		};
		expect(parsed.raw.encoding).toBe("raw");
		expect(parsed.hex.encoding).toBe("hex");
		expect(parsed.base64.encoding).toBe("base64");
		expect(parsed.raw.versioned).toBe(false);
		expect(parsed.hex.versioned).toBe(true);

		for (const [spelling, result] of Object.entries(parsed)) {
			expect(result.key.equals(KEY), `${spelling} must resolve to the one key`).toBe(true);
			expect(result.key.toString("hex"), spelling).toBe(KEY_HEX);
		}
		// Same bytes -> same HMAC for one digest. This is the property the two
		// planes actually depend on, asserted directly rather than inferred.
		const digest = "a".repeat(64);
		const signatures = new Set(
			Object.values(parsed).map((result) => createHmac("sha256", result.key).update(digest).digest("hex")),
		);
		expect(signatures.size).toBe(1);
		expect([...signatures][0]).toBe(createHmac("sha256", KEY).update(digest).digest("hex"));
	});

	it("reads the three spellings from DISK into identical bytes", () => {
		const fromDisk = {
			raw: readIdentityKeyFile(credentialFile(RAW_FILE, "agent-raw.identity")),
			hex: readIdentityKeyFile(credentialFile(HEX_FILE, "agent-hex.identity")),
			base64: readIdentityKeyFile(credentialFile(B64_FILE, "agent-b64.identity")),
		};
		for (const [spelling, key] of Object.entries(fromDisk)) {
			expect(key.toString("hex"), spelling).toBe(KEY_HEX);
		}
		expect(secretMaterialEquals(fromDisk.raw, fromDisk.hex)).toBe(true);
		expect(secretMaterialEquals(fromDisk.hex, fromDisk.base64)).toBe(true);
		// A fingerprint is the ONLY form a secret may take in a log line.
		expect(secretFingerprint(fromDisk.raw)).toBe(secretFingerprint(KEY));
	});

	it("the three spellings really are three distinct files, not one read three times", () => {
		const bytes = [RAW_FILE, HEX_FILE, B64_FILE].map((buffer) => buffer.toString("hex"));
		expect(new Set(bytes).size).toBe(3);
		expect(RAW_FILE.equals(KEY)).toBe(false);
		expect(identityKeyMaterial(RAW_FILE).equals(KEY)).toBe(true);
	});

	it("a legacy raw credential (the deployed shape, and the mojibake one) keys its own bytes", () => {
		// What is on disk today: 32 arbitrary bytes plus a terminator, no header.
		expect(parseIdentityCredential(RAW_FILE)).toMatchObject({ encoding: "raw", versioned: false });
		// The mojibake credential: U+FFFD bytes READ FROM DISK are used verbatim,
		// never re-minted, and never decoded as text.
		const mojibake = Buffer.from(Array.from({ length: 8 }, () => [0xef, 0xbf, 0xbd]).flat());
		const parsed = parseIdentityCredential(Buffer.concat([mojibake, Buffer.from("\n")]));
		expect(parsed.encoding).toBe("raw");
		expect(parsed.key.equals(mojibake)).toBe(true);
		// Only ONE trailing newline is the terminator; nothing else is stripped.
		expect(parseIdentityCredential(Buffer.from([0x20, 0x09, 0x0a])).key.toString("hex")).toBe("2009");
	});
});

describe("the shared golden fixture (both planes, one oracle)", () => {
	it("the fixture is the credential-format block both planes read", () => {
		expect(CREDENTIALS.schema).toBe("maat-identity-credential/1");
		expect(CREDENTIALS.vectors.length).toBeGreaterThan(0);
		expect(CREDENTIALS.negative_vectors.length).toBeGreaterThan(0);
		// The historical key-material vectors are a SEPARATE block: this stream
		// extended the fixture, it did not rewrite it.
		expect(Array.isArray(FIXTURE_DOC.vectors)).toBe(true);
		expect(CREDENTIALS.codes).toHaveLength(7);
	});

	it("every positive vector resolves to the vector's key bytes and encoding", () => {
		for (const vector of CREDENTIALS.vectors) {
			const file = Buffer.from(vector.file_hex, "hex");
			const { key, encoding } = parseIdentityCredential(file);
			expect(key.toString("hex"), vector.name).toBe(vector.key_hex);
			expect(encoding, vector.name).toBe(vector.encoding);
			// The raw form is exactly the key-material rule over the file bytes.
			if (vector.encoding === "raw") {
				expect(identityKeyMaterial(file).toString("hex"), vector.name).toBe(vector.key_hex);
			}
		}
	});

	it("raw, hex and base64 of ONE key are all present in the fixture", () => {
		const encodings = new Set(CREDENTIALS.vectors.map((vector) => vector.encoding));
		expect([...encodings].sort()).toEqual(["base64", "hex", "raw"]);
		const keysDerivedFromTheFixture = new Set(CREDENTIALS.vectors.map((vector) => vector.key_hex));
		// The fixture's three spellings collapse onto single key byte strings.
		expect(keysDerivedFromTheFixture.size).toBeLessThan(CREDENTIALS.vectors.length);
	});

	it("Python's parser derives the SAME key bytes for every vector", () => {
		const script = [
			"import importlib.util, json, os, sys, tempfile",
			'base = tempfile.mkdtemp(prefix="maat-cross-plane-")',
			'os.makedirs(os.path.join(base, "state"), exist_ok=True)',
			'os.makedirs(os.path.join(base, "evidence"), exist_ok=True)',
			'os.environ["MAAT_ENV"] = base',
			'os.environ["MAAT_WRITE_POLICY_FILE"] = os.path.join(base, "write-policy.json")',
			'spec = importlib.util.spec_from_file_location("maat_broker_cross_plane", sys.argv[1])',
			"mod = importlib.util.module_from_spec(spec)",
			"spec.loader.exec_module(mod)",
			'vectors = json.loads(sys.stdin.read())["vectors"]',
			"out = []",
			"for vector in vectors:",
			'    key, encoding = mod.parse_identity_credential(bytes.fromhex(vector["file_hex"]))',
			"    out.append([key.hex(), encoding])",
			"print(json.dumps(out))",
		].join("\n");
		const python = process.env.PYTHON ?? "python3";
		const child = spawnSync(python, ["-c", script, BROKER], {
			input: JSON.stringify(CREDENTIALS),
			encoding: "utf8",
			timeout: 30_000,
		});
		if (child.error || child.status !== 0) {
			// A host without python3 cannot prove this; say so loudly rather than
			// passing silently on a transitive argument.
			throw new Error(
				`cross-plane check could not run (${python}): ${child.error?.message ?? child.stderr.slice(0, 400)}`,
			);
		}
		const broker = JSON.parse(child.stdout.trim()) as [string, string][];
		expect(broker).toHaveLength(CREDENTIALS.vectors.length);
		CREDENTIALS.vectors.forEach((vector, index) => {
			const [keyHex, encoding] = broker[index] as [string, string];
			// THE assertion: two independent implementations, one fixture.
			expect(keyHex, `${vector.name}: broker key bytes`).toBe(vector.key_hex);
			expect(encoding, `${vector.name}: broker encoding`).toBe(vector.encoding);
			const agentSide = parseIdentityCredential(Buffer.from(vector.file_hex, "hex"));
			expect(agentSide.key.toString("hex"), `${vector.name}: agent == broker`).toBe(keyHex);
		});
	});

	it("every negative vector is refused with the vector's PRECISE code", () => {
		for (const vector of CREDENTIALS.negative_vectors) {
			const { code } = codeOf(() => parseIdentityCredential(Buffer.from(vector.file_hex, "hex")));
			expect(code, vector.name).toBe(vector.code);
		}
	});
});

describe("precise refusal codes (asserted, not 'throws')", () => {
	it("an unknown version is credential_version_unsupported", () => {
		const file = Buffer.from(`MAAT-KEY/2 hex\n${KEY_HEX}\n`, "ascii");
		expect(codeOf(() => parseIdentityCredential(file)).code).toBe("credential_version_unsupported");
		expect(codeOf(() => readIdentityKeyFile(credentialFile(file))).code).toBe("credential_version_unsupported");
	});

	it("an unknown encoding is credential_encoding_unknown", () => {
		for (const token of ["utf8", "HEX", "b64", "base-64"]) {
			const file = Buffer.from(`MAAT-KEY/1 ${token}\n${KEY_HEX}\n`, "ascii");
			expect(codeOf(() => parseIdentityCredential(file)).code, token).toBe("credential_encoding_unknown");
		}
	});

	it("a malformed header is credential_header_invalid", () => {
		const malformed = [
			"MAAT-KEY/1", // magic, no header terminator
			"MAAT-KEY/1  hex\n00", // two spaces
			"MAAT-KEY/1 hex extra\n00", // three fields
			"MAAT-KEY/1 hex\r\n00", // CR is not tolerated in the header line
		];
		for (const text of malformed) {
			const file = Buffer.from(text, "ascii");
			expect(codeOf(() => parseIdentityCredential(file)).code, JSON.stringify(text)).toBe(
				"credential_header_invalid",
			);
		}
	});

	it("a malformed payload is credential_payload_invalid, per encoding", () => {
		const cases: [string, string][] = [
			["MAAT-KEY/1 hex\nzz\n", "hex"],
			["MAAT-KEY/1 hex\nabc\n", "hex"], // odd number of digits
			["MAAT-KEY/1 base64\nnot canonical!\n", "base64"],
			["MAAT-KEY/1 base64\nAR==\n", "base64"], // decodes, but the trailing bits are not canonical
			["MAAT-KEY/1 base64\nAAA\n", "base64"], // not a multiple of four
		];
		for (const [text, encoding] of cases) {
			expect(codeOf(() => parseIdentityCredential(Buffer.from(text, "ascii"))).code, `${encoding} ${text}`).toBe(
				"credential_payload_invalid",
			);
		}
		// A non-ASCII payload byte is refused, never decoded through windows-1252.
		const nonAscii = Buffer.concat([
			Buffer.from("MAAT-KEY/1 hex\n", "ascii"),
			Buffer.from([0x80, 0x41]),
			Buffer.from("\n"),
		]);
		expect(codeOf(() => parseIdentityCredential(nonAscii)).code).toBe("credential_payload_invalid");
	});

	it("an empty credential is credential_empty; an empty payload is credential_payload_empty", () => {
		expect(codeOf(() => parseIdentityCredential(Buffer.alloc(0))).code).toBe("credential_empty");
		expect(codeOf(() => parseIdentityCredential(Buffer.from("\n"))).code).toBe("credential_empty");
		expect(codeOf(() => parseIdentityCredential(Buffer.from("MAAT-KEY/1 hex\n"))).code).toBe(
			"credential_payload_empty",
		);
		expect(codeOf(() => parseIdentityCredential(Buffer.from("MAAT-KEY/1 base64\n\n"))).code).toBe(
			"credential_payload_empty",
		);
	});

	it("an unreadable file is credential_read_failed and names the path", () => {
		const missing = join(scratch(), "absent.identity");
		const refusal = codeOf(() => readIdentityKeyFile(missing));
		expect(refusal.code).toBe("credential_read_failed");
		expect(refusal.detail).toContain(missing);
	});

	it("a RAW key that happens to begin with the magic is refused, never silently keyed", () => {
		const trap = Buffer.concat([Buffer.from("MAAT-KEY/", "ascii"), KEY]);
		const { code } = codeOf(() => parseIdentityCredential(trap));
		expect(["credential_header_invalid", "credential_version_unsupported"]).toContain(code);
	});
});

describe("no secret value leaves in a message or a log line", () => {
	beforeEach(() => {
		vi.spyOn(console, "log").mockImplementation(() => undefined);
		vi.spyOn(console, "info").mockImplementation(() => undefined);
		vi.spyOn(console, "warn").mockImplementation(() => undefined);
		vi.spyOn(console, "error").mockImplementation(() => undefined);
		vi.spyOn(console, "debug").mockImplementation(() => undefined);
	});

	afterEach(() => {
		vi.restoreAllMocks();
	});

	it("every refusal for a secret-bearing file is silent about the secret", () => {
		// Each case EMBEDS the real key bytes, so a message that echoed its input
		// would be caught here.
		const refused = [
			Buffer.from(`MAAT-KEY/2 hex\n${KEY_HEX}\n`, "ascii"), // unknown version
			Buffer.from(`MAAT-KEY/1 utf8\n${KEY_B64}\n`, "ascii"), // unknown encoding
			Buffer.from(`MAAT-KEY/1 hex ${KEY_HEX}\n00\n`, "ascii"), // malformed header carrying the key
			Buffer.from(`MAAT-KEY/1 base64\n${KEY_B64}!\n`, "ascii"), // non-canonical payload
		];
		const surfaces: string[] = [];
		for (const file of refused) {
			const { code, message, detail } = codeOf(() => parseIdentityCredential(file));
			expect(code.startsWith("credential_"), code).toBe(true);
			surfaces.push(JSON.stringify({ code, message, detail }));
		}
		// The same file WITHOUT the fault really is key material, so the negative
		// assertion below is not vacuous.
		expect(parseIdentityCredential(B64_FILE).key.toString("hex")).toBe(KEY_HEX);

		for (const surface of surfaces) {
			for (const spelling of SECRET_SPELLINGS) {
				expect(surface, "a refusal must never carry key material").not.toContain(spelling);
			}
		}
	});

	it("a path-bearing refusal names the path and nothing else", () => {
		const path = credentialFile(Buffer.from(`MAAT-KEY/3 hex\n${KEY_HEX}\n`, "ascii"));
		const { code, message } = codeOf(() => readIdentityKeyFile(path));
		expect(code).toBe("credential_version_unsupported");
		expect(message).toContain(path);
		for (const spelling of SECRET_SPELLINGS) expect(message).not.toContain(spelling);
	});

	it("nothing is logged while reading or refusing credentials", () => {
		// A successful read of each spelling, and one refusal of each shape.
		for (const file of [RAW_FILE, HEX_FILE, B64_FILE]) {
			parseIdentityCredential(file);
			readIdentityKeyFile(credentialFile(file));
		}
		for (const text of ["MAAT-KEY/2 hex\n00\n", "MAAT-KEY/1 nope\n00\n", "MAAT-KEY/1 hex\nzz\n", ""]) {
			codeOf(() => parseIdentityCredential(Buffer.from(text, "ascii")));
		}
		const spies = [console.log, console.info, console.warn, console.error, console.debug] as unknown as Array<{
			mock: { calls: unknown[][] };
		}>;
		for (const spy of spies) {
			for (const call of spy.mock.calls) {
				const line = call
					.map((value) => (value instanceof Error ? `${value.message}${value.stack ?? ""}` : String(value)))
					.join(" ");
				for (const spelling of SECRET_SPELLINGS) expect(line).not.toContain(spelling);
			}
		}
	});
});
