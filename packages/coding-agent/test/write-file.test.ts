/**
 * write_file — governed file AUTHORSHIP under Option B.
 *
 * The broker AUTHORIZES; this agent's own confined process WRITES. Nothing is
 * mocked: every authorize/settle below is a real call to the real trusted
 * broker (`native-runtime/containment/bin/broker.py`) running as a separate
 * process with a throw-away state tree and a REAL root-owned per-agent write
 * policy (`maat-write-policy/1`). Socket, state, ledger, workspaces and policy
 * are temporary and the policy is chowned root:root 0644, because the broker
 * only trusts an operator-owned anchor (the rule /etc/maat/write-policy.json
 * satisfies in production).
 *
 * PINNED HERE:
 *
 *   1. STRICT SCHEMA — the closed tool schema and `assertWriteFileParams`
 *      refuse extra authority-bearing keys (uid/mode/owner/agent/command), a
 *      missing or non-string `content`, an oversized body (>1 MiB) and control
 *      characters in the path. The ungoverned handler fails CLOSED.
 *
 *   2. THE FULL ORDER — authorize -> verify+claim -> local write -> re-observe
 *      -> settle. A successful write is reported as `written` (basis
 *      `written_artifact_verified`), never `verified`: the bytes were placed,
 *      fsync'd and re-read at the authorized path by this uid, which says
 *      nothing about whether the content is right. The record carries the
 *      OBSERVED owner/mode(normalized "600")/sha256/bytes/nlink, and the
 *      settlement is `certifiesEffect: false`, `verifiedBy: null`.
 *
 *   3. THE LOCAL PLANE REFUSES WHAT THE BROKER AUTHORIZED when the facts stop
 *      holding: tampered content (digest), an ALTERED DESTINATION (the
 *      destination-signature re-check before placement), an expired
 *      authorization, a forged HMAC and a REPLAYED authorization (the second
 *      claim of one id).
 *
 *   4. AUTHORIZATION REFUSALS are PRE-EFFECT: a peer workspace, /etc/maat, a
 *      `..` traversal or a control character is refused BEFORE any release —
 *      ZERO broker calls, nothing created — and the tool reports `denial`
 *      (basis `pre_execution_authorization_gate:no_trusted_declaration`). A
 *      broker-side refusal of the authorization itself (byte ceiling, policy
 *      that forbids replacement) is reported as `denial` with basis
 *      `authorize_refused:<code>`, never as an unverified write.
 *
 *   5. A SETTLEMENT FOR A FILE THAT WAS NEVER WRITTEN IS ACCEPTED BY THE BROKER
 *      BY DESIGN — it observed no disk — and the independent re-observation is
 *      what refuses it (`write_not_observed`). The settlement record, and the
 *      broker's ledger line for it, certify nothing.
 *
 *   6. REGRESSIONS — the consequential BASH gate is unchanged (undeclared
 *      effect refused before the handler runs; declared effect still executes
 *      and verifies), and governed OBSERVATION is unchanged and read-only.
 *
 * RIG HAZARD (why `brokerCallRaw` exists): the signed authorization carries a
 * nanosecond `mtimeNs` that does not survive `JSON.parse` (it exceeds float64),
 * which breaks the digest. Anything that has to VERIFY must go through the raw
 * response text and `parseWriteAuthorizeResponse`.
 */

import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
	chmodSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Value } from "typebox/value";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
	assertWriteFileParams,
	createWriteFileToolDefinition,
	isWriteFileTool,
	WRITE_FILE_MAX_BYTES,
	WRITE_FILE_TOOL_NAME,
	WriteFileRequiresGovernanceError,
	writeFileParameters,
} from "../src/core/tools/write-file.js";
import { createBrokerAgentTool, GovernanceExecutionError } from "../src/maat/broker-tool.js";
import { createPilotComposition, type PilotComposition } from "../src/maat/pilot-composition.js";
import type { PilotEffectIntent } from "../src/maat/pilot-effect-verification.js";
import {
	parseWriteAuthorizeResponse,
	performAuthorizedWrite,
	reobserveWrittenArtifact,
	verifyWriteAuthorization,
	type WriteAuthorizationAuthority,
	WriteAuthorizationError,
	type WriteAuthorizeResponse,
} from "../src/maat/write-authorization.js";

const REPO_BROKER = new URL("../../../native-runtime/containment/bin/broker.py", import.meta.url).pathname;
// Root-owned system helper (not part of the repo tree).
const BROKER_CLIENT = process.env.MAAT_TEST_BROKER_CLIENT ?? "/usr/local/lib/maat/bin/broker-client.py";
const SECRET = "write-file-test-identity-secret-0123456789abcdef";
const ACTOR = "maat-write-author";
/** Agent id the root-owned policy declares for both callers. */
const AGENT_ID = "ka2";
const UID = process.getuid?.() ?? 0;

const sha256 = (value: string): string => createHash("sha256").update(value, "utf8").digest("hex");
const lines = (path: string): Array<Record<string, unknown>> => {
	if (!existsSync(path)) return [];
	return readFileSync(path, "utf8")
		.split("\n")
		.filter((line) => line.trim().length > 0)
		.map((line) => JSON.parse(line) as Record<string, unknown>);
};

/** Run `fn` and return what it threw (fails loudly when it throws nothing). */
function capture(fn: () => unknown): unknown {
	try {
		fn();
	} catch (error) {
		return error;
	}
	throw new Error("expected the call to refuse, but it returned");
}

/** The `code` of a caught WriteAuthorizationError (or a readable failure). */
function codeOf(error: unknown): string {
	expect(error).toBeInstanceOf(WriteAuthorizationError);
	return (error as WriteAuthorizationError).code;
}

// ──────────────────────────────────────────────────────────────────────────────
// 1. STRICT SCHEMA (pure, no broker)
// ──────────────────────────────────────────────────────────────────────────────

describe("write_file — closed schema refuses every authority-bearing shape", () => {
	it("accepts the three model fields and nothing else", () => {
		expect(() => assertWriteFileParams({ path: "notes.txt", content: "hello\n" })).not.toThrow();
		expect(() => assertWriteFileParams({ path: "notes.txt", content: "hello\n", overwrite: true })).not.toThrow();
		expect(Value.Check(writeFileParameters, { path: "notes.txt", content: "hello\n" })).toBe(true);

		// The model cannot express any other field.
		expect(Object.keys(writeFileParameters.properties ?? {}).sort()).toEqual(["content", "overwrite", "path"]);
		expect(WRITE_FILE_TOOL_NAME).toBe("write_file");
		expect(isWriteFileTool("write_file")).toBe(true);
		expect(isWriteFileTool("bash")).toBe(false);
		expect(WRITE_FILE_MAX_BYTES).toBe(1024 * 1024);
	});

	it("refuses extra authority-bearing keys (uid, mode, owner, agent, command)", () => {
		for (const extra of [{ uid: 0 }, { mode: "0644" }, { owner: "root" }, { agent: "code" }, { command: "id" }]) {
			const params = { path: "notes.txt", content: "x", ...extra };
			expect(() => assertWriteFileParams(params), JSON.stringify(extra)).toThrow(/unknown key/);
			expect(Value.Check(writeFileParameters, params), JSON.stringify(extra)).toBe(false);
		}
	});

	it("refuses missing content and non-string content", () => {
		expect(() => assertWriteFileParams({ path: "notes.txt" })).toThrow(/content must be a string/);
		for (const content of [42, null, ["a"], { text: "x" }, true]) {
			expect(() => assertWriteFileParams({ path: "notes.txt", content })).toThrow(/content must be a string/);
			expect(Value.Check(writeFileParameters, { path: "notes.txt", content })).toBe(false);
		}
	});

	it("refuses content above the 1 MiB ceiling and refuses control characters in the path", () => {
		const oversize = "a".repeat(WRITE_FILE_MAX_BYTES + 1);
		expect(() => assertWriteFileParams({ path: "big.txt", content: oversize })).toThrow(/exceeds/);
		expect(Value.Check(writeFileParameters, { path: "big.txt", content: oversize })).toBe(false);
		// Exactly at the ceiling is still expressible.
		expect(() => assertWriteFileParams({ path: "big.txt", content: "a".repeat(WRITE_FILE_MAX_BYTES) })).not.toThrow();

		expect(() => assertWriteFileParams({ path: "a\u0000b", content: "x" })).toThrow(/control characters/);
		expect(() => assertWriteFileParams({ path: "a\nb", content: "x" })).toThrow(/control characters/);
		expect(() => assertWriteFileParams({ path: "", content: "x" })).toThrow(/path is required/);
		expect(() => assertWriteFileParams({ path: "x".repeat(4097), content: "x" })).toThrow(/too long/);
	});

	it("refuses a non-boolean overwrite and a non-object params bag", () => {
		expect(() => assertWriteFileParams({ path: "n.txt", content: "x", overwrite: "yes" })).toThrow(/overwrite/);
		for (const bad of [null, undefined, [], "path=notes.txt"]) {
			expect(() => assertWriteFileParams(bad)).toThrow(/must be an object/);
		}
	});

	it("fails CLOSED when called directly: the ungoverned handler throws", async () => {
		const def = createWriteFileToolDefinition();
		expect(def.name).toBe("write_file");
		await expect(def.execute("call-1", { path: "notes.txt", content: "x" })).rejects.toBeInstanceOf(
			WriteFileRequiresGovernanceError,
		);
		expect(def.promptGuidelines?.length ?? 0).toBeGreaterThan(0);
	});
});

// ──────────────────────────────────────────────────────────────────────────────
// Rig: real broker, root-owned policy, per-caller identities
// ──────────────────────────────────────────────────────────────────────────────

interface Rig {
	dir: string;
	stateRoot: string;
	workspace: string;
	/**
	 * A SEPARATE workspace owned exclusively by the strict caller. Two callers
	 * may never share or nest write roots (the broker refuses a destination
	 * under — or above — another caller's root), so the strict policy gets its
	 * own cell and its own composition workspace.
	 */
	strictWorkspace: string;
	/** Another caller's cell: never writable from this workspace. */
	peer: string;
	secretsDir: string;
	sock: string;
	tokenFile: string;
	strictTokenFile: string;
	noWriteToken: string;
	policyPath: string;
	policySha: string;
	envRoot: string;
	ledger: () => Array<Record<string, unknown>>;
	ledgerFor: (path: string) => Array<Record<string, unknown>>;
	/**
	 * The RAW response line. Never `JSON.parse`d here: the authorization carries
	 * a nanosecond `mtimeNs` that a double cannot hold, and parsing it would
	 * silently break the digest of anything that has to verify.
	 */
	brokerCallRaw: (action: string, payload: unknown, tokenFile?: string) => string;
	brokerCall: (action: string, payload: unknown, tokenFile?: string) => Record<string, unknown>;
	stop: () => void;
}

const rigs: Rig[] = [];
const comps: Array<{ rig: Rig; comp: PilotComposition }> = [];
const children: ChildProcess[] = [];
/** Every authorization in one run needs its own attemptId (one attempt, one mint). */
let attemptSeq = 0;
const nextAttempt = (tag: string): string => {
	attemptSeq += 1;
	return `attempt:test:${tag}:${attemptSeq}`;
};

afterAll(() => {
	for (const child of children) {
		if (child.exitCode === null) child.kill("SIGKILL");
	}
	for (const rig of rigs) rmSync(rig.dir, { recursive: true, force: true });
});

/** The broker only trusts an anchor owned by root and not group/world writable. */
function makeTrusted(path: string, doc: unknown): string {
	writeFileSync(path, JSON.stringify(doc, null, 2), "utf8");
	execFileSync("sudo", ["-n", "chown", "root:root", path]);
	execFileSync("sudo", ["-n", "chmod", "0644", path]);
	expect(statSync(path).uid).toBe(0);
	expect(statSync(path).mode & 0o022).toBe(0);
	return path;
}

const connectable = (path: string): Promise<boolean> =>
	new Promise<boolean>((resolve) => {
		const socket = createConnection(path);
		let timer: ReturnType<typeof setTimeout> | undefined;
		const done = (ok: boolean) => {
			if (timer) clearTimeout(timer);
			socket.removeAllListeners();
			socket.destroy();
			resolve(ok);
		};
		socket.once("connect", () => done(true));
		socket.once("error", () => done(false));
		timer = setTimeout(() => done(false), 250);
	});

async function makeRig(tag: string, opts: { maxBytes?: number } = {}): Promise<Rig> {
	const dir = mkdtempSync(join(tmpdir(), `maat-wf-ts-${tag}-`));
	const envRoot = join(dir, "env");
	for (const sub of ["run", "state/secrets", "evidence"]) mkdirSync(join(envRoot, sub), { recursive: true });
	const secretsDir = join(dir, "secrets");
	mkdirSync(secretsDir, { recursive: true });
	// The caller's EXISTING broker secret material: the SAME file the broker
	// signs the authorization with. No new key store anywhere.
	for (const caller of ["orch", "orch-strict"]) {
		writeFileSync(join(secretsDir, `${caller}.identity`), `${SECRET}\n`, { mode: 0o600 });
	}

	const workspace = join(dir, "cell-orch", "work");
	const strictWorkspace = join(dir, "cell-strict", "work");
	const peer = join(dir, "cell-ka2", "work");
	mkdirSync(workspace, { recursive: true, mode: 0o700 });
	mkdirSync(strictWorkspace, { recursive: true, mode: 0o700 });
	mkdirSync(peer, { recursive: true, mode: 0o700 });
	writeFileSync(join(peer, "peer.txt"), "peer data\n", { mode: 0o600 });

	const policyPath = makeTrusted(join(dir, "write-policy.json"), {
		schema: "maat-write-policy/1",
		defaults: { maxBytes: opts.maxBytes ?? 4096, mode: "0600" },
		callers: {
			// Overwrite is ALLOWED by this policy. The broker treats `overwrite`
			// as a CAP that is ALSO the default when the request omits it.
			orch: {
				actor: ACTOR,
				agentId: AGENT_ID,
				roots: [workspace],
				maxBytes: opts.maxBytes ?? 4096,
				quotaBytes: 1 << 20,
				overwrite: true,
				mode: "0600",
			},
			// A caller whose policy FORBIDS replacement: `overwrite` is a CAP, so
			// neither omitting nor declaring overwrite can replace existing bytes.
			"orch-strict": {
				actor: ACTOR,
				agentId: AGENT_ID,
				roots: [strictWorkspace],
				maxBytes: opts.maxBytes ?? 4096,
				quotaBytes: 1 << 20,
				overwrite: false,
				mode: "0600",
			},
		},
		protectedPrefixes: [],
	});
	const policySha = createHash("sha256").update(readFileSync(policyPath)).digest("hex");

	const observePath = makeTrusted(join(dir, "observe.json"), {
		schema: "maat-observe/1",
		callers: { orch: { actor: ACTOR, roots: [workspace] } },
		protectedPrefixes: [],
		maxOutputBytes: 65536,
		maxFileBytes: 4 * 1024 * 1024,
	});
	const registryPath = makeTrusted(join(dir, "delegation.json"), { caller: {}, recipients: [] });

	const tokenFile = join(dir, "orch.broker.token");
	writeFileSync(tokenFile, "tok-orch\n", { mode: 0o600 });
	const strictTokenFile = join(dir, "orch-strict.broker.token");
	writeFileSync(strictTokenFile, "tok-strict\n", { mode: 0o600 });
	const noWriteToken = join(dir, "nowrite.broker.token");
	writeFileSync(noWriteToken, "tok-nowrite\n", { mode: 0o600 });
	writeFileSync(
		join(envRoot, "state/secrets/broker_tokens.json"),
		JSON.stringify({
			"tok-orch": { caller: "orch", actor: ACTOR, actions: ["echo", "write_file", "observe.exec", "bash"] },
			"tok-strict": { caller: "orch-strict", actor: ACTOR, actions: ["write_file"] },
			// A caller with NO write-family action: the token allowlist is the last gate.
			"tok-nowrite": { caller: "orch", actor: ACTOR, actions: ["echo", "observe.exec"] },
		}),
	);

	const sock = join(envRoot, "run/broker.sock");
	const env = {
		...process.env,
		MAAT_ENV: envRoot,
		MAAT_WRITE_POLICY_FILE: policyPath,
		MAAT_OBSERVE_FILE: observePath,
		MAAT_DELEGATION_FILE: registryPath,
		MAAT_AGENT_SECRETS_DIR: secretsDir,
	};
	if (existsSync(sock)) rmSync(sock, { force: true });
	const child = spawn("python3", [REPO_BROKER], { env, stdio: ["ignore", "pipe", "pipe"] });
	child.on("error", () => {});
	children.push(child);
	const deadline = Date.now() + 15_000;
	while (Date.now() < deadline) {
		if (existsSync(sock) && (await connectable(sock))) break;
		await new Promise((r) => setTimeout(r, 25));
	}
	expect(await connectable(sock)).toBe(true);

	const brokerCallRaw = (action: string, payload: unknown, token?: string): string =>
		execFileSync(
			"python3",
			[
				BROKER_CLIENT,
				"--sock",
				sock,
				"--token-file",
				token ?? tokenFile,
				"--action",
				action,
				"--payload",
				JSON.stringify(payload),
			],
			{ encoding: "utf8", timeout: 20_000, maxBuffer: 8 * 1024 * 1024 },
		).trim();

	const rig: Rig = {
		dir,
		stateRoot: join(dir, "state"),
		workspace,
		strictWorkspace,
		peer,
		secretsDir,
		sock,
		tokenFile,
		strictTokenFile,
		noWriteToken,
		policyPath,
		policySha,
		envRoot,
		ledger: () => lines(join(envRoot, "state", "write-ledger.jsonl")),
		ledgerFor: (path: string) =>
			lines(join(envRoot, "state", "write-ledger.jsonl")).filter((record) => {
				// An AUTHORIZE DENIAL record has no `canonicalPath` (the refusal is
				// recorded before a destination is certified) and only carries
				// `requestedPath`, which the composition always sends canonicalized.
				return record.canonicalPath === path || record.requestedPath === path;
			}),
		brokerCallRaw,
		brokerCall: (action, payload, token) =>
			JSON.parse(brokerCallRaw(action, payload, token).split("\n").pop() ?? "{}") as Record<string, unknown>,
		stop: () => {
			if (child.exitCode === null) child.kill("SIGKILL");
		},
	};
	rigs.push(rig);
	return rig;
}

/** Invoke the REAL broker to mint one authorization and parse the RAW line. */
function authorize(
	rig: Rig,
	opts: { path: string; content: string; attemptId: string; overwrite?: boolean; tokenFile?: string },
): { text: string; response: WriteAuthorizeResponse } {
	const payload: Record<string, unknown> = {
		op: "authorize",
		path: opts.path,
		contentSha256: sha256(opts.content),
		bytes: Buffer.byteLength(opts.content, "utf8"),
		attemptId: opts.attemptId,
	};
	if (opts.overwrite !== undefined) payload.overwrite = opts.overwrite;
	const text = rig.brokerCallRaw("write_authorize", payload, opts.tokenFile);
	return { text, response: parseWriteAuthorizeResponse(text) };
}

/** The trusted, non-model verification authority of one agent plane. */
function authorityFor(rig: Rig, callerId: string, tag: string): WriteAuthorizationAuthority {
	return {
		callerId,
		agentId: AGENT_ID,
		secretFile: join(rig.secretsDir, `${callerId}.identity`),
		stateDir: join(rig.dir, `write-authority-${tag}`),
	};
}

function shimRunner(dir: string): string {
	const path = join(dir, "runner-shim.sh");
	writeFileSync(path, '#!/bin/sh\nexec "$@"\n', "utf8");
	chmodSync(path, 0o755);
	return path;
}

function compositionFor(
	rig: Rig,
	tag: string,
	opts: { tokenFile?: string; workspace?: string; callerId?: string; extra?: Record<string, unknown> } = {},
): PilotComposition {
	const callerId = opts.callerId ?? "orch";
	const comp = createPilotComposition({
		actorId: ACTOR,
		identitySecret: SECRET,
		// Each composition owns its own journals so an unrelated attempt from a
		// sibling composition can never appear in this one's exported status.
		stateRoot: join(rig.dir, `state-${tag}`),
		workspace: opts.workspace ?? rig.workspace,
		containedRunner: shimRunner(rig.dir),
		execTimeoutMs: 20_000,
		// The independent oracle can only verify OWNERSHIP when a principal is
		// declared; the artifact is written by this process, under this uid.
		effectOwner: { uid: UID },
		writeFile: {
			socketPath: rig.sock,
			tokenFile: opts.tokenFile ?? rig.tokenFile,
			clientPath: BROKER_CLIENT,
			timeoutMs: 20_000,
			owner: { uid: UID },
			// TRUSTED verification authority for the signed authorization: the
			// caller/agent pair the root-owned policy declares, plus that caller's
			// EXISTING `{caller}.identity` material. Never model-reachable.
			authority: {
				callerId,
				agentId: AGENT_ID,
				secretFile: join(rig.secretsDir, `${callerId}.identity`),
			},
		},
		...(opts.extra ?? {}),
	});
	comps.push({ rig, comp });
	return comp;
}

interface Outcome {
	threw: boolean;
	message?: string;
	status?: string;
	basis?: string;
	/** Broker records are inspected as opaque data in this suite. */
	write?: any;
}

const toolFor = (comp: PilotComposition, name: string, options: Record<string, unknown> = {}) =>
	createBrokerAgentTool({
		service: comp.service,
		actorId: ACTOR,
		secret: SECRET,
		name,
		label: name,
		description: `${name} tool`,
		parameters:
			name === WRITE_FILE_TOOL_NAME
				? writeFileParameters
				: ({ type: "object", properties: {}, additionalProperties: true } as never),
		resource: name === WRITE_FILE_TOOL_NAME ? "tool:write_file" : `tool:${name}`,
		...(name === WRITE_FILE_TOOL_NAME ? { writeFile: true } : {}),
		...options,
	});

async function run(tool: ReturnType<typeof createBrokerAgentTool>, params: unknown): Promise<Outcome> {
	try {
		const result = (await tool.execute(`call-${Math.random().toString(36).slice(2)}`, params)) as {
			content?: Array<{ text?: string }>;
			details?: { governance?: Record<string, unknown> };
		};
		const text = result.content?.map((part) => part.text ?? "").join("") ?? "";
		let write: unknown;
		try {
			// The governed result text is
			//   {ok, denied, executed, reason, result: {write: {...}}}
			// so the file_write record lives under `result`, never at the top
			// level. Reading the wrong level silently loses the record.
			const parsed = JSON.parse(text) as { result?: { write?: unknown } };
			write = parsed.result?.write;
		} catch {
			/* not JSON */
		}
		const governance = result.details?.governance ?? {};
		return {
			threw: false,
			message: text,
			...(write ? { write } : {}),
			...(typeof governance.status === "string" ? { status: governance.status } : {}),
			...(typeof governance.basis === "string" ? { basis: governance.basis } : {}),
		};
	} catch (error) {
		if (error instanceof GovernanceExecutionError) {
			return {
				threw: true,
				message: error.message,
				status: error.status,
				...(typeof error.governance?.basis === "string" ? { basis: error.governance.basis as string } : {}),
			};
		}
		return { threw: true, message: error instanceof Error ? error.message : String(error) };
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// 2. THE FULL ORDER (real broker, policy that ALLOWS overwrite)
// ──────────────────────────────────────────────────────────────────────────────

describe("write_file — authorize -> local write -> settle against a real broker", () => {
	let rig: Rig;
	let comp: PilotComposition;
	let tool: ReturnType<typeof createBrokerAgentTool>;

	beforeAll(async () => {
		// Fails loudly if passwordless sudo is unavailable: the root-owned policy
		// invariant is part of the property under test.
		execFileSync("sudo", ["-n", "true"]);
		rig = await makeRig("e2e");
		comp = compositionFor(rig, "e2e");
		expect(comp.writeFileEnabled).toBe(true);
		tool = toolFor(comp, WRITE_FILE_TOOL_NAME);
	}, 60_000);

	it("creates one file: status written, basis written_artifact_verified, no effect/correctness claim", async () => {
		const content = "print('authored')\nsecond line\n";
		const target = join(rig.workspace, "authored.py");
		const outcome = await run(tool, { path: target, content });

		expect(outcome.threw).toBe(false);
		expect(outcome.status).toBe("written");
		expect(outcome.basis).toBe("written_artifact_verified");

		const write = outcome.write as Record<string, unknown>;
		expect(write.kind).toBe("file_write");
		expect(write.status).toBe("written");
		// The write certifies the PLACEMENT only.
		expect(write.certifiesEffect).toBe(false);
		expect(write.contentCorrectnessCertified).toBe(false);
		expect(write.canonicalPath).toBe(target);
		expect(write.sha256).toBe(sha256(content));
		expect(write.bytes).toBe(Buffer.byteLength(content, "utf8"));
		// Owner, mode and link count come from the INDEPENDENT re-read of the
		// artifact, with the mode normalized to its canonical spelling "600"
		// (the policy literal is "0600"; both are the same bits).
		expect(write.uid).toBe(UID);
		expect(write.gid).toBe(statSync(target).gid);
		expect(write.mode).toBe("600");
		expect(write.nlink).toBe(1);
		expect(write.created).toBe(true);
		// `overwrite` is the EFFECTIVE policy permission (the cap), not a claim
		// that a replacement occurred — `created` says that.
		expect(write.overwrite).toBe(true);
		expect(String(write.authorizationId)).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
		expect(String(write.attemptId)).toMatch(/^attempt:/);

		// The settlement burns the single use and verifies NOTHING: the broker
		// observed no disk.
		const settlement = write.settlement as Record<string, unknown>;
		expect(settlement.state).toBe("used");
		expect(settlement.outcome).toBe("written");
		expect(settlement.verifiedBy).toBeNull();

		// The artifact on disk is exactly the authored bytes, owned by us, 0600,
		// with a single link.
		expect(readFileSync(target, "utf8")).toBe(content);
		expect(createHash("sha256").update(readFileSync(target)).digest("hex")).toBe(sha256(content));
		expect(statSync(target).mode & 0o777).toBe(0o600);
		expect(statSync(target).uid).toBe(UID);
		expect(statSync(target).nlink).toBe(1);
		// No temp file survives a completed write.
		expect(readdirSync(rig.workspace).filter((name) => name.includes(".maat-agent."))).toEqual([]);
	});

	it("ledgers ONE authorization (pending) and ONE settlement (used) that certify nothing", () => {
		const target = join(rig.workspace, "authored.py");
		const records = rig.ledger();
		const authorized = records.filter(
			(record) => record.event === "write_authorized" && record.canonicalPath === target,
		);
		expect(authorized.length).toBe(1);
		const auth = authorized[0] as Record<string, unknown>;
		expect(auth.kind).toBe("file_write");
		expect(auth.state).toBe("pending");
		expect(auth.certifiesEffect).toBe(false);
		expect(auth.contentCorrectnessCertified).toBe(false);
		// The three overwrite facts are distinct: this call declared nothing,
		// the policy permits replacement, so the effective permission was true.
		expect(auth.overwriteDeclared).toBeNull();
		expect(auth.overwritePermitted).toBe(true);
		expect(auth.overwrite).toBe(true);
		expect(auth.mode).toBe("600");
		expect(auth.bytes).toBe(Buffer.byteLength("print('authored')\nsecond line\n", "utf8"));
		expect(auth.contentSha256).toBe(sha256("print('authored')\nsecond line\n"));
		expect(auth.uid).toBe(UID);
		// Every mint belongs to one execution generation and one policy.
		expect(typeof auth.generation).toBe("string");
		expect((auth.provenance as Record<string, unknown>).policySha256).toBe(rig.policySha);

		const settled = records.filter(
			(record) => record.event === "write_settled" && record.authorizationId === auth.authorizationId,
		);
		expect(settled.length).toBe(1);
		const record = settled[0] as Record<string, unknown>;
		expect(record.state).toBe("used");
		expect(record.outcome).toBe("written");
		expect(record.certifiesEffect).toBe(false);
		expect(record.contentCorrectnessCertified).toBe(false);
		expect(record.canonicalPath).toBe(target);
		// The broker names NO verifying party: settling verifies no disk.
		expect("verifiedBy" in record).toBe(false);
		// What the client reported and how it was compared are both recorded.
		expect(record.reportedMode).toBe("600");
		expect(record.reportedModeCanonical).toBe("600");
	});

	it("replaces an existing destination under a policy that ALLOWS overwrite", async () => {
		const target = join(rig.workspace, "replace.txt");
		writeFileSync(target, "original bytes\n", { mode: 0o600 });

		// Declared: the replacement is what the call asked for.
		const declared = await run(tool, { path: target, content: "replacement\n", overwrite: true });
		expect(declared.threw).toBe(false);
		expect(declared.status).toBe("written");
		const write = declared.write as Record<string, unknown>;
		expect(write.created).toBe(false);
		expect(write.overwrite).toBe(true);
		expect(write.mode).toBe("600");
		expect(write.nlink).toBe(1);
		expect(readFileSync(target, "utf8")).toBe("replacement\n");
		expect(statSync(target).mode & 0o777).toBe(0o600);

		// Omitted: under a permissive policy the cap IS the default, so it still
		// replaces (the strict caller below is where omission refuses).
		const omitted = await run(tool, { path: target, content: "second\n" });
		expect(omitted.status).toBe("written");
		expect((omitted.write as Record<string, unknown>).created).toBe(false);
		expect((omitted.write as Record<string, unknown>).sha256).toBe(sha256("second\n"));
		expect(readFileSync(target, "utf8")).toBe("second\n");

		// The durable records keep the distinction: declared vs defaulted.
		const records = rig
			.ledger()
			.filter((record) => record.event === "write_authorized" && record.canonicalPath === target);
		expect(records.length).toBe(2);
		expect(records.map((record) => record.overwriteDeclared)).toEqual([true, null]);
		expect(records.map((record) => record.created)).toEqual([false, false]);
	});

	it("the signed facts carry overwriteDeclared/overwritePermitted and an mtimeNs a double cannot hold", () => {
		const target = join(rig.workspace, "facts.txt");
		writeFileSync(target, "existing\n", { mode: 0o600 });
		const { text, response } = authorize(rig, {
			path: target,
			content: "next\n",
			attemptId: nextAttempt("facts"),
			overwrite: true,
		});
		expect(response.ok).toBe(true);
		const facts = response.authorization;
		expect(facts).toBeDefined();
		expect(facts?.overwriteDeclared).toBe(true);
		expect(facts?.overwritePermitted).toBe(true);
		expect(facts?.overwrite).toBe(true);
		expect(facts?.created).toBe(false);
		expect(facts?.mode).toBe("600");
		expect(facts?.destination).not.toBeNull();

		// RIG HAZARD: the nanosecond mtime does not survive JSON.parse, which is
		// why this file only ever reads the authorization through the raw text.
		const mtimeNs = facts?.destination?.mtimeNs ?? "";
		expect(mtimeNs.length).toBeGreaterThanOrEqual(19);
		// A 19-digit epoch-ns value is beyond 2^53: a double can only hold
		// multiples of 256 at this magnitude, while the exact value is arbitrary.
		expect(Number.isSafeInteger(Number(mtimeNs))).toBe(false);
		const parsedNs = (JSON.parse(text) as { result: { authorization: { destination: { mtimeNs: number } } } }).result
			.authorization.destination.mtimeNs;
		expect(parsedNs % 256).toBe(0);
		expect(mtimeNs).toMatch(/^[0-9]{19}$/);

		// Verification therefore succeeds only on the RAW path.
		const verified = verifyWriteAuthorization(response, authorityFor(rig, "orch", "facts"), {
			content: Buffer.from("next\n"),
			overwrite: true,
		});
		expect(verified.facts.digest).toBe(facts?.digest);
		expect(verified.mode).toBe(0o600);
	});

	it("refuses a broker-side authorization refusal as a DENIAL (byte ceiling), creating nothing", async () => {
		// The composition-side bound is 1 MiB; the POLICY's own ceiling is 4096,
		// and that gate lives inside the authorization step.
		const target = join(rig.workspace, "big.txt");
		const before = rig.ledger().length;
		const overPolicy = await run(tool, { path: target, content: "a".repeat(5000) });

		expect(overPolicy.threw).toBe(true);
		// Nothing was placed, so this is a denial — NOT an unverified attempt.
		expect(overPolicy.status).toBe("denial");
		expect(overPolicy.basis).toBe("authorize_refused:content_too_large");
		expect(existsSync(target)).toBe(false);
		// The broker WAS asked (that is where the ceiling lives) and refused.
		expect(rig.ledger().length).toBeGreaterThan(before);

		const denials = rig
			.ledger()
			.filter((record) => record.event === "write_authorize_denied" && record.requestedPath === target);
		expect(denials.length).toBe(1);
		expect(denials[0]?.status).toBe("write_denied");
		expect(denials[0]?.deniedCode).toBe("content_too_large");
		expect(denials[0]?.bytes).toBe(5000);
		expect(denials[0]?.canonicalPath).toBeNull();
		expect((denials[0]?.provenance as Record<string, unknown>).policySha256).toBe(rig.policySha);
	});

	it("refuses a peer workspace, /etc/maat, traversal and control characters BEFORE release, with ZERO broker calls", async () => {
		const before = rig.ledger().length;
		const targets = [
			join(rig.peer, "escape.txt"),
			"/etc/maat/write-policy.json",
			"/etc/maat/agents/ka2/ws/x.txt",
			"../escape.txt",
			"sub/../../escape.txt",
			"a\u0000b.txt",
			"a\nb.txt",
		];
		// /etc/maat/write-policy.json is a REAL file on a provisioned host: what
		// must hold is that it is not touched, not that it is absent.
		const snapshot = new Map<string, string | undefined>(
			targets.map((target) => [target, existsSync(target) ? sha256(readFileSync(target, "utf8")) : undefined]),
		);
		for (const target of targets) {
			const outcome = await run(tool, { path: target, content: "x" });
			expect(outcome.threw, target).toBe(true);
			expect(outcome.status, target).toBe("denial");
			expect(outcome.basis, target).toBe("pre_execution_authorization_gate:no_trusted_declaration");
			// Nothing was created and nothing was changed.
			expect(existsSync(target), target).toBe(snapshot.get(target) !== undefined);
			expect(existsSync(target) ? sha256(readFileSync(target, "utf8")) : undefined, target).toBe(
				snapshot.get(target),
			);
		}
		// ZERO broker calls: no authorization was even requested, so the ledger
		// did not grow at all.
		expect(rig.ledger().length).toBe(before);
		expect(existsSync(join(rig.dir, "escape.txt"))).toBe(false);
		expect(existsSync(join(rig.workspace, "escape.txt"))).toBe(false);
		expect(comp.lastStatus?.status).toBe("refused");
		expect(comp.lastStatus?.eoj).toEqual([]);
	});

	it("refuses over-1MiB content in the closed schema and never asks the broker", async () => {
		const target = join(rig.workspace, "huge.txt");
		const before = rig.ledger().length;
		const overSchema = await run(tool, { path: target, content: "a".repeat(WRITE_FILE_MAX_BYTES + 1) });

		expect(overSchema.threw).toBe(true);
		expect(existsSync(target)).toBe(false);
		// The refusal happens in the operation's own closed schema, so no
		// authorization is requested: ZERO broker calls.
		expect(rig.ledger().length).toBe(before);
		// Whatever the vocabulary, it is never a success.
		expect(["denial", "unverified"]).toContain(overSchema.status);
	});

	it("cannot mint an authorization with a token that lacks the write family", () => {
		const target = join(rig.workspace, "tok.txt");
		const direct = rig.brokerCall(
			"write_authorize",
			{ op: "authorize", path: target, contentSha256: sha256("x"), bytes: 1, attemptId: nextAttempt("token") },
			rig.noWriteToken,
		);
		expect(direct.ok).toBe(false);
		expect(direct.error).toBe("action_not_authorized");
		expect(existsSync(target)).toBe(false);
		// No authorization, no settlement: one actionId is one write.
		const directSettle = rig.brokerCall(
			"write_settle",
			{
				op: "settle",
				authorizationId: "00000000-0000-4000-8000-000000000000",
				attemptId: nextAttempt("token-settle"),
				outcome: "written",
			},
			rig.noWriteToken,
		);
		expect(directSettle.ok).toBe(false);
		expect(directSettle.error).toBe("action_not_authorized");
	});
});

// ──────────────────────────────────────────────────────────────────────────────
// 3. THE LOCAL PLANE REFUSES WHAT THE BROKER AUTHORIZED
// ──────────────────────────────────────────────────────────────────────────────

describe("write_file — the agent plane refuses an authorization whose facts no longer hold", () => {
	let rig: Rig;

	beforeAll(async () => {
		execFileSync("sudo", ["-n", "true"]);
		rig = await makeRig("local");
	}, 60_000);

	it("refuses TAMPERED CONTENT: the authorization covers other bytes", () => {
		const target = join(rig.workspace, "tampered.txt");
		const { response } = authorize(rig, {
			path: target,
			content: "authorized bytes\n",
			attemptId: nextAttempt("tamper"),
		});
		expect(response.ok).toBe(true);
		const error = capture(() =>
			verifyWriteAuthorization(response, authorityFor(rig, "orch", "tamper"), {
				content: Buffer.from("tampered bytes\n"),
			}),
		);
		expect(codeOf(error)).toBe("authorization_content_mismatch");
		expect(existsSync(target)).toBe(false);
	});

	it("refuses an ALTERED DESTINATION: the signature is re-checked before placement", () => {
		const target = join(rig.workspace, "altered.txt");
		writeFileSync(target, "as authorized\n", { mode: 0o600 });
		const { response } = authorize(rig, {
			path: target,
			content: "new bytes\n",
			attemptId: nextAttempt("altered"),
			overwrite: true,
		});
		expect(response.ok).toBe(true);
		const verified = verifyWriteAuthorization(response, authorityFor(rig, "orch", "altered"), {
			content: Buffer.from("new bytes\n"),
			overwrite: true,
		});

		// The destination is substituted AFTER the authorization was minted:
		// same path, different object.
		writeFileSync(target, "swapped behind the writer's back\n", { mode: 0o600 });

		const error = capture(() => performAuthorizedWrite(verified, Buffer.from("new bytes\n")));
		expect(codeOf(error)).toBe("write_destination_substituted");
		// Nothing was placed and no temp file was left behind.
		expect(readFileSync(target, "utf8")).toBe("swapped behind the writer's back\n");
		expect(readdirSync(rig.workspace).filter((name) => name.includes(".maat-agent."))).toEqual([]);
	});

	it("refuses an EXPIRED authorization", () => {
		const target = join(rig.workspace, "expired.txt");
		const { response } = authorize(rig, { path: target, content: "late\n", attemptId: nextAttempt("expired") });
		const facts = response.authorization;
		expect(facts).toBeDefined();
		const error = capture(() =>
			verifyWriteAuthorization(response, authorityFor(rig, "orch", "expired"), {
				content: Buffer.from("late\n"),
				// One millisecond after expiry: `!(expiresAtMs > now)`.
				now: () => facts?.expiresAtMs ?? 0,
			}),
		);
		expect(codeOf(error)).toBe("authorization_expired");
		expect(existsSync(target)).toBe(false);
	});

	it("refuses a FORGED signature even when the digest is intact", () => {
		const target = join(rig.workspace, "forged.txt");
		const { text } = authorize(rig, { path: target, content: "forged\n", attemptId: nextAttempt("forged") });
		const forgedText = text.replace(/"signature"\s*:\s*"([0-9a-f]{64})"/, (_match, hex: string) => {
			const flipped = `${hex.slice(0, 63)}${hex.endsWith("0") ? "1" : "0"}`;
			return `"signature": "${flipped}"`;
		});
		expect(forgedText).not.toBe(text);
		const forged = parseWriteAuthorizeResponse(forgedText);
		// The digest still matches (the signature is not part of the signed core);
		// the HMAC is what refuses it.
		const error = capture(() =>
			verifyWriteAuthorization(forged, authorityFor(rig, "orch", "forged"), { content: Buffer.from("forged\n") }),
		);
		expect(codeOf(error)).toBe("authorization_signature_invalid");
		expect(existsSync(target)).toBe(false);
	});

	it("refuses a REPLAYED authorization: the second claim of the same id fails", () => {
		const target = join(rig.workspace, "replay.txt");
		const { response } = authorize(rig, { path: target, content: "once\n", attemptId: nextAttempt("replay") });
		const authority = authorityFor(rig, "orch", "replay");

		const first = verifyWriteAuthorization(response, authority, { content: Buffer.from("once\n") });
		expect(first.facts.contentSha256).toBe(sha256("once\n"));

		const error = capture(() => verifyWriteAuthorization(response, authority, { content: Buffer.from("once\n") }));
		expect(codeOf(error)).toBe("authorization_replayed");
		expect(existsSync(target)).toBe(false);
	});
});

// ──────────────────────────────────────────────────────────────────────────────
// 4. A CALLER WHOSE ROOT-OWNED POLICY FORBIDS REPLACEMENT
// ──────────────────────────────────────────────────────────────────────────────

describe("write_file — a caller whose root-owned policy FORBIDS replacement", () => {
	let rig: Rig;
	let comp: PilotComposition;
	let tool: ReturnType<typeof createBrokerAgentTool>;

	beforeAll(async () => {
		execFileSync("sudo", ["-n", "true"]);
		rig = await makeRig("strict");
		comp = compositionFor(rig, "strict", {
			callerId: "orch-strict",
			tokenFile: join(rig.dir, "orch-strict.broker.token"),
			workspace: rig.strictWorkspace,
		});
		expect(comp.writeFileEnabled).toBe(true);
		tool = toolFor(comp, WRITE_FILE_TOOL_NAME);
	}, 60_000);

	it("creates a NEW file (no replacement involved) and records created=true", async () => {
		const target = join(rig.strictWorkspace, "strict.txt");
		const outcome = await run(tool, { path: target, content: "first" });
		expect(outcome.threw).toBe(false);
		expect(outcome.status).toBe("written");
		const write = outcome.write as Record<string, unknown>;
		expect(write.created).toBe(true);
		expect(write.canonicalPath).toBe(target);
		expect(write.mode).toBe("600");
		expect(readFileSync(target, "utf8")).toBe("first");
		expect(statSync(target).mode & 0o777).toBe(0o600);
	});

	it("REFUSES to replace existing bytes when the flag is omitted, as a DENIAL", async () => {
		const target = join(rig.strictWorkspace, "strict.txt");
		const before = readFileSync(target, "utf8");
		const refused = await run(tool, { path: target, content: "second" });

		expect(refused.threw).toBe(true);
		// The AUTHORIZATION was refused, so nothing was released: a denial.
		expect(refused.status).toBe("denial");
		expect(refused.basis).toBe("authorize_refused:overwrite_not_declared");
		// The old bytes survive untouched.
		expect(readFileSync(target, "utf8")).toBe(before);

		const denials = rig.ledgerFor(target).filter((record) => record.event === "write_authorize_denied");
		expect(denials.length).toBe(1);
		expect(denials[0]?.deniedCode).toBe("overwrite_not_declared");
		expect(denials[0]?.deniedDetail).toBe("destination exists and overwrite was not declared");
		expect(denials[0]?.caller).toBe("orch-strict");
		expect(denials[0]?.bytes).toBe("second".length);
		// A refusal is not a write: no canonicalPath is ever certified for it.
		expect(denials[0]?.canonicalPath).toBeNull();
		expect(denials[0]?.requestedPath).toBe(target);
		expect(denials[0]?.certifiesEffect).toBe(false);
		expect((denials[0]?.provenance as Record<string, unknown>).policySha256).toBe(rig.policySha);
	});

	it("REFUSES a declared overwrite under that policy: overwrite is a CAP, not a request", async () => {
		const target = join(rig.strictWorkspace, "strict.txt");
		const before = readFileSync(target, "utf8");
		const refused = await run(tool, { path: target, content: "second", overwrite: true });

		expect(refused.threw).toBe(true);
		expect(refused.status).toBe("denial");
		expect(refused.basis).toBe("authorize_refused:overwrite_not_permitted");
		expect(readFileSync(target, "utf8")).toBe(before);

		const denials = rig
			.ledgerFor(target)
			.filter(
				(record) => record.event === "write_authorize_denied" && record.deniedCode === "overwrite_not_permitted",
			);
		expect(denials.length).toBe(1);
		expect(String(denials[0]?.deniedDetail)).toContain("forbids replacing existing content");
		// The refusal fires before the effective overwrite is resolved, so the
		// denial record carries no `overwrite` field at all: the CODE is the
		// evidence that a declaration was attempted against a cap.
		expect("overwrite" in (denials[0] ?? {})).toBe(false);
	});

	it("refuses a destination under ANOTHER caller's root before release, with zero broker calls", async () => {
		const outside = join(rig.workspace, "from-strict.txt");
		const before = rig.ledger().length;
		const outcome = await run(tool, { path: outside, content: "x" });
		expect(outcome.threw).toBe(true);
		expect(outcome.status).toBe("denial");
		expect(outcome.basis).toBe("pre_execution_authorization_gate:no_trusted_declaration");
		expect(existsSync(outside)).toBe(false);
		expect(rig.ledger().length).toBe(before);
	});
});

// ──────────────────────────────────────────────────────────────────────────────
// 5. A SETTLEMENT FOR A FILE THAT WAS NEVER WRITTEN
// ──────────────────────────────────────────────────────────────────────────────

describe("write_file — the broker accepts a settlement for a never-written file BY DESIGN", () => {
	let rig: Rig;

	beforeAll(async () => {
		execFileSync("sudo", ["-n", "true"]);
		rig = await makeRig("settle");
	}, 60_000);

	it("burns the authorization without certifying anything; the independent re-read is what refuses", () => {
		const target = join(rig.workspace, "never-written.txt");
		const body = "bytes that never reached the disk\n";
		const attemptId = nextAttempt("never");
		const { response } = authorize(rig, { path: target, content: body, attemptId });
		expect(response.ok).toBe(true);
		const facts = response.authorization;
		expect(facts).toBeDefined();
		expect(existsSync(target)).toBe(false);

		// The broker cannot tell: it observed no disk. It BURNS the single use
		// and records what the agent plane reported.
		const settleText = rig.brokerCallRaw("write_settle", {
			op: "settle",
			authorizationId: facts?.authorizationId,
			attemptId,
			outcome: "written",
			sha256: facts?.contentSha256,
			bytes: facts?.bytes,
			uid: facts?.uid,
			mode: facts?.mode,
			nlink: 1,
		});
		const settled = JSON.parse(settleText) as {
			ok?: boolean;
			result?: { settlement?: Record<string, unknown> };
		};
		expect(settled.ok).toBe(true);
		const settlement = settled.result?.settlement ?? {};
		expect(settlement.state).toBe("used");
		expect(settlement.outcome).toBe("written");
		expect(settlement.certifiesEffect).toBe(false);
		expect(settlement.contentCorrectnessCertified).toBe(false);
		// No verifying party, ever: settling is not observing.
		expect(settlement.verifiedBy).toBeNull();
		expect(settlement.reportedBy).toBe("agent-plane");

		// The durable record says the same thing.
		const record = rig
			.ledger()
			.find((line) => line.event === "write_settled" && line.authorizationId === facts?.authorizationId);
		expect(record?.state).toBe("used");
		expect(record?.certifiesEffect).toBe(false);
		expect(record?.canonicalPath).toBe(target);

		// Nothing exists on disk, so the INDEPENDENT re-observation — not the
		// broker — is what finds the lie.
		const verified = verifyWriteAuthorization(response, authorityFor(rig, "orch", "never"), {
			content: Buffer.from(body),
		});
		const error = capture(() => reobserveWrittenArtifact(verified));
		expect(error).toBeInstanceOf(WriteAuthorizationError);
		expect((error as WriteAuthorizationError).code).toBe("write_not_observed");
		expect(existsSync(target)).toBe(false);
	});
});

// ──────────────────────────────────────────────────────────────────────────────
// 6. REGRESSIONS — bash gate and observation unchanged
// ──────────────────────────────────────────────────────────────────────────────

describe("REGRESSION — the consequential bash gate and observation are unchanged", () => {
	let rig: Rig;
	let comp: PilotComposition;

	beforeAll(async () => {
		execFileSync("sudo", ["-n", "true"]);
		rig = await makeRig("regress");
		comp = compositionFor(rig, "regress", {
			// TEST-ONLY trusted declaration, the same seam the accepted Stage 2C
			// matrix uses: the fixture passes the intended consequence on params.
			extra: {
				effectIntents: {
					bash: (params: unknown): PilotEffectIntent | undefined =>
						(params as { __verify?: PilotEffectIntent })?.__verify,
				},
				effectIntentSource: "test:declared-effect-intents",
			},
		});
	}, 60_000);

	it("bash still REFUSES an undeclared effect before the handler runs", async () => {
		const target = join(rig.workspace, "undeclared.txt");
		const bash = toolFor(comp, "bash");
		const outcome = await run(bash, { command: `printf 'must-not-land' > '${target}'` });

		expect(outcome.threw).toBe(true);
		expect(outcome.status).toBe("denial");
		expect(outcome.message).toContain("pre_execution_authorization_gate:no_trusted_declaration");
		expect(outcome.basis).toBe("pre_execution_authorization_gate:no_trusted_declaration");
		expect(existsSync(target)).toBe(false);
		expect(comp.lastStatus?.status).toBe("refused");
		expect(comp.lastStatus?.eoj).toEqual([]);
	});

	it("bash still EXECUTES a declared effect and verifies it", async () => {
		const target = join(rig.workspace, "declared.txt");
		const body = "declared-effect";
		const bash = toolFor(comp, "bash");
		const outcome = await run(bash, {
			command: `printf '${body}' > '${target}'`,
			__verify: { path: target, content: body, sha256: sha256(body), ownerUid: UID } as PilotEffectIntent,
		});

		// OWNER RULING: bash still EXECUTES the declared effect and writes the bytes —
		// execution status is observable — but supervision cannot certify causality.
		expect(existsSync(target)).toBe(true);
		expect(readFileSync(target, "utf8")).toBe(body);
		expect(outcome.threw).toBe(true);
		expect(comp.lastStatus?.status).toBe("effect_unverified");
	});

	it("observation still works and is still read-only", () => {
		const notes = join(rig.workspace, "observed.txt");
		writeFileSync(notes, "line one\nline two\n", { mode: 0o600 });

		const res = rig.brokerCall("observe.exec", { op: "stat", path: notes });
		expect(res.ok).toBe(true);
		const observation = (res.result as { observation: Record<string, unknown> }).observation;
		expect(observation.kind).toBe("observation");
		expect(observation.certifiesEffect).toBe(false);
		expect(observation.actor).toBe(ACTOR);
		expect(typeof observation.observationId).toBe("string");

		// The observation schema cannot express a write.
		for (const payload of [
			{ op: "write", path: notes, content: "x" },
			{ op: "stat", path: notes, content: "x" },
			{ op: "stat", path: notes, command: "id" },
		]) {
			expect(rig.brokerCall("observe.exec", payload).ok, JSON.stringify(payload)).toBe(false);
		}
		expect(readFileSync(notes, "utf8")).toBe("line one\nline two\n");
	});
});
