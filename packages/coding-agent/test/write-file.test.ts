/**
 * write_file — the governed file-AUTHORSHIP primitive.
 *
 * Three layers are pinned here, all against the REAL trusted broker
 * (`native-runtime/containment/bin/broker.py`) running as a separate process
 * with a throw-away state tree and a REAL root-owned write policy
 * (`maat-write-policy/1`). Nothing touches a live deployment: socket, state,
 * ledger, workspaces and policy are temporary, and the policy is chowned
 * root:root 0644 because the broker only trusts an operator-owned anchor (the
 * same rule the live `/etc/maat/write-policy.json` satisfies).
 *
 *   1. STRICT SCHEMA — the closed tool schema and `assertWriteFileParams`
 *      refuse extra authority-bearing keys (uid/mode/owner/agent/command), a
 *      missing or non-string `content`, an oversized body (>1 MiB) and control
 *      characters in the path. The ungoverned tool handler fails CLOSED: there
 *      is no in-process write path, so calling it throws.
 *
 *   2. COMPOSITION END-TO-END — `createPilotComposition` derives the
 *      authorization (canonical path + content sha256 + bytes + agent + owner)
 *      BEFORE release, drives the broker action `write_file`, then cross-checks
 *      the broker record against what it derived: status `written`, basis
 *      `written_artifact_verified`, `certifiesEffect: false`,
 *      `contentCorrectnessCertified: false`, canonical path and sha256 equal to
 *      the derived ones, and the artifact on disk equal to the authored bytes.
 *
 *   3. REFUSALS, in the two shapes the primitive actually produces:
 *
 *      (a) PRE-RELEASE denial — a destination the trusted composition root
 *          cannot even derive an authorization for (outside the workspace,
 *          `..` traversal, control characters) is refused BEFORE any release
 *          claim or handler invocation. Tool status: `denial`, basis
 *          `pre_execution_authorization_gate:no_trusted_declaration`, and
 *          nothing is created.
 *
 *      (b) POST-RELEASE refusal — the broker's own gates (byte ceiling,
 *          undeclared overwrite, policy-forbidden overwrite) run inside the
 *          released handler, so the attempt exists and is REFUTED rather than
 *          denied: tool status `unverified`, basis `independent_oracle_negative`.
 *          The wording is imprecise (the model sees "unverified", not "denied"),
 *          but the outcome is safe and durable: NO file is written, and the
 *          broker's write ledger carries `status: "write_denied"` plus the exact
 *          `deniedCode`. Those ledger records are what these tests assert, and
 *          the imprecision is documented in WRITE-FILE-PRIMITIVE.md as a flagged
 *          candidate for a future certified change (not silently "fixed" here).
 *
 *   4. REGRESSIONS — the consequential BASH gate is unchanged (undeclared
 *      effect refused before the handler runs; declared effect still executes
 *      and verifies against an independently observed owner), and governed
 *      OBSERVATION is unchanged and still read-only.
 */

import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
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

const REPO_BROKER = new URL("../../../native-runtime/containment/bin/broker.py", import.meta.url).pathname;
// Root-owned system helper (not part of the repo tree).
const BROKER_CLIENT = process.env.MAAT_TEST_BROKER_CLIENT ?? "/usr/local/lib/maat/bin/broker-client.py";
const SECRET = "write-file-test-identity-secret-0123456789abcdef";
const ACTOR = "maat-write-author";
const UID = process.getuid?.() ?? 0;

const sha256 = (value: string): string => createHash("sha256").update(value, "utf8").digest("hex");
const lines = (path: string): Array<Record<string, unknown>> => {
	if (!existsSync(path)) return [];
	return readFileSync(path, "utf8")
		.split("\n")
		.filter((line) => line.trim().length > 0)
		.map((line) => JSON.parse(line) as Record<string, unknown>);
};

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
// Rig: real broker, root-owned policy, per-caller tokens
// ──────────────────────────────────────────────────────────────────────────────

interface Rig {
	dir: string;
	stateRoot: string;
	workspace: string;
	/**
	 * A SEPARATE workspace owned exclusively by the strict caller. Two callers
	 * may never share or nest write roots (the broker refuses a destination
	 * under — or above — another caller's root as `path_peer_workspace`), so the
	 * strict policy gets its own cell and its own composition workspace.
	 */
	strictWorkspace: string;
	peer: string;
	sock: string;
	tokenFile: string;
	strictTokenFile: string;
	noWriteToken: string;
	policyPath: string;
	policySha: string;
	envRoot: string;
	ledger: () => Array<Record<string, unknown>>;
	ledgerFor: (path: string) => Array<Record<string, unknown>>;
	proc: () => ChildProcess | undefined;
	brokerCall: (action: string, payload: unknown, tokenFile?: string) => Record<string, unknown>;
	stop: () => void;
}

const rigs: Rig[] = [];
const comps: Array<{ rig: Rig; comp: PilotComposition }> = [];
const children: ChildProcess[] = [];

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
	writeFileSync(join(secretsDir, "orch.identity"), `${SECRET}\n`, { mode: 0o600 });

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
			// as a CAP that is ALSO the default when the request omits it, so for
			// this caller an omitted flag still replaces existing bytes.
			orch: {
				actor: ACTOR,
				agentId: "ka2",
				roots: [workspace],
				maxBytes: opts.maxBytes ?? 4096,
				quotaBytes: 1 << 20,
				overwrite: true,
				mode: "0600",
			},
			// A caller whose policy FORBIDS replacement: `overwrite` is a CAP, so
			// neither omitting nor declaring overwrite can replace existing bytes.
			// It owns a completely separate cell (write roots may neither overlap
			// nor nest — that is `path_peer_workspace` by design).
			"orch-strict": {
				actor: ACTOR,
				agentId: "ka2",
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
			// A caller with NO write_file action: the token allowlist is the last gate.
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

	const rig: Rig = {
		dir,
		stateRoot: join(dir, "state"),
		workspace,
		strictWorkspace,
		peer,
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
				// A DENIAL record has no `canonicalPath` (the refusal is recorded
				// before a destination is certified — canonicalPath stays null) and
				// only carries `requestedPath`, which the composition always sends
				// already canonicalized. A write record has both.
				return record.canonicalPath === path || record.requestedPath === path;
			}),
		proc: () => child,
		brokerCall: (action, payload, token) => {
			const raw = execFileSync(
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
				{ encoding: "utf8", timeout: 20_000 },
			);
			return JSON.parse(raw.trim().split("\n").pop() ?? "{}") as Record<string, unknown>;
		},
		stop: () => {
			if (child.exitCode === null) child.kill("SIGKILL");
		},
	};
	rigs.push(rig);
	return rig;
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
	opts: { tokenFile?: string; workspace?: string; extra?: Record<string, unknown> } = {},
): PilotComposition {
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
		// declared; without it the intended consequence reads "owned by
		// UNCOMMITTED" and the attempt is never certified. The broker runs
		// unprivileged here, so the artifact is owned by this uid.
		effectOwner: { uid: UID },
		writeFile: {
			socketPath: rig.sock,
			tokenFile: opts.tokenFile ?? rig.tokenFile,
			clientPath: BROKER_CLIENT,
			timeoutMs: 20_000,
			owner: { uid: UID },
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
	// biome-ignore lint/suspicious/noExplicitAny: broker records are inspected as data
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
// 2. COMPOSITION END-TO-END (real broker, policy that ALLOWS overwrite)
// ──────────────────────────────────────────────────────────────────────────────

describe("write_file — governed composition against a real broker", () => {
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

	it("writes one file: status written, basis written_artifact_verified, no effect/correctness claim", async () => {
		const content = "print('authored')\nsecond line\n";
		const target = join(rig.workspace, "authored.py");
		const outcome = await run(tool, { path: target, content });

		expect(outcome.threw).toBe(false);
		expect(outcome.status).toBe("written");
		expect(outcome.basis).toBe("written_artifact_verified");

		const write = outcome.write as Record<string, unknown>;
		expect(write.kind).toBe("file_write");
		expect(write.status).toBe("written");
		expect(write.certifiesEffect).toBe(false);
		expect(write.contentCorrectnessCertified).toBe(false);
		// The record names the DERIVED consequence: same canonical path, digest,
		// byte count and agent the composition bound before release.
		expect(write.canonicalPath).toBe(target);
		expect(write.contentSha256).toBe(sha256(content));
		expect(write.bytes).toBe(Buffer.byteLength(content, "utf8"));
		expect(write.agentId).toBe("ka2");
		expect(write.actor).toBe(ACTOR);
		expect(write.created).toBe(true);
		expect(write.overwrite).toBe(true);

		// The artifact on disk is exactly the authored bytes, 0600.
		expect(readFileSync(target, "utf8")).toBe(content);
		expect(createHash("sha256").update(readFileSync(target)).digest("hex")).toBe(sha256(content));
		expect(statSync(target).mode & 0o777).toBe(0o600);
		expect(statSync(target).uid).toBe(UID);
		expect((write.verification as Record<string, unknown>).verified).toBe(true);
	});

	it("ledgers the write with the policy that authorized it and no content-correctness claim", () => {
		const ledger = rig.ledger();
		const records = ledger.filter((record) => record.status === "written");
		expect(records.length).toBe(1);
		const record = records[0] as Record<string, unknown>;
		expect(record.kind).toBe("file_write");
		expect(record.certifiesEffect).toBe(false);
		// The durable record must never assert content correctness.
		expect("contentCorrectnessCertified" in record).toBe(false);
		expect(record.canonicalPath).toBe(join(rig.workspace, "authored.py"));
		expect(record.actor).toBe(ACTOR);
		const provenance = record.provenance as Record<string, unknown>;
		expect(provenance.policy).toBe(rig.policyPath);
		expect(provenance.policySha256).toBe(rig.policySha);
		expect(provenance.authority).toBe("root-owned per-agent write policy");
		expect(String(provenance.worker)).toContain("in-process dirfd/O_NOFOLLOW");
		expect(provenance.testHooks).toBe(false);
	});

	it("replaces existing bytes under a policy that ALLOWS overwrite — flag omitted or declared", async () => {
		const target = join(rig.workspace, "overwrite.txt");
		const first = await run(tool, { path: target, content: "first" });
		expect(first.status).toBe("written");
		expect((first.write as Record<string, unknown>).created).toBe(true);

		// `overwrite` in the root-owned policy is a CAP **and the default** when
		// the request omits the flag: for THIS caller an omitted flag still
		// replaces. (Under a policy that forbids it, the same call is refused —
		// see the strict-caller block below.)
		const omitted = await run(tool, { path: target, content: "second" });
		expect(omitted.status).toBe("written");
		expect((omitted.write as Record<string, unknown>).created).toBe(false);
		expect((omitted.write as Record<string, unknown>).contentSha256).toBe(sha256("second"));
		expect((omitted.write as Record<string, unknown>).overwrite).toBe(true);
		expect(readFileSync(target, "utf8")).toBe("second");

		// Declared overwrite: same outcome, and the declaration is what lands in
		// the durable record.
		const declared = await run(tool, { path: target, content: "third", overwrite: true });
		expect(declared.status).toBe("written");
		expect((declared.write as Record<string, unknown>).created).toBe(false);
		expect((declared.write as Record<string, unknown>).overwrite).toBe(true);
		expect(readFileSync(target, "utf8")).toBe("third");

		const records = rig.ledgerFor(target).filter((record) => record.status === "written");
		expect(records.length).toBe(3);
		expect(records.map((record) => record.overwrite)).toEqual([true, true, true]);
		expect(records.map((record) => record.created)).toEqual([true, false, false]);
	});

	it("refuses a destination outside the workspace (peer cell) BEFORE release and creates nothing", async () => {
		const target = join(rig.peer, "escape.txt");
		const outcome = await run(tool, { path: target, content: "x" });
		expect(outcome.threw).toBe(true);
		// No authorization can be derived for a path outside the workspace, so the
		// pre-execution gate refuses: a real denial, zero effect, no broker call.
		expect(outcome.status).toBe("denial");
		expect(outcome.basis).toBe("pre_execution_authorization_gate:no_trusted_declaration");
		expect(existsSync(target)).toBe(false);
		expect(rig.ledgerFor(target)).toEqual([]);
	});

	it("refuses parent traversal and control characters BEFORE release", async () => {
		for (const bad of ["../escape.txt", "sub/../../escape.txt", "a\u0000b.txt", "a\nb.txt"]) {
			const outcome = await run(tool, { path: bad, content: "x" });
			expect(outcome.threw, bad).toBe(true);
			expect(outcome.status, bad).toBe("denial");
			expect(outcome.basis, bad).toBe("pre_execution_authorization_gate:no_trusted_declaration");
		}
		expect(existsSync(join(rig.dir, "escape.txt"))).toBe(false);
		expect(existsSync(join(rig.workspace, "escape.txt"))).toBe(false);
	});

	it("broker byte ceiling: refused after release, no file, ledger carries content_too_large", async () => {
		// The composition-side bound is 1 MiB; the POLICY's own ceiling is 4096,
		// and the policy gate lives inside the released broker action role.
		const target = join(rig.workspace, "big.txt");
		const overPolicy = await run(tool, { path: target, content: "a".repeat(5000) });

		expect(overPolicy.threw).toBe(true);
		// Known imprecision: the attempt was released, so the composition reports
		// the refuted consequence as `unverified`, not `denial`. The outcome is
		// still safe (nothing written) and the refusal is durably recorded.
		expect(overPolicy.status).toBe("unverified");
		expect(overPolicy.basis).toBe("independent_oracle_negative");
		expect(existsSync(target)).toBe(false);

		const denials = rig.ledger().filter((record) => record.status === "write_denied");
		const tooLarge = denials.filter((record) => record.deniedCode === "content_too_large");
		expect(tooLarge.length).toBe(1);
		expect(tooLarge[0]?.bytes).toBe(5000);
		expect(tooLarge[0]?.canonicalPath).toBeNull();
		expect((tooLarge[0]?.provenance as Record<string, unknown>).policySha256).toBe(rig.policySha);
	});

	it("JS schema ceiling (1 MiB) refuses over-1MiB content and writes nothing", async () => {
		const target = join(rig.workspace, "huge.txt");
		const overSchema = await run(tool, {
			path: target,
			content: "a".repeat(WRITE_FILE_MAX_BYTES + 1),
		});
		expect(overSchema.threw).toBe(true);
		expect(overSchema.status).toBe("unverified");
		expect(existsSync(target)).toBe(false);
		// The refusal happened in the composition's closed schema, before the
		// broker was asked: no denial record exists for this path.
		expect(rig.ledgerFor(target)).toEqual([]);
	});

	it("cannot produce a write with a token that lacks write_file", () => {
		const noWriteToken = join(rig.dir, "nowrite.broker.token");
		writeFileSync(noWriteToken, "tok-nowrite\n", { mode: 0o600 });
		const target = join(rig.workspace, "tok.txt");
		const direct = rig.brokerCall("write_file", { op: "write", path: target, content: "x" }, noWriteToken);
		expect(direct.ok).toBe(false);
		expect(existsSync(target)).toBe(false);
	});
});

// ──────────────────────────────────────────────────────────────────────────────
// 3. STRICT CALLER — a policy whose `overwrite` cap is FALSE
// ──────────────────────────────────────────────────────────────────────────────

describe("write_file — a caller whose root-owned policy FORBIDS replacement", () => {
	let rig: Rig;
	let comp: PilotComposition;
	let tool: ReturnType<typeof createBrokerAgentTool>;

	beforeAll(async () => {
		execFileSync("sudo", ["-n", "true"]);
		rig = await makeRig("strict");
		comp = compositionFor(rig, "strict", {
			tokenFile: join(rig.dir, "orch-strict.broker.token"),
			workspace: rig.strictWorkspace,
		});
		expect(comp.writeFileEnabled).toBe(true);
		tool = toolFor(comp, WRITE_FILE_TOOL_NAME);
	}, 60_000);

	it("creates a NEW file (no replacement involved) and records created=true", async () => {
		const target = join(rig.strictWorkspace, "strict.txt");
		const outcome = await run(tool, { path: target, content: "first" });
		expect(outcome.status).toBe("written");
		expect((outcome.write as Record<string, unknown>).created).toBe(true);
		expect((outcome.write as Record<string, unknown>).canonicalPath).toBe(target);
		expect(readFileSync(target, "utf8")).toBe("first");
		expect(statSync(target).mode & 0o777).toBe(0o600);
	});

	it("REFUSES to replace existing bytes when the flag is omitted (policy is the cap)", async () => {
		const target = join(rig.strictWorkspace, "strict.txt");
		const before = readFileSync(target, "utf8");
		const refused = await run(tool, { path: target, content: "second" });

		expect(refused.threw).toBe(true);
		expect(refused.status).toBe("unverified");
		expect(refused.basis).toBe("independent_oracle_negative");
		// The old bytes survive untouched.
		expect(readFileSync(target, "utf8")).toBe(before);

		const denials = rig.ledgerFor(target).filter((record) => record.status === "write_denied");
		expect(denials.length).toBe(1);
		expect(denials[0]?.deniedCode).toBe("overwrite_not_declared");
		expect(denials[0]?.deniedDetail).toBe("destination exists and overwrite was not declared");
		expect(denials[0]?.caller).toBe("orch-strict");
		expect(denials[0]?.bytes).toBe("second".length);
		// A refusal is not a write: no canonicalPath is ever certified for it, and
		// the record claims no effect at all.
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
		expect(refused.status).toBe("unverified");
		expect(readFileSync(target, "utf8")).toBe(before);

		const denials = rig.ledgerFor(target).filter((record) => record.status === "write_denied");
		const capDenials = denials.filter((record) => record.deniedCode === "overwrite_not_permitted");
		expect(capDenials.length).toBe(1);
		expect(String(capDenials[0]?.deniedDetail)).toContain("forbids replacing existing content");
		// The refusal fires before the effective overwrite is resolved, so the
		// denial record carries no `overwrite` field at all: the CODE is the
		// evidence that a declaration was attempted against a cap.
		expect("overwrite" in (capDenials[0] ?? {})).toBe(false);
	});

	it("the strict caller cannot write into the other caller's root either (peer workspace)", () => {
		// A path under the OTHER caller's root is structurally refused in both
		// directions. Root resolution runs BEFORE the cross-caller check, so an
		// unowned path is reported as `path_not_authorized`; `path_peer_workspace`
		// only fires for roots that overlap, which the policy never allows.
		const outside = join(rig.workspace, "from-strict.txt");
		const direct = rig.brokerCall(
			"write_file",
			{ op: "write", path: outside, content: "x" },
			join(rig.dir, "orch-strict.broker.token"),
		);
		expect(direct.ok).toBe(false);
		expect(direct.error).toBe("path_not_authorized");
		expect(existsSync(outside)).toBe(false);
	});
});

// ──────────────────────────────────────────────────────────────────────────────
// 4. REGRESSIONS — bash gate and observation unchanged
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

		expect(outcome.threw).toBe(false);
		expect(existsSync(target)).toBe(true);
		expect(readFileSync(target, "utf8")).toBe(body);
		// The composition's own status certifies the verified effect; the bash tool
		// never promotes it beyond `verified` (its own vocabulary is unchanged).
		expect(comp.lastStatus?.status).toBe("effect_verified");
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
