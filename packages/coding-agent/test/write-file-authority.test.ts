/**
 * write_file — the PRODUCTION write authority (derived, never supplied).
 *
 * Every other write_file suite hands the composition an explicit
 * `writeFile.authority`. The daemon never does: `createAgentSession` builds the
 * pilot with NO `writeFile` option, so the trusted authority has to be DERIVED
 * from the environment systemd supplies (`MAAT_AGENT_ID`, `MAAT_AGENT_UID`,
 * `MAAT_AGENT_SECRETS_DIR` + the broker socket/token). That derivation is what
 * this file pins, because the gap it covers is exactly how a governed write
 * could claim `authority_not_configured` in production while every explicit-
 * authority suite stayed green.
 *
 * PINNED HERE:
 *
 *   1. PRODUCTION PATH — with `MAAT_WRITE_GOVERNED=1`, a broker socket/token
 *      and `MAAT_AGENT_ID`/matching `MAAT_AGENT_UID`/`MAAT_AGENT_SECRETS_DIR`,
 *      a composition built with NO `writeFile` option (a) advertises
 *      `write_file` and (b) a call reaches the real broker and writes: the
 *      refusal `authority_not_configured` never appears on the daemon path.
 *
 *   2. MISSING AGENT ID — a denial with basis
 *      `authorize_refused:authority_not_configured`, ZERO broker calls and no
 *      artifact. The refusal is PRE-EFFECT.
 *
 *   3. IDENTITY MISMATCH — a declared `MAAT_AGENT_UID` that is not the uid this
 *      process actually runs as is a substitution attempt, not a configuration
 *      gap: denial with basis `authorize_refused:authority_identity_mismatch`,
 *      ZERO broker calls and no artifact.
 *
 *   4. MODEL-SUPPLIED IDENTITY IS IGNORED — the closed schema refuses
 *      callerId/agentId/uid/owner/secretFile/authority in the tool params
 *      (nothing is requested and nothing reaches the broker), and the payload
 *      that IS sent on a successful call carries only the write's own fields:
 *      the caller/agent the broker binds is the derived one.
 *
 * RIG: a real broker (`native-runtime/containment/bin/broker.py`), a REAL
 * root-owned per-agent write policy, a per-caller `{caller}.identity` secret,
 * and a COUNTING client shim (`MAAT_BROKER_CLIENT`) that logs every invocation
 * and then execs the real broker client — so "zero broker calls" is a counted
 * fact, not an inference from an empty ledger.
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
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { assertWriteFileParams, WRITE_FILE_TOOL_NAME, writeFileParameters } from "../src/core/tools/write-file.js";
import { createBrokerAgentTool, GovernanceExecutionError } from "../src/maat/broker-tool.js";
import { createPilotComposition, type PilotComposition } from "../src/maat/pilot-composition.js";

const REPO_BROKER = new URL("../../../native-runtime/containment/bin/broker.py", import.meta.url).pathname;
// Root-owned system helper (not part of the repo tree).
const REAL_BROKER_CLIENT = process.env.MAAT_TEST_BROKER_CLIENT ?? "/usr/local/lib/maat/bin/broker-client.py";
const SECRET = "write-file-authority-test-secret-0123456789abcdef";
const ACTOR = "maat-write-author";
/** The agent id systemd supplies as MAAT_AGENT_ID (caller AND agent id). */
const AGENT = "orch";
const UID = process.getuid?.() ?? 0;

const sha256 = (value: string): string => createHash("sha256").update(value, "utf8").digest("hex");

/** Every variable this suite sets; restored after EACH test. */
const ENV_KEYS = [
	"MAAT_WRITE_GOVERNED",
	"MAAT_BROKER_SOCKET",
	"MAAT_BROKER_TOKEN_FILE",
	"MAAT_BROKER_CLIENT",
	"MAAT_BROKER_PYTHON",
	"CREDENTIALS_DIRECTORY",
	"MAAT_AGENT_ID",
	"MAAT_AGENT_UID",
	"MAAT_AGENT_SECRETS_DIR",
	"MAAT_TEST_BROKER_CALLS",
	"MAAT_TEST_REAL_BROKER_CLIENT",
] as const;

/** Identity-bearing keys a model must never be able to supply. */
const IDENTITY_KEYS = ["callerId", "agentId", "uid", "owner", "secretFile", "authority", "token", "caller"];
/** The ONLY payload fields a write authorization can carry. */
const AUTHORIZE_PAYLOAD_KEYS = [
	"op",
	"path",
	"contentSha256",
	"bytes",
	"attemptId",
	"overwrite",
	"actionId",
	"correlationId",
];

interface BrokerCall {
	action?: string;
	payloadKeys: string[];
}

interface AuthorityRig {
	dir: string;
	envRoot: string;
	secretsDir: string;
	credentials: string;
	sock: string;
	tokenFile: string;
	workspaces: Record<"a" | "b" | "c", string>;
	/** COUNTING client shim handed to the composition through MAAT_BROKER_CLIENT. */
	clientShim: string;
	callLog: string;
	brokerCalls: () => BrokerCall[];
	ledger: () => Array<Record<string, unknown>>;
	stop: () => void;
}

const children: ChildProcess[] = [];
let rig: AuthorityRig;

afterAll(() => {
	for (const child of children) {
		if (child.exitCode === null) child.kill("SIGKILL");
	}
	if (rig) rmSync(rig.dir, { recursive: true, force: true });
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

/**
 * The counting client shim: logs ONE line per invocation (action + the payload's
 * key set), then executes the real broker client in-process. The composition
 * invokes `python3 <client> --sock ... --action ... --payload ...`, so the shim
 * must itself be a Python program.
 */
function writeClientShim(dir: string): string {
	const path = join(dir, "counting-broker-client.py");
	writeFileSync(
		path,
		[
			"import json, os, runpy, sys",
			'log = os.environ["MAAT_TEST_BROKER_CALLS"]',
			"record = {}",
			"try:",
			'    record["action"] = sys.argv[sys.argv.index("--action") + 1]',
			"except ValueError:",
			"    record['action'] = None",
			"try:",
			'    payload = json.loads(sys.argv[sys.argv.index("--payload") + 1])',
			'    record["payloadKeys"] = sorted(payload.keys()) if isinstance(payload, dict) else []',
			"except Exception:",
			'    record["payloadKeys"] = []',
			'with open(log, "a") as f:',
			'    f.write(json.dumps(record) + "\\n")',
			"    f.flush()",
			"    os.fsync(f.fileno())",
			'real = os.environ["MAAT_TEST_REAL_BROKER_CLIENT"]',
			"sys.argv[0] = real",
			'runpy.run_path(real, run_name="__main__")',
			"",
		].join("\n"),
		"utf8",
	);
	chmodSync(path, 0o755);
	return path;
}

function shimRunner(dir: string): string {
	const path = join(dir, "runner-shim.sh");
	writeFileSync(path, '#!/bin/sh\nexec "$@"\n', "utf8");
	chmodSync(path, 0o755);
	return path;
}

async function makeRig(): Promise<AuthorityRig> {
	const dir = mkdtempSync(join(tmpdir(), "maat-wf-auth-"));
	const envRoot = join(dir, "env");
	for (const sub of ["run", "state/secrets", "evidence"]) mkdirSync(join(envRoot, sub), { recursive: true });
	const secretsDir = join(dir, "secrets");
	mkdirSync(secretsDir, { recursive: true });
	// The caller's EXISTING broker secret material: the SAME file the broker
	// signs the authorization with. No new key store anywhere.
	writeFileSync(join(secretsDir, `${AGENT}.identity`), `${SECRET}\n`, { mode: 0o600 });

	const workspaces = {} as AuthorityRig["workspaces"];
	for (const tag of ["a", "b", "c"] as const) {
		const ws = join(dir, `cell-${tag}`, "work");
		mkdirSync(ws, { recursive: true, mode: 0o700 });
		workspaces[tag] = ws;
	}

	// ONE caller entry. `agentId` is deliberately OMITTED: the broker then binds
	// the agent id to the caller id — the same fact systemd supplies as
	// MAAT_AGENT_ID, which is what makes the DERIVED authority verify.
	const policyPath = makeTrusted(join(dir, "write-policy.json"), {
		schema: "maat-write-policy/1",
		defaults: { maxBytes: 4096, mode: "0600" },
		callers: {
			[AGENT]: {
				actor: ACTOR,
				roots: [workspaces.a, workspaces.b, workspaces.c],
				maxBytes: 4096,
				quotaBytes: 1 << 20,
				overwrite: true,
				mode: "0600",
			},
		},
		protectedPrefixes: [],
	});

	const observePath = makeTrusted(join(dir, "observe.json"), {
		schema: "maat-observe/1",
		callers: { [AGENT]: { actor: ACTOR, roots: [workspaces.a, workspaces.b, workspaces.c] } },
		protectedPrefixes: [],
		maxOutputBytes: 65536,
		maxFileBytes: 4 * 1024 * 1024,
	});
	const registryPath = makeTrusted(join(dir, "delegation.json"), { caller: {}, recipients: [] });

	// The broker token, in BOTH shapes a production unit can present it: the
	// systemd credential mount (CREDENTIALS_DIRECTORY/brokertoken) and an
	// explicit MAAT_BROKER_TOKEN_FILE.
	const credentials = join(dir, "credentials");
	mkdirSync(credentials, { recursive: true, mode: 0o700 });
	const credentialToken = join(credentials, "brokertoken");
	writeFileSync(credentialToken, "tok-orch\n", { mode: 0o600 });
	const tokenFile = join(dir, "orch.broker.token");
	writeFileSync(tokenFile, "tok-orch\n", { mode: 0o600 });

	const brokerTokens = {
		"tok-orch": { caller: AGENT, actor: ACTOR, actions: ["echo", "write_file", "observe.exec"] },
	};
	writeFileSync(join(envRoot, "state/secrets/broker_tokens.json"), JSON.stringify(brokerTokens));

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

	const callLog = join(dir, "broker-calls.jsonl");
	const clientShim = writeClientShim(dir);

	return {
		dir,
		envRoot,
		secretsDir,
		credentials,
		sock,
		tokenFile,
		workspaces,
		clientShim,
		callLog,
		brokerCalls: () => {
			if (!existsSync(callLog)) return [];
			return readFileSync(callLog, "utf8")
				.split("\n")
				.filter((line) => line.trim().length > 0)
				.map((line) => JSON.parse(line) as BrokerCall);
		},
		ledger: () => {
			const path = join(envRoot, "state", "write-ledger.jsonl");
			if (!existsSync(path)) return [];
			return readFileSync(path, "utf8")
				.split("\n")
				.filter((line) => line.trim().length > 0)
				.map((line) => JSON.parse(line) as Record<string, unknown>);
		},
		stop: () => {
			if (child.exitCode === null) child.kill("SIGKILL");
		},
	};
}

/** The production unit environment. `undefined` DELETES the key. */
function setProductionEnv(
	target: AuthorityRig,
	overrides: Record<string, string | undefined> = {},
	tokenSource: "credentials" | "token-file" = "credentials",
): void {
	const vars: Record<string, string | undefined> = {
		MAAT_WRITE_GOVERNED: "1",
		MAAT_BROKER_SOCKET: target.sock,
		MAAT_BROKER_TOKEN_FILE: tokenSource === "token-file" ? target.tokenFile : undefined,
		CREDENTIALS_DIRECTORY: tokenSource === "credentials" ? target.credentials : undefined,
		MAAT_BROKER_CLIENT: target.clientShim,
		MAAT_BROKER_PYTHON: undefined,
		MAAT_AGENT_ID: AGENT,
		MAAT_AGENT_UID: String(UID),
		MAAT_AGENT_SECRETS_DIR: target.secretsDir,
		MAAT_TEST_BROKER_CALLS: target.callLog,
		MAAT_TEST_REAL_BROKER_CLIENT: REAL_BROKER_CLIENT,
		...overrides,
	};
	for (const [key, value] of Object.entries(vars)) {
		if (value === undefined) delete process.env[key];
		else process.env[key] = value;
	}
}

/**
 * The DAEMON path: NO `writeFile` option at all. The authority must come from
 * the environment, exactly as `createAgentSession` leaves it.
 */
function productionComposition(tag: "a" | "b" | "c"): PilotComposition {
	return createPilotComposition({
		actorId: ACTOR,
		identitySecret: SECRET,
		stateRoot: join(rig.dir, `state-${tag}`),
		workspace: rig.workspaces[tag],
		containedRunner: shimRunner(rig.dir),
		execTimeoutMs: 20_000,
		effectOwner: { uid: UID },
	});
}

interface Outcome {
	threw: boolean;
	message?: string;
	status?: string;
	basis?: string;
	write?: any;
}

function toolFor(comp: PilotComposition) {
	return createBrokerAgentTool({
		service: comp.service,
		actorId: ACTOR,
		secret: SECRET,
		name: WRITE_FILE_TOOL_NAME,
		label: WRITE_FILE_TOOL_NAME,
		description: "write one file",
		parameters: writeFileParameters,
		resource: "tool:write_file",
		writeFile: true,
	});
}

async function run(tool: ReturnType<typeof createBrokerAgentTool>, params: unknown): Promise<Outcome> {
	try {
		const result = (await tool.execute(`call-${Math.random().toString(36).slice(2)}`, params)) as {
			content?: Array<{ text?: string }>;
			details?: { governance?: Record<string, unknown> };
		};
		const text = result.content?.map((part) => part.text ?? "").join("") ?? "";
		let write: unknown;
		try {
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

describe("write_file — the production authority is DERIVED from the trusted environment", () => {
	beforeAll(async () => {
		// Fails loudly if passwordless sudo is unavailable: the root-owned policy
		// invariant is part of the property under test.
		execFileSync("sudo", ["-n", "true"]);
		rig = await makeRig();
	}, 60_000);

	// ── env save/restore, per test ────────────────────────────────────────────
	let perTestEnv: Record<string, string | undefined> = {};
	const capture = (): Record<string, string | undefined> =>
		Object.fromEntries(ENV_KEYS.map((key) => [key, process.env[key]])) as Record<string, string | undefined>;
	const restore = (saved: Record<string, string | undefined>): void => {
		for (const key of ENV_KEYS) {
			const value = saved[key];
			if (value === undefined) delete process.env[key];
			else process.env[key] = value;
		}
	};
	beforeEach(() => {
		perTestEnv = capture();
	});
	afterEach(() => {
		restore(perTestEnv);
	});

	it("(a) daemon path: NO writeFile option still advertises write_file AND reaches the broker", async () => {
		// Production shape: the token arrives as a systemd credential mount.
		setProductionEnv(rig, {}, "credentials");
		const comp = productionComposition("a");

		// (a1) ADVERTISEMENT: the derived transport exists, so the daemon
		// session gets the tool instead of a silent no-op.
		expect(comp.writeFileEnabled).toBe(true);

		const tool = toolFor(comp);
		const before = rig.brokerCalls().length;
		const target = join(rig.workspaces.a, "derived.py");
		const content = "print('derived authority')\nsecond line\n";
		const outcome = await run(tool, { path: target, content });

		// (a2) IT ACTUALLY WROTE — not survived a refusal, not a denial.
		expect(outcome.threw).toBe(false);
		expect(outcome.status).toBe("written");
		expect(outcome.basis).toBe("written_artifact_verified");
		expect(readFileSync(target, "utf8")).toBe(content);
		expect(statSync(target).uid).toBe(UID);
		expect(statSync(target).mode & 0o777).toBe(0o600);
		const write = outcome.write as Record<string, unknown>;
		expect(write.sha256).toBe(sha256(content));
		expect(write.certifiesEffect).toBe(false);

		// (a3) THE BROKER WAS CALLED (authorize + settle), and the payload
		// carried ONLY the write's own fields — never a caller/agent/uid.
		const calls = rig.brokerCalls().slice(before);
		expect(calls.length).toBeGreaterThanOrEqual(2);
		const authorize = calls.find((call) => call.action === "write_authorize");
		expect(authorize).toBeDefined();
		for (const key of authorize?.payloadKeys ?? []) {
			expect(AUTHORIZE_PAYLOAD_KEYS, key).toContain(key);
		}
		for (const key of IDENTITY_KEYS) {
			expect(authorize?.payloadKeys ?? [], key).not.toContain(key);
		}

		// (a4) The broker bound the authorization to the DERIVED identity:
		// caller = agent = MAAT_AGENT_ID, never a model-supplied value.
		const authorized = rig
			.ledger()
			.filter((record) => record.event === "write_authorized" && record.canonicalPath === target);
		expect(authorized.length).toBe(1);
		expect(authorized[0]?.caller).toBe(AGENT);
		expect(authorized[0]?.agentId).toBe(AGENT);
		expect(authorized[0]?.uid).toBe(UID);
	}, 60_000);

	it("(b) missing MAAT_AGENT_ID: denial authority_not_configured with ZERO broker calls", async () => {
		// An explicit token file (the other production shape) proves the
		// refusal is about the AUTHORITY, not about transport resolution.
		setProductionEnv(rig, { MAAT_AGENT_ID: undefined }, "token-file");
		const comp = productionComposition("b");
		expect(comp.writeFileEnabled).toBe(true);

		const tool = toolFor(comp);
		const before = rig.brokerCalls().length;
		const ledgerBefore = rig.ledger().length;
		const target = join(rig.workspaces.b, "unconfigured.txt");
		const outcome = await run(tool, { path: target, content: "nope\n" });

		expect(outcome.threw).toBe(true);
		expect(outcome.status).toBe("denial");
		expect(outcome.basis).toBe("authorize_refused:authority_not_configured");
		// PRE-EFFECT: nothing was placed and the broker was never asked.
		expect(existsSync(target)).toBe(false);
		expect(rig.brokerCalls().length).toBe(before);
		expect(rig.ledger().length).toBe(ledgerBefore);
	}, 60_000);

	it("(c) MAAT_AGENT_UID mismatching the running uid: denial authority_identity_mismatch, ZERO broker calls", async () => {
		setProductionEnv(rig, { MAAT_AGENT_UID: String(UID + 1) }, "token-file");
		const comp = productionComposition("c");

		const tool = toolFor(comp);
		const before = rig.brokerCalls().length;
		const ledgerBefore = rig.ledger().length;
		const target = join(rig.workspaces.c, "substituted.txt");
		const outcome = await run(tool, { path: target, content: "nope\n" });

		expect(outcome.threw).toBe(true);
		expect(outcome.status).toBe("denial");
		// The refusal names the REAL fault: a substitution attempt is not a
		// configuration gap.
		expect(outcome.basis).toBe("authorize_refused:authority_identity_mismatch");
		expect(outcome.message).toMatch(/authority_identity_mismatch/);
		expect(existsSync(target)).toBe(false);
		expect(rig.brokerCalls().length).toBe(before);
		expect(rig.ledger().length).toBe(ledgerBefore);
	}, 60_000);

	it("(d) a model-supplied identity in the tool params is IGNORED", async () => {
		setProductionEnv(rig);
		const comp = productionComposition("c");
		const tool = toolFor(comp);
		const before = rig.brokerCalls().length;

		// (d1) The closed schema refuses EVERY identity-bearing key the model
		// could try to smuggle in, one at a time.
		const spoofs: Array<Record<string, unknown>> = [
			{ callerId: "root" },
			{ agentId: "root" },
			{ uid: 0 },
			{ owner: "root" },
			{ secretFile: "/etc/shadow" },
			{ authority: { callerId: "root", agentId: "root" } },
		];
		for (const spoof of spoofs) {
			const params = { path: join(rig.workspaces.c, "spoof.txt"), content: "x\n", ...spoof };
			const key = Object.keys(spoof)[0] ?? "";
			expect(Value.Check(writeFileParameters, params), key).toBe(false);
			expect(() => assertWriteFileParams(params), key).toThrow(/unknown key/);
			// Through the tool: refused inside the operation's closed schema, and
			// the governance layer reports it as never-a-success (the same
			// "denial | unverified" vocabulary the explicit-authority suite pins
			// for a schema refusal). Nothing is written and nothing is requested.
			const outcome = await run(tool, params);
			expect(outcome.threw, key).toBe(true);
			expect(["denial", "unverified"], key).toContain(outcome.status);
			expect(outcome.status, key).not.toBe("written");
			expect(rig.brokerCalls().length, key).toBe(before);
		}
		expect(existsSync(join(rig.workspaces.c, "spoof.txt"))).toBe(false);

		// (d2) The model-shaped params that ARE accepted carry no identity:
		// the trust is the environment's, and the broker binds THAT.
		const target = join(rig.workspaces.c, "plain.txt");
		const clean = { path: target, content: "plain\n" };
		expect(() => assertWriteFileParams(clean)).not.toThrow();
		const outcome = await run(tool, clean);
		expect(outcome.threw).toBe(false);
		expect(outcome.status).toBe("written");

		const authorize = rig
			.brokerCalls()
			.slice(before)
			.find((call) => call.action === "write_authorize");
		expect(authorize).toBeDefined();
		for (const key of IDENTITY_KEYS) {
			expect(authorize?.payloadKeys ?? [], key).not.toContain(key);
		}
		const records = rig
			.ledger()
			.filter((record) => record.event === "write_authorized" && record.canonicalPath === target);
		expect(records.length).toBe(1);
		expect(records[0]?.caller).toBe(AGENT);
		expect(records[0]?.agentId).toBe(AGENT);
		// No temp file survives the completed write either.
		expect(readdirSync(rig.workspaces.c).filter((name) => name.includes(".maat-agent."))).toEqual([]);
	}, 60_000);
});
