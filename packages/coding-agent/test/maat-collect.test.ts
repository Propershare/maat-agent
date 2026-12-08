/**
 * Model-callable governed delegation-RESULT collection — BROKER-MEDIATED, end to end.
 *
 * Same rig as `maat-delegate-broker-delivery.test.ts`: the REAL trusted broker
 * (`native-runtime/containment/bin/broker.py`) runs as its own process against a
 * root-owned delegation registry, a per-caller token file and real agent cells
 * (0700 inbox + outbox). The tests drive it through the pilot composition's
 * `tool.collect` operation (`delegate.collect`) and the broker-wrapped tool.
 *
 * Covered invariants:
 *   (a) happy path: a delivered delegation whose recipient left text is
 *       `completed` + `collected`, `kind: "delegate_collect"`,
 *       `certifiesEffect: false`, and a repeat call is idempotent (same sha,
 *       duplicate: true, no new ledger line)
 *   (b) no result file yet                    -> pending (never success)
 *   (c) result reporting an error             -> failed
 *   (d) result that is 0-byte                 -> uncertain
 *   (e) cross-agent protection: a peer caller cannot collect another delegator's
 *       delegation, even with a valid collect token
 *   (f) ownership: a delegation this caller never delivered is refused, and a
 *       never-delivered id is refused
 *   (g) strict schema: extra keys, non-uuid and UPPERCASE ids are refused at
 *       both the tool layer and the broker
 *   (h) fail closed without the transport: no `collect` option / no
 *       MAAT_COLLECT_GOVERNED=1 => collectEnabled false => "operation not
 *       allowlisted" (denial), never a local read
 */

import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { collectParameters } from "../src/core/tools/collect.js";
import { createBrokerAgentTool, GovernanceExecutionError } from "../src/maat/broker-tool.js";
import { createBrokerDeliveryTransport, GovernedDelegationDispatcher } from "../src/maat/delegation.js";
import { createPilotComposition } from "../src/maat/pilot-composition.js";

const REPO_BROKER = new URL("../../../native-runtime/containment/bin/broker.py", import.meta.url).pathname;
const BROKER_CLIENT = process.env.MAAT_TEST_BROKER_CLIENT ?? "/usr/local/lib/maat/bin/broker-client.py";
const SECRET = "collect-test-identity-secret-0123456789abcdef";
const CALLER_ACTOR = "maat-orchestrator";
const UID = process.getuid?.() ?? 0;
const GID = process.getgid?.() ?? 0;

interface BrokerRig {
	dir: string;
	envRoot: string;
	sock: string;
	tokenFile: string;
	peerToken: string;
	secretsDir: string;
	registryPath: string;
	inbox: (agent: string) => string;
	outbox: (agent: string) => string;
	proc: () => ChildProcess | undefined;
	stop: () => void;
}

const cleanups: Array<() => void> = [];
afterAll(() => {
	for (const fn of cleanups.splice(0)) {
		try {
			fn();
		} catch {
			/* best effort */
		}
	}
});

function sandbox(tag: string): string {
	const dir = mkdtempSync(join(tmpdir(), `maat-collect-${tag}-`));
	cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
	return dir;
}

/** The broker only trusts a registry owned by root and not group/world writable. */
function makeTrustedRegistry(path: string, doc: unknown): string {
	writeFileSync(path, JSON.stringify(doc, null, 2));
	execFileSync("sudo", ["-n", "chown", "root:root", path]);
	execFileSync("sudo", ["-n", "chmod", "0644", path]);
	expect(statSync(path).uid).toBe(0);
	expect(statSync(path).mode & 0o022).toBe(0);
	return path;
}

function registryDoc(dir: string): unknown {
	return {
		caller: { actorId: CALLER_ACTOR, capabilities: ["research", "development"], ring: "middle-ring" },
		recipients: [
			{
				agentId: "ka2",
				actorId: "ka2-master-researcher",
				capabilities: ["research"],
				inboxDir: join(dir, "cell-ka2", "inbox"),
				uid: UID,
				gid: GID,
			},
			{
				agentId: "code",
				actorId: "maat-coding-agent",
				capabilities: ["development"],
				inboxDir: join(dir, "cell-code", "inbox"),
				uid: UID,
				gid: GID,
			},
		],
	};
}

async function makeRig(tag: string): Promise<BrokerRig> {
	const dir = sandbox(tag);
	const envRoot = join(dir, "env");
	const secretsDir = join(dir, "secrets");
	for (const sub of ["run", "state/secrets", "evidence"]) mkdirSync(join(envRoot, sub), { recursive: true });
	mkdirSync(secretsDir, { recursive: true });
	writeFileSync(join(secretsDir, "orch.identity"), `${SECRET}\n`, { mode: 0o600 });
	for (const cell of ["cell-ka2", "cell-code"]) {
		mkdirSync(join(dir, cell, "inbox"), { recursive: true, mode: 0o700 });
		mkdirSync(join(dir, cell, "outbox"), { recursive: true, mode: 0o700 });
	}
	const registryPath = makeTrustedRegistry(join(dir, "delegation.json"), registryDoc(dir));

	const tokenFile = join(dir, "orch.broker.token");
	writeFileSync(tokenFile, "tok-orch\n", { mode: 0o600 });
	const peerToken = join(dir, "peer.broker.token");
	writeFileSync(peerToken, "tok-ka2\n", { mode: 0o600 });
	writeFileSync(
		join(envRoot, "state/secrets/broker_tokens.json"),
		JSON.stringify({
			"tok-orch": {
				caller: "orch",
				actor: CALLER_ACTOR,
				actions: ["echo", "delegate.deliver", "delegate.collect"],
			},
			// The peer holds a VALID collect token, so its refusal must come from
			// ownership, not from an action allowlist.
			"tok-ka2": { caller: "ka2", actor: "ka2-master-researcher", actions: ["echo", "delegate.collect"] },
		}),
	);

	const sock = join(envRoot, "run/broker.sock");
	let child: ChildProcess | undefined;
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

	const stop = () => {
		if (child && child.exitCode === null) child.kill("SIGKILL");
		child = undefined;
	};
	cleanups.push(stop);

	if (existsSync(sock)) rmSync(sock, { force: true });
	child = spawn("python3", [REPO_BROKER], {
		env: {
			...process.env,
			MAAT_ENV: envRoot,
			MAAT_DELEGATION_FILE: registryPath,
			MAAT_AGENT_SECRETS_DIR: secretsDir,
		},
		stdio: ["ignore", "pipe", "pipe"],
	});
	child.on("error", () => {});
	const deadline = Date.now() + 15_000;
	while (Date.now() < deadline) {
		if (existsSync(sock) && (await connectable(sock))) break;
		await new Promise((r) => setTimeout(r, 25));
	}
	expect(await connectable(sock)).toBe(true);

	return {
		dir,
		envRoot,
		sock,
		tokenFile,
		peerToken,
		secretsDir,
		registryPath,
		inbox: (agent: string) => join(dir, `cell-${agent}`, "inbox"),
		outbox: (agent: string) => join(dir, `cell-${agent}`, "outbox"),
		proc: () => child,
		stop,
	};
}

function brokerCall(rig: BrokerRig, action: string, payload: string, tokenFile?: string): Record<string, unknown> {
	const raw = execFileSync(
		"python3",
		[
			BROKER_CLIENT,
			"--sock",
			rig.sock,
			"--token-file",
			tokenFile ?? rig.tokenFile,
			"--action",
			action,
			"--payload",
			payload,
		],
		{ encoding: "utf8", timeout: 20_000 },
	);
	return JSON.parse(raw.trim().split("\n").pop() ?? "{}") as Record<string, unknown>;
}

function dispatcherFor(rig: BrokerRig): GovernedDelegationDispatcher {
	return new GovernedDelegationDispatcher({
		caller: { actorId: CALLER_ACTOR, capabilities: ["research", "development"], ring: "middle-ring" },
		recipients: [
			{
				agentId: "ka2",
				actorId: "ka2-master-researcher",
				capabilities: ["research"],
				inboxDir: rig.inbox("ka2"),
			},
			{
				agentId: "code",
				actorId: "maat-coding-agent",
				capabilities: ["development"],
				inboxDir: rig.inbox("code"),
			},
		],
		identitySecret: SECRET,
		transport: createBrokerDeliveryTransport({
			socketPath: rig.sock,
			tokenFile: rig.tokenFile,
			clientPath: BROKER_CLIENT,
		}),
	});
}

/** Deliver one delegation through the broker and return its id. */
function deliver(rig: BrokerRig, agent: "ka2" | "code"): string {
	const record = dispatcherFor(rig).dispatch({
		proposal:
			agent === "ka2"
				? { agent: "ka2", objective: "assess the authorized corpus", deliverable: "ranked findings" }
				: { agent: "code", objective: "implement the parser", deliverable: "a patch" },
	});
	expect(record.status).toBe("dispatched");
	return record.delegationId;
}

function writeResult(rig: BrokerRig, agent: "ka2" | "code", delegationId: string, content: string): string {
	const path = join(rig.outbox(agent), `deleg-${delegationId}.result`);
	writeFileSync(path, content, { mode: 0o600 });
	return path;
}

interface ToolOutcome {
	threw: boolean;
	message?: string;
	status?: string;
	text?: string;
	collect?: Record<string, unknown>;
	governance?: Record<string, unknown>;
}

async function runTool(tool: ReturnType<typeof createBrokerAgentTool>, params: unknown): Promise<ToolOutcome> {
	try {
		const result = (await tool.execute(`call-${Math.random().toString(36).slice(2)}`, params)) as {
			content?: Array<{ text?: string }>;
			details?: { governance?: Record<string, unknown> };
		};
		const text = result.content?.map((part) => part.text ?? "").join("") ?? "";
		let collect: Record<string, unknown> | undefined;
		try {
			collect = (JSON.parse(text) as { collect?: Record<string, unknown> }).collect;
		} catch {
			/* not JSON: leave undefined */
		}
		return {
			threw: false,
			text,
			...(collect ? { collect } : {}),
			...(result.details?.governance ? { governance: result.details.governance } : {}),
			...(typeof result.details?.governance?.status === "string"
				? { status: result.details.governance.status as string }
				: {}),
		};
	} catch (error) {
		if (error instanceof GovernanceExecutionError) {
			return { threw: true, message: error.message, status: error.status };
		}
		return { threw: true, message: error instanceof Error ? error.message : String(error) };
	}
}

interface Composition {
	comp: ReturnType<typeof createPilotComposition>;
	collectTool: ReturnType<typeof createBrokerAgentTool>;
}

function compositionFor(rig: BrokerRig, tag: string): Composition {
	const stateRoot = join(rig.dir, `pilot-state-${tag}`);
	const runner = join(rig.dir, `runner-${tag}.sh`);
	writeFileSync(runner, '#!/bin/sh\nexec "$@"\n', "utf8");
	execFileSync("chmod", ["0755", runner]);
	const comp = createPilotComposition({
		actorId: CALLER_ACTOR,
		identitySecret: SECRET,
		stateRoot,
		workspace: rig.dir,
		containedRunner: runner,
		execTimeoutMs: 20_000,
		collect: { socketPath: rig.sock, tokenFile: rig.tokenFile, clientPath: BROKER_CLIENT, timeoutMs: 20_000 },
		delegation: {
			caller: { actorId: CALLER_ACTOR, capabilities: ["research", "development"], ring: "middle-ring" },
			recipients: [
				{
					agentId: "ka2",
					actorId: "ka2-master-researcher",
					capabilities: ["research"],
					inboxDir: rig.inbox("ka2"),
				},
				{
					agentId: "code",
					actorId: "maat-coding-agent",
					capabilities: ["development"],
					inboxDir: rig.inbox("code"),
				},
			],
			deliveryTransport: createBrokerDeliveryTransport({
				socketPath: rig.sock,
				tokenFile: rig.tokenFile,
				clientPath: BROKER_CLIENT,
			}),
		},
	});
	const collectTool = createBrokerAgentTool({
		service: comp.service,
		actorId: CALLER_ACTOR,
		secret: SECRET,
		name: "collect",
		label: "collect",
		description: "governed collection of a delegation result",
		parameters: collectParameters,
		resource: "tool:collect",
		collect: true,
	});
	return { comp, collectTool };
}

const ledgerLines = (rig: BrokerRig): Array<Record<string, unknown>> => {
	const path = join(rig.envRoot, "state", "delegate-ledger.jsonl");
	if (!existsSync(path)) return [];
	return readFileSync(path, "utf8")
		.split("\n")
		.filter((line) => line.trim().length > 0)
		.map((line) => JSON.parse(line) as Record<string, unknown>);
};

describe("governed delegation-result collection (delegate.collect)", () => {
	beforeAll(() => {
		// Fails loudly if passwordless sudo is unavailable: the trusted registry
		// invariant (root-owned) is part of the property under test.
		execFileSync("sudo", ["-n", "true"]);
	});

	it("(a) completed result is `collected`/`delegate_collect` and a repeat call is idempotent", async () => {
		const rig = await makeRig("happy");
		const { comp, collectTool } = compositionFor(rig, "happy");
		expect(comp.collectEnabled).toBe(true);

		const delegationId = deliver(rig, "ka2");
		const body = JSON.stringify({ text: "ranked findings: 1) alpha 2) beta" });
		writeResult(rig, "ka2", delegationId, body);
		const sha = createHash("sha256").update(body).digest("hex");

		const first = await runTool(collectTool, { delegationId });
		expect(first.threw).toBe(false);
		expect(first.status).toBe("collected");
		const record = first.collect as Record<string, unknown>;
		expect(record.kind).toBe("delegate_collect");
		expect(record.certifiesEffect).toBe(false);
		expect(record.state).toBe("completed");
		expect(record.delegationId).toBe(delegationId);
		expect(record.recipient).toBe("ka2");
		expect(record.sha256).toBe(sha);
		expect(record.duplicate).toBe(false);
		expect(String(record.body)).toContain("ranked findings");
		expect(first.governance?.modelTextCertified).toBe(false);
		expect(first.governance?.status).toBe("collected");

		const afterFirst = ledgerLines(rig).length;
		const second = await runTool(collectTool, { delegationId });
		expect(second.threw).toBe(false);
		const replay = second.collect as Record<string, unknown>;
		expect(replay.sha256).toBe(sha);
		expect(replay.state).toBe("completed");
		expect(replay.duplicate).toBe(true);
		// Idempotent: a replayed collection appends NOTHING to the ledger.
		expect(ledgerLines(rig).length).toBe(afterFirst);

		// The record is also visible on the broker wire, certifying no effect.
		const raw = brokerCall(rig, "delegate.collect", delegationId) as {
			ok: boolean;
			result?: { collect?: Record<string, unknown> };
		};
		expect(raw.ok).toBe(true);
		expect(raw.result?.collect?.kind).toBe("delegate_collect");
		expect(raw.result?.collect?.certifiesEffect).toBe(false);
	}, 60_000);

	it("(b) a delivered delegation with no result file is `pending`, never success", async () => {
		const rig = await makeRig("pending");
		const { collectTool } = compositionFor(rig, "pending");
		const delegationId = deliver(rig, "ka2");

		const outcome = await runTool(collectTool, { delegationId });
		expect(outcome.threw).toBe(false);
		expect(outcome.status).toBe("collected");
		const record = outcome.collect as Record<string, unknown>;
		expect(record.state).toBe("pending");
		expect(record.basis).toBe("envelope_delivered_no_result");
		expect(record.certifiesEffect).toBe(false);
		expect(record.sha256).toBeUndefined();
		expect(record.body).toBeUndefined();
		expect(String((outcome.governance as Record<string, unknown>)?.basis)).toBe("collect_pending");
	}, 60_000);

	it("(c) a result reporting an error is `failed`", async () => {
		const rig = await makeRig("failed");
		const { collectTool } = compositionFor(rig, "failed");
		const delegationId = deliver(rig, "ka2");
		writeResult(rig, "ka2", delegationId, JSON.stringify({ promptError: "provider exploded", text: "" }));

		const outcome = await runTool(collectTool, { delegationId });
		expect(outcome.threw).toBe(false);
		const record = outcome.collect as Record<string, unknown>;
		expect(record.state).toBe("failed");
		expect(String(record.basis)).toContain("recipient_prompt_error");
		expect(record.certifiesEffect).toBe(false);

		// A non-zero exit code is the same class of truth.
		const delegationId2 = deliver(rig, "ka2");
		writeResult(rig, "ka2", delegationId2, JSON.stringify({ text: "partial", exitCode: 2 }));
		const second = await runTool(collectTool, { delegationId: delegationId2 });
		expect((second.collect as Record<string, unknown>).state).toBe("failed");
	}, 60_000);

	it("(d) a 0-byte result is `uncertain`", async () => {
		const rig = await makeRig("uncertain");
		const { collectTool } = compositionFor(rig, "uncertain");
		const delegationId = deliver(rig, "ka2");
		const path = writeResult(rig, "ka2", delegationId, "");
		expect(statSync(path).size).toBe(0);

		const outcome = await runTool(collectTool, { delegationId });
		expect(outcome.threw).toBe(false);
		const record = outcome.collect as Record<string, unknown>;
		expect(record.state).toBe("uncertain");
		expect(record.basis).toBe("empty_result_file");
		expect(record.bytes).toBe(0);
	}, 60_000);

	it("(e) cross-agent protection: a peer caller cannot collect another delegator's delegation", async () => {
		const rig = await makeRig("crossagent");
		const delegationId = deliver(rig, "code");
		writeResult(rig, "code", delegationId, JSON.stringify({ text: "patch ready" }));

		// The peer token carries a VALID `delegate.collect` action, so the refusal
		// below is ownership, not an action allowlist.
		const res = brokerCall(rig, "delegate.collect", delegationId, rig.peerToken);
		expect(res.ok).toBe(false);
		expect(res.denied).toBe(true);
		expect(res.error).toBe("impersonation_refused");

		// The owning delegator still collects it.
		const owner = brokerCall(rig, "delegate.collect", delegationId) as {
			ok: boolean;
			result?: { collect?: Record<string, unknown> };
		};
		expect(owner.ok).toBe(true);
		expect(owner.result?.collect?.state).toBe("completed");
	}, 60_000);

	it("(f) a delegation this caller never delivered is refused", async () => {
		const rig = await makeRig("ownership");
		const neverDelivered = crypto.randomUUID();
		const res = brokerCall(rig, "delegate.collect", neverDelivered);
		expect(res.ok).toBe(false);
		expect(res.denied).toBe(true);
		expect(res.error).toBe("unknown_delegation");

		// Through the tool the refusal is a DENIAL, and no artifact is returned.
		const { collectTool } = compositionFor(rig, "ownership");
		const outcome = await runTool(collectTool, { delegationId: neverDelivered });
		expect(outcome.threw).toBe(true);
		expect(outcome.status).toBe("denial");
		expect(outcome.message).toMatch(/^denial: collect_denied: unknown_delegation/);
	}, 60_000);

	it("(g) strict schema: extra keys, non-uuid and UPPERCASE ids are refused", async () => {
		const rig = await makeRig("schema");
		const delegationId = deliver(rig, "ka2");
		writeResult(rig, "ka2", delegationId, JSON.stringify({ text: "ok" }));

		// Broker side: only a bare uuid (or {delegationId,[correlationId]}) is accepted.
		expect(brokerCall(rig, "delegate.collect", JSON.stringify({ delegationId, path: "/etc/passwd" })).error).toBe(
			"schema_invalid",
		);
		expect(brokerCall(rig, "delegate.collect", JSON.stringify({ delegationId, recipient: "code" })).error).toBe(
			"schema_invalid",
		);
		expect(brokerCall(rig, "delegate.collect", "not-a-uuid").error).toBe("schema_invalid");
		expect(brokerCall(rig, "delegate.collect", "../../etc/passwd").error).toBe("schema_invalid");
		expect(brokerCall(rig, "delegate.collect", delegationId.toUpperCase()).error).toBe("schema_invalid");
		// The payload is a BARE uuid: any JSON object is refused by the strict schema, including one that
		// tries to assert a correlation. Correlation is not model-supplied — it is enforced server-side
		// against the ledger record for the delegation, so there is no payload form that can set it.
		expect(
			brokerCall(rig, "delegate.collect", JSON.stringify({ delegationId, correlationId: crypto.randomUUID() }))
				.error,
		).toBe("schema_invalid");

		// Tool side: the closed schema refuses before any transport call.
		const { collectTool } = compositionFor(rig, "schema");
		const extra = await runTool(collectTool, { delegationId, path: "/etc/passwd" });
		expect(extra.threw).toBe(true);
		expect(extra.message).toMatch(/unexpected field/);
		const upper = await runTool(collectTool, { delegationId: delegationId.toUpperCase() });
		expect(upper.threw).toBe(true);
		expect(upper.message).toMatch(/canonical lowercase uuid/);
		const notUuid = await runTool(collectTool, { delegationId: "deleg-1" });
		expect(notUuid.threw).toBe(true);
		expect(notUuid.message).toMatch(/canonical lowercase uuid/);
	}, 60_000);

	it("(h) without the governed transport the operation is not allowlisted and the call is a denial", async () => {
		const rig = await makeRig("failclosed");
		const saved = {
			collect: process.env.MAAT_COLLECT_GOVERNED,
			sock: process.env.MAAT_BROKER_SOCKET,
			token: process.env.MAAT_BROKER_TOKEN_FILE,
			client: process.env.MAAT_BROKER_CLIENT,
		};
		try {
			// A broker socket alone must NOT advertise collect: the operator switch
			// MAAT_COLLECT_GOVERNED=1 is what enables it.
			process.env.MAAT_BROKER_SOCKET = rig.sock;
			process.env.MAAT_BROKER_TOKEN_FILE = rig.tokenFile;
			process.env.MAAT_BROKER_CLIENT = BROKER_CLIENT;
			delete process.env.MAAT_COLLECT_GOVERNED;

			const stateRoot = join(rig.dir, "pilot-state-off");
			const runner = join(rig.dir, "runner-off.sh");
			writeFileSync(runner, '#!/bin/sh\nexec "$@"\n', "utf8");
			execFileSync("chmod", ["0755", runner]);
			const off = createPilotComposition({
				actorId: CALLER_ACTOR,
				identitySecret: SECRET,
				stateRoot,
				workspace: rig.dir,
				containedRunner: runner,
			});
			expect(off.observeEnabled).toBe(true); // the socket WAS resolvable
			expect(off.collectEnabled).toBe(false); // but collect is opt-in

			const offTool = createBrokerAgentTool({
				service: off.service,
				actorId: CALLER_ACTOR,
				secret: SECRET,
				name: "collect",
				label: "collect",
				description: "governed collection of a delegation result",
				parameters: collectParameters,
				resource: "tool:collect",
				collect: true,
			});
			const denied = await runTool(offTool, { delegationId: crypto.randomUUID() });
			expect(denied.threw).toBe(true);
			expect(denied.status).toBe("denial");
			expect(denied.message).toMatch(/operation not allowlisted/);

			// With the opt-in set, the same resolution DOES advertise collect.
			process.env.MAAT_COLLECT_GOVERNED = "1";
			const on = createPilotComposition({
				actorId: CALLER_ACTOR,
				identitySecret: SECRET,
				stateRoot: join(rig.dir, "pilot-state-on"),
				workspace: rig.dir,
				containedRunner: runner,
			});
			expect(on.collectEnabled).toBe(true);
		} finally {
			for (const [key, value] of [
				["MAAT_COLLECT_GOVERNED", saved.collect],
				["MAAT_BROKER_SOCKET", saved.sock],
				["MAAT_BROKER_TOKEN_FILE", saved.token],
				["MAAT_BROKER_CLIENT", saved.client],
			] as const) {
				if (value === undefined) delete process.env[key];
				else process.env[key] = value;
			}
		}
	}, 60_000);
});
