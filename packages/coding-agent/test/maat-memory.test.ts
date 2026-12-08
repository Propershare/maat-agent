/**
 * Option-C governed MEMORY — BROKER-MEDIATED, end to end.
 *
 * These tests run the REAL trusted broker (`native-runtime/containment/bin/broker.py`)
 * as a separate process with its own AF_UNIX socket and per-caller broker token,
 * and point its memory bridge at a STUB mediator HTTP server that enforces the
 * `X-Maat-Memory-Token` header exactly like the real Ma'at Memory mediator
 * (`/v1/whoami`, `/v1/store/<kind>`, `/v1/recall`).
 *
 * The model side is driven through the certified transport
 * (`createPilotComposition` memory operation) and the broker-wrapped tool
 * (`createBrokerAgentTool` with `memory: true`).
 *
 * Covered invariants:
 *   (a) memory.write happy path => `recorded` (never `verified`), broker record
 *       `kind: "memory_write"`, `certifiesEffect: false`, contentSha256 equal to
 *       the sha256 of the EXACT bytes handed to the mediator, returned id
 *       recorded in the fsync'd memory ledger
 *   (b) memory.recall happy path is scoped to the caller's own identity
 *   (c) wrong-caller refusal: a ka2-credentialed broker that DECLARES the orch
 *       identity is refused (`memory_identity_mismatch`) and writes nothing; a
 *       legitimate ka2 write is stamped maat-ka2; recall drops foreign rows
 *   (d) the closed schema is enforced twice: at the tool/params layer and at the
 *       broker (id/actor/content_origin/signature/extra keys => schema_invalid)
 *   (e) a memory call is NEVER an effect: no `effect_verified` anywhere, no
 *       Stage 2C attempt in the EOJ, no effect reservation in the ARJ
 *   (f) the append-only memory ledger record has the pinned shape and carries no
 *       effect vocabulary
 */

import { type ChildProcess, execFile, execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { memoryParameters } from "../src/core/tools/memory.js";
import { createBrokerAgentTool, GovernanceExecutionError } from "../src/maat/broker-tool.js";
import { createPilotComposition } from "../src/maat/pilot-composition.js";

const execFileAsync = promisify(execFile);

const REPO_BROKER = new URL("../../../native-runtime/containment/bin/broker.py", import.meta.url).pathname;
// The broker client is a system, root-owned helper (not part of the repo tree).
const BROKER_CLIENT = process.env.MAAT_TEST_BROKER_CLIENT ?? "/usr/local/lib/maat/bin/broker-client.py";
const SECRET = "memory-test-identity-secret-0123456789abcdef";
const ACTOR = "maat-orchestrator";
const PEER_ACTOR = "maat-ka2";
const ORCH_MEM_TOKEN = "memtok-orch";

interface ToolOutcome {
	threw: boolean;
	message?: string;
	status?: string;
	text?: string;
	memory?: Record<string, unknown>;
	governance?: Record<string, unknown>;
}

interface Stored {
	kind: string;
	id: string;
	payload: Record<string, unknown>;
	agent: string;
}

interface Captured {
	method: string;
	path: string;
	token?: string;
	body?: unknown;
}

function sandbox(tag: string): string {
	return mkdtempSync(join(tmpdir(), `maat-mem-${tag}-`));
}

/** Canonical JSON identical to the broker's `json.dumps(sort_keys=True, separators=(",",":"))`. */
function canonical(value: unknown): string {
	if (Array.isArray(value)) return `[${value.map((entry) => canonical(entry)).join(",")}]`;
	if (value !== null && typeof value === "object") {
		const record = value as Record<string, unknown>;
		return `{${Object.keys(record)
			.sort()
			.map((key) => `${JSON.stringify(key)}:${canonical(record[key])}`)
			.join(",")}}`;
	}
	return JSON.stringify(value);
}

const sha256 = (text: string): string => createHash("sha256").update(text, "utf8").digest("hex");

describe("Option C — broker-mediated governed memory", () => {
	let dir: string;
	let orchEnv: string;
	let ka2Env: string;
	let orchSock: string;
	let ka2Sock: string;
	let orchBrokerToken: string;
	let ka2BrokerToken: string;
	let ka2AsOrchToken: string;
	let ghostToken: string;
	let mediator: Server;
	let mediatorUrl: string;
	let stateRoot: string;
	let orchBroker: ChildProcess | undefined;
	let ka2Broker: ChildProcess | undefined;
	let comp: ReturnType<typeof createPilotComposition>;
	let memoryTool: ReturnType<typeof createBrokerAgentTool>;

	const stored: Stored[] = [];
	const captured: Captured[] = [];
	let seq = 0;

	const memoryTokens = new Map<string, string>([
		[ORCH_MEM_TOKEN, "maat-orch"],
		["memtok-ka2", "maat-ka2"],
	]);

	const brokerCall = async (
		action: string,
		payload: string,
		token: string,
		sock: string,
	): Promise<Record<string, unknown>> => {
		// Async on purpose: the stub mediator lives in THIS process, so a blocking
		// execFileSync would deadlock the broker's upstream call.
		const { stdout } = await execFileAsync(
			"python3",
			[BROKER_CLIENT, "--sock", sock, "--token-file", token, "--action", action, "--payload", payload],
			{ encoding: "utf8", timeout: 20_000 },
		);
		return JSON.parse(String(stdout).trim().split("\n").pop() ?? "{}") as Record<string, unknown>;
	};

	const runTool = async (tool: ReturnType<typeof createBrokerAgentTool>, params: unknown): Promise<ToolOutcome> => {
		try {
			const result = (await tool.execute(`call-${Math.random().toString(36).slice(2)}`, params)) as {
				content?: Array<{ text?: string }>;
				details?: { governance?: Record<string, unknown> };
			};
			const text = result.content?.map((part) => part.text ?? "").join("") ?? "";
			let memory: Record<string, unknown> | undefined;
			try {
				memory = (JSON.parse(text) as { memory?: Record<string, unknown> }).memory;
			} catch {
				memory = undefined;
			}
			const governance = result.details?.governance;
			return {
				threw: false,
				text,
				...(memory ? { memory } : {}),
				...(governance ? { governance } : {}),
				...(typeof governance?.status === "string" ? { status: governance.status } : {}),
			};
		} catch (error) {
			if (error instanceof GovernanceExecutionError) {
				return { threw: true, message: error.message, status: error.status, governance: error.governance as never };
			}
			return { threw: true, message: error instanceof Error ? error.message : String(error) };
		}
	};

	const ledger = (env: string): Array<Record<string, unknown>> => {
		const path = join(env, "state", "memory-ledger.jsonl");
		if (!existsSync(path)) return [];
		return readFileSync(path, "utf8")
			.split("\n")
			.filter((line) => line.trim().length > 0)
			.map((line) => JSON.parse(line) as Record<string, unknown>);
	};

	const statusLog = (): Array<Record<string, unknown>> => {
		const path = join(stateRoot, "evidence", "pilot-execution-status.jsonl");
		if (!existsSync(path)) return [];
		return readFileSync(path, "utf8")
			.split("\n")
			.filter((line) => line.trim().length > 0)
			.map((line) => JSON.parse(line) as Record<string, unknown>);
	};

	const eoj = (): Array<Record<string, unknown>> => {
		const path = join(stateRoot, "journals", "stage2c-eoj.jsonl");
		if (!existsSync(path)) return [];
		return readFileSync(path, "utf8")
			.split("\n")
			.filter((line) => line.trim().length > 0)
			.map((line) => JSON.parse(line) as Record<string, unknown>);
	};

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

	const startBroker = async (env: string, sock: string): Promise<ChildProcess> => {
		const child = spawn("python3", [REPO_BROKER], {
			env: {
				...process.env,
				MAAT_ENV: env,
				MAAT_MEMORY_WRITE_URL: mediatorUrl,
				// The stub mediator is an HTTP server in THIS process, so the broker
				// must be given the explicit TCP opt-in: unix:// is the default and
				// http:// is refused without MAAT_MEMORY_ALLOW_TCP=1.
				MAAT_MEMORY_ALLOW_TCP: "1",
				MAAT_MEMORY_TOKEN_FILE: join(dir, env === orchEnv ? "mem-orch.token" : "mem-ka2.token"),
				MAAT_DELEGATION_FILE: join(dir, "no-registry.json"),
				MAAT_AGENT_SECRETS_DIR: join(dir, "secrets"),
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
		return child;
	};

	beforeAll(async () => {
		// The trusted authority invariant (root-owned configs, per-caller tokens)
		// is part of the property under test.
		execFileSync("sudo", ["-n", "true"]);

		dir = sandbox("rt");
		orchEnv = join(dir, "orch");
		ka2Env = join(dir, "ka2");
		for (const root of [orchEnv, ka2Env]) {
			for (const sub of ["run", "state/secrets", "evidence"]) mkdirSync(join(root, sub), { recursive: true });
		}
		mkdirSync(join(dir, "secrets"), { recursive: true });
		writeFileSync(join(dir, "secrets", "orch.identity"), `${SECRET}\n`, { mode: 0o600 });

		// Broker memory credentials: each broker reads ITS OWN file, server-side.
		writeFileSync(join(dir, "mem-orch.token"), `${ORCH_MEM_TOKEN}\n`, { mode: 0o600 });
		writeFileSync(join(dir, "mem-ka2.token"), "memtok-ka2\n", { mode: 0o600 });

		// Per-caller BROKER tokens (distinct from the memory credential).
		orchBrokerToken = join(dir, "orch.broker.token");
		writeFileSync(orchBrokerToken, "tok-orch\n", { mode: 0o600 });
		ka2BrokerToken = join(dir, "ka2.broker.token");
		writeFileSync(ka2BrokerToken, "tok-ka2\n", { mode: 0o600 });
		ka2AsOrchToken = join(dir, "ka2-as-orch.broker.token");
		writeFileSync(ka2AsOrchToken, "tok-ka2-as-orch\n", { mode: 0o600 });
		ghostToken = join(dir, "ghost.broker.token");
		writeFileSync(ghostToken, "tok-ghost\n", { mode: 0o600 });

		writeFileSync(
			join(orchEnv, "state/secrets/broker_tokens.json"),
			JSON.stringify({
				"tok-orch": { caller: "orch", actor: ACTOR, actions: ["echo", "memory.write", "memory.recall"] },
			}),
		);
		writeFileSync(
			join(ka2Env, "state/secrets/broker_tokens.json"),
			JSON.stringify({
				"tok-ka2": { caller: "ka2", actor: PEER_ACTOR, actions: ["echo", "memory.write", "memory.recall"] },
				// This entry DECLARES the orch identity while the broker holds the
				// ka2 credential: the whoami binding must refuse it.
				"tok-ka2-as-orch": {
					caller: "ka2",
					actor: PEER_ACTOR,
					memoryAgent: "maat-orch",
					actions: ["memory.write", "memory.recall"],
				},
				"tok-ghost": { caller: "ghost", actor: "ghost-actor", actions: ["echo"] },
			}),
		);

		// ---------------------------------------------------------- stub mediator
		mediator = createServer((req, res) => {
			const chunks: Buffer[] = [];
			req.on("data", (chunk: Buffer) => chunks.push(chunk));
			req.on("end", () => {
				const raw = Buffer.concat(chunks).toString("utf8");
				let body: unknown;
				try {
					body = raw ? JSON.parse(raw) : undefined;
				} catch {
					body = raw;
				}
				const header = req.headers["x-maat-memory-token"];
				const token = typeof header === "string" ? header : undefined;
				captured.push({
					method: req.method ?? "",
					path: req.url ?? "",
					...(token ? { token } : {}),
					...(body !== undefined ? { body } : {}),
				});
				const identity = token ? memoryTokens.get(token) : undefined;
				const send = (code: number, doc: unknown) => {
					res.writeHead(code, { "content-type": "application/json" });
					res.end(JSON.stringify(doc));
				};
				if (!identity) {
					send(401, { ok: false, error: "unauthorized" });
					return;
				}
				if (req.method === "GET" && req.url === "/v1/whoami") {
					send(200, { ok: true, agent_id: identity, scope: "token_identity" });
					return;
				}
				if (req.method === "POST" && req.url?.startsWith("/v1/store/")) {
					const kind = req.url.slice("/v1/store/".length);
					const payload = (body as { payload?: Record<string, unknown> } | undefined)?.payload;
					if (!payload) {
						send(400, { ok: false, error: "payload_required" });
						return;
					}
					seq += 1;
					const field = kind === "task" ? "task_id" : kind === "decision" ? "decision_id" : "learning_id";
					const id = `mem-${kind}-${seq}`;
					stored.push({ kind, id, payload, agent: identity });
					send(200, {
						ok: true,
						[field]: id,
						content_origin: "model_runtime_consolidation",
						bridge_receipt_id: `bridge-${seq}`,
					});
					return;
				}
				if (req.method === "POST" && req.url === "/v1/recall") {
					// Deliberately returns this identity's rows AND other identities'
					// rows: the broker must drop the foreign ones.
					const own = stored
						.filter((row) => row.agent === identity)
						.map((row) => ({ id: row.id, agent: row.agent, kind: row.kind }));
					const foreign = stored
						.filter((row) => row.agent !== identity)
						.map((row) => ({ id: row.id, agent: row.agent, kind: row.kind }));
					seq += 1;
					send(200, { ok: true, results: [...own, ...foreign], bridge_receipt_id: `bridge-recall-${seq}` });
					return;
				}
				send(404, { ok: false, error: "not_found" });
			});
		});
		await new Promise<void>((resolve) => mediator.listen(0, "127.0.0.1", () => resolve()));
		const address = mediator.address();
		if (!address || typeof address === "string") throw new Error("stub mediator did not bind");
		mediatorUrl = `http://127.0.0.1:${address.port}`;

		orchSock = join(orchEnv, "run/broker.sock");
		ka2Sock = join(ka2Env, "run/broker.sock");
		if (existsSync(orchSock)) rmSync(orchSock, { force: true });
		if (existsSync(ka2Sock)) rmSync(ka2Sock, { force: true });
		orchBroker = await startBroker(orchEnv, orchSock);
		ka2Broker = await startBroker(ka2Env, ka2Sock);

		// The pilot composition registers `tool.memory` ONLY because a trusted
		// memory transport was supplied; it never holds a memory credential.
		stateRoot = join(dir, "pilot-state");
		const runner = join(dir, "runner-shim.sh");
		writeFileSync(runner, '#!/bin/sh\nexec "$@"\n', "utf8");
		chmodSync(runner, 0o755);
		comp = createPilotComposition({
			actorId: ACTOR,
			identitySecret: SECRET,
			stateRoot,
			workspace: dir,
			containedRunner: runner,
			execTimeoutMs: 20_000,
			memory: { socketPath: orchSock, tokenFile: orchBrokerToken, clientPath: BROKER_CLIENT, timeoutMs: 20_000 },
		});
		expect(comp.memoryEnabled).toBe(true);

		memoryTool = createBrokerAgentTool({
			service: comp.service,
			actorId: ACTOR,
			secret: SECRET,
			name: "memory",
			label: "memory",
			description: "governed memory",
			parameters: memoryParameters,
			resource: "tool:memory",
			memory: true,
		});
	}, 90_000);

	afterAll(async () => {
		for (const child of [orchBroker, ka2Broker]) {
			if (child && child.exitCode === null) child.kill("SIGKILL");
		}
		if (mediator) await new Promise<void>((resolve) => mediator.close(() => resolve()));
		if (dir) rmSync(dir, { recursive: true, force: true });
	});

	it("(a) memory.write => recorded, memory_write, certifiesEffect false, sha of the exact bytes sent", async () => {
		const before = ledger(orchEnv).length;
		const outcome = await runTool(memoryTool, {
			op: "write",
			kind: "task",
			content: { title: "Ship governed memory wiring", description: "broker-mediated, model holds no credential" },
			entities: ["maat", "memory"],
			keywords: ["governed", "broker"],
		});
		expect(outcome.threw).toBe(false);
		// Memory vocabulary only: a completed write is `recorded`, never `verified`.
		expect(outcome.status).toBe("recorded");
		expect(outcome.governance?.status).toBe("recorded");
		expect(outcome.governance?.status).not.toBe("verified");

		const memory = outcome.memory as Record<string, unknown>;
		expect(memory.kind).toBe("memory_write");
		expect(memory.certifiesEffect).toBe(false);
		expect(memory.agentId).toBe("maat-orch");
		expect(memory.memoryKind).toBe("task");
		expect(memory.scope).toBe("token_identity");
		expect(typeof memory.memoryId).toBe("string");

		// The mediator received exactly ONE record, with EXACTLY the declared
		// kind fields (no id, actor, origin or signature could be expressed).
		const write = stored.find((row) => row.id === memory.memoryId);
		expect(write).toBeDefined();
		expect(write?.agent).toBe("maat-orch");
		expect(write?.payload).toEqual({
			title: "Ship governed memory wiring",
			description: "broker-mediated, model holds no credential",
		});

		// contentSha256 is the sha256 of the EXACT canonical bytes sent upstream.
		const expectedSha = sha256(canonical(write?.payload));
		expect(memory.contentSha256).toBe(expectedSha);

		// The returned id is recorded in the fsync'd ledger with the same digest.
		const lines = ledger(orchEnv).slice(before);
		expect(lines).toHaveLength(1);
		expect(lines[0]?.memoryId).toBe(memory.memoryId);
		expect(lines[0]?.contentSha256).toBe(expectedSha);
	}, 30_000);

	it("(b) memory.recall is scoped to the caller's own rows", async () => {
		const outcome = await runTool(memoryTool, { op: "recall", kind: "task", query: "memory", limit: 5 });
		expect(outcome.threw).toBe(false);
		expect(outcome.status).toBe("recalled");
		expect(outcome.governance?.status).toBe("recalled");
		const memory = outcome.memory as Record<string, unknown>;
		expect(memory.kind).toBe("memory_recall");
		expect(memory.certifiesEffect).toBe(false);
		expect(memory.agentId).toBe("maat-orch");
		expect(memory.scope).toBe("token_identity");
		const rows = memory.results as Array<Record<string, unknown>>;
		expect(rows.length).toBeGreaterThan(0);
		for (const row of rows) expect(row.agent).toBe("maat-orch");
		expect(rows.some((row) => row.agent === "maat-ka2")).toBe(false);
	}, 30_000);

	it("(c) wrong-caller refusal: a ka2-credentialed broker cannot write as orch; recall drops foreign rows", async () => {
		const storedBefore = stored.length;

		// 1. Declaring the orch identity does not grant it: the broker holds the
		//    ka2 memory credential, so the whoami binding refuses BEFORE spending it.
		const refused = await brokerCall(
			"memory.write",
			JSON.stringify({ op: "write", kind: "task", content: { title: "impersonation attempt" } }),
			ka2AsOrchToken,
			ka2Sock,
		);
		expect(refused.ok).toBe(false);
		expect(refused.error).toBe("memory_identity_mismatch");
		// Nothing reached the mediator, so nothing was written anywhere.
		expect(stored.length).toBe(storedBefore);

		// 2. The same broker writing with its OWN credential is stamped maat-ka2.
		const legit = await brokerCall(
			"memory.write",
			JSON.stringify({ op: "write", kind: "task", content: { title: "ka2 peer task" } }),
			ka2BrokerToken,
			ka2Sock,
		);
		expect(legit.ok).toBe(true);
		const legitMemory = (legit.result as { memory: Record<string, unknown> }).memory;
		expect(legitMemory.kind).toBe("memory_write");
		expect(legitMemory.agentId).toBe("maat-ka2");
		expect(legitMemory.certifiesEffect).toBe(false);
		expect(stored.at(-1)?.agent).toBe("maat-ka2");

		// 3. Recall on either broker drops every row that names another agent.
		const ka2Recall = await brokerCall(
			"memory.recall",
			JSON.stringify({ op: "recall", kind: "all", limit: 10 }),
			ka2BrokerToken,
			ka2Sock,
		);
		expect(ka2Recall.ok).toBe(true);
		const ka2Rows = (ka2Recall.result as { memory: Record<string, unknown> }).memory;
		const ka2Results = ka2Rows.results as Array<Record<string, unknown>>;
		expect(ka2Results.length).toBeGreaterThan(0);
		for (const row of ka2Results) expect(row.agent).toBe("maat-ka2");
		expect(ka2Rows.droppedForeignRows).toBeGreaterThanOrEqual(1);

		const orchRecall = await brokerCall(
			"memory.recall",
			JSON.stringify({ op: "recall", kind: "all", limit: 10 }),
			orchBrokerToken,
			orchSock,
		);
		expect(orchRecall.ok).toBe(true);
		const orchRows = (orchRecall.result as { memory: Record<string, unknown> }).memory;
		const orchResults = orchRows.results as Array<Record<string, unknown>>;
		expect(orchResults.length).toBeGreaterThan(0);
		for (const row of orchResults) expect(row.agent).toBe("maat-orch");
		expect(orchRows.droppedForeignRows).toBeGreaterThanOrEqual(1);
	}, 30_000);

	it("(d) strict schema: ids/actor/origin/signature/extra keys are refused (tool + broker)", async () => {
		const storedBefore = stored.length;
		const cases: Array<{ params: Record<string, unknown>; pattern: RegExp }> = [
			{
				params: { op: "write", kind: "task", content: { title: "x" }, id: "mem-forged" },
				pattern: /memory_failed: unexpected field id/,
			},
			{
				params: { op: "write", kind: "task", content: { title: "x" }, actor: "maat-orch" },
				pattern: /memory_failed: unexpected field actor/,
			},
			{
				params: { op: "write", kind: "task", content: { title: "x" }, content_origin: "model" },
				pattern: /memory_failed: unexpected field content_origin/,
			},
			{
				params: { op: "write", kind: "task", content: { title: "x" }, signature: "deadbeef" },
				pattern: /memory_failed: unexpected field signature/,
			},
			{
				params: { op: "write", kind: "task", content: { title: "x", content_origin: "model" } },
				pattern: /memory_failed: content\.content_origin is not a task field/,
			},
			{
				params: { op: "write", kind: "task", content: { title: "x" }, query: "leak" },
				pattern: /memory_failed: write does not accept query\/limit/,
			},
		];
		for (const { params, pattern } of cases) {
			const outcome = await runTool(memoryTool, params);
			expect(outcome.threw).toBe(true);
			expect(outcome.message ?? "").toMatch(pattern);
			expect(outcome.status).not.toBe("recorded");
			expect(outcome.status).not.toBe("verified");
		}

		// The same closed schema at the BROKER (the TS layer is convenience only).
		const brokerCases: Array<Record<string, unknown>> = [
			{ op: "write", kind: "task", content: { title: "x" }, id: "mem-forged" },
			{ op: "write", kind: "task", content: { title: "x" }, actor: "maat-orch" },
			{ op: "write", kind: "task", content: { title: "x", content_origin: "model" } },
			{ op: "write", kind: "task", content: { title: "x" }, signature: "deadbeef" },
			{ op: "recall", actor: "maat-orch" },
			{ op: "recall", id: "mem-forged" },
		];
		for (const payload of brokerCases) {
			const response = await brokerCall(
				payload.op === "recall" ? "memory.recall" : "memory.write",
				JSON.stringify(payload),
				orchBrokerToken,
				orchSock,
			);
			expect(response.ok).toBe(false);
			expect(response.error).toBe("schema_invalid");
		}

		// Nothing was persisted and no extra key ever reached the mediator.
		expect(stored.length).toBe(storedBefore);
		for (const entry of captured) {
			const payload = (entry.body as { payload?: Record<string, unknown> } | undefined)?.payload;
			if (!payload) continue;
			for (const forbidden of ["id", "actor", "agent", "content_origin", "signature"]) {
				expect(Object.keys(payload)).not.toContain(forbidden);
			}
		}

		// An unknown caller token never reaches the effector at all.
		const ghost = await brokerCall(
			"memory.write",
			JSON.stringify({ op: "write", kind: "task", content: { title: "x" } }),
			ghostToken,
			ka2Sock,
		);
		expect(ghost.ok).toBe(false);
	}, 40_000);

	it("(e) a memory call is never an effect: no effect_verified, no EOJ attempt, no ARJ reservation", async () => {
		const statusBefore = statusLog().length;
		const eojBefore = eoj().length;
		const arjPath = join(stateRoot, "journals/stage2c-arj.jsonl");
		const arjBefore = existsSync(arjPath) ? readFileSync(arjPath, "utf8") : "";

		const write = await runTool(memoryTool, {
			op: "write",
			kind: "learning",
			content: {
				topic: "governed memory",
				insight: "memory writes are runtime state, not effects",
				source: "stage2d",
			},
		});
		expect(write.threw).toBe(false);
		expect(write.status).toBe("recorded");

		const recall = await runTool(memoryTool, { op: "recall", kind: "learning" });
		expect(recall.threw).toBe(false);
		expect(recall.status).toBe("recalled");

		// No Stage 2C status line for memory, and never the effect vocabulary.
		const fresh = statusLog().slice(statusBefore);
		expect(fresh.some((line) => line.toolName === "memory")).toBe(false);
		expect(fresh.some((line) => line.status === "effect_verified")).toBe(false);
		const statusPath = join(stateRoot, "evidence/pilot-execution-status.jsonl");
		const statusText = existsSync(statusPath) ? readFileSync(statusPath, "utf8") : "";
		expect(statusText).not.toContain('"toolName":"memory"');
		expect(statusText).not.toContain("effect_verified");

		// No Stage 2C attempt: the EOJ is untouched by memory calls.
		expect(eoj().slice(eojBefore)).toHaveLength(0);

		// No effect reservation: the ARJ never mentions the memory resource.
		const arjAfter = existsSync(arjPath) ? readFileSync(arjPath, "utf8") : "";
		expect(arjAfter).not.toContain('"tool:memory"');
		expect(arjAfter.slice(0, arjBefore.length)).toBe(arjBefore);

		// The broker's own success records carry certifiesEffect false.
		const memoryLines = ledger(orchEnv);
		expect(memoryLines.length).toBeGreaterThan(0);
		expect(memoryLines.every((line) => line.certifiesEffect === false)).toBe(true);
	}, 30_000);

	it("(f) the memory ledger record has the pinned shape and no effect vocabulary", async () => {
		const writes = ledger(orchEnv).filter((line) => line.kind === "memory_write");
		expect(writes.length).toBeGreaterThan(0);
		const record = writes[0] as Record<string, unknown>;
		expect(Object.keys(record).sort()).toEqual(
			[
				"actionId",
				"actor",
				"agentId",
				"at",
				"bridgeReceiptId",
				"bytes",
				"caller",
				"certifiesEffect",
				"contentOrigin",
				"contentSha256",
				"correlationId",
				"entities",
				"event",
				"keywords",
				"kind",
				"memoryId",
				"memoryKind",
				"provenance",
			].sort(),
		);
		expect(record.event).toBe("memory_write");
		expect(record.certifiesEffect).toBe(false);
		expect(record.caller).toBe("orch");
		expect(record.actor).toBe(ACTOR);
		expect(record.agentId).toBe("maat-orch");
		expect(record.contentSha256).toMatch(/^[0-9a-f]{64}$/);
		// The governed request carries no action identity into the memory
		// operation (params are the model's only input), so these are null —
		// present, explicit, and never fabricated.
		expect(record.actionId).toBeNull();
		expect(record.correlationId).toBeNull();
		expect(typeof record.bytes).toBe("number");
		const provenance = record.provenance as Record<string, unknown>;
		expect(provenance.mediator).toBe(mediatorUrl);
		expect(String(provenance.credential)).toContain("LoadCredential");

		// No effect vocabulary anywhere in the ledger.
		for (const key of ["effect", "effectClass", "status", "attemptId", "verified"]) {
			expect(Object.keys(record)).not.toContain(key);
		}
		const ledgerText = readFileSync(join(orchEnv, "state", "memory-ledger.jsonl"), "utf8");
		expect(ledgerText).not.toContain("effect_verified");

		const recalls = ledger(orchEnv).filter((line) => line.kind === "memory_recall");
		expect(recalls.length).toBeGreaterThan(0);
		const recallRecord = recalls[0] as Record<string, unknown>;
		for (const field of [
			"at",
			"caller",
			"actor",
			"agentId",
			"recallKind",
			"count",
			"droppedForeignRows",
			"provenance",
		]) {
			expect(recallRecord).toHaveProperty(field);
		}
		expect(recallRecord.certifiesEffect).toBe(false);
		expect(recallRecord.event).toBe("memory_recall");
	});

	it("fail-closed: without a memory transport no memory operation is allowlisted", async () => {
		const savedGoverned = process.env.MAAT_MEMORY_GOVERNED;
		const savedSocket = process.env.MAAT_BROKER_SOCKET;
		delete process.env.MAAT_MEMORY_GOVERNED;
		delete process.env.MAAT_BROKER_SOCKET;
		try {
			const bare = createPilotComposition({
				actorId: ACTOR,
				identitySecret: SECRET,
				stateRoot: join(dir, "pilot-state-bare"),
				workspace: dir,
				containedRunner: join(dir, "runner-shim.sh"),
				execTimeoutMs: 20_000,
			});
			expect(bare.memoryEnabled).toBe(false);
			const bareTool = createBrokerAgentTool({
				service: bare.service,
				actorId: ACTOR,
				secret: SECRET,
				name: "memory",
				label: "memory",
				description: "governed memory",
				parameters: memoryParameters,
				resource: "tool:memory",
				memory: true,
			});
			const outcome = await runTool(bareTool, {
				op: "write",
				kind: "task",
				content: { title: "should never land" },
			});
			expect(outcome.threw).toBe(true);
			expect(outcome.message).toContain("operation not allowlisted");
			expect(outcome.status).toBe("denial");
		} finally {
			if (savedGoverned === undefined) delete process.env.MAAT_MEMORY_GOVERNED;
			else process.env.MAAT_MEMORY_GOVERNED = savedGoverned;
			if (savedSocket === undefined) delete process.env.MAAT_BROKER_SOCKET;
			else process.env.MAAT_BROKER_SOCKET = savedSocket;
		}
	}, 30_000);
});
