import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fauxAssistantMessage, fauxToolCall } from "@earendil-works/pi-ai";
import { Type } from "typebox";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SideEffectBroker } from "../src/governance/broker.js";
import { FileExecutionIntentJournal } from "../src/governance/execution-intent-journal.js";
import {
	GitMaatEvidenceLog,
	GovernedToolRuntime,
	MAAT_DEFAULT_POLICY,
	MaatPolicyEngine,
	PolicyGuard,
	type TehutiGuard,
} from "../src/governance/index.js";
import { InMemoryReplayStore } from "../src/governance/security.js";
import { type BrokerClient, GovernedActionService } from "../src/maat/governed-actions.js";
import { createGovernedAgentTool } from "../src/maat/governed-tool.js";
import { CodingAgent, MaatOrchestrator } from "../src/maat/orchestrator.js";
import { PrimeAgentSessionRunner } from "../src/maat/prime-agent.js";
import { createHarness } from "./suite/harness.js";

const SECRET = "maat-governed-tool-secret";
const roots: string[] = [];
afterEach(() => {
	for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

const allowGuard = {
	async authorize() {
		return { allowed: true, reason: "orchestrator test approval" };
	},
};

function setup(guard?: TehutiGuard) {
	const root = mkdtempSync(join(tmpdir(), "maat-governed-tool-"));
	roots.push(root);
	const policy = new MaatPolicyEngine([MAAT_DEFAULT_POLICY]);
	policy.registerAgent("outer-agent", "outer-ring");
	policy.registerAgent("inner-agent", "inner-ring");
	const evidence = new GitMaatEvidenceLog(join(root, "receipts.jsonl"));
	const intentJournal = new FileExecutionIntentJournal({ path: join(root, "execution-intents.jsonl") });
	const target = join(root, "tool-output.txt");
	const handler = vi.fn(async () => {
		writeFileSync(target, "executed");
		return { path: target };
	});
	const runtime = new GovernedToolRuntime({
		policy,
		guard: guard ?? new PolicyGuard(policy),
		evidence,
		tools: new Map(),
		intentJournal,
		security: { identitySecret: SECRET, maxTtlMs: 10_000, replayStore: new InMemoryReplayStore() },
	});
	const broker = new SideEffectBroker({
		identitySecret: SECRET,
		maxTtlMs: 10_000,
		replayStore: new InMemoryReplayStore(),
		releaseStore: intentJournal,
	});
	const client: BrokerClient = {
		async execute(request) {
			return await broker.execute(request, async () => handler());
		},
	};
	const service = new GovernedActionService(runtime, client, intentJournal, evidence);
	return { root, target, handler, service, evidence };
}

function createTool(service: GovernedActionService, actorId = "outer-agent") {
	return createGovernedAgentTool({
		service,
		actorId,
		secret: SECRET,
		name: "fixture_write",
		label: "Fixture write",
		description: "Writes a test fixture",
		parameters: Type.Object({ path: Type.String() }),
		// Stage 2B: governed side effects require a non-empty resource so the
		// execution intent journal can record it.
		resource: "file:fixture_write",
	});
}

describe("governed AgentTool inside a real AgentSession", () => {
	it("executes through the mandatory broker and verifies GitMaat evidence", async () => {
		const { target, handler, service, evidence } = setup();
		const harness = await createHarness({ tools: [createTool(service)] });
		try {
			harness.setResponses([
				fauxAssistantMessage(fauxToolCall("fixture_write", { path: target }), { stopReason: "toolUse" }),
				fauxAssistantMessage("tool completed"),
			]);
			const orchestrator = new MaatOrchestrator({ guard: allowGuard });
			orchestrator.registerAgent(new CodingAgent(new PrimeAgentSessionRunner(harness.session)));
			const result = await orchestrator.submit({ request: "write the fixture", kind: "development" });
			expect(result.task.status).toBe("completed");
			expect(handler).toHaveBeenCalledTimes(1);
			expect(existsSync(target)).toBe(true);
			await expect(evidence.verify()).resolves.toMatchObject({ valid: true });
		} finally {
			harness.cleanup();
		}
	});

	it("blocks a denied tool before its privileged handler", async () => {
		const { target, handler, service } = setup();
		const tool = createTool(service, "inner-agent");
		await expect(tool.execute("direct-denied", { path: target })).rejects.toThrow();
		expect(handler).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
	});

	it("fails closed when Guard is unavailable", async () => {
		const unavailableGuard: TehutiGuard = {
			async decide() {
				throw new Error("guard offline");
			},
		};
		const { target, handler, service } = setup(unavailableGuard);
		const tool = createTool(service);
		await expect(tool.execute("direct-unavailable", { path: target })).rejects.toThrow();
		expect(handler).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
	});
});
