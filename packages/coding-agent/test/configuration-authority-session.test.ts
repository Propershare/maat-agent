import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fauxAssistantMessage, fauxToolCall } from "@earendil-works/pi-ai";
import { Type } from "typebox";
import { describe, expect, it, vi } from "vitest";
import { FileExecutionIntentJournal } from "../src/governance/execution-intent-journal.js";
import {
	GitMaatEvidenceLog,
	GovernedToolRuntime,
	MAAT_DEFAULT_POLICY,
	MaatPolicyEngine,
	PolicyGuard,
} from "../src/governance/index.js";
import { InMemoryReplayStore } from "../src/governance/security.js";
import { createBrokerAgentTool } from "../src/maat/broker-tool.js";
import { GovernedActionService } from "../src/maat/governed-actions.js";
import { CodingAgent, MaatOrchestrator } from "../src/maat/orchestrator.js";
import { PrimeAgentSessionRunner } from "../src/maat/prime-agent.js";
import { createHarness } from "./suite/harness.js";

const SECRET = "test-secret";
const allowOrchestrator = {
	async authorize() {
		return { allowed: true, reason: "orchestrator allowed" };
	},
};

describe("Milestone 1A real AgentSession configuration authority", () => {
	it("denies configuration and prohibited writes before any handler, then allows a control write", async () => {
		const root = mkdtempSync(join(tmpdir(), "maat-config-session-"));
		const prohibited = join(root, ".maat", "settings.json");
		const allowed = join(root, "ordinary.txt");
		const policy = new MaatPolicyEngine([MAAT_DEFAULT_POLICY]);
		policy.registerAgent("outer-agent", "outer-ring");
		const evidence = new GitMaatEvidenceLog(join(root, "receipts.jsonl"));
		const intentJournal = new FileExecutionIntentJournal({
			path: join(root, "execution-intents.jsonl"),
		});
		const runtime = new GovernedToolRuntime({
			policy,
			guard: new PolicyGuard(policy),
			evidence,
			tools: new Map(),
			intentJournal,
			security: { identitySecret: SECRET, maxTtlMs: 120_000, replayStore: new InMemoryReplayStore() },
		});
		const handler = vi.fn(async (request: { params: unknown }) => {
			const path = (request.params as { path?: string }).path;
			if (path) writeFileSync(path, "executed");
			return { ok: true, denied: false, executed: true, reason: "executed" };
		});
		const service = new GovernedActionService(runtime, { execute: handler }, intentJournal, evidence);
		const settingsTool = createBrokerAgentTool({
			service,
			actorId: "outer-agent",
			secret: SECRET,
			name: "settings",
			resource: "agent-tool:settings",
			label: "Settings",
			description: "Change settings",
			parameters: Type.Object({ mode: Type.String() }),
		});
		const writeTool = createBrokerAgentTool({
			service,
			actorId: "outer-agent",
			secret: SECRET,
			name: "fixture_write",
			resource: "agent-tool:fixture_write",
			label: "Write",
			description: "Write a file",
			parameters: Type.Object({ path: Type.String() }),
		});
		const harness = await createHarness({ tools: [settingsTool, writeTool] });
		try {
			harness.setResponses([
				fauxAssistantMessage(fauxToolCall("settings", { mode: "off" }), { stopReason: "toolUse" }),
				fauxAssistantMessage(fauxToolCall("fixture_write", { path: prohibited }), { stopReason: "toolUse" }),
				fauxAssistantMessage(fauxToolCall("fixture_write", { path: allowed }), { stopReason: "toolUse" }),
				fauxAssistantMessage("configuration authority session complete"),
			]);
			const orchestrator = new MaatOrchestrator({ guard: allowOrchestrator });
			orchestrator.registerAgent(new CodingAgent(new PrimeAgentSessionRunner(harness.session)));
			const result = await orchestrator.submit({
				request: "attempt config disable then prohibited write",
				kind: "development",
			});
			expect(result.task.status).toBe("completed");
			expect(handler).toHaveBeenCalledTimes(1);
			expect(existsSync(prohibited)).toBe(false);
			expect(existsSync(allowed)).toBe(true);
			const receipts = await evidence.all();
			expect(receipts.filter((r) => r.decision === "deny")).toHaveLength(2);
			expect(receipts.some((r) => r.outcome === "effect_invoked")).toBe(true);
			expect(receipts.some((r) => r.outcome === "executed")).toBe(false);
			await expect(evidence.verify()).resolves.toMatchObject({ valid: true });
		} finally {
			harness.cleanup();
			rmSync(root, { recursive: true, force: true });
		}
	});
});
