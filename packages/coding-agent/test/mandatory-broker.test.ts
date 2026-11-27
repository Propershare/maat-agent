import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
import { createBrokerAgentTool } from "../src/maat/broker-tool.js";
import { type BrokerClient, GovernedActionService } from "../src/maat/governed-actions.js";
import { createGovernedAgentTool } from "../src/maat/governed-tool.js";

const SECRET = "mandatory-broker-stage1-secret";
const roots: string[] = [];

afterEach(() => {
	for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function setup(guard?: TehutiGuard, brokerClient?: BrokerClient) {
	const root = mkdtempSync(join(tmpdir(), "maat-mandatory-broker-"));
	roots.push(root);
	const policy = new MaatPolicyEngine([MAAT_DEFAULT_POLICY]);
	policy.registerAgent("outer-agent", "outer-ring");
	policy.registerAgent("inner-agent", "inner-ring");
	const evidence = new GitMaatEvidenceLog(join(root, "receipts.jsonl"));
	const intentJournal = new FileExecutionIntentJournal({ path: join(root, "execution-intents.jsonl") });
	const target = join(root, "ordinary.txt");
	const handler = vi.fn(async (request: { params: unknown }) => {
		const path = (request.params as { path?: string }).path ?? target;
		writeFileSync(path, "executed");
		return { path };
	});
	const runtime = new GovernedToolRuntime({
		policy,
		guard: guard ?? new PolicyGuard(policy),
		evidence,
		tools: new Map(),
		security: {
			identitySecret: SECRET,
			maxTtlMs: 10_000,
			replayStore: new InMemoryReplayStore(),
		},
		intentJournal,
	});
	const broker = new SideEffectBroker({
		identitySecret: SECRET,
		maxTtlMs: 10_000,
		replayStore: new InMemoryReplayStore(),
		releaseStore: intentJournal,
	});
	const client: BrokerClient = brokerClient ?? {
		async execute(request) {
			return await broker.execute(request, () => handler(request));
		},
	};
	const service = new GovernedActionService(runtime, client, intentJournal, evidence);
	return { root, target, handler, evidence, service, intentJournal };
}

function toolFor(service: GovernedActionService, target: string, actorId = "outer-agent", secret = SECRET) {
	return createBrokerAgentTool({
		service,
		actorId,
		secret,
		name: "fixture_write",
		label: "Fixture write",
		description: "Writes a fixture",
		parameters: Type.Object({ path: Type.String() }),
		resource: target,
	});
}

describe("Milestone 1B-APP Stage 1 mandatory broker", () => {
	it("A. denies a missing broker without invoking the handler", async () => {
		const { target, handler, evidence, service, intentJournal } = setup();
		const missingBroker = new GovernedActionService(
			(service as unknown as { runtime: GovernedToolRuntime }).runtime,
			undefined as unknown as BrokerClient,
			intentJournal,
			evidence,
		);
		const tool = createGovernedAgentTool({
			service: missingBroker,
			actorId: "outer-agent",
			secret: SECRET,
			name: "fixture_write",
			label: "Fixture write",
			description: "Writes a fixture",
			parameters: Type.Object({ path: Type.String() }),
		});
		await expect(tool.execute("missing-broker", { path: target })).rejects.toThrow("Security broker is required");
		expect(handler).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
		await expect(evidence.verify()).resolves.toMatchObject({ valid: true });
	});

	it("B. denies a broker rejection without a side effect", async () => {
		const rejecting: BrokerClient = {
			async execute() {
				return { ok: false, denied: true, executed: false, reason: "broker rejected" };
			},
		};
		const { target, handler, evidence, service } = setup(undefined, rejecting);
		const tool = toolFor(service, target);
		await expect(tool.execute("broker-reject", { path: target })).rejects.toThrow("broker rejected");
		expect(handler).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
		await expect(evidence.verify()).resolves.toMatchObject({ valid: true });
	});

	it("C. denies an invalid binding before the broker or handler", async () => {
		const { target, handler, evidence, service } = setup();
		const tool = toolFor(service, target, "outer-agent", "wrong-secret");
		await expect(tool.execute("bad-binding", { path: target })).rejects.toThrow("identity signature invalid");
		expect(handler).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
		await expect(evidence.verify()).resolves.toMatchObject({ valid: true });
	});

	it("D. denies a Guard decision without a side effect", async () => {
		const { target, handler, evidence, service } = setup();
		const tool = toolFor(service, target, "inner-agent");
		await expect(tool.execute("guard-deny", { path: target })).rejects.toThrow();
		expect(handler).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
		await expect(evidence.verify()).resolves.toMatchObject({ valid: true });
	});

	it("E. fails closed when Guard is unavailable", async () => {
		const unavailable: TehutiGuard = {
			async decide() {
				throw new Error("guard offline");
			},
		};
		const { target, handler, evidence, service } = setup(unavailable);
		const tool = toolFor(service, target);
		await expect(tool.execute("guard-down", { path: target })).rejects.toThrow("Governance guard unavailable");
		expect(handler).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
		await expect(evidence.verify()).resolves.toMatchObject({ valid: true });
	});

	it("F. allows an authorized action through the broker exactly once", async () => {
		const { target, handler, evidence, service } = setup();
		const tool = toolFor(service, target);
		const result = await tool.execute("authorized", { path: target });
		expect(result.content[0]).toMatchObject({ type: "text" });
		expect(handler).toHaveBeenCalledTimes(1);
		expect(existsSync(target)).toBe(true);
		await expect(evidence.verify()).resolves.toMatchObject({ valid: true });
	});

	it("G. preserves Milestone 1A configuration protection", async () => {
		const { root, target, handler, evidence, service } = setup();
		const protectedPath = join(root, ".maat", "settings.json");
		const tool = toolFor(service, target);
		await expect(tool.execute("protected-config", { path: protectedPath })).rejects.toThrow(
			"Governance configuration protected",
		);
		expect(handler).not.toHaveBeenCalled();
		expect(existsSync(protectedPath)).toBe(false);
		await expect(evidence.verify()).resolves.toMatchObject({ valid: true });
	});
});
