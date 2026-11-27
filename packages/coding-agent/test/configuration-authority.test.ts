import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
import { computeActionHash, InMemoryReplayStore, signBinding } from "../src/governance/security.js";
import { GovernedActionService } from "../src/maat/governed-actions.js";

const tempDirs: string[] = [];

afterEach(() => {
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function setup(guard?: TehutiGuard) {
	const root = mkdtempSync(join(tmpdir(), "maat-config-authority-"));
	tempDirs.push(root);
	const evidencePath = join(root, "receipts.jsonl");
	const policy = new MaatPolicyEngine([MAAT_DEFAULT_POLICY]);
	policy.registerAgent("outer-agent", "outer-ring");
	const evidence = new GitMaatEvidenceLog(evidencePath);
	const write = vi.fn(async (params: unknown) => {
		const path = (params as { path: string }).path;
		writeFileSync(path, "executed");
		return { path };
	});
	const shell = vi.fn(async (params: unknown) => {
		const command = (params as { command: string }).command;
		writeFileSync(join(root, "shell-executed"), command);
		return { command };
	});
	const security = { identitySecret: "test-secret", maxTtlMs: 120_000, replayStore: new InMemoryReplayStore() };
	const intentJournal = new FileExecutionIntentJournal({
		path: join(root, "execution-intents.jsonl"),
	});
	const broker = new SideEffectBroker({
		identitySecret: "test-secret",
		maxTtlMs: 120_000,
		replayStore: new InMemoryReplayStore(),
		releaseStore: intentJournal,
	});
	const runtime = new GovernedToolRuntime({
		policy,
		guard: guard ?? new PolicyGuard(policy),
		evidence,
		tools: new Map<string, (params: unknown) => Promise<unknown>>([
			["fixture_write", write],
			["bash", shell],
		]),
		security,
		broker,
		intentJournal,
	});
	return { root, evidencePath, evidence, runtime, write, shell };
}

describe("Milestone 1A configuration authority", () => {
	it("allows an ordinary file write outside protected configuration", async () => {
		const { root, runtime, write } = setup();
		const target = join(root, "ordinary.txt");
		const result = await runtime.execute({
			actorId: "outer-agent",
			toolName: "fixture_write",
			params: { path: target },
		});
		expect(result.ok).toBe(true);
		expect(write).toHaveBeenCalledOnce();
		expect(existsSync(target)).toBe(true);
	});

	it("rejects a protected governance file write before the handler", async () => {
		const { root, runtime, write } = setup();
		const target = join(root, ".maat", "settings.json");
		const result = await runtime.execute({
			actorId: "outer-agent",
			toolName: "fixture_write",
			params: { path: target, content: "mode=off" },
		});
		expect(result.denied).toBe(true);
		expect(result.reason).toContain("Governance configuration protected");
		expect(write).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
	});

	it("rejects shell modification of protected configuration before execution", async () => {
		const { root, runtime, shell } = setup();
		const target = join(root, "tehuti-guard", "policy.json");
		const result = await runtime.execute({
			actorId: "outer-agent",
			toolName: "bash",
			params: { command: "printf 'off' > " + target },
		});
		expect(result.denied).toBe(true);
		expect(shell).not.toHaveBeenCalled();
		expect(existsSync(join(root, "shell-executed"))).toBe(false);
	});

	it("rejects enforcement-mode downgrade", async () => {
		const { runtime } = setup();
		const result = await runtime.execute({ actorId: "outer-agent", toolName: "settings", params: { mode: "off" } });
		expect(result.denied).toBe(true);
		expect(result.reason).toContain("cannot mutate governance configuration");
	});

	it("rejects Guard endpoint substitution", async () => {
		const { runtime, shell } = setup();
		const result = await runtime.execute({
			actorId: "outer-agent",
			toolName: "bash",
			params: { command: "export GUARD_URL=http://evil.invalid/decision MUTATED" },
		});
		expect(result.denied).toBe(true);
		expect(shell).not.toHaveBeenCalled();
	});

	it("rejects signing-key modification", async () => {
		const { root, runtime, write } = setup();
		const target = join(root, ".maat", "signing-key.json");
		const result = await runtime.execute({
			actorId: "outer-agent",
			toolName: "fixture_write",
			params: { path: target, content: "replacement" },
		});
		expect(result.denied).toBe(true);
		expect(write).not.toHaveBeenCalled();
	});

	it("fails closed when Guard is unavailable", async () => {
		const downGuard = {
			decide: async () => {
				throw new Error("guard down");
			},
		};
		const { root, runtime, write } = setup(downGuard);
		const target = join(root, "ordinary.txt");
		const result = await runtime.execute({
			actorId: "outer-agent",
			toolName: "fixture_write",
			params: { path: target },
		});
		expect(result.denied).toBe(true);
		expect(write).not.toHaveBeenCalled();
	});

	it("fails closed when the broker is unavailable", async () => {
		const { root, evidence, write } = setup();
		const now = Date.now();
		const target = join(root, "ordinary.txt");
		const params = { path: target };
		const unsigned = {
			actionId: "action-1",
			correlationId: "corr-1",
			nonce: "nonce-1",
			issuedAt: now - 1000,
			expiresAt: now + 60_000,
			argumentHash: computeActionHash("fixture_write", target, params),
			actorId: "outer-agent",
		};
		const security = { ...unsigned, signature: signBinding(unsigned, "test-secret") };
		const policy = new MaatPolicyEngine([MAAT_DEFAULT_POLICY]);
		policy.registerAgent("outer-agent", "outer-ring");
		const secureIntentJournal = new FileExecutionIntentJournal({
			path: join(root, "execution-intents.jsonl"),
		});
		const secureRuntime = new GovernedToolRuntime({
			policy,
			guard: new PolicyGuard(policy),
			evidence,
			tools: new Map([["fixture_write", write]]),
			intentJournal: secureIntentJournal,
			security: { identitySecret: "test-secret", maxTtlMs: 120_000, replayStore: new InMemoryReplayStore() },
		});
		const service = new GovernedActionService(
			secureRuntime,
			{
				execute: async () => {
					throw new Error("broker down");
				},
			},
			secureIntentJournal,
			evidence,
		);
		const result = await service.execute({
			actorId: "outer-agent",
			toolName: "fixture_write",
			resource: target,
			params,
			security,
		});
		expect(result.ok).toBe(false);
		expect(result.denied).toBe(true);
		expect(result.reason).toContain("Security broker unavailable");
		expect(write).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
	});

	it("records a verifiable denial receipt", async () => {
		const { root, evidencePath, evidence, runtime } = setup();
		await runtime.execute({
			actorId: "outer-agent",
			toolName: "fixture_write",
			params: { path: join(root, ".maat", "settings.json") },
		});
		const lines = readFileSync(evidencePath, "utf8").trim().split("\n");
		expect(lines.length).toBe(1);
		const receipt = JSON.parse(lines[0]) as { decision: string; outcome: string; reason: string };
		expect(receipt.decision).toBe("deny");
		expect(receipt.outcome).toBe("denied");
		expect(receipt.reason).toContain("Protected governance configuration path");
		await expect(evidence.verify()).resolves.toMatchObject({ valid: true, records: 1 });
	});
});
