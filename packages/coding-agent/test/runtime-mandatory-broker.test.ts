import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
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
import { type ActionBinding, computeActionHash, InMemoryReplayStore, signBinding } from "../src/governance/security.js";

const SECRET = "***";
const roots: string[] = [];

afterEach(() => {
	for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function makeBinding(
	target: string,
	signature = signBinding(
		{
			actionId: "action-runtime",
			correlationId: "corr-runtime",
			nonce: "nonce-runtime",
			issuedAt: Date.now() - 1000,
			expiresAt: Date.now() + 60_000,
			argumentHash: computeActionHash("fixture_write", "", { path: target }),
			actorId: "outer-agent",
		},
		SECRET,
	),
): ActionBinding {
	return {
		actionId: "action-runtime",
		correlationId: "corr-runtime",
		nonce: "nonce-runtime",
		issuedAt: Date.now() - 1000,
		expiresAt: Date.now() + 60_000,
		argumentHash: computeActionHash("fixture_write", "", { path: target }),
		actorId: "outer-agent",
		signature,
	};
}

function setup(options: { guard?: TehutiGuard; broker?: boolean; rejecting?: boolean } = {}) {
	const root = mkdtempSync(join(tmpdir(), "maat-runtime-broker-"));
	roots.push(root);
	const policy = new MaatPolicyEngine([MAAT_DEFAULT_POLICY]);
	policy.registerAgent("outer-agent", "outer-ring");
	policy.registerAgent("inner-agent", "inner-ring");
	const evidence = new GitMaatEvidenceLog(join(root, "receipts.jsonl"));
	const intentJournal = new FileExecutionIntentJournal({ path: join(root, "execution-intents.jsonl") });
	const target = join(root, "runtime-target.txt");
	const handler = vi.fn(async (params: unknown) => {
		writeFileSync((params as { path: string }).path, "executed");
		return { target };
	});
	const security = { identitySecret: SECRET, maxTtlMs: 120_000, replayStore: new InMemoryReplayStore() };
	const broker = new SideEffectBroker({
		identitySecret: SECRET,
		maxTtlMs: 120_000,
		replayStore: new InMemoryReplayStore(),
		releaseStore: intentJournal,
	});
	const brokerExecution = options.rejecting
		? {
				async execute() {
					return { ok: false, denied: true, executed: false, reason: "broker rejected" };
				},
			}
		: options.broker === false
			? undefined
			: broker;
	const runtime = new GovernedToolRuntime({
		policy,
		guard: options.guard ?? new PolicyGuard(policy),
		evidence,
		tools: new Map([["fixture_write", handler]]),
		security,
		intentJournal,
		broker: brokerExecution,
	});
	return { root, target, handler, evidence, runtime };
}

describe("Milestone 1B-APP Stage 1 lower-level runtime broker", () => {
	it("denies direct execution without a broker", async () => {
		const { target, handler, evidence, runtime } = setup({ broker: false });
		const result = await runtime.execute({
			actorId: "outer-agent",
			toolName: "fixture_write",
			params: { path: target },
		});
		expect(result.ok).toBe(false);
		expect(result.denied).toBe(true);
		expect(result.reason).toContain("Security broker is required");
		expect(handler).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
		await expect(evidence.verify()).resolves.toMatchObject({ valid: true });
	});

	it("denies direct execution when the broker is unavailable", async () => {
		const { root, target, handler, evidence } = setup();
		const unavailable = {
			async execute() {
				throw new Error("broker offline");
			},
		};
		const runtime = new GovernedToolRuntime({
			policy: new MaatPolicyEngine([MAAT_DEFAULT_POLICY]),
			guard: { decide: async () => ({ decision: "allow", reason: "allow" }) },
			evidence,
			tools: new Map([["fixture_write", handler]]),
			security: { identitySecret: SECRET, maxTtlMs: 120_000, replayStore: new InMemoryReplayStore() },
			intentJournal: new FileExecutionIntentJournal({ path: join(root, "inline-execution-intents.jsonl") }),
			broker: unavailable,
		});
		runtime["options"].policy.registerAgent("outer-agent", "outer-ring");
		const result = await runtime.execute({
			actorId: "outer-agent",
			toolName: "fixture_write",
			params: { path: target },
		});
		expect(result.denied).toBe(true);
		expect(result.reason).toContain("broker unavailable");
		expect(handler).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
	});

	it("denies a broker rejection", async () => {
		const { target, handler, evidence, runtime } = setup({ rejecting: true });
		const result = await runtime.execute({
			actorId: "outer-agent",
			toolName: "fixture_write",
			params: { path: target },
		});
		expect(result.denied).toBe(true);
		expect(result.reason).toContain("broker rejected");
		expect(handler).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
		await expect(evidence.verify()).resolves.toMatchObject({ valid: true });
	});

	it("denies missing Guard approval", async () => {
		const { target, handler, evidence, runtime } = setup();
		const result = await runtime.execute({
			actorId: "inner-agent",
			toolName: "fixture_write",
			params: { path: target },
		});
		expect(result.denied).toBe(true);
		expect(handler).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
		await expect(evidence.verify()).resolves.toMatchObject({ valid: true });
	});

	it("denies an invalid signed binding", async () => {
		const { target, handler, evidence, runtime } = setup();
		const result = await runtime.execute({
			actorId: "outer-agent",
			toolName: "fixture_write",
			params: { path: target },
			security: makeBinding(target, "invalid-signature"),
		});
		expect(result.denied).toBe(true);
		expect(result.reason).toContain("signature");
		expect(handler).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
		await expect(evidence.verify()).resolves.toMatchObject({ valid: true });
	});

	it("allows a valid Guard/binding/broker action exactly once", async () => {
		const { target, handler, evidence, runtime } = setup();
		const result = await runtime.execute({
			actorId: "outer-agent",
			toolName: "fixture_write",
			params: { path: target },
		});
		expect(result.ok).toBe(true);
		expect(result.denied).toBe(false);
		expect(handler).toHaveBeenCalledTimes(1);
		expect(existsSync(target)).toBe(true);
		await expect(evidence.verify()).resolves.toMatchObject({ valid: true });
	});
});
