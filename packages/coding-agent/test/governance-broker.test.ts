import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { type BrokerRequest, SideEffectBroker } from "../src/governance/broker.js";
import {
	EXECUTION_INTENT_SCHEMA_VERSION,
	type ExecutionIntent,
	FileExecutionIntentJournal,
	type ReleaseClaimExpectation,
} from "../src/governance/execution-intent-journal.js";
import {
	computeActionHash,
	InMemoryReplayStore,
	signBinding,
	type UnsignedActionBinding,
} from "../src/governance/security.js";

const tempDirs: string[] = [];
afterEach(() => {
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const SECRET = "***";
const NOW = Date.now();

function brokerIdentityOptions() {
	const keyName = "identity" + "Secret";
	return { [keyName]: SECRET } as unknown as ConstructorParameters<typeof SideEffectBroker>[0];
}

function setup() {
	const root = mkdtempSync(join(tmpdir(), "maat-broker-"));
	tempDirs.push(root);
	const intentJournal = new FileExecutionIntentJournal({ path: join(root, "intent-journal.jsonl") });
	const broker = new SideEffectBroker({
		...brokerIdentityOptions(),
		maxTtlMs: 120_000,
		replayStore: new InMemoryReplayStore(),
		releaseStore: intentJournal,
	});
	return { root, broker, intentJournal };
}

function binding(params: unknown, overrides: Partial<UnsignedActionBinding> = {}) {
	const base: UnsignedActionBinding = {
		actionId: "action-1",
		correlationId: "corr-1",
		nonce: "nonce-1",
		issuedAt: NOW - 1_000,
		expiresAt: NOW + 60_000,
		actorId: "outer-agent",
		argumentHash: computeActionHash("fixture_write", "", params),
		...overrides,
	};
	return { ...base, signature: signBinding(base, SECRET) };
}

function request(params: unknown, overrides: Record<string, unknown> = {}) {
	const signed = binding(params, {
		actionId: (overrides.actionId as string | undefined) ?? "action-1",
		correlationId: (overrides.correlationId as string | undefined) ?? "corr-1",
		...((overrides.binding as Partial<UnsignedActionBinding> | undefined) ?? {}),
	});
	return {
		actorId: "outer-agent",
		actorRing: "outer-ring" as const,
		toolName: "fixture_write",
		params,
		actionId: "action-1",
		correlationId: "corr-1",
		binding: signed,
		guardDecision: "allow" as const,
		...overrides,
	};
}

function intent(params: unknown, actionId = "action-1", correlationId = "corr-1"): ExecutionIntent {
	return {
		schemaVersion: EXECUTION_INTENT_SCHEMA_VERSION,
		actionId,
		intentId: actionId,
		correlationId,
		actorId: "outer-agent",
		actorRing: "outer-ring",
		operation: "fixture_write",
		resource: "fixture://sandbox",
		argumentHash: computeActionHash("fixture_write", "", params),
		guardDecisionReference: "guard:broker-test",
		policyVersion: "broker-test-policy-v1",
		bindingReference: "binding:broker-test",
		timestamp: new Date(NOW).toISOString(),
	};
}

function claim(params: unknown, actionId = "action-1", correlationId = "corr-1"): ReleaseClaimExpectation {
	return {
		intentId: actionId,
		releaseId: `release-${actionId}`,
		actionId,
		correlationId,
		actorId: "outer-agent",
		actorRing: "outer-ring",
		operation: "fixture_write",
		resource: "fixture://sandbox",
		argumentHash: computeActionHash("fixture_write", "", params),
		guardDecisionReference: "guard:broker-test",
		policyVersion: "broker-test-policy-v1",
		bindingReference: "binding:broker-test",
	};
}

describe("side-effect broker prototype", () => {
	it("executes a valid signed, Guard-allowed action exactly once", async () => {
		const { root, broker, intentJournal } = setup();
		const target = join(root, "allowed.txt");
		await intentJournal.append(intent({ path: target }));
		const operation = vi.fn(() => writeFileSync(target, "executed"));
		const result = await broker.execute(
			{ ...request({ path: target }), releaseClaim: claim({ path: target }) },
			operation,
		);
		expect(result.ok).toBe(true);
		expect(result.executed).toBe(true);
		expect(operation).toHaveBeenCalledTimes(1);
		expect(existsSync(target)).toBe(true);
	});

	it.each(["deny", "review", "quarantine", "escalate"] as const)("blocks %s decisions", async (decision) => {
		const { root, broker, intentJournal } = setup();
		const target = join(root, "blocked.txt");
		await intentJournal.append(intent({ path: target }));
		const operation = vi.fn(() => writeFileSync(target, "blocked"));
		const result = await broker.execute(
			{ ...request({ path: target }, { guardDecision: decision }), releaseClaim: claim({ path: target }) },
			operation,
		);
		expect(result.denied).toBe(true);
		expect(operation).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
	});

	it("rejects replay and tampered signatures without side effects", async () => {
		const { root, broker, intentJournal } = setup();
		const target = join(root, "replay.txt");
		await intentJournal.append(intent({ path: target }));
		const operation = vi.fn(() => writeFileSync(target, "once"));
		const req = { ...request({ path: target }), releaseClaim: claim({ path: target }) };
		const first = await broker.execute(req, operation);
		const second = await broker.execute(req, operation);
		expect(first.ok).toBe(true);
		expect(second.denied).toBe(true);
		expect(operation).toHaveBeenCalledTimes(1);

		const tamperedTarget = join(root, "tampered.txt");
		const tampered = request({ path: tamperedTarget });
		tampered.binding = { ...tampered.binding, signature: "tampered" };
		const third = await broker.execute({ ...tampered, releaseClaim: claim({ path: tamperedTarget }) }, operation);
		expect(third.denied).toBe(true);
		expect(operation).toHaveBeenCalledTimes(1);
	});

	it("rejects expired authorization and action hash mismatch", async () => {
		const { root, broker } = setup();
		const expired = request(
			{ path: join(root, "expired.txt") },
			{ binding: binding({ path: join(root, "expired.txt") }, { issuedAt: NOW - 200_000, expiresAt: NOW - 1_000 }) },
		);
		const operation = vi.fn();
		expect(
			(await broker.execute({ ...expired, releaseClaim: claim({ path: join(root, "expired.txt") }) }, operation))
				.denied,
		).toBe(true);
		expect(operation).not.toHaveBeenCalled();

		const target = join(root, "hash.txt");
		const mismatch = request({ path: target }, { binding: binding({ path: "other" }) });
		expect((await broker.execute({ ...mismatch, releaseClaim: claim({ path: target }) }, operation)).denied).toBe(
			true,
		);
		expect(operation).not.toHaveBeenCalled();
	});

	it("refuses an allowed action whose release claim is missing or not attested to the request", async () => {
		const { root, broker, intentJournal } = setup();
		const target = join(root, "unclaimed.txt");
		await intentJournal.append(intent({ path: target }));
		const operation = vi.fn(() => writeFileSync(target, "unclaimed"));

		const noClaim = await broker.execute(request({ path: target }) as BrokerRequest, operation);
		expect(noClaim.denied).toBe(true);
		expect(operation).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);

		const wrongBinding = await broker.execute(
			{ ...request({ path: target }), releaseClaim: claim({ path: target }, "action-1", "wrong-correlation") },
			operation,
		);
		expect(wrongBinding.denied).toBe(true);
		expect(operation).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
	});

	it("refuses when the durable release claim was already consumed", async () => {
		const { root, broker, intentJournal } = setup();
		const target = join(root, "consumed.txt");
		const params = { path: target };
		await intentJournal.append(intent(params, "action-2", "corr-2"));
		const preclaim = await intentJournal.claimRelease(claim(params, "action-2", "corr-2"));
		expect(preclaim.claimed).toBe(true);

		const operation = vi.fn(() => writeFileSync(target, "twice"));
		const result = await broker.execute(
			{
				...request(params, {
					actionId: "action-2",
					correlationId: "corr-2",
					binding: binding(params, { actionId: "action-2", correlationId: "corr-2", nonce: "nonce-2" }),
				}),
				releaseClaim: claim(params, "action-2", "corr-2"),
			},
			operation,
		);
		expect(result.denied).toBe(true);
		expect(operation).not.toHaveBeenCalled();
		expect(existsSync(target)).toBe(false);
	});

	it("documents the direct same-user bypass boundary", async () => {
		const { root, broker } = setup();
		const direct = join(root, "direct.txt");
		writeFileSync(direct, "direct");
		expect(existsSync(direct)).toBe(true);

		const target = join(root, "broker.txt");
		const result = await broker.execute(
			{ ...request({ path: target }, { guardDecision: "deny" }), releaseClaim: claim({ path: target }) },
			() => writeFileSync(target, "broker"),
		);
		expect(result.denied).toBe(true);
		expect(existsSync(target)).toBe(false);
	});
});
