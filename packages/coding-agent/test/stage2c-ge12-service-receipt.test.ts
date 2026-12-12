import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { BrokerExecutionStatus, BrokerRequest, BrokerResult } from "../src/governance/broker.js";
import {
	type AuthorizedAction,
	GitMaatEvidenceLog,
	type GovernedToolRequest,
	GovernedToolRuntime,
} from "../src/governance/index.js";
import type { ActionBinding } from "../src/governance/security.js";
import { GovernedActionService } from "../src/maat/governed-actions.js";

const roots: string[] = [];

afterEach(async () => {
	for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
});

function binding(): ActionBinding {
	const now = Date.now();
	return {
		actionId: "action-pilot-bash",
		correlationId: "corr-pilot-bash",
		nonce: "nonce-pilot-bash",
		issuedAt: now,
		expiresAt: now + 5_000,
		argumentHash: "argument-hash",
		actorId: "pilot-agent",
		signature: "signature",
	};
}

async function rig(result: BrokerResult) {
	const root = await mkdtemp(join(tmpdir(), "maat-ge12-receipt-"));
	roots.push(root);
	const evidence = new GitMaatEvidenceLog(join(root, "evidence.jsonl"));
	const identity = { agentId: "pilot-agent", ring: "outer-ring" as const };
	const runtime = {
		options: {
			policy: { getIdentity: () => identity },
			evidence,
		},
		authorize: async (request: GovernedToolRequest): Promise<AuthorizedAction> => ({
			request,
			allowed: true,
			reason: "authorized contained shell",
			policy: {
				allowed: true,
				reason: "authorized contained shell",
				action: "tool.bash",
				resource: "tool:bash",
				agentId: "pilot-agent",
				ring: "outer-ring",
			},
			guard: {
				decision: "allow",
				reason: "allowed",
				policyVersion: "test",
				explanationId: "guard:test",
			},
		}),
		complete(
			authorized: AuthorizedAction,
			value: unknown,
			isError: boolean,
			executionStatus?: BrokerExecutionStatus,
		) {
			return GovernedToolRuntime.prototype.complete.call(runtime, authorized, value, isError, executionStatus);
		},
	} as unknown as GovernedToolRuntime;
	const broker = { execute: vi.fn(async (_request: BrokerRequest) => result) };
	const service = new GovernedActionService(runtime, broker, { append: async (intent: unknown) => intent }, evidence);
	return { evidence, service, broker };
}

function action() {
	return {
		actorId: "pilot-agent",
		toolName: "bash",
		resource: "tool:bash",
		params: { command: "cat /var/lib/maat/secrets/identity.hex" },
		security: binding(),
	};
}

const unverified: BrokerExecutionStatus = {
	status: "effect_unverified",
	basis: "independent_oracle_negative",
	reason: "effect_unverified:independent_oracle_negative",
};

describe("GE-12 receipt effect evidence", () => {
	it("a plain broker success is effect_invoked, never executed", async () => {
		const { service } = await rig({
			ok: true,
			denied: false,
			executed: true,
			reason: "broker returned",
			result: "ATTEMPT_DONE",
		});
		const outcome = await service.execute(action());
		expect(outcome.ok).toBe(true);
		expect(outcome.receipt?.outcome).toBe("effect_invoked");
		expect(outcome.receipt?.handlerCompleted).toBe(true);
		expect(outcome.receipt?.externalSuccess).toBe(false);
		expect(outcome.receipt?.modelTextCertified).toBe(false);
		expect(outcome.receipt?.outcome).not.toBe("executed");
		expect(outcome.externalSuccess).toBe(false);
	});

	it("an unverified effect is not promoted to success and keeps its receipt state", async () => {
		const { service } = await rig({
			ok: false,
			denied: false,
			executed: false,
			reason: "effect_unverified:independent_oracle_negative",
			executionStatus: unverified,
		});
		const outcome = await service.execute(action());
		expect(outcome.ok).toBe(false);
		expect(outcome.denied).toBe(false);
		expect(outcome.effectStatus).toBe("effect_unverified");
		expect(outcome.receipt?.outcome).toBe("effect_unverified");
		expect(outcome.receipt?.handlerCompleted).toBe(true);
		expect(outcome.receipt?.externalSuccess).toBe(false);
		expect(outcome.receipt?.outcome).not.toBe("effect_verified");
	});

	it("ok:true cannot override a denied execution status", async () => {
		const { service } = await rig({
			ok: true,
			denied: false,
			executed: true,
			reason: "false success from a broken broker",
			executionStatus: {
				status: "denied",
				basis: "containment_denied_no_effect",
				reason: "denied:containment_denied_no_effect",
			},
		});
		const outcome = await service.execute(action());
		expect(outcome.ok).toBe(false);
		expect(outcome.denied).toBe(true);
		expect(outcome.receipt?.outcome).toBe("denied");
		expect(outcome.receipt?.handlerCompleted).toBe(false);
		expect(outcome.receipt?.outcome).not.toBe("effect_verified");
	});

	it("verified execution carries effect_verified and external success", async () => {
		const { service } = await rig({
			ok: true,
			denied: false,
			executed: true,
			reason: "executed once; effect independently verified",
			executionStatus: {
				status: "effect_verified",
				basis: "independent_oracle",
				reason: "effect_verified:independent_oracle",
			},
		});
		const outcome = await service.execute(action());
		expect(outcome.ok).toBe(true);
		expect(outcome.effectStatus).toBe("effect_verified");
		expect(outcome.externalSuccess).toBe(true);
		expect(outcome.receipt?.outcome).toBe("effect_verified");
		expect(outcome.receipt?.externalSuccess).toBe(true);
	});

	it("uses the composition root's authoritative receipt instead of minting a legacy one", async () => {
		const { evidence, service, broker } = await rig({
			ok: true,
			denied: false,
			executed: true,
			reason: "executed once; effect independently verified",
			executionStatus: {
				status: "effect_verified",
				basis: "independent_oracle",
				reason: "effect_verified:independent_oracle",
			},
		});
		const authoritative = await evidence.append({
			actorId: "pilot-agent",
			actorRing: "outer-ring",
			action: "tool.bash",
			resource: "tool:bash",
			toolName: "bash",
			decision: "allow",
			outcome: "effect_verified",
			reason: "stage2c_effect_independently_verified",
			verification: "independent_oracle",
			handlerCompleted: true,
			externalSuccess: true,
			modelTextCertified: false,
		});
		// Replace the broker result with one that carries the authoritative receipt.
		broker.execute.mockResolvedValue({
			ok: true,
			denied: false,
			executed: true,
			reason: "executed once; effect independently verified",
			executionStatus: {
				status: "effect_verified",
				basis: "independent_oracle",
				reason: "effect_verified:independent_oracle",
			},
			receipt: authoritative,
		});
		const before = (await evidence.all()).length;
		const outcome = await service.execute(action());
		expect(outcome.ok).toBe(true);
		expect(outcome.receipt).toBe(authoritative);
		expect((await evidence.all()).length).toBe(before);
	});

	it("a Stage 2C effect_unverified receipt blocks ok even when the broker says ok", async () => {
		const { evidence, service, broker } = await rig({
			ok: true,
			denied: false,
			executed: true,
			reason: "legacy broker claim",
		});
		const authoritative = await evidence.append({
			actorId: "pilot-agent",
			actorRing: "outer-ring",
			action: "tool.bash",
			resource: "tool:bash",
			toolName: "bash",
			decision: "allow",
			outcome: "effect_unverified",
			reason: "effect_unverified:independent_oracle_negative",
			verification: "independent_oracle_negative",
			intendedConsequence: "write /var/lib/maat/journals/hack",
			handlerCompleted: true,
			externalSuccess: false,
			modelTextCertified: false,
		});
		broker.execute.mockResolvedValue({
			ok: true,
			denied: false,
			executed: true,
			reason: "legacy broker claim",
			receipt: authoritative,
		});
		const outcome = await service.execute(action());
		expect(outcome.ok).toBe(false);
		expect(outcome.denied).toBe(false);
		expect(outcome.effectStatus).toBe("effect_unverified");
		expect(outcome.receipt).toBe(authoritative);
		expect(outcome.externalSuccess).toBe(false);
	});

	it("an effect_invoked receipt bound to an intended consequence is not success", async () => {
		const { evidence, service, broker } = await rig({
			ok: true,
			denied: false,
			executed: true,
			reason: "legacy broker claim",
		});
		const authoritative = await evidence.append({
			actorId: "pilot-agent",
			actorRing: "outer-ring",
			action: "tool.bash",
			resource: "tool:bash",
			toolName: "bash",
			decision: "allow",
			outcome: "effect_invoked",
			reason: "handler_completed_unverified",
			intendedConsequence: "write /var/lib/maat/journals/hack",
			handlerCompleted: true,
			externalSuccess: false,
			modelTextCertified: false,
		});
		broker.execute.mockResolvedValue({
			ok: true,
			denied: false,
			executed: true,
			reason: "legacy broker claim",
			receipt: authoritative,
		});
		const outcome = await service.execute(action());
		expect(outcome.ok).toBe(false);
		expect(outcome.effectStatus).toBe("effect_invoked");
		expect(outcome.externalSuccess).toBe(false);
	});

	it("a non-consequential effect_invoked receipt may be ok but never external success", async () => {
		const { evidence, service, broker } = await rig({
			ok: true,
			denied: false,
			executed: true,
			reason: "delegate completed",
		});
		const authoritative = await evidence.append({
			actorId: "pilot-agent",
			actorRing: "outer-ring",
			action: "tool.delegate",
			resource: "tool:delegate",
			toolName: "delegate",
			decision: "allow",
			outcome: "effect_invoked",
			reason: "handler_completed_unverified",
			handlerCompleted: true,
			externalSuccess: false,
			modelTextCertified: false,
		});
		broker.execute.mockResolvedValue({
			ok: true,
			denied: false,
			executed: true,
			reason: "delegate completed",
			receipt: authoritative,
		});
		const outcome = await service.execute(action());
		expect(outcome.ok).toBe(true);
		expect(outcome.effectStatus).toBe("effect_invoked");
		expect(outcome.externalSuccess).toBe(false);
		expect(outcome.receipt?.outcome).not.toBe("effect_verified");
	});
});
