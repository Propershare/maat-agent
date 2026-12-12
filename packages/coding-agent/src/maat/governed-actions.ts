import { createHash } from "node:crypto";
import type { BrokerExecutionStatus, BrokerRequest, BrokerResult } from "../governance/broker.js";
import type {
	AuthorizedAction,
	EffectOutcome,
	EvidenceReceipt,
	GitMaatEvidenceLog,
	GovernedToolRequest,
	GovernedToolRuntime,
} from "../governance/index.js";
import { receiptCertifiesSuccess, receiptEffectOutcome } from "../governance/index.js";
import {
	buildExecutionIntent,
	type ExecutionIntentJournalAppend,
	type IntentHandoffResult,
	journalExecutionIntentHandoff,
} from "../governance/intent-handoff.js";
import type { ActionBinding } from "../governance/security.js";

export interface BrokerClient {
	execute(request: BrokerRequest): Promise<BrokerResult>;
}

export interface GovernedActionRequest {
	actorId: string;
	toolName: string;
	resource?: string;
	params: unknown;
	security: ActionBinding;
}

export interface GovernedActionOutcome {
	ok: boolean;
	denied: boolean;
	reason: string;
	receipt?: EvidenceReceipt;
	result?: unknown;
	/**
	 * Authoritative execution status when the composition root governed this
	 * operation (pilot). Absent for plain broker paths; never derived from model text.
	 */
	executionStatus?: BrokerExecutionStatus;
	/**
	 * The receipt's five-state effect evidence. Present on every governed
	 * completion; `effect_verified` is the only value that certifies external
	 * success.
	 */
	effectStatus?: EffectOutcome;
	/** True only when the returned receipt carries independently verified success. */
	externalSuccess?: boolean;
}

/**
 * A failed/denied broker result can never certify success. If the composition
 * root contradicts itself (receipt says verified but the result is not ok), the
 * failure path degrades to `effect_uncertain`, never `effect_verified`.
 */
function failureEffectOutcome(receipt?: EvidenceReceipt, executionStatus?: BrokerExecutionStatus): EffectOutcome {
	if (executionStatus) {
		const outcome = receiptEffectOutcome(executionStatus);
		return outcome === "effect_verified" ? "effect_uncertain" : outcome;
	}
	switch (receipt?.outcome) {
		case "effect_unverified":
		case "effect_uncertain":
		case "effect_invoked":
		case "failed":
			return receipt.outcome;
		default:
			return "denied";
	}
}

/**
 * Thin service over the existing GovernedToolRuntime.
 * The broker is a required constructor dependency: there is no direct operation path.
 */
export class GovernedActionService {
	constructor(
		private readonly runtime: GovernedToolRuntime,
		private readonly broker: BrokerClient,
		private readonly intentJournal: ExecutionIntentJournalAppend,
		private readonly evidence?: GitMaatEvidenceLog,
	) {}

	async execute(request: GovernedActionRequest): Promise<GovernedActionOutcome> {
		const authorized: AuthorizedAction = await this.runtime.authorize(this.toGovernedRequest(request));
		if (!authorized.allowed) {
			return {
				ok: false,
				denied: true,
				reason: authorized.reason,
				receipt: authorized.receipt,
			};
		}

		if (!this.broker || typeof this.broker.execute !== "function") {
			const reason = "Security broker is required";
			const receipt = await this.recordBrokerDenial(request, authorized, reason);
			return { ok: false, denied: true, reason, receipt };
		}

		// Stage 2B: a governed effect may only proceed after its execution
		// intent is durable in the journal; the matching release claim is
		// carried to the broker, which claims it immediately before the effect.
		let handoff: IntentHandoffResult;
		try {
			handoff = await journalExecutionIntentHandoff({
				journal: this.intentJournal,
				releaseId: `release-${request.security.actionId}`,
				intent: buildExecutionIntent({
					actionId: request.security.actionId,
					correlationId: request.security.correlationId,
					actorId: request.actorId,
					actorRing: authorized.policy.ring,
					operation: request.toolName,
					resource: request.resource?.trim() ? request.resource : `tool:${request.toolName}`,
					argumentHash: request.security.argumentHash,
					guardDecisionReference: authorized.guard.explanationId ?? `guard:${request.security.actionId}`,
					policyVersion: authorized.guard.policyVersion ?? "unversioned",
					bindingReference: `binding:${createHash("sha256").update(JSON.stringify(request.security)).digest("hex")}`,
				}),
			});
		} catch (error) {
			const reason = `Execution intent journal unavailable: ${error instanceof Error ? error.message : String(error)}`;
			const receipt = await this.recordBrokerDenial(request, authorized, reason);
			return { ok: false, denied: true, reason, receipt };
		}

		const brokerRequest: BrokerRequest = {
			actorId: request.actorId,
			actorRing: authorized.policy.ring,
			toolName: request.toolName,
			resource: request.resource,
			params: request.params,
			actionId: request.security.actionId,
			correlationId: request.security.correlationId,
			binding: request.security,
			guardDecision: authorized.guard.decision,
			releaseClaim: handoff.releaseClaim,
		};

		let brokerResult: BrokerResult;
		try {
			brokerResult = await this.broker.execute(brokerRequest);
		} catch (error) {
			const reason = `Security broker unavailable: ${error instanceof Error ? error.message : String(error)}`;
			const receipt = await this.recordBrokerDenial(request, authorized, reason);
			return { ok: false, denied: true, reason, receipt };
		}

		if (!brokerResult.ok) {
			const receipt =
				brokerResult.receipt ??
				(await this.recordBrokerDenial(request, authorized, brokerResult.reason, brokerResult.executionStatus));
			const effectStatus = failureEffectOutcome(receipt, brokerResult.executionStatus);
			return {
				ok: false,
				denied: brokerResult.denied,
				reason: brokerResult.reason,
				receipt,
				effectStatus,
				externalSuccess: false,
				...(brokerResult.executionStatus ? { executionStatus: brokerResult.executionStatus } : {}),
			};
		}

		const executionStatus = brokerResult.executionStatus;
		if (executionStatus && receiptEffectOutcome(executionStatus) !== "effect_verified") {
			const receipt =
				brokerResult.receipt ??
				(await this.recordBrokerDenial(request, authorized, brokerResult.reason, executionStatus));
			return {
				ok: false,
				denied: executionStatus.status === "denied" || executionStatus.status === "refused",
				reason: executionStatus.reason || brokerResult.reason,
				receipt,
				effectStatus: failureEffectOutcome(receipt, executionStatus),
				externalSuccess: false,
				executionStatus,
			};
		}

		const receipt =
			brokerResult.receipt ?? (await this.runtime.complete(authorized, brokerResult.result, false, executionStatus));
		const effectStatus = executionStatus
			? receiptEffectOutcome(executionStatus)
			: (receipt?.outcome as EffectOutcome | undefined);
		if (!executionStatus && !receiptCertifiesSuccess(receipt)) {
			const failedOutcome = failureEffectOutcome(receipt);
			return {
				ok: false,
				denied: failedOutcome === "denied" || failedOutcome === "failed",
				reason: receipt?.reason || brokerResult.reason,
				receipt,
				effectStatus: failedOutcome,
				externalSuccess: false,
			};
		}
		return {
			ok: true,
			denied: false,
			reason: brokerResult.reason,
			receipt,
			result: brokerResult.result,
			effectStatus,
			externalSuccess: effectStatus === "effect_verified",
			...(executionStatus ? { executionStatus } : {}),
		};
	}

	private toGovernedRequest(request: GovernedActionRequest): GovernedToolRequest {
		return {
			actorId: request.actorId,
			toolName: request.toolName,
			resource: request.resource,
			params: request.params,
			security: request.security,
			actionId: request.security.actionId,
			correlationId: request.security.correlationId,
			argumentHash: request.security.argumentHash,
		};
	}

	private async recordBrokerDenial(
		request: GovernedActionRequest,
		authorized: AuthorizedAction,
		reason: string,
		executionStatus?: BrokerExecutionStatus,
	): Promise<EvidenceReceipt | undefined> {
		if (!this.evidence) return undefined;
		const outcome = failureEffectOutcome(undefined, executionStatus);
		return await this.evidence.append({
			actorId: request.actorId,
			actorRing: authorized.policy.ring,
			action: `tool.${request.toolName}`,
			resource: request.resource ?? "",
			toolName: request.toolName,
			decision: executionStatus ? "allow" : "deny",
			outcome,
			reason,
			verification: executionStatus?.basis ?? "broker_denied",
			handlerCompleted:
				outcome === "effect_unverified" || outcome === "effect_uncertain" || outcome === "effect_invoked",
			externalSuccess: false,
			modelTextCertified: false,
			actionId: request.security.actionId,
			correlationId: request.security.correlationId,
			argumentHash: request.security.argumentHash,
			nonce: request.security.nonce,
			expiresAt: request.security.expiresAt,
		});
	}
}
