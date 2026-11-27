import type {
	ExecutionIntentReleaseStore,
	ReleaseClaimExpectation,
	ReleaseClaimResult,
} from "./execution-intent-journal.js";
import type { GuardWireDecision } from "./index.js";
import { type ActionBinding, type ReplayStore, type SecurityConfig, validateActionSecurity } from "./security.js";

export interface BrokerRequest {
	actorId: string;
	actorRing: "inner-ring" | "middle-ring" | "outer-ring";
	toolName: string;
	resource?: string;
	params: unknown;
	actionId: string;
	correlationId: string;
	binding: ActionBinding;
	guardDecision: GuardWireDecision;
	/**
	 * Durable release-claim expectation produced by the Stage 2B intent
	 * handoff (journalExecutionIntentHandoff). Required: the broker release
	 * gate is unconditional and a request without a claim never executes.
	 */
	releaseClaim: ReleaseClaimExpectation;
}

export interface BrokerResult {
	ok: boolean;
	denied: boolean;
	executed: boolean;
	reason: string;
	result?: unknown;
}

export interface BrokerConfig extends SecurityConfig {
	replayStore: ReplayStore;
	/**
	 * Stage 2B durable release store. Every broker release must first claim a
	 * durable execution intent that matches this request. Missing, duplicate,
	 * or uncertain claims deny. The release-claim journal is a different
	 * journal from the action journal used by the security boundary;
	 * conflating the two fails closed. No broker configuration exists without
	 * this store: the release gate is unconditional.
	 */
	releaseStore: ExecutionIntentReleaseStore;
}

/**
 * Isolated, non-production side-effect broker prototype.
 *
 * It validates a signed canonical action envelope and a Guard allow decision
 * before invoking one mock privileged operation. It is not an OS boundary: a
 * caller with the same shell/user can still invoke a privileged function
 * directly.
 */
export class SideEffectBroker {
	constructor(private readonly config: BrokerConfig) {}

	async execute(request: BrokerRequest, operation: () => Promise<unknown> | unknown): Promise<BrokerResult> {
		if (request.guardDecision !== "allow") {
			return { ok: false, denied: true, executed: false, reason: "Guard decision is not allow" };
		}
		if (request.actionId !== request.binding.actionId || request.correlationId !== request.binding.correlationId) {
			return { ok: false, denied: true, executed: false, reason: "action/correlation binding mismatch" };
		}
		const validation = validateActionSecurity(
			{
				actorId: request.actorId,
				toolName: request.toolName,
				resource: request.resource,
				params: request.params,
				security: request.binding,
			},
			request.binding,
			request.actorRing,
			this.config,
		);
		if (!validation.ok) {
			return { ok: false, denied: true, executed: false, reason: validation.reason };
		}
		// Stage 2B unconditional release gate: the broker never invokes the
		// effect handler unless this exact request holds the one durable
		// release claim over its journaled execution intent. Defensive
		// runtime checks stay because socket/HTTP callers supply untrusted
		// JSON even though the type already requires the claim.
		if (!request.releaseClaim || typeof request.releaseClaim !== "object") {
			return { ok: false, denied: true, executed: false, reason: "verified durable release claim required" };
		}
		// The claim must name this exact request. A claim over some other
		// journaled intent can never release this action.
		if (
			request.releaseClaim.intentId !== request.actionId ||
			request.releaseClaim.actionId !== request.actionId ||
			request.releaseClaim.correlationId !== request.correlationId ||
			request.releaseClaim.actorId !== request.actorId ||
			request.releaseClaim.operation !== request.toolName ||
			(request.resource !== undefined &&
				request.resource !== "" &&
				request.releaseClaim.resource !== request.resource)
		) {
			return { ok: false, denied: true, executed: false, reason: "release claim does not match this action" };
		}
		let release: ReleaseClaimResult;
		try {
			release = await this.config.releaseStore.claimRelease(request.releaseClaim);
		} catch (error) {
			return {
				ok: false,
				denied: true,
				executed: false,
				reason: "release claim unavailable: " + (error instanceof Error ? error.message : String(error)),
			};
		}
		if (!release.claimed) {
			return {
				ok: false,
				denied: true,
				executed: false,
				reason: "release claim denied: " + (release.reason ?? "no verified durable execution intent claim"),
			};
		}
		try {
			const result = await operation();
			return { ok: true, denied: false, executed: true, reason: "executed once", result };
		} catch (error) {
			return {
				ok: false,
				denied: false,
				executed: false,
				reason: error instanceof Error ? error.message : String(error),
			};
		}
	}
}
