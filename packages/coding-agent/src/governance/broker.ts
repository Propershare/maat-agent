import { classifyHandlerFailure, type EffectFailureFacts, inspectHandlerResult } from "./effect-failure.js";
import type {
	ExecutionIntentReleaseStore,
	ReleaseClaimExpectation,
	ReleaseClaimResult,
} from "./execution-intent-journal.js";
import type { EvidenceReceipt, GuardWireDecision } from "./index.js";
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

/**
 * Authoritative execution status a Stage 2C composition root may attach to a
 * broker result. Purely additive context for the caller: the broker's own
 * ok/denied remain the release authority, and this object can only ever
 * *weaken* a success claim, never strengthen one.
 */
export interface BrokerExecutionStatus {
	/** effect_verified | effect_unverified | denied | refused (pilot vocabulary). */
	status: string;
	/** Why the status holds (oracle basis / containment denial / gate). */
	basis: string;
	/** Raw governed reason, never a success claim by itself. */
	reason: string;
	attemptId?: string;
	actionId?: string;
	correlationId?: string;
	toolName?: string;
	/** Always false where supplied: model/handler text never certifies an effect. */
	modelTextCertified?: boolean;
}

export interface BrokerResult {
	ok: boolean;
	denied: boolean;
	executed: boolean;
	reason: string;
	result?: unknown;
	/** Set only by a composition root that governs this operation through Stage 2C. */
	executionStatus?: BrokerExecutionStatus;
	/**
	 * Authoritative completion receipt recorded by the composition root for this
	 * operation (Stage 2C effect_invoked/effect_verified/effect_unverified/...).
	 * When present, the service returns THIS receipt instead of minting a legacy
	 * v1 `executed` completion receipt.
	 */
	receipt?: EvidenceReceipt;
	/**
	 * Typed handler failure (refusal causality correction). Present if and only
	 * if the released operation reported failure — by throwing OR by resolving a
	 * failure value. `executed` is always false when this is set, and `denied`
	 * is true only for a pre-effect refusal (`kind: "denied" | "refused"`).
	 */
	failure?: EffectFailureFacts;
	/** true when the failure is a refusal/denial of the operation, not a partial effect. */
	refused?: boolean;
}

/**
 * Additive post-claim hooks for composition roots that wrap a broker release in
 * the Stage 2C execution lifecycle. The hook runs AFTER the durable release
 * claim is committed and BEFORE the effect handler is invoked, so a root can pin
 * the committed claim line for its attempt without owning a second release path
 * (the broker remains the only thing that claims a release). A throwing hook
 * fails the release closed: no effect runs under an unpinned claim.
 */
export interface BrokerExecuteHooks {
	onReleaseClaimed?: (release: ReleaseClaimResult) => void | Promise<void>;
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

	async execute(
		request: BrokerRequest,
		operation: () => Promise<unknown> | unknown,
		hooks?: BrokerExecuteHooks,
	): Promise<BrokerResult> {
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
				reason: `release claim unavailable: ${error instanceof Error ? error.message : String(error)}`,
			};
		}
		if (!release.claimed) {
			return {
				ok: false,
				denied: true,
				executed: false,
				reason: `release claim denied: ${release.reason ?? "no verified durable execution intent claim"}`,
			};
		}
		// The claim is durably committed. A composition root may now pin this
		// exact claim line for its governed attempt. The hook runs strictly
		// BEFORE the effect: if the pin cannot be established the release is
		// denied and no handler runs (the intent stays burned; reconciliation,
		// not a retry, owns the uncertain attempt).
		if (hooks?.onReleaseClaimed) {
			try {
				await hooks.onReleaseClaimed(release);
			} catch (error) {
				return {
					ok: false,
					denied: true,
					executed: false,
					reason: `release claim pin unavailable: ${error instanceof Error ? error.message : String(error)}`,
				};
			}
		}
		try {
			const result = await operation();
			// REFUSAL CAUSALITY (KNOWN-ISSUES KI-1): a handler that signals failure
			// by RETURNING `{ok:false, ...}` never executed. Reading that value as a
			// successful release made a refusal structurally identical to success;
			// the failure is now typed and carried on the result (never `executed`).
			const returnedFailure = inspectHandlerResult(result);
			if (returnedFailure) {
				return {
					ok: false,
					denied: returnedFailure.kind !== "failed",
					executed: false,
					refused: returnedFailure.refused,
					reason: returnedFailure.message,
					result,
					failure: returnedFailure.facts,
				};
			}
			return { ok: true, denied: false, executed: true, reason: "executed once", result };
		} catch (error) {
			// A THROWN handler failure keeps its kind (denied/refused/failed) instead
			// of being reduced to an untyped string: the caller can no longer mistake
			// a refusal for completion, and a refusal is marked denied at its source.
			const failure = classifyHandlerFailure(error);
			return {
				ok: false,
				denied: failure.kind !== "failed",
				executed: false,
				refused: failure.refused,
				reason: failure.message,
				failure: failure.facts,
			};
		}
	}
}
