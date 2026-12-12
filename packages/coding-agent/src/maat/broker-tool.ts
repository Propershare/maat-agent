import { randomUUID } from "node:crypto";
import type { AgentTool } from "@earendil-works/pi-agent-core";
import type { BrokerExecutionStatus } from "../governance/broker.js";
import type { SecretMaterial } from "../governance/identity-credential.js";
import type { EvidenceReceipt } from "../governance/index.js";
import { computeActionHash, signBinding } from "../governance/security.js";
import type { GovernedActionOutcome, GovernedActionService } from "./governed-actions.js";

/**
 * Authoritative, structured outcome of one governed execution.
 *
 * These states are the ONLY vocabulary the tool layer reports. They are
 * derived from the governed path (Stage 2C status/basis, broker denial, or the
 * service's own infrastructure failures) and are attached to the tool result
 * regardless of any narrative the model produced — model text can never promote
 * or override a status.
 *
 * `observed` exists so a completed OBSERVATION is never reported with the
 * effect vocabulary: an observation proves the observation ran and produced
 * output, and nothing about any external effect.
 *
 * `recorded` / `recalled` do the same for governed MEMORY: a completed write
 * proves the runtime persisted one record under the broker's own identity, and
 * a completed recall proves the caller's own rows were read. Neither is an
 * effect, so neither is ever `verified`.
 *
 * `collected` does the same for governed delegation-result COLLECTION: the
 * broker read the recipient's artifact for a delegation THIS caller dispatched.
 * The artifact's own `state` (pending | completed | failed | uncertain) rides in
 * the basis and the record, and collection is never an effect — so it is never
 * `verified`, whatever the recipient wrote.
 *
 * `written` does the same for governed file AUTHORSHIP: the broker placed the
 * bytes, fsync'd them and independently re-read the artifact (sha256, bytes,
 * mode, owner, link count). That proves the write landed exactly as authorized —
 * it certifies NOTHING about whether the authored content is correct, so the
 * status is `written` (basis `written_artifact_verified`), never `verified`.
 */
export type GovernanceExecutionStatus =
	| "verified"
	| "observed"
	| "recorded"
	| "recalled"
	| "collected"
	| "written"
	| "unverified"
	| "denial"
	| "failure"
	| "uncertainty";

/** Pilot/Stage 2C vocabulary that may prefix a governed reason (`<status>:<basis>`). */
const PILOT_REASON_STATUSES = new Set(["effect_verified", "effect_unverified", "denied", "refused"]);

/** Bases that mean "the outcome could not be established" (unknown, not refuted). */
const UNCERTAIN_BASES = new Set(["no_verification_supplied", "oracle_verified_but_outcome_not_committed"]);

/** Pre-effect infrastructure failures: nothing ran, so no effect can exist. */
const INFRASTRUCTURE_FAILURE =
	/^(Security broker is required|Security broker unavailable|Execution intent journal unavailable|Governance guard unavailable)/;

/** Governance-boundary refusals that arrive as handler errors rather than broker denials. */
const SCOPE_DENIAL = /^(resource outside authorized workspace|operation not allowlisted)/;

/**
 * Broker refusals of a governed OBSERVATION. They are denials (nothing was
 * observed), never failures of an effect: no effect was ever in scope.
 */
const OBSERVE_DENIAL = /^observe_denied/;

/**
 * Broker/composition refusals of a governed MEMORY call. A refusal is a denial:
 * nothing was recorded and nothing was read (no effect was ever in scope).
 */
const MEMORY_DENIAL = /^memory_denied/;

/**
 * Broker/composition refusals of a governed COLLECT. A refusal is a denial:
 * the caller does not own that delegation, the recipient is unknown, the id is
 * malformed — nothing was read.
 */
const COLLECT_DENIAL = /^collect_denied/;

/**
 * Broker/composition refusals of a governed WRITE. A refusal is a denial:
 * nothing was placed (symlink, hardlink, traversal, protected path, peer
 * workspace, overwrite not declared, oversize, quota, unregistered writer).
 */
const WRITE_DENIAL = /^write_denied/;

/**
 * A write whose bytes may be on disk but whose own independent re-read did not
 * confirm them. That is uncertainty, never a completed write.
 */
const WRITE_UNVERIFIED = /^write_unverified/;

/**
 * A governed WRITE whose AUTHORIZATION step was refused (`authorize_refused:<code>`).
 *
 * The broker (or the composition, before it ever asked the broker) refused to
 * mint the single-use authorization, so no byte was ever released: the handler
 * did not place anything. That is a DENIAL — the same zero-effect family as
 * `write_denied` — and it is never a success of any kind.
 */
const WRITE_AUTHORIZE_REFUSED = /^(?:denied:)?authorize_refused(?::|$)/;

/**
 * A governed WRITE that got PAST authorization and could then not be PROVEN:
 *
 *   `local_write_failed:<code>`  the local placement refused or failed (a
 *                                destination substituted after authorization,
 *                                a digest mismatch, an I/O error, or the
 *                                artifact could not be re-observed at all),
 *   `settlement_mismatch`        the broker's single-use burn record did not
 *                                describe the authorization it burned,
 *   `artifact_mismatch`          the independent re-read of the artifact did
 *                                not match the authorized facts.
 *
 * All three mean ONE thing: the CONSEQUENCE COULD NOT BE ESTABLISHED. It does
 * NOT mean the write succeeded, and it does NOT mean it was refused — the bytes
 * may well be on disk. So they map to `uncertainty`, with the reported basis
 * (`local_write_failed:<code>`, `settlement_mismatch`, `artifact_mismatch`) kept
 * verbatim so the exact failing stage stays visible in the fence.
 */
const WRITE_STAGE_UNPROVEN = /^(?:effect_unverified:)?(?:local_write_failed:|settlement_mismatch$|artifact_mismatch$)/;

export interface GovernanceExecutionState {
	status: GovernanceExecutionStatus;
	/** Raw governed reason. Never model text, never a success claim by itself. */
	reason: string;
	/** Oracle/gate basis, when the composition root reported one. */
	basis?: string;
	/** Stage 2C attempt identity, when the composition root governed the attempt. */
	attemptId?: string;
	actionId: string;
	correlationId: string;
	toolName: string;
	/** Always false: model/handler text never certifies an outcome. */
	modelTextCertified: false;
}

/** Split a pilot reason of the form `<status>:<basis>` (never guesses). */
function splitPilotReason(reason: string): { status?: string; basis?: string } {
	const idx = reason.indexOf(":");
	if (idx <= 0) return {};
	const head = reason.slice(0, idx);
	if (!PILOT_REASON_STATUSES.has(head)) return {};
	return { status: head, basis: reason.slice(idx + 1) };
}

/**
 * Map a governed result onto the five-state vocabulary.
 *
 * Ordering matters and is fail-closed:
 *   1. an ok result is `verified` — the governed path only returns ok after the
 *      independent oracle committed the effect;
 *   2. an explicit pilot status wins over text heuristics;
 *   2b. a governed WRITE names its own stage: `authorize_refused:*` is a denial
 *      (nothing was placed) and `local_write_failed:*` / `settlement_mismatch` /
 *      `artifact_mismatch` are `uncertainty` (the consequence could not be
 *      established). Neither is ever a success;
 *   3. `effect_unverified` splits into `unverified` (the oracle positively
 *      refuted the declared consequence) and `uncertainty` (outcome unknown or
 *      not committed);
 *   3b. a PRE-EXECUTION `refused` status is a `denial`: no trusted declaration
 *      existed, so nothing was released and the handler never ran;
 *   4. pre-effect infrastructure errors are `failure`;
 *   5. any remaining refusal is `denial`; everything else is `failure`.
 */
export function deriveGovernanceExecutionStatus(input: {
	ok: boolean;
	denied?: boolean;
	reason: string;
	pilot?: BrokerExecutionStatus;
}): { status: GovernanceExecutionStatus; basis?: string } {
	const reason = typeof input.reason === "string" ? input.reason : "";
	const parsed = splitPilotReason(reason);
	const basis = input.pilot?.basis ?? parsed.basis;
	const pilotStatus = input.pilot?.status ?? parsed.status;

	if (input.ok) return { status: "verified", basis };
	if (pilotStatus === "effect_verified") return { status: "verified", basis };
	// 2b. A governed WRITE reports its OWN failing stage, and that stage — never
	//     the message text and never model prose — decides between the two
	//     honest answers:
	//       authorize_refused:<code>     -> DENIAL. Nothing was placed: no
	//                                       authorization was released.
	//       local_write_failed:<code>    -> UNCERTAINTY. Bytes may be on disk;
	//       settlement_mismatch             the consequence could not be
	//       artifact_mismatch               established (it is NOT success).
	//     Both keep the reported basis verbatim, so the fence still names the
	//     exact stage/code that failed. Neither is ever `verified`.
	if (WRITE_AUTHORIZE_REFUSED.test(reason) || (basis !== undefined && WRITE_AUTHORIZE_REFUSED.test(basis))) {
		return { status: "denial", basis };
	}
	if (WRITE_STAGE_UNPROVEN.test(reason) || (basis !== undefined && WRITE_STAGE_UNPROVEN.test(basis))) {
		return { status: "uncertainty", basis };
	}
	if (pilotStatus === "denied") return { status: "denial", basis };
	// PRE-EXECUTION refusal: no trusted declaration authorized the effect, so the
	// handler never ran. It is a denial (nothing happened), but its basis keeps the
	// gate visible so a refusal is never confused with an unverified attempt.
	if (pilotStatus === "refused") {
		return { status: "denial", basis: basis ?? "pre_execution_authorization_gate:no_trusted_declaration" };
	}
	if (pilotStatus === "effect_unverified") {
		const uncertain = basis !== undefined && UNCERTAIN_BASES.has(basis);
		return { status: uncertain ? "uncertainty" : "unverified", basis };
	}
	if (INFRASTRUCTURE_FAILURE.test(reason)) return { status: "failure", basis };
	if (SCOPE_DENIAL.test(reason)) return { status: "denial", basis };
	if (OBSERVE_DENIAL.test(reason)) return { status: "denial", basis };
	if (MEMORY_DENIAL.test(reason)) return { status: "denial", basis };
	if (COLLECT_DENIAL.test(reason)) return { status: "denial", basis };
	if (WRITE_DENIAL.test(reason)) return { status: "denial", basis };
	if (WRITE_UNVERIFIED.test(reason)) return { status: "uncertainty", basis };
	if (input.denied) return { status: "denial", basis };
	return { status: "failure", basis };
}

/**
 * Typed failure carrying the authoritative status. The message keeps the raw
 * governed reason verbatim (harnesses match on it, e.g. `/effect_unverified/`)
 * prefixed with the derived state so the model sees a machine-readable outcome
 * rather than prose it might reinterpret.
 */
export class GovernanceExecutionError extends Error {
	readonly governance: GovernanceExecutionState;
	readonly denied: boolean;
	readonly receipt?: EvidenceReceipt;
	constructor(state: GovernanceExecutionState, options: { denied: boolean; receipt?: EvidenceReceipt }) {
		super(`${state.status}: ${state.reason}`);
		this.name = "GovernanceExecutionError";
		this.governance = state;
		this.denied = options.denied;
		if (options.receipt) this.receipt = options.receipt;
	}
	get status(): GovernanceExecutionStatus {
		return this.governance.status;
	}
}

/** Build the authoritative state from the governed outcome (never from model text). */
function toState(
	outcome: GovernedActionOutcome,
	context: { actionId: string; correlationId: string; toolName: string },
): GovernanceExecutionState {
	const pilot = outcome.executionStatus;
	const derived = deriveGovernanceExecutionStatus({
		ok: outcome.ok,
		denied: outcome.denied,
		reason: outcome.reason,
		...(pilot ? { pilot } : {}),
	});
	// `ok` means the governed operation completed, not that an external effect
	// was verified. Only an explicit effect_verified result may say `verified`;
	// a non-consequential completion (delegate, observation, etc.) is unverified.
	const status = outcome.ok && outcome.externalSuccess !== true ? "unverified" : derived.status;
	return {
		status,
		reason: outcome.reason,
		...(derived.basis !== undefined
			? { basis: derived.basis }
			: !outcome.ok && outcome.effectStatus !== undefined
				? { basis: outcome.effectStatus }
				: {}),
		...(pilot?.attemptId ? { attemptId: pilot.attemptId } : {}),
		actionId: context.actionId,
		correlationId: context.correlationId,
		toolName: context.toolName,
		modelTextCertified: false,
	};
}

export interface BrokerAgentToolOptions {
	service: GovernedActionService;
	actorId: string;
	/** The caller's identity secret: BYTES (see governance/identity-credential). */
	secret: SecretMaterial;
	name: string;
	label: string;
	description: string;
	parameters: AgentTool["parameters"];
	resource?: string;
	/**
	 * Observation-only operation (read-only, no external consequence). A
	 * completed call is reported as `observed`, never `verified`, and the
	 * authoritative state records that the result certifies no effect.
	 */
	observation?: boolean;
	/**
	 * Governed MEMORY operation (`op=write|recall`). A completed write is
	 * reported as `recorded`, a completed recall as `recalled` — never
	 * `verified`: the record is runtime state, not an external effect.
	 */
	memory?: boolean;
	/**
	 * Governed delegation-result COLLECTION (`{delegationId}` -> broker
	 * `delegate.collect`). A completed collection is reported as `collected`,
	 * never `verified`: the recipient's artifact is data, not an external effect.
	 */
	collect?: boolean;
	/**
	 * Governed file AUTHORSHIP (`{path, content, overwrite?}` -> broker
	 * `write_file`). A completed write is reported as `written` (basis
	 * `written_artifact_verified`), never `verified`: the broker proved the bytes
	 * were placed and re-read, not that the authored content is correct.
	 */
	writeFile?: boolean;
}

/** AgentTool that enters the mandatory GovernedActionService broker path. */
export function createBrokerAgentTool(options: BrokerAgentToolOptions): AgentTool {
	const tool = {
		name: options.name,
		label: options.label,
		description: options.description,
		parameters: options.parameters,
		async execute(_toolCallId: string, params: unknown) {
			const resource = options.resource ?? "";
			const now = Date.now();
			const unsigned = {
				actionId: randomUUID(),
				correlationId: randomUUID(),
				nonce: randomUUID(),
				issuedAt: now,
				expiresAt: now + 5000,
				argumentHash: computeActionHash(options.name, resource, params),
				actorId: options.actorId,
			};
			const security = { ...unsigned, signature: signBinding(unsigned, options.secret) };
			const result = await options.service.execute({
				actorId: options.actorId,
				toolName: options.name,
				resource,
				params,
				security,
			});
			const context = {
				actionId: unsigned.actionId,
				correlationId: unsigned.correlationId,
				toolName: options.name,
			};
			const state = toState(result, context);
			if (options.observation === true) {
				// Observation vocabulary: a completed observation is `observed`; a
				// refusal keeps its denial/uncertainty classification. It is NEVER
				// promoted to `verified`, whatever the text says.
				if (result.ok) {
					state.status = "observed";
					state.basis = state.basis ?? "observation_completed";
				}
				state.modelTextCertified = false;
			}
			if (options.memory === true) {
				// Memory vocabulary: a completed write is `recorded`; a completed
				// recall is `recalled`. Neither is EVER `verified` — a memory call
				// records runtime state and certifies no external effect.
				if (result.ok) {
					const op = (params as { op?: unknown } | null)?.op;
					state.status = op === "recall" ? "recalled" : "recorded";
					state.basis = state.basis ?? (op === "recall" ? "memory_scoped" : "memory_persisted");
				}
				state.modelTextCertified = false;
			}
			if (options.collect === true) {
				// Collection vocabulary: a completed collection is `collected`. It is
				// NEVER `verified` — the record only says which of pending / completed /
				// failed / uncertain holds for the recipient's artifact, and its basis
				// carries that state so "pending" can never be read as a result.
				if (result.ok) {
					const recordState = (result.result as { collect?: { state?: unknown } } | undefined)?.collect?.state;
					state.status = "collected";
					state.basis = state.basis ?? `collect_${typeof recordState === "string" ? recordState : "unknown"}`;
				}
				state.modelTextCertified = false;
			}
			if (options.writeFile === true) {
				// Authorship vocabulary: a completed write is `written` with the basis
				// that the artifact was independently re-read. It is NEVER `verified`:
				// placing bytes correctly says nothing about whether the content is
				// right, useful or safe to execute.
				if (result.ok) {
					state.status = "written";
					state.basis = "written_artifact_verified";
				}
				state.modelTextCertified = false;
			}
			if (!result.ok) {
				// Structured, typed and authoritative: the status travels on the error so
				// no caller parses prose, and the raw reason stays in the message so a
				// refusal can never be laundered into a success claim.
				throw new GovernanceExecutionError(state, {
					denied: result.denied,
					...(result.receipt ? { receipt: result.receipt } : {}),
				});
			}
			return {
				content: [{ type: "text" as const, text: JSON.stringify(result.result) }],
				details: { receipt: result.receipt, governance: state },
			};
		},
	} satisfies AgentTool;
	return tool;
}
