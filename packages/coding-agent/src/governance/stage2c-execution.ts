/**
 * Stage 2C governed execution layer — MAAT governance
 *
 * Stage 2C item F: the composition path that puts an effect behind the
 * full accountability stack. The order is fixed by design §3.4 and is
 * fsync-committed step by step:
 *
 *   1. ARJ reserve/join          (fence starts; I-3)
 *   2. Stage 2B claimRelease     (UNCHANGED; supplied by the caller/broker; I-14)
 *   3. ARJ lease_acquire         (epoch E; holder-owned lease, §8.2)
 *   4. EOJ attempt_started       (FIRST ack for attemptId; effect never starts earlier; I-2)
 *   5. effect                    (the only place user code runs)
 *   6. evidence pair -> EOJ attempt_succeeded (I-9) | attempt_failed(+uncertain if impure; I-6)
 *      ARJ appendOutcomeRef      (shared index, §3.5)
 *   7. lease_release, then reservation resolve only when a terminal lawful state exists
 *
 * Recovery never lives here: this layer executes; reconciliation and
 * outcome observation (recovery.ts) are separate actors (I-5, I-11, I-12).
 */
import { randomBytes } from "node:crypto";
import {
	type ActionReservationJournal,
	computeLogicalIdentity,
	currentLeaseOwnerToken,
	type ReservationLogicalIdentity,
} from "./action-reservation-journal.js";
import type { EojEffectClass, ExecutionOutcomeJournal } from "./execution-outcome-journal.js";
import { classifyHandlerFailure, inspectHandlerResult } from "./effect-failure.js";
import type { SecretMaterial } from "./identity-credential.js";
import type { AgentRing, EvidenceReceipt, GitMaatEvidenceLog } from "./index.js";
import { deriveEvidenceBindingHash } from "./index.js";
import type { ActionBinding } from "./security.js";

export interface Stage2CExecuteDescriptor {
	/** Signed Stage 2B binding for THIS execution (identity fields only are journaled). */
	binding: ActionBinding;
	/** Registered effect class: pure effects may close cleanly (I-6/AT-18). */
	effectClass: EojEffectClass;
	/** Caller-declared idempotency. Impure + unknown MUST NOT claim safe retry. */
	idempotent: boolean;
	/** Operation name for the logical identity (falls back to binding action kind). */
	operation?: string;
	/** Resource for the logical identity; defaults to binding.actionId. */
	resource?: string;
	/** Stage 2B release identity for the pairing (I-9 exact binding). */
	releaseId?: string;
	/** Attempt id reuse (same-attempt resume after release-unacked, I-10). Fresh when omitted. */
	attemptId?: string;
	/**
	 * Evidence identity for the receipt pair (§6.1). The signed Stage 2B
	 * ActionBinding carries no ring/action/resource/toolName, so the broker
	 * supplies them here; the layer refuses to invent them.
	 */
	evidence: Stage2CEvidenceIdentity;
	/**
	 * GE-12 remediation — effect-specific evidence contract. Binds the intended
	 * consequence to the authorized action/attempt/provenance and establishes how
	 * (if at all) the external effect is verified. WITHOUT this contract a handler
	 * return is recorded only as `effect_invoked` (completion) and the attempt
	 * closes UNCERTAIN — never a success claim.
	 */
	effectVerification?: EffectEvidenceContract;
}

/** Result of an independent effect oracle observing external state. */
export interface EffectVerificationOutcome {
	/** true ONLY when the intended consequence is objectively observed. */
	verified: boolean;
	/**
	 * Explicit three-state verdict (refusal causality correction). Absent means
	 * legacy two-state behaviour; when present, `"verified"` is required for a
	 * success claim and `"uncertain"` forces the attempt to close UNCERTAIN even
	 * if `verified` was set by mistake.
	 */
	outcome?: "verified" | "unverified" | "uncertain";
	/** Machine-readable reason for an unverified/uncertain verdict. */
	code?: string;
	/** Facts the oracle actually observed (recorded verbatim; never trusted as truth). */
	observed?: Record<string, unknown>;
	/** Human/system detail for audit. */
	detail?: string;
}

/**
 * Effect-specific evidence contract (GE-12). Distinguishes, for a governed
 * effect, the five states a handler return can NOT collapse together:
 *   handler invoked → handler completed → observed external effect →
 *   independently verified external success → unknown external outcome.
 */
export interface EffectEvidenceContract {
	/** What MUST hold after a successful effect (binds the intended consequence). */
	intendedConsequence: string;
	/**
	 * Independent oracle supplied by the COMPOSITION ROOT (never the handler). It
	 * observes external state to establish whether the intended consequence holds.
	 * Return verified:true ONLY on objective observation. If omitted, external
	 * success cannot be established and the attempt closes uncertain.
	 */
	verify?: () => Promise<EffectVerificationOutcome> | EffectVerificationOutcome;
	/**
	 * Explicit declaration that this effect has NO external consequence (pure,
	 * in-process computation). A handler return then legitimately completes the
	 * computation — recorded honestly as `in_process_declared`, NOT as an
	 * externally verified success. Must be explicit; never inferred from effectClass.
	 */
	inProcess?: boolean;
}

export interface Stage2CEvidenceIdentity {
	actorRing: AgentRing;
	action: string;
	resource: string;
	toolName: string;
	/** Optional policy version stamped on the receipt pair. */
	policyVersion?: string;
}

export interface Stage2CExecuteResult {
	ok: boolean;
	denied: boolean;
	reason: string;
	logicalIdentity?: string;
	attemptId?: string;
	epoch?: number;
	evidencePair?: EvidenceReceipt[];
	error?: string;
	/** Whatever the effect returned (only present when the effect ran). */
	result?: unknown;
}

export interface Stage2CLayerOptions {
	reservationJournal: ActionReservationJournal;
	outcomeJournal: ExecutionOutcomeJournal;
	evidenceLog: GitMaatEvidenceLog;
	/**
	 * Composition-root secret (§6.1): ONLY used here to derive the HMAC evidence
	 * binding hash. Never journaled, never handed to reconcilers or verifiers.
	 */
	identitySecret: SecretMaterial;
	/** Default lease lifetime for holder-owned leases (§8.2). */
	leaseExpiryMs?: number;
	/** Liveness owner fields recorded on lease_acquire (defaults to this process). */
	ownerPid?: number;
	ownerProcessStartTimeMs?: number;
}

export class Stage2CGovernedExecutionLayer {
	private readonly leaseExpiryMs: number;
	private readonly ownerPid?: number;
	private readonly ownerProcessStartTimeMs?: number;
	private readonly claimPins = new Map<string, string>();

	constructor(private readonly options: Stage2CLayerOptions) {
		this.leaseExpiryMs = options.leaseExpiryMs ?? 60_000;
		this.ownerPid = options.ownerPid;
		this.ownerProcessStartTimeMs = options.ownerProcessStartTimeMs;
	}

	/**
	 * Lease owner identity recorded on lease_acquire (§8.2). Defaults to THIS
	 * process, resolved through the journal's own start-token primitive
	 * (`currentLeaseOwnerToken` -> /proc/<pid>/stat field 22, clock ticks since
	 * boot). A wall-clock estimate (`Date.now() - uptime`) is a different unit
	 * and would never satisfy defaultReservationLivenessProbe, so every lease
	 * written with it reads as dead — including to its own holder — which makes
	 * EOJ attempt_started acks fail with `no_live_lease`.
	 */
	private async resolveOwnerToken(): Promise<{ pid: number; processStartTimeMs: number }> {
		const token = await currentLeaseOwnerToken();
		return {
			pid: this.ownerPid ?? token.pid,
			processStartTimeMs: this.ownerProcessStartTimeMs ?? token.processStartTimeMs,
		};
	}

	logicalIdentityFor(descriptor: {
		binding: ActionBinding;
		operation?: string;
		resource?: string;
	}): ReservationLogicalIdentity {
		return {
			actorId: descriptor.binding.actorId,
			operation: descriptor.operation ?? `tool:${descriptor.binding.actionId.split(":")[0] ?? "action"}`,
			resource: descriptor.resource ?? descriptor.binding.actionId,
			argumentHash: descriptor.binding.argumentHash,
		};
	}

	/**
	 * The Stage 2B claim line is the authority pin for an attempt (§8.3
	 * authorizeMapping). The composition root calls this right after a
	 * committed claimRelease; absent a pin the success gate fails closed (I-9).
	 */
	pinClaim(input: { identity: ReservationLogicalIdentity; attemptId: string; claimLineHash: string }): void {
		this.claimPins.set(`${computeLogicalIdentity(input.identity)}:${input.attemptId}`, input.claimLineHash);
	}

	/**
	 * Run one effect under the full stack. `operation` is user code and runs
	 * ONLY after the ack (step 4) committed. A throw follows the P6 rule:
	 * impure effects never close cleanly (I-6).
	 */
	async execute(
		descriptor: Stage2CExecuteDescriptor,
		operation: () => Promise<unknown> | unknown,
	): Promise<Stage2CExecuteResult> {
		const arj = this.options.reservationJournal;
		const eoj = this.options.outcomeJournal;
		const evidence = this.options.evidenceLog;
		const identity = this.logicalIdentityFor(descriptor);
		const logicalIdentity = computeLogicalIdentity(identity);
		const attemptId =
			descriptor.attemptId ?? `attempt:${descriptor.binding.actionId}:${randomBytes(8).toString("hex")}`;
		const bindingReference = JSON.stringify(descriptor.binding);

		// 1. reserve/join — the fence starts (I-3)
		const reservation = await arj.reserve({ logicalIdentity, attemptId, identity });
		if (!reservation.appended && !reservation.duplicate) {
			return this.denied(`reservation:${reservation.reason ?? "denied"}`, logicalIdentity, attemptId);
		}

		// 3. lease_acquire (epoch E)
		const leaseTokenHash = randomBytes(32).toString("hex");
		const leaseOwner = await this.resolveOwnerToken();
		const lease = await arj.acquireLease({
			logicalIdentity,
			attemptId,
			leaseTokenHash,
			ownerPid: leaseOwner.pid,
			ownerProcessStartTimeMs: leaseOwner.processStartTimeMs,
			leaseExpiryMs: this.leaseExpiryMs,
		});
		if (!lease.appended && !lease.duplicate) {
			return this.denied(`lease:${lease.reason ?? "denied"}`, logicalIdentity, attemptId);
		}
		const epoch = lease.record?.epoch ?? 1;

		// Evidence pairing fields (AT-19): built BEFORE the ack gate so every outcome
		// path, including a gate denial, can record an auditable evidence pair.
		const bindingHash = deriveEvidenceBindingHash(this.options.identitySecret, descriptor.binding);
		const pairFields = {
			attemptId,
			epoch,
			bindingHash,
			logicalIdentity,
			actionId: descriptor.binding.actionId,
			correlationId: descriptor.binding.correlationId,
			argumentHash: descriptor.binding.argumentHash,
			nonce: descriptor.binding.nonce,
			policyVersion: descriptor.evidence.policyVersion,
		};
		const evidenceIdentity = {
			actorId: descriptor.binding.actorId,
			actorRing: descriptor.evidence.actorRing,
			action: descriptor.evidence.action,
			resource: descriptor.evidence.resource,
			toolName: descriptor.evidence.toolName,
		};

		// 4. EOJ attempt_started -- the pre-execution acknowledgment gate (I-1).
		// I-1 (owner ruling 2026-11-28): acknowledgment MUST be durably CONFIRMED
		// before any handler executes. A failed append (throw, or a structured denial
		// without a confirmed duplicate) is a failed gate: no journal probe may
		// resurrect the ack -- record visibility and hash-chain integrity do NOT
		// establish durable acknowledgment -- and no later uncertainty classification
		// substitutes for this gate. Required behavior: unconfirmed durable execution
		// authorization -> NO handler execution (AT-26). The attempt unwinds: gate-
		// failure evidence pair recorded, lease released, structured denial returned.
		// A later retry is a NEW attempt re-established through the full gate.
		let ack: Awaited<ReturnType<ExecutionOutcomeJournal["appendAttemptStarted"]>>;
		try {
			ack = await eoj.appendAttemptStarted({
				logicalIdentity,
				attemptId,
				epoch,
				releaseId: descriptor.releaseId,
				bindingReference,
			});
		} catch {
			const gatePair = await this.gateFailurePair(
				evidence,
				{
					...evidenceIdentity,
					decision: "allow",
					outcome: "authorized",
					reason: "stage2c_execute_preauthorized",
					...pairFields,
				},
				{
					...evidenceIdentity,
					decision: "deny",
					outcome: "denied",
					reason: "stage2c_gate_ack_write_failed",
					...pairFields,
				},
			);
			await arj.releaseLease({ logicalIdentity, attemptId, epoch, leaseTokenHash }).catch(() => undefined);
			return this.denied("ack:journal_write_failed", logicalIdentity, attemptId, epoch, gatePair);
		}
		if (!ack.appended && !(ack.duplicate && ack.committed === true)) {
			// A duplicate attempt_started counts as an acknowledgment ONLY when its
			// commit marker proves it was durably committed. Chain-visible bytes from
			// a failed synchronization are history, not an acknowledgment (I-1/AT-26).
			const gatePair = await this.gateFailurePair(
				evidence,
				{
					...evidenceIdentity,
					decision: "allow",
					outcome: "authorized",
					reason: "stage2c_execute_preauthorized",
					...pairFields,
				},
				{
					...evidenceIdentity,
					decision: "deny",
					outcome: "denied",
					reason: "stage2c_gate_ack_not_durably_committed",
					...pairFields,
				},
			);
			await arj.releaseLease({ logicalIdentity, attemptId, epoch, leaseTokenHash }).catch(() => undefined);
			return this.denied(
				`ack:${ack.reason ?? (ack.duplicate ? "duplicate_not_durably_committed" : "journal_gate_denied")}`,
				logicalIdentity,
				attemptId,
				epoch,
				gatePair,
			);
		}

		// Keep the lease alive across a slow effect (§8.1: the holder extends;
		// a crash simply stops extending and the lease expires).
		const extendTimer = setInterval(
			() => {
				void arj.extendLease({ logicalIdentity, attemptId, epoch, leaseTokenHash }).catch(() => undefined);
			},
			Math.max(1_000, Math.floor(this.leaseExpiryMs / 4)),
		);

		// Evidence receipts recorded for this attempt so far (AT-20: an
		// exception path must still surface what IS on disk for reconcile).
		const receipts: EvidenceReceipt[] = [];
		try {
			// 5. effect — the ONLY user code site
			const authorize = await evidence.append({
				...evidenceIdentity,
				decision: "allow",
				outcome: "authorized",
				reason: "stage2c_execute_authorized",
				...pairFields,
			});
			if (authorize?.hash) receipts.push(authorize);

			const result = await operation();

			// 5a. HANDLER RESULT IS INSPECTED (refusal causality, KNOWN-ISSUES KI-1).
			// A handler that signals failure by RETURNING a failure object (the
			// governed write's `{ok:false,denied:false,executed:false,reason:
			// "authorize:overwrite_not_declared..."}`) did NOT execute. Treating
			// that value as completion is what let a refusal become a verified
			// execution, so it is re-raised here as a TYPED failure and follows the
			// failure path: never `effect_invoked`, never a success claim.
			const returnedFailure = inspectHandlerResult(result);
			if (returnedFailure) throw returnedFailure;

			// 5b. Handler COMPLETED (returned without throwing and without a failure value).
			// A return is NOT external success (GE-12 remediation). Record only the
			// facts actually established, and resolve the five-state distinction:
			//   handler invoked → handler completed → observed external effect →
			//   independently verified external success → unknown external outcome.
			const contract = descriptor.effectVerification;
			const consequenceFields = contract ? { intendedConsequence: contract.intendedConsequence } : {};
			// AUTHORITY (GE-12): an in-process declaration is valid ONLY for a PURE
			// (no external consequence) effect. A CONSEQUENTIAL (impure) operation may
			// NOT bypass verification via `inProcess` — such a declaration is refused,
			// and the attempt closes UNCERTAIN unless an independent oracle verifies it.
			const inProcessValid = !!contract?.inProcess && descriptor.effectClass === "pure";
			// Always record the ONE unconditional fact a return establishes: the
			// handler COMPLETED. Never "executed"/external success.
			const invoked = await evidence.append({
				...evidenceIdentity,
				decision: "allow",
				outcome: "effect_invoked",
				reason: "stage2c_handler_completed",
				verification: inProcessValid
					? "in_process_declared"
					: contract?.inProcess
						? "in_process_refused_impure"
						: "pending",
				...consequenceFields,
				...pairFields,
			});
			if (invoked?.hash) receipts.push(invoked);

			let verified = false;
			let basis = "no_verification_supplied";
			let completionReceipt: EvidenceReceipt = invoked;
			if (inProcessValid) {
				// Explicit, recorded declaration: pure in-process computation, no
				// external consequence. Completion IS the result; NOT external success.
				verified = true;
				basis = "in_process_declared";
			} else if (contract?.verify) {
				// Independent oracle (composition-root supplied) observes external state.
				let oracle: EffectVerificationOutcome | undefined;
				try {
					oracle = await contract.verify();
				} catch {
					oracle = undefined;
				}
				// A three-state oracle is authoritative when it names its verdict: a
				// contradictory `verified:true` + `outcome:"uncertain"|"unverified"`
				// fails closed (never a success claim).
				const oracleUncertain = oracle?.outcome === "uncertain";
				if (oracle?.verified === true && (oracle.outcome === undefined || oracle.outcome === "verified")) {
					verified = true;
					basis = "independent_oracle";
					completionReceipt = await evidence.append({
						...evidenceIdentity,
						decision: "allow",
						outcome: "effect_verified",
						reason: "stage2c_effect_independently_verified",
						verification: basis,
						...consequenceFields,
						...pairFields,
					});
				} else if (oracleUncertain) {
					// Causation could NOT be established (pre-existing artifact, unbound
					// observation, timestamps that do not follow the attempt). The honest
					// record is an explicit THIRD state — never success, never a clean
					// failure claim that would imply the effect certainly did not happen.
					basis = `oracle_uncertain:${oracle?.code ?? "unclassified"}`;
					completionReceipt = await evidence.append({
						...evidenceIdentity,
						decision: "deny",
						outcome: "effect_uncertain",
						reason: `stage2c_effect_uncertain:${oracle?.code ?? "unclassified"}`,
						verification: "independent_oracle_uncertain",
						...consequenceFields,
						...pairFields,
					});
				} else {
					basis = oracle ? "independent_oracle_negative" : "oracle_error";
					completionReceipt = await evidence.append({
						...evidenceIdentity,
						decision: "deny",
						outcome: "effect_unverified",
						reason: `stage2c_effect_unverified:${basis}`,
						verification: basis,
						...consequenceFields,
						...pairFields,
					});
				}
			} else {
				// No usable verification: either no contract, or an inProcess
				// declaration REFUSED because the effect is consequential (impure).
				// The external outcome CANNOT be established → uncertain.
				basis = contract?.inProcess ? "in_process_refused_impure" : "no_verification_supplied";
				completionReceipt = await evidence.append({
					...evidenceIdentity,
					decision: "deny",
					outcome: "effect_unverified",
					reason: `stage2c_effect_unverified:${basis}`,
					verification: basis,
					...pairFields,
				});
			}
			if (completionReceipt !== invoked && completionReceipt?.hash) receipts.push(completionReceipt);

			// 6. claim pin (unchanged ordering): an attempt without a Stage 2B claim
			// line may never close as success; close uncertain (release_unacked_timeout).
			const claimLineHash = this.claimPins.get(`${logicalIdentity}:${attemptId}`) ?? "";
			if (!claimLineHash) {
				clearInterval(extendTimer);
				const uncertain = await eoj.appendAttemptUncertain({
					logicalIdentity,
					attemptId,
					epoch,
					reasonCode: "release_unacked_timeout",
					releaseId: descriptor.releaseId,
					bindingReference,
				});
				await this.projectOutcome(
					arj,
					logicalIdentity,
					uncertain,
					"attempt_uncertain",
					attemptId,
					epoch,
					descriptor,
				);
				await arj.releaseLease({ logicalIdentity, attemptId, epoch, leaseTokenHash });
				return {
					ok: false,
					denied: true,
					reason: "claim_pin_missing",
					logicalIdentity,
					attemptId,
					epoch,
					evidencePair: receipts,
					result,
				};
			}

			// 6b. No external success without independent verification (GE-12). If the
			// effect was neither independently verified nor explicitly in-process, the
			// external outcome is UNKNOWN: close UNCERTAIN — never claim success, never
			// auto-retry (reconciliation is a separate actor; I-5/I-11).
			if (!verified) {
				clearInterval(extendTimer);
				const uncertain = await eoj.appendAttemptUncertain({
					logicalIdentity,
					attemptId,
					epoch,
					reasonCode: "external_effect_unverified",
					releaseId: descriptor.releaseId,
					bindingReference,
				});
				await this.projectOutcome(
					arj,
					logicalIdentity,
					uncertain,
					"attempt_uncertain",
					attemptId,
					epoch,
					descriptor,
				);
				await arj.releaseLease({ logicalIdentity, attemptId, epoch, leaseTokenHash });
				return {
					ok: false,
					denied: false,
					reason: "external_effect_unverified",
					logicalIdentity,
					attemptId,
					epoch,
					evidencePair: receipts,
					result,
				};
			}

			const pair = [authorize, completionReceipt as EvidenceReceipt];

			const succeeded = await eoj.appendAttemptSucceeded({
				logicalIdentity,
				attemptId,
				epoch,
				evidenceRefs: pair.map((receipt) => receipt.hash),
				evidencePairHashes: pair.map((receipt) => receipt.hash),
				claimLineHash,
			});
			if (!succeeded.appended && !(succeeded.duplicate && succeeded.committed === true)) {
				clearInterval(extendTimer);
				// The success gate failed: uncertainty, never a clean failure. A
				// duplicate success record counts ONLY with its commit marker
				// (I-1/AT-26 durable-commit discipline).
				const uncertain = await eoj.appendAttemptUncertain({
					logicalIdentity,
					attemptId,
					epoch,
					reasonCode: "release_unacked_timeout",
					releaseId: descriptor.releaseId,
					bindingReference,
				});
				await this.projectOutcome(
					arj,
					logicalIdentity,
					uncertain,
					"attempt_uncertain",
					attemptId,
					epoch,
					descriptor,
				);
				await arj.releaseLease({ logicalIdentity, attemptId, epoch, leaseTokenHash });
				return {
					ok: false,
					denied: true,
					reason: `success_gate:${succeeded.reason ?? (succeeded.duplicate ? "duplicate_not_durably_committed" : "denied")}`,
					logicalIdentity,
					attemptId,
					epoch,
					evidencePair: pair,
					result,
				};
			}
			await this.projectOutcome(arj, logicalIdentity, succeeded, "attempt_succeeded", attemptId, epoch, descriptor);

			// 7. lease_release, then resolve (a terminal lawful state exists)
			await arj.releaseLease({ logicalIdentity, attemptId, epoch, leaseTokenHash });
			await arj.resolve({ logicalIdentity, attemptId, terminalClass: "succeeded" });

			return {
				ok: true,
				denied: false,
				reason: "succeeded",
				logicalIdentity,
				attemptId,
				epoch,
				evidencePair: pair,
				result,
			};
		} catch (error) {
			clearInterval(extendTimer);
			// P6 / I-6: an impure exception => uncertainty, never closure.
			// Refusal causality (KI-1): a refusal keeps its own kind. It was
			// definitively NOT invoked, so it is recorded as a refusal — but an
			// IMPURE attempt still closes UNCERTAIN (never a success claim, never
			// an auto-retry), exactly like any other mid-effect failure.
			const failure = classifyHandlerFailure(error);
			const errorText = failure.message;
			const uncertainReason: "handler_refused" | "impure_exception" | undefined = failure.refused
				? "handler_refused"
				: descriptor.effectClass === "impure"
					? "impure_exception"
					: undefined;
			const failed = await eoj
				.appendAttemptFailed({
					logicalIdentity,
					attemptId,
					epoch,
					effectClass: descriptor.effectClass,
					reasonCode: uncertainReason,
				})
				.catch(() => undefined);
			await evidence
				.append({
					...evidenceIdentity,
					decision: "deny",
					outcome: failure.refused ? "denied" : "failed",
					reason: errorText,
					verification: failure.refused ? `handler_${failure.kind}` : "handler_failed",
					...pairFields,
				})
				.catch(() => undefined);
			if (descriptor.effectClass === "impure" || !descriptor.idempotent) {
				const uncertain = await eoj.appendAttemptUncertain({
					logicalIdentity,
					attemptId,
					epoch,
					reasonCode: uncertainReason ?? "impure_exception",
					releaseId: descriptor.releaseId,
					bindingReference,
				});
				await this.projectOutcome(
					arj,
					logicalIdentity,
					uncertain?.appended ? uncertain : (failed ?? uncertain),
					"attempt_uncertain",
					attemptId,
					epoch,
					descriptor,
				);
				await arj.releaseLease({ logicalIdentity, attemptId, epoch, leaseTokenHash });
				return {
					ok: false,
					denied: failure.refused,
					reason: failure.refused ? "handler_refused_uncertain" : "impure_exception_uncertain",
					logicalIdentity,
					attemptId,
					epoch,
					evidencePair: receipts,
					error: errorText,
				};
			}
			// pure + registered idempotency: clean failure closes (AT-18)
			await this.projectOutcome(
				arj,
				logicalIdentity,
				failed ?? { appended: false },
				"attempt_failed",
				attemptId,
				epoch,
				descriptor,
			);
			await arj.releaseLease({ logicalIdentity, attemptId, epoch, leaseTokenHash });
			await arj.resolve({ logicalIdentity, attemptId, terminalClass: "failed_clean" });
			return {
				ok: false,
				denied: failure.refused,
				reason: "failed_clean",
				logicalIdentity,
				attemptId,
				epoch,
				error: errorText,
			};
		} finally {
			clearInterval(extendTimer);
		}
	}

	private async projectOutcome(
		arj: ActionReservationJournal,
		logicalIdentity: string,
		result: { appended: boolean; record?: { hash?: string } } | undefined,
		kind: "attempt_succeeded" | "attempt_failed" | "attempt_uncertain",
		attemptId: string,
		epoch: number,
		descriptor: Stage2CExecuteDescriptor,
		pair?: { evidencePairHashes?: string[]; claimLineHash?: string },
	): Promise<void> {
		const recordHash = result?.record?.hash;
		if (!result?.appended || !recordHash) return;
		await arj
			.appendOutcomeRef({
				logicalIdentity,
				eojPath: this.options.outcomeJournal.journalPath,
				eojRecordHash: recordHash,
				eojKind: kind,
				attemptId,
				epoch,
				effectClass: descriptor.effectClass,
				evidencePairHashes: pair?.evidencePairHashes,
				claimLineHash: pair?.claimLineHash,
				releaseId: descriptor.releaseId,
				bindingReference: JSON.stringify(descriptor.binding),
			})
			.catch(() => undefined);
	}

	private denied(
		reason: string,
		logicalIdentity?: string,
		attemptId?: string,
		epoch?: number,
		evidencePair?: EvidenceReceipt[],
	): Stage2CExecuteResult {
		return {
			ok: false,
			denied: true,
			reason,
			logicalIdentity,
			attemptId,
			epoch,
			...(evidencePair && evidencePair.length > 0 ? { evidencePair } : {}),
		};
	}

	// AT-26/I-1: when the pre-execution gate denies, the evidence log still records
	// an auditable pair: the policy authorization and the gate denial, with NO effect
	// receipt and no execution claim. Chain-valid by construction.
	private async gateFailurePair(
		evidence: GitMaatEvidenceLog,
		authorizeEntry: Parameters<GitMaatEvidenceLog["append"]>[0],
		gateDenialEntry: Parameters<GitMaatEvidenceLog["append"]>[0],
	): Promise<EvidenceReceipt[]> {
		const receipts: EvidenceReceipt[] = [];
		try {
			const authorize = await evidence.append(authorizeEntry);
			if (authorize?.hash) receipts.push(authorize);
			const gate = await evidence.append(gateDenialEntry);
			if (gate?.hash) receipts.push(gate);
		} catch {
			// Evidence unavailability NEVER converts a gate denial into an execution.
		}
		return receipts;
	}
}
