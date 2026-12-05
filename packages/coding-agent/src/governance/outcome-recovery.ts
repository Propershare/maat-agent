import { type ActionReservationJournal, defaultReservationLivenessProbe } from "./action-reservation-journal.js";
import type { ExecutionOutcomeJournal } from "./execution-outcome-journal.js";
import { processIsAlive } from "./journal-lock.js";

/**
 * Stage 2C recovery protocol (design REV-1 §7, R1/R5; AT-16 and I-5/I-8/I-10/I-11).
 *
 * Recovery OBSERVES; it never executes, retries, resolves, or re-authorizes.
 *  - Lease LIVE elsewhere => report ONLY. The reservation already fences the
 *    logical identity; recovery writing anything here would be Isfet (AT-16).
 *  - Lease DEAD => `abandon_observed` (ARJ) + `attempt_uncertain` (EOJ) — the
 *    I-5 pair. Ownership loss NEVER re-authorizes (I-8): re-authorization is
 *    the reconciler's lawful act (C), never recovery's.
 *  - Released-unacked, dead lease, no ack ever (claimProbe) =>
 *    `attempt_uncertain{release_unacked_timeout}`; the SAME attemptId may be
 *    resumed by the next lease holder per I-10 — because effect-start is
 *    happens-after ack. No new attempt, no reconciliation.
 *  - Chain invalidity at sweep time => uncertain observation, fail-closed.
 *  - A failed attempt with NO paired `attempt_uncertain` (W8) is a BROKER
 *    obligation violation: it is REPORTED for reconciliation, never patched
 *    by recovery (patching would forge an attestation — AT-10 boundary).
 */

export const RECOVERY_OBSERVER_VERSION = "maat.outcome-recovery.v1";

export type RecoveryDisposition =
	| "clean_terminal"
	| "live_report_only"
	| "dead_lease_observed"
	| "dead_lease_duplicate"
	| "abandon_denied"
	| "released_unacked_observed"
	| "uncertain_pending_reconciliation"
	| "chain_invalid_observed"
	| "chain_invalid_report_no_write"
	| "no_generation"
	| "w8_missing_uncertain_pair"
	| "already_handled";

export interface RecoveryReport {
	logicalIdentity: string;
	state: string;
	disposition: RecoveryDisposition;
	attemptId?: string;
	epoch?: number;
	ownerPid?: number;
	writes: string[];
	note?: string;
}

export type ChainVerifier = () => Promise<{ valid: boolean; message?: string }>;

export interface OutcomeRecoveryOptions {
	reservation: ActionReservationJournal;
	outcomeJournal: ExecutionOutcomeJournal;
	/** Stable identity of this recovery actor, recorded on abandon observations. */
	observerId: string;
	/**
	 * Claim-side probe (Stage 2B claim/release journal, read through the
	 * broker wiring in F): did ANY ack EVER arrive for this attempt? Recovery
	 * never reads identity secrets to decide this.
	 */
	claimProbe?: (input: { logicalIdentity: string; attemptId: string; epoch: number }) => Promise<boolean>;
	/** Optional chain revalidators (§7 step 1): intent+claim, reservation, EOJ. */
	chainVerifiers?: {
		intentClaim?: ChainVerifier;
		reservation?: ChainVerifier;
		outcome?: ChainVerifier;
	};
}

const UNRESOLVED_STATES = new Set([
	"reserved_open",
	"executing_live",
	"released_pending_resolve",
	"abandoned_joinable",
	"uncertain_pending_reconciliation",
	"reauthorized_open",
]);

export class OutcomeRecovery {
	private readonly reservation: ActionReservationJournal;
	private readonly outcomeJournal: ExecutionOutcomeJournal;
	private readonly observerId: string;
	private readonly claimProbe?: OutcomeRecoveryOptions["claimProbe"];
	private readonly chainVerifiers?: OutcomeRecoveryOptions["chainVerifiers"];

	constructor(options: OutcomeRecoveryOptions) {
		if (!options.observerId) throw new Error("[outcome-recovery] observerId is required");
		this.reservation = options.reservation;
		this.outcomeJournal = options.outcomeJournal;
		this.observerId = options.observerId;
		this.claimProbe = options.claimProbe;
		this.chainVerifiers = options.chainVerifiers;
	}

	/** §7 step 1: any invalid chain => fail-closed; recovery cannot safely observe. */
	private async chainsValid(): Promise<{ valid: boolean; message?: string }> {
		for (const verifier of [
			this.chainVerifiers?.intentClaim,
			this.chainVerifiers?.reservation,
			this.chainVerifiers?.outcome,
		]) {
			if (!verifier) continue;
			const result = await verifier();
			if (!result.valid) return result;
		}
		return { valid: true };
	}

	/** Liveness classification (same primitive family as the stale-lock check). */
	private async classifyLeaseOwner(owner: {
		ownerPid: number;
		ownerProcessStartTimeMs: number;
	}): Promise<{ live: boolean; reason: "owner_dead" | "restart_detected" }> {
		const live = await defaultReservationLivenessProbe({
			pid: owner.ownerPid,
			processStartTimeMs: owner.ownerProcessStartTimeMs,
		});
		if (live) return { live: true, reason: "owner_dead" };
		const alive = await processIsAlive(owner.ownerPid);
		if (alive) return { live: false, reason: "restart_detected" }; // pid reused: start token differs
		return { live: false, reason: "owner_dead" };
	}

	/** Full sweep (§7 trigger: process start / periodic). Identities are supplied by the composition root. */
	async sweep(logicalIdentities: readonly string[]): Promise<RecoveryReport[]> {
		const reports: RecoveryReport[] = [];
		for (const logicalIdentity of logicalIdentities) {
			reports.push(await this.recoverOne(logicalIdentity));
		}
		return reports;
	}

	async recoverOne(logicalIdentity: string): Promise<RecoveryReport> {
		const view = await this.reservation.stateFor(logicalIdentity);
		const base: RecoveryReport = {
			logicalIdentity,
			state: view.state,
			disposition: "already_handled",
			attemptId: view.activeAttemptId,
			epoch: view.activeEpoch,
			writes: [],
		};
		if (view.state === "no_generation") return { ...base, disposition: "no_generation" };
		if (!UNRESOLVED_STATES.has(view.state)) return { ...base, disposition: "clean_terminal" };

		const chains = await this.chainsValid();
		if (!chains.valid) {
			return {
				...base,
				disposition: "chain_invalid_report_no_write",
				note: chains.message ?? "chain invalid; sweep reports, operator escalation",
			};
		}

		// --- Live lease: REPORT ONLY, never fence, never write (R5/AT-16) ---
		if (view.state === "executing_live" || view.leaseLive) {
			return {
				...base,
				disposition: "live_report_only",
				note: "lease holder is live; the reservation fences; recovery writes nothing",
			};
		}

		const owner = await this.reservation.leaseOwnerFor(logicalIdentity);

		// --- Released-unacked path (§7.3) ---
		if (view.state === "released_pending_resolve") {
			const attemptId = view.activeAttemptId;
			const epoch = view.activeEpoch ?? 0;
			if (!attemptId) {
				return { ...base, disposition: "chain_invalid_report_no_write", note: "release state without attemptId" };
			}
			// §7/AT-15: if the attempt is already closed uncertain on disk, the
			// journal — not the lease probe — decides. Observe only; never
			// re-observe or re-fence an attempt the EOJ already fenced.
			const closed = await this.outcomeJournal.outcomesFor(logicalIdentity);
			if (closed.some((rec) => rec.attemptId === attemptId && rec.kind === "attempt_uncertain")) {
				return {
					...base,
					attemptId,
					epoch,
					disposition: "uncertain_pending_reconciliation",
					note: "attempt_uncertain already on disk; reconcile-only (AT-15: no re-observation, no re-fencing)",
				};
			}
			const acked = this.claimProbe ? await this.claimProbe({ logicalIdentity, attemptId, epoch }) : false;
			if (acked) {
				return {
					...base,
					disposition: "w8_missing_uncertain_pair",
					note: "ack observed but attempt closed without a paired attempt_uncertain (W8) — report for reconciliation only",
				};
			}
			// Released-unacked (I-10/§7.3): the lease is already released, so there is
			// no live owner to protect. With no ack ever, record the
			// release_unacked_timeout observation so the SAME attemptId may be resumed
			// by the next lease holder at a strictly greater epoch, single ack.
			const eoj = await this.outcomeJournal.appendAttemptUncertain({
				logicalIdentity,
				attemptId,
				epoch,
				reasonCode: "release_unacked_timeout",
			});
			return {
				...base,
				attemptId,
				epoch,
				disposition: eoj.appended || eoj.duplicate ? "released_unacked_observed" : "abandon_denied",
				writes:
					eoj.appended || eoj.duplicate
						? [`attempt_uncertain{release_unacked_timeout}#${eoj.record?.sequence ?? "dup"}`]
						: [],
				note:
					eoj.appended || eoj.duplicate
						? "same attemptId may be resumed by next lease holder (I-10: new epoch, single ack)"
						: `uncertain append refused: ${eoj.reason ?? "unknown"}`,
			};
		}

		// --- Already abandoned: W8 pair check + resume legality ---
		if (
			view.state === "abandoned_joinable" ||
			view.state === "uncertain_pending_reconciliation" ||
			view.state === "reauthorized_open"
		) {
			const attemptId = view.activeAttemptId;
			if (!attemptId) return { ...base, disposition: "already_handled" };
			if (view.state === "abandoned_joinable") {
				// A dead lease still holds its owner binding until an abandon
				// observation is committed. When the owner is gone, write the full I-5
				// pair (abandon_observed + attempt_uncertain); an already-observed
				// abandon has no owner binding and only needs the uncertain projection.
				if (owner && !(await this.classifyLeaseOwner(owner)).live) {
					const classification = await this.classifyLeaseOwner(owner);
					const abandon = await this.reservation.appendAbandonObserved({
						logicalIdentity,
						attemptId,
						epoch: owner.epoch,
						observerId: this.observerId,
						reason: classification.reason,
					});
					if (!abandon.appended && !abandon.duplicate) {
						return {
							...base,
							ownerPid: owner.ownerPid,
							disposition: "abandon_denied",
							note: `abandon refused: ${(abandon as { message?: string }).message ?? "unknown"}`,
						};
					}
					const eoj = await this.outcomeJournal.appendAttemptUncertain({
						logicalIdentity,
						attemptId,
						epoch: owner.epoch,
						reasonCode: "abandoned_lease",
					});
					return {
						...base,
						ownerPid: owner.ownerPid,
						attemptId,
						epoch: owner.epoch,
						disposition: abandon.duplicate && !eoj.appended ? "dead_lease_duplicate" : "dead_lease_observed",
						writes: [
							`${abandon.appended ? "abandon_observed" : "abandon_observed(dup)"}#${abandon.record?.sequence ?? "?"}`,
							`${eoj.appended ? "attempt_uncertain{abandoned_lease}" : eoj.duplicate ? "attempt_uncertain(dup)" : `uncertain refused:${eoj.reason ?? "?"}`}#${eoj.record?.sequence ?? "?"}`,
						],
						note:
							classification.reason === "restart_detected"
								? "pid alive but start token differs (pid reuse fenced); ownership loss does NOT re-authorize (I-8)"
								: "owner dead; re-acquire permitted only after these observations (I-10 for the next attempt)",
					};
				}
				// abandon recorded but no uncertain projection yet => complete the I-5 pair (idempotent)
				const eoj = await this.outcomeJournal.appendAttemptUncertain({
					logicalIdentity,
					attemptId,
					epoch: view.activeEpoch,
					reasonCode: "abandoned_lease",
				});
				return {
					...base,
					disposition: eoj.appended || eoj.duplicate ? "dead_lease_observed" : "abandon_denied",
					writes: eoj.appended ? [`attempt_uncertain{abandoned_lease}#${eoj.record?.sequence ?? "?"}`] : [],
					note:
						eoj.appended || eoj.duplicate
							? "I-5 pair completed"
							: `uncertain append refused: ${eoj.reason ?? "unknown"}`,
				};
			}
			return {
				...base,
				disposition: view.state === "reauthorized_open" ? "already_handled" : "uncertain_pending_reconciliation",
				note: "recovery never resolves (I-5/I-11); reconciliation (C) is the only closer",
			};
		}

		// --- reserved_open with a dead lease: observe the abandon+uncertain pair ---
		if (owner) {
			const classification = await this.classifyLeaseOwner(owner);
			if (classification.live) {
				return {
					...base,
					ownerPid: owner.ownerPid,
					disposition: "live_report_only",
					note: "lease live; report only (AT-16)",
				};
			}
			const abandon = await this.reservation.appendAbandonObserved({
				logicalIdentity,
				attemptId: owner.attemptId,
				epoch: owner.epoch,
				observerId: this.observerId,
				reason: classification.reason,
			});
			if (!abandon.appended && !abandon.duplicate) {
				return {
					...base,
					ownerPid: owner.ownerPid,
					disposition: "abandon_denied",
					note: `abandon refused: ${(abandon as { message?: string }).message ?? "unknown"}`,
				};
			}
			const eoj = await this.outcomeJournal.appendAttemptUncertain({
				logicalIdentity,
				attemptId: owner.attemptId,
				epoch: owner.epoch,
				reasonCode: "abandoned_lease",
			});
			const startTokenDiffers = classification.reason === "restart_detected";
			return {
				...base,
				ownerPid: owner.ownerPid,
				attemptId: owner.attemptId,
				epoch: owner.epoch,
				disposition: abandon.duplicate && !eoj.appended ? "dead_lease_duplicate" : "dead_lease_observed",
				writes: [
					`${abandon.appended ? "abandon_observed" : "abandon_observed(dup)"}#${abandon.record?.sequence ?? "?"}`,
					`${eoj.appended ? "attempt_uncertain{abandoned_lease}" : eoj.duplicate ? "attempt_uncertain(dup)" : `uncertain refused:${eoj.reason ?? "?"}`}#${eoj.record?.sequence ?? "?"}`,
				],
				note: startTokenDiffers
					? "pid alive but start token differs (pid reuse fenced); ownership loss does NOT re-authorize (I-8)"
					: "owner dead; re-acquire permitted only after these observations (I-10 for the next attempt)",
			};
		}

		// --- reserved_open, dead before any lease: nothing executing, nothing to fence ---
		return { ...base, disposition: "already_handled", note: "no lease ever held; effect-start impossible (I-10)" };
	}
}
