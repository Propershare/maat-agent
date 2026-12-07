import { createHash } from "node:crypto";
import { dirname, resolve } from "node:path";
import {
	canonicalJson,
	type FileLockDomain,
	type JournalFileHandle,
	type JournalIO,
	nodeJournalIO,
	processIsAlive,
	processStartTime,
	scanJournalLines,
	sha256Canonical,
	withFileLock,
	writeAll,
} from "./journal-lock.js";

function sha256Hex(value: string): string {
	return createHash("sha256").update(value, "utf8").digest("hex");
}

/**
 * Stage 2C durable reservation journal (design REV-1 §3.4/§5/§7/§8.4).
 *
 * One shared, cross-root journal that fences a logical action from reservation
 * to lawful resolution through lease epochs. Recovery code paths may only write
 * observations (abandon_observed). Resolution closes require attested EOJ
 * evidence projected into this journal as outcome_ref lines.
 */

export const ACTION_RESERVATION_SCHEMA_VERSION = "maat.action-reservation.v1";
export const ACTION_RESERVATION_GENESIS_HASH = sha256Hex("maat:action-reservation:genesis:v1");

export type ReservationKind =
	| "reserve"
	| "lease_acquire"
	| "lease_extend"
	| "lease_release"
	| "abandon_observed"
	| "resolve"
	| "outcome_ref";

/** Terminal classes a generation may lawfully close with (design §5/§8.3). */
export type ReservationTerminalClass =
	| "succeeded"
	| "failed_clean"
	| "closed_present"
	| "closed_absent"
	| "closed_absent_reauthorized"
	| "closed_partial"
	| "blocked_terminal";

export type EojProjectionKind =
	| "attempt_started"
	| "attempt_succeeded"
	| "attempt_failed"
	| "attempt_failed_clean"
	| "attempt_uncertain"
	| "reconciled";

/** Reconciliation findings (design §8.2). */
export type ReconciliationFinding =
	| "effect_confirmed_absent"
	| "effect_confirmed_present"
	| "partial_effect"
	| "outcome_unknown";

/** Restricted reconciliation authorizations (design §8.3/§8.5). */
export type ReconciliationAuthorization =
	| "retry_permitted"
	| "resolve_absent"
	| "resolve_present"
	| "resolve_partial"
	| "block_terminal"
	| "escalate_open";

/** The lawful finding→authorization mapping (design §8.5). */
export const RECONCILIATION_AUTHORITY_MAPPING: Record<ReconciliationFinding, ReconciliationAuthorization[]> = {
	effect_confirmed_absent: ["retry_permitted", "resolve_absent"],
	effect_confirmed_present: ["resolve_present"],
	partial_effect: ["resolve_partial", "block_terminal"],
	outcome_unknown: ["block_terminal", "escalate_open"],
};

/** Terminal class implied by a lawful authorization (design §8.5). */
export const AUTHORIZATION_TERMINAL_CLASS: Record<ReconciliationAuthorization, ReservationTerminalClass | undefined> = {
	retry_permitted: "closed_absent_reauthorized",
	resolve_absent: "closed_absent",
	resolve_present: "closed_present",
	resolve_partial: "closed_partial",
	block_terminal: "blocked_terminal",
	escalate_open: undefined,
};

/** Map a finding to the projection kind that would need to support a claim (design §8.5/§8.8). */
export function findingSuggestedKind(finding: ReconciliationFinding): EojProjectionKind {
	switch (finding) {
		case "effect_confirmed_absent":
			return "attempt_uncertain";
		case "effect_confirmed_present":
			return "attempt_succeeded";
		case "partial_effect":
			return "attempt_succeeded";
		case "outcome_unknown":
			return "attempt_uncertain";
	}
}

export interface ReservationLogicalIdentity {
	actorId: string;
	operation: string;
	resource: string;
	argumentHash: string;
}

export interface ReservationRecord {
	schemaVersion: string;
	sequence: number;
	previousHash: string;
	kind: ReservationKind;
	logicalIdentity: string;
	logicalActionId?: string;
	attemptId?: string;
	epoch?: number;
	actorId?: string;
	operation?: string;
	resource?: string;
	argumentHash?: string;
	leaseTokenHash?: string;
	ownerPid?: number;
	ownerProcessStartTimeMs?: number;
	leaseExpiryMs?: number;
	/**
	 * §6 P6: when an impure effect may have happened, the holder retires its own lease
	 * as OBSERVED-ABANDONED rather than cleanly releasing it. A clean lease_release
	 * would wrongly re-permit the I-10 same-attempt join on an attempt whose effect is
	 * unresolved; the fence must hold until reconciliation (I-6/I-7).
	 */
	leaseClosedAs?: "abandoned";
	observationReason?: string;
	observerId?: string;
	terminalClass?: ReservationTerminalClass;
	prevAttemptId?: string;
	// outcome_ref projection fields (indexed, hash-bound copy of the EOJ record)
	eojKind?: EojProjectionKind;
	eojPath?: string;
	eojRecordHash?: string;
	eojAttemptId?: string;
	eojEpoch?: number;
	eojFinding?: string;
	eojAuthorization?: string;
	eojReconcilerId?: string;
	eojEffectClass?: string;
	eojEvidencePairHashes?: string[];
	eojClaimLineHash?: string;
	eojReleaseId?: string;
	eojBindingReference?: string;
	eojPrevResolutionRef?: string;
	eojAttestation?: string;
	createdAt: string;
	hash: string;
}

export interface ReservationCommitMarker {
	schemaVersion: string;
	sequence: number;
	recordHash: string;
	kind: ReservationKind;
	logicalIdentity: string;
	committedAt: string;
}

export type ReservationVerificationCondition =
	| "read_error"
	| "corrupt_record"
	| "unsupported_schema"
	| "missing_field"
	| "sequence_gap"
	| "broken_chain"
	| "incomplete_tail";

export interface ReservationVerificationResult {
	valid: boolean;
	fileExists: boolean;
	records: number;
	committedRecords: number;
	lastValidSequence: number;
	lastHash: string;
	condition?: ReservationVerificationCondition;
	message?: string;
	storageDurability: "not-provable-from-record";
}

export type ReservationDenialReason =
	| "fence_active"
	| "generation_closed"
	| "generation_not_open"
	| "abandon_observation_required"
	| "attempt_join_denied"
	| "reconciliation_required"
	| "reauthorize_required"
	| "lease_mismatch"
	| "lease_owner_live"
	| "epoch_stale"
	| "resolve_evidence_missing"
	| "resolve_mapping_illegal"
	| "eoj_projection_duplicate"
	| "eoj_citation_required"
	| "reconciled_lease_live"
	| "no_live_lease";

export interface ReservationAppendResult {
	appended: boolean;
	duplicate: boolean;
	record?: ReservationRecord;
	reason?: ReservationDenialReason;
	message?: string;
}

export type ReservationLifecycleState =
	| "no_generation"
	| "reserved_open"
	| "executing_live"
	| "released_pending_resolve"
	| "abandoned_joinable"
	| "uncertain_pending_reconciliation"
	| "reauthorized_open"
	| "terminal_succeeded"
	| "terminal_failed_clean"
	| "terminal_closed_present"
	| "terminal_closed_partial"
	| "terminal_closed_blocked"
	| "terminal_closed_absent";

export interface ReservationStateView {
	logicalIdentity: string;
	state: ReservationLifecycleState;
	logicalActionId?: string;
	activeAttemptId?: string;
	activeEpoch?: number;
	leaseLive?: boolean;
	leaseExpiryMs?: number /* advisory: never unfences */;
	lastSequence?: number;
}

export type ReservationLivenessProbe = (owner: { pid: number; processStartTimeMs: number }) => Promise<boolean>;

/** Live-process proof: pid liveness + start-token equality (pid-reuse fencing, design §7). */
export async function defaultReservationLivenessProbe(owner: {
	pid: number;
	processStartTimeMs: number;
}): Promise<boolean> {
	if (!(await processIsAlive(owner.pid))) return false;
	const started = await processStartTime(owner.pid);
	if (started === null) return false;
	return Number(started) === owner.processStartTimeMs;
}

/** Start token for the calling process, to be stored on lease acquire. */
export async function currentLeaseOwnerToken(): Promise<{ pid: number; processStartTimeMs: number }> {
	const started = await processStartTime(process.pid);
	return { pid: process.pid, processStartTimeMs: Number(started ?? 0) };
}

export interface ActionReservationJournalOptions {
	path: string;
	io?: JournalIO;
	now?: () => Date;
	recoverIncompleteTail?: boolean;
	lockTimeoutMs?: number;
	lockRetryMs?: number;
	liveness?: ReservationLivenessProbe;
}

export class ActionReservationJournalError extends Error {
	readonly condition: ReservationVerificationCondition | "durability_failure" | "journal_unverifiable";

	constructor(
		condition: ReservationVerificationCondition | "durability_failure" | "journal_unverifiable",
		message: string,
	) {
		super(message);
		this.name = "ActionReservationJournalError";
		this.condition = condition;
	}
}

/** Deterministic cross-root logical identity (design §3.4; D12 exact match). */
export function computeLogicalIdentity(input: ReservationLogicalIdentity): string {
	return sha256Hex(
		canonicalJson({
			actorId: input.actorId,
			operation: input.operation,
			resource: input.resource,
			argumentHash: input.argumentHash,
		}),
	);
}

/** AT-02 shared composition check: both roots must resolve the SAME reservation path. */
export function assertSharedReservationPath(rootA: string | undefined, rootB: string | undefined): string {
	const a = rootA === undefined ? undefined : resolve(rootA);
	const b = rootB === undefined ? undefined : resolve(rootB);
	if (!a || !b) {
		throw new ActionReservationJournalError(
			"journal_unverifiable",
			"Reservation path missing on a root: composition is fail-closed (AT-02)",
		);
	}
	if (a !== b) {
		throw new ActionReservationJournalError(
			"journal_unverifiable",
			`Reservation path mismatch between roots (${a} vs ${b}): composition is fail-closed (AT-02)`,
		);
	}
	return a;
}

function reservationRecordHash(record: Omit<ReservationRecord, "hash">): string {
	return sha256Canonical(record);
}

function isNonEmptyString(value: unknown): value is string {
	return typeof value === "string" && value.trim().length > 0;
}

interface GenerationState {
	logicalActionId: string;
	open: boolean;
	maxEpoch: number;
	// latest lease for the generation
	leaseKind?: "lease_acquire" | "lease_extend" | "lease_release";
	leaseAttemptId?: string;
	leaseEpoch?: number;
	leaseOwnerPid?: number;
	leaseOwnerProcessStartTimeMs?: number;
	leaseTokenHash?: string;
	leaseExpiryMs?: number /* advisory; NEVER an unfence condition */;
	reserveAttemptId?: string;
	abandonedAttemptId?: string;
	abandonedEpoch?: number;
	terminal?: ReservationTerminalClass;
	// outcome_ref projections indexed so far, by kind
	projections: ReservationRecord[];
	retryPermittedForAttempt: Map<string, string>; // prevAttemptId -> eojRecordHash
	reconciledAttempts: Set<string>;
	lastSequence: number;
	lastHash: string;
}

interface JournalSnapshot {
	records: ReservationRecord[];
	verification: ReservationVerificationResult;
	raw: string;
	/**
	 * Byte END OFFSET (exclusive, in-file) of every VALIDATED record line, index-aligned
	 * with `records`. `recordEndOffsets.at(-1)` is the only lawful truncation target for a
	 * torn-tail repair: ftruncate keeps the FIRST N bytes, so N must be the end of the last
	 * committed record, not the length of a single record line (D2/D3).
	 */
	recordEndOffsets: number[];
	/**
	 * True when the file's unterminated trailing bytes parse AND hash-chain as the next
	 * record. Such a tail lost only its 0x0A terminator: it is repaired by appending the
	 * newline, never by deleting a valid record.
	 */
	unterminatedTailValid: boolean;
}

export class ActionReservationJournal {
	private readonly path: string;

	/** Public read-only journal path (for outcome_ref cross-indexing). */
	get journalPath(): string {
		return this.path;
	}

	private readonly io: JournalIO;
	private readonly now: () => Date;
	private readonly recoverIncompleteTail: boolean;
	private readonly lockTimeoutMs: number;
	private readonly lockRetryMs: number;
	private readonly liveness: ReservationLivenessProbe;
	private readonly commitMarkerPath: string;
	private readonly lockDomain: FileLockDomain;

	constructor(options: ActionReservationJournalOptions) {
		this.path = resolve(options.path);
		this.io = options.io ?? nodeJournalIO;
		this.now = options.now ?? (() => new Date());
		this.recoverIncompleteTail = options.recoverIncompleteTail ?? true;
		this.lockTimeoutMs = options.lockTimeoutMs ?? 5_000;
		this.lockRetryMs = options.lockRetryMs ?? 10;
		this.liveness = options.liveness ?? defaultReservationLivenessProbe;
		this.commitMarkerPath = `${this.path}.commit-markers`;
		this.lockDomain = {
			io: this.io,
			path: this.path,
			now: this.now,
			lockTimeoutMs: this.lockTimeoutMs,
			lockRetryMs: this.lockRetryMs,
		};
	}

	// ------------------------------------------------------------------
	// Chain verification (mirrors the 2B intent-journal discipline; AT-01)
	// ------------------------------------------------------------------

	async verify(): Promise<ReservationVerificationResult> {
		return (await this.snapshot()).verification;
	}

	private async snapshot(): Promise<JournalSnapshot> {
		let raw: string;
		try {
			raw = await this.io.readFile(this.path);
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code === "ENOENT") {
				return {
					raw: "",
					records: [],
					recordEndOffsets: [],
					unterminatedTailValid: false,
					verification: {
						valid: true,
						fileExists: false,
						records: 0,
						committedRecords: 0,
						lastValidSequence: 0,
						lastHash: ACTION_RESERVATION_GENESIS_HASH,
						storageDurability: "not-provable-from-record",
					},
				};
			}
			return {
				raw: "",
				records: [],
				recordEndOffsets: [],
				unterminatedTailValid: false,
				verification: {
					valid: false,
					fileExists: true,
					records: 0,
					committedRecords: 0,
					lastValidSequence: 0,
					lastHash: ACTION_RESERVATION_GENESIS_HASH,
					condition: "read_error",
					message: error instanceof Error ? error.message : String(error),
					storageDurability: "not-provable-from-record",
				},
			};
		}

		const scan = scanJournalLines(raw);
		const records: ReservationRecord[] = [];
		const recordEndOffsets: number[] = [];
		let previousHash = ACTION_RESERVATION_GENESIS_HASH;
		let condition: ReservationVerificationCondition | undefined;
		let message: string | undefined;
		for (const span of scan.spans) {
			// The unterminated tail is not part of the durable chain: it is either torn
			// bytes to remove or a complete record missing only its newline (checked
			// separately below).
			if (!span.terminated) break;
			if (!span.line.trim()) continue;
			let parsed: unknown;
			try {
				parsed = JSON.parse(span.line);
			} catch {
				condition = "corrupt_record";
				message = "Reservation journal contains malformed JSON";
				break;
			}
			const validated = this.validateReservationRecord(parsed, records.length + 1, previousHash);
			if (!validated.record) {
				condition = validated.condition;
				message = validated.message;
				break;
			}
			records.push(validated.record);
			recordEndOffsets.push(span.endOffset);
			previousHash = validated.record.hash;
		}
		// A complete-but-unterminated record must never be deleted by recovery: prove it by
		// parsing and hash-chaining the tail against the validated prefix.
		let unterminatedTailValid = false;
		if (!condition && scan.hasIncompleteTail) {
			try {
				const parsedTail: unknown = JSON.parse(scan.incompleteTail);
				const validatedTail = this.validateReservationRecord(parsedTail, records.length + 1, previousHash);
				unterminatedTailValid = validatedTail.record !== undefined;
			} catch {
				unterminatedTailValid = false;
			}
		}
		if (!condition && scan.hasIncompleteTail) {
			condition = "incomplete_tail";
			message = "Reservation journal ends with an incomplete record";
		}
		const last = records.at(-1);
		return {
			raw,
			records,
			recordEndOffsets,
			unterminatedTailValid,
			verification: {
				valid: condition === undefined,
				fileExists: true,
				records: records.length,
				committedRecords: records.length,
				lastValidSequence: last?.sequence ?? 0,
				lastHash: last?.hash ?? ACTION_RESERVATION_GENESIS_HASH,
				condition,
				message,
				storageDurability: "not-provable-from-record",
			},
		};
	}

	private validateReservationRecord(
		record: unknown,
		expectedSequence: number,
		previousHash: string,
	): { record?: ReservationRecord; condition?: ReservationVerificationCondition; message?: string } {
		if (record === null || typeof record !== "object") {
			return { condition: "corrupt_record", message: "Reservation record is not an object" };
		}
		const candidate = record as Partial<ReservationRecord>;
		if (candidate.schemaVersion !== ACTION_RESERVATION_SCHEMA_VERSION) {
			return { condition: "unsupported_schema", message: "Reservation record has an unsupported schema version" };
		}
		if (!isNonEmptyString(candidate.logicalIdentity)) {
			return { condition: "missing_field", message: "Reservation record is missing logicalIdentity" };
		}
		if (!isNonEmptyString(candidate.createdAt) || Number.isNaN(Date.parse(candidate.createdAt))) {
			return { condition: "missing_field", message: "Reservation record timestamp is invalid" };
		}
		if (!candidate.kind || !RESERVATION_KINDS.has(candidate.kind as ReservationKind)) {
			return { condition: "corrupt_record", message: "Reservation record kind is invalid" };
		}
		if (!Number.isInteger(candidate.sequence) || candidate.sequence !== expectedSequence) {
			return { condition: "sequence_gap", message: "Reservation journal sequence is not contiguous" };
		}
		if (!isNonEmptyString(candidate.previousHash) || candidate.previousHash !== previousHash) {
			return { condition: "broken_chain", message: "Reservation previous hash does not match the preceding record" };
		}
		if (!isNonEmptyString(candidate.hash) || !/^[a-f0-9]{64}$/.test(candidate.hash)) {
			return { condition: "broken_chain", message: "Reservation record hash is malformed" };
		}
		const typed = candidate as ReservationRecord;
		const { hash, ...payload } = typed;
		if (reservationRecordHash(payload) !== hash) {
			return { condition: "broken_chain", message: "Reservation record hash does not match its content" };
		}
		return { record: typed };
	}

	// ------------------------------------------------------------------
	// State derivation (design §5: the chain IS the state; no mutable meta)
	// ------------------------------------------------------------------

	private deriveGenerations(records: ReservationRecord[]): Map<string, GenerationState> {
		const generations = new Map<string, GenerationState>();
		for (const record of records) {
			const generation = generations.get(record.logicalIdentity);
			switch (record.kind) {
				case "reserve": {
					if (!generation || !generation.open) {
						generations.set(record.logicalIdentity, {
							logicalActionId:
								record.logicalActionId ?? `la_${sha256Hex(`${record.logicalIdentity}:${record.sequence}`)}`,
							reserveAttemptId: record.attemptId,
							open: true,
							maxEpoch: generation?.maxEpoch ?? 0,
							projections: generation?.projections ?? [],
							retryPermittedForAttempt: generation?.retryPermittedForAttempt ?? new Map(),
							reconciledAttempts: generation?.reconciledAttempts ?? new Set(),
							lastSequence: record.sequence,
							lastHash: record.hash,
						});
					}
					break;
				}
				case "lease_acquire": {
					if (generation) {
						generation.leaseKind = "lease_acquire";
						generation.leaseAttemptId = record.attemptId;
						generation.leaseEpoch = record.epoch;
						generation.leaseOwnerPid = record.ownerPid;
						generation.leaseOwnerProcessStartTimeMs = record.ownerProcessStartTimeMs;
						generation.leaseTokenHash = record.leaseTokenHash;
						generation.leaseExpiryMs = record.leaseExpiryMs;
						if (typeof record.epoch === "number" && record.epoch > generation.maxEpoch) {
							generation.maxEpoch = record.epoch;
						}
						if (generation.abandonedAttemptId === record.attemptId) {
							delete generation.abandonedAttemptId;
							delete generation.abandonedEpoch;
						}
					}
					break;
				}
				case "lease_extend": {
					if (
						generation &&
						record.attemptId === generation.leaseAttemptId &&
						record.epoch === generation.leaseEpoch
					) {
						generation.leaseKind = "lease_extend";
						generation.leaseOwnerPid = record.ownerPid ?? generation.leaseOwnerPid;
						generation.leaseOwnerProcessStartTimeMs =
							record.ownerProcessStartTimeMs ?? generation.leaseOwnerProcessStartTimeMs;
						generation.leaseTokenHash = record.leaseTokenHash ?? generation.leaseTokenHash;
						generation.leaseExpiryMs = record.leaseExpiryMs ?? generation.leaseExpiryMs;
					}
					break;
				}
				case "lease_release": {
					if (
						generation &&
						record.attemptId === generation.leaseAttemptId &&
						record.epoch === generation.leaseEpoch
					) {
						generation.leaseKind = "lease_release";
						generation.leaseExpiryMs = undefined;
						if (record.leaseClosedAs === "abandoned") {
							// Holder-side retirement of an unresolved attempt (§6 P6): the epoch is
							// recorded as abandoned and the lease binding is dropped, so the
							// abandon gate in acquireLease fires exactly as it does for a recovery
							// abandon_observed (I-6/I-10).
							generation.abandonedAttemptId = record.attemptId;
							generation.abandonedEpoch = record.epoch;
							generation.leaseAttemptId = undefined;
							generation.leaseEpoch = undefined;
							generation.leaseTokenHash = undefined;
							generation.leaseOwnerPid = undefined;
							generation.leaseOwnerProcessStartTimeMs = undefined;
							generation.leaseKind = undefined;
						}
					}
					break;
				}
				case "abandon_observed": {
					if (
						generation &&
						record.epoch !== undefined &&
						(record.epoch === generation.leaseEpoch || record.epoch > (generation.abandonedEpoch ?? 0))
					) {
						generation.abandonedAttemptId = record.attemptId;
						generation.abandonedEpoch = record.epoch;
						if (generation.leaseEpoch === record.epoch) {
							generation.leaseKind = undefined;
							generation.leaseAttemptId = undefined;
							generation.leaseEpoch = undefined;
							generation.leaseTokenHash = undefined;
						}
					}
					break;
				}
				case "resolve": {
					if (generation) {
						if (record.terminalClass === "closed_absent_reauthorized") {
							// The attempt IS terminal (its effect was proven absent by the
							// attested reconciler) and the generation CLOSES with that class:
							// `reserve` only re-opens an identity whose generation is closed
							// AND terminal === "closed_absent_reauthorized" (see the
							// `!generation.open` branch below), so exactly ONE fresh
							// generation may follow. Leaving `open` true here would make the
							// authorized retry resolve to `fence_active` and report the
							// identity as `reserved_open` (contradicting stateFor §5 and
							// reserve §3.4), which is precisely the state a reauthorized
							// absence must not be in.
							generation.leaseKind = undefined;
							generation.leaseAttemptId = undefined;
							generation.leaseEpoch = undefined;
							generation.leaseTokenHash = undefined;
							delete generation.abandonedAttemptId;
							delete generation.abandonedEpoch;
							generation.open = false;
							generation.terminal = record.terminalClass;
						} else {
							generation.open = false;
							generation.terminal = record.terminalClass;
						}
					}
					break;
				}
				case "outcome_ref": {
					if (generation) {
						generation.projections.push(record);
						if (record.eojKind === "reconciled" && record.eojAttemptId) {
							generation.reconciledAttempts.add(record.eojAttemptId);
							if (record.eojAuthorization === "retry_permitted" && record.prevAttemptId) {
								generation.retryPermittedForAttempt.set(record.prevAttemptId, record.eojRecordHash ?? "");
							}
						}
					}
					break;
				}
			}
			if (generation) {
				generation.lastSequence = record.sequence;
				generation.lastHash = record.hash;
			}
		}
		return generations;
	}

	private async leaseLive(generation: GenerationState): Promise<boolean> {
		if (!generation.leaseKind || generation.leaseKind === "lease_release") return false;
		if (generation.leaseOwnerPid === undefined || generation.leaseOwnerProcessStartTimeMs === undefined) {
			return false;
		}
		return this.liveness({
			pid: generation.leaseOwnerPid,
			processStartTimeMs: generation.leaseOwnerProcessStartTimeMs,
		});
	}

	/** Read-only lifecycle view for one logical identity (AT-26 matrix input). */
	async stateFor(identity: ReservationLogicalIdentity | string): Promise<ReservationStateView> {
		const logicalIdentity = typeof identity === "string" ? identity : computeLogicalIdentity(identity);
		const snapshot = await this.snapshot();
		const generation = this.deriveGenerations(snapshot.records).get(logicalIdentity);
		if (!generation) {
			return { logicalIdentity, state: "no_generation", lastSequence: snapshot.verification.lastValidSequence };
		}
		const live = await this.leaseLive(generation);
		const base: Omit<ReservationStateView, "state"> = {
			logicalIdentity,
			logicalActionId: generation.logicalActionId,
			activeAttemptId: generation.leaseAttemptId ?? generation.abandonedAttemptId,
			activeEpoch: generation.leaseEpoch ?? generation.abandonedEpoch,
			leaseLive: live,
			leaseExpiryMs: generation.leaseExpiryMs,
			lastSequence: generation.lastSequence,
		};
		if (!generation.open && generation.terminal) {
			switch (generation.terminal) {
				case "succeeded":
					return { ...base, state: "terminal_succeeded" };
				case "failed_clean":
					return { ...base, state: "terminal_failed_clean" };
				case "closed_present":
					return { ...base, state: "terminal_closed_present" };
				case "closed_partial":
					return { ...base, state: "terminal_closed_partial" };
				case "blocked_terminal":
					return { ...base, state: "terminal_closed_blocked" };
				case "closed_absent":
				case "closed_absent_reauthorized":
					return { ...base, state: "terminal_closed_absent" };
				default:
					return { ...base, state: "uncertain_pending_reconciliation" };
			}
		}
		if (live) {
			return { ...base, state: "executing_live" };
		}
		if (generation.leaseKind === "lease_release") {
			return { ...base, state: "released_pending_resolve" };
		}
		if (generation.abandonedAttemptId) {
			if (generation.retryPermittedForAttempt.has(generation.abandonedAttemptId)) {
				return { ...base, state: "reauthorized_open" };
			}
			const acked = generation.projections.some(
				(p) => p.eojAttemptId === generation.abandonedAttemptId && p.eojKind === "attempt_started",
			);
			// An abandoned attempt that was already acked may have begun its effect
			// (W4/W5/W6/W7/W8): it is uncertain and reconciliation-only, never a
			// joinable re-acquire. An abandoned-but-never-acked attempt is joinable.
			if (acked || generation.reconciledAttempts.has(generation.abandonedAttemptId)) {
				return { ...base, state: "uncertain_pending_reconciliation" };
			}
			return { ...base, state: "abandoned_joinable" };
		}
		if (generation.leaseAttemptId && generation.leaseEpoch !== undefined) {
			// dead lease without observation yet
			return { ...base, state: "abandoned_joinable" };
		}
		return { ...base, state: "reserved_open" };
	}

	// ------------------------------------------------------------------
	// Append operations (all under the shared reservation-journal lock)
	// ------------------------------------------------------------------

	private async withReservationLock<T>(fn: () => Promise<T>): Promise<T> {
		return withFileLock(this.lockDomain, fn);
	}

	private async appendRecord(
		kind: ReservationKind,
		fields: Omit<
			ReservationRecord,
			"schemaVersion" | "sequence" | "previousHash" | "kind" | "logicalIdentity" | "createdAt" | "hash"
		> & {
			logicalIdentity: string;
		},
	): Promise<{ record: ReservationRecord }> {
		await this.io.mkdir(dirname(this.path));
		let snapshot = await this.snapshot();
		if (snapshot.verification.condition === "incomplete_tail" && this.recoverIncompleteTail) {
			await this.recoverIncompleteTailRecord(snapshot);
			snapshot = await this.snapshot();
		}
		if (!snapshot.verification.valid) {
			throw new ActionReservationJournalError(
				"journal_unverifiable",
				snapshot.verification.message ?? "Reservation journal is not verifiable",
			);
		}
		const sequence = snapshot.records.length + 1;
		const previousHash = snapshot.records.at(-1)?.hash ?? ACTION_RESERVATION_GENESIS_HASH;
		const unsigned: Omit<ReservationRecord, "hash"> = {
			schemaVersion: ACTION_RESERVATION_SCHEMA_VERSION,
			sequence,
			previousHash,
			kind,
			...fields,
			createdAt: this.now().toISOString(),
		};
		const record: ReservationRecord = { ...unsigned, hash: reservationRecordHash(unsigned) };
		const line = `${JSON.stringify(record)}\n`;
		const bytes = Buffer.from(line, "utf8");
		const sizeBefore = await this.fileSize();
		let handle: JournalFileHandle | undefined;
		try {
			handle = await this.io.open(this.path, "a");
			await writeAll(handle, bytes);
			await handle.sync();
			await handle.close();
			handle = undefined;
			await this.io.syncDirectory(dirname(this.path));
			await this.appendCommitMarker(record);
			return { record };
		} catch (error) {
			if (handle) {
				try {
					await handle.close();
				} catch {
					// Preserve the original durability failure.
				}
			}
			// Rollback is unconditional: when the journal did not previously exist,
			// the failed append itself created the file, and truncating to 0 leaves
			// a clean empty journal instead of orphan record bytes that masquerade
			// as chain history (I-1: visible bytes must never imply
			// acknowledgment).
			try {
				await this.io.truncate(this.path, sizeBefore);
				await this.io.syncDirectory(dirname(this.path));
			} catch {
				// Tail recovery handles partial trailing records on reopen.
			}
			if (error instanceof ActionReservationJournalError) throw error;
			throw new ActionReservationJournalError(
				"durability_failure",
				error instanceof Error ? error.message : String(error),
			);
		}
	}

	private async fileSize(): Promise<number> {
		try {
			return (await this.io.stat(this.path)).size;
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code === "ENOENT") return 0;
			throw error;
		}
	}

	/**
	 * Repair a PROVEN incomplete trailing record (D3: the ARJ carried the identical
	 * truncation arithmetic as the EOJ copy).
	 *
	 * The caller has already proven the prefix is a valid hash chain: `condition ===
	 * "incomplete_tail"` is only reached when every terminated line validated, so interior
	 * corruption (which surfaces as `corrupt_record`/`broken_chain`) is never repaired here —
	 * the append fails closed instead.
	 *
	 * The truncation target is the byte END OFFSET of the last VALIDATED record, accumulated
	 * while scanning the file — NOT the byte length of one serialized record. `ftruncate`
	 * keeps the FIRST N bytes, so the old arithmetic kept the journal's head and cut it
	 * mid-record whenever >= 2 records existed, destroying committed reservation/lease
	 * history and leaving a chain whose first line is neither genesis-linked nor sequence 1.
	 */
	private async recoverIncompleteTailRecord(snapshot: JournalSnapshot): Promise<void> {
		const size = await this.fileSize();
		const targetSize = snapshot.recordEndOffsets.at(-1) ?? 0;
		if (!Number.isInteger(targetSize) || targetSize < 0 || targetSize > size) {
			// Never truncate to an offset that is not a proven in-file record boundary.
			throw new ActionReservationJournalError(
				"journal_unverifiable",
				`Reservation journal tail repair refused: record boundary ${targetSize} is not inside the journal (size ${size})`,
			);
		}
		if (snapshot.unterminatedTailValid) {
			// The trailing bytes ARE a complete, hash-chained record that only lost its
			// terminating newline. Repair the terminator instead of deleting valid history.
			const handle = await this.io.open(this.path, "a");
			try {
				await writeAll(handle, Buffer.from("\n", "utf8"));
				await handle.sync();
			} finally {
				await handle.close();
			}
			await this.io.syncDirectory(dirname(this.path));
			return;
		}
		if (targetSize !== size) {
			await this.io.truncate(this.path, targetSize);
		}
		await this.io.syncDirectory(dirname(this.path));
	}

	private async appendCommitMarker(record: ReservationRecord): Promise<void> {
		const marker: ReservationCommitMarker = {
			schemaVersion: ACTION_RESERVATION_SCHEMA_VERSION,
			sequence: record.sequence,
			recordHash: record.hash,
			kind: record.kind,
			logicalIdentity: record.logicalIdentity,
			committedAt: this.now().toISOString(),
		};
		const handle = await this.io.open(this.commitMarkerPath, "a");
		try {
			await writeAll(handle, Buffer.from(`${JSON.stringify(marker)}\n`, "utf8"));
			await handle.sync();
		} finally {
			await handle.close();
		}
		await this.io.syncDirectory(dirname(this.commitMarkerPath));
	}

	private denied(reason: ReservationDenialReason, message: string): ReservationAppendResult {
		return { appended: false, duplicate: false, reason, message };
	}

	/** P1 reserve: first-writer per logical identity within an open generation. */
	async reserve(input: {
		logicalIdentity: string;
		logicalActionId?: string;
		attemptId?: string;
		identity: ReservationLogicalIdentity;
	}): Promise<ReservationAppendResult> {
		const { identity } = input;
		for (const [field, value] of Object.entries(identity)) {
			if (!isNonEmptyString(value)) {
				throw new ActionReservationJournalError("missing_field", `Logical identity field missing: ${field}`);
			}
		}
		if (input.logicalIdentity !== computeLogicalIdentity(identity)) {
			throw new ActionReservationJournalError(
				"missing_field",
				"logicalIdentity does not match sha256(canonical{actorId,operation,resource,argumentHash})",
			);
		}
		return this.withReservationLock(async () => {
			const snapshot = await this.snapshot();
			const generation = this.deriveGenerations(snapshot.records).get(input.logicalIdentity);
			if (generation && generation.open) {
				// duplicate reserve from the SAME attempt joins (design §3.4 W1)
				if (input.attemptId && generation.reserveAttemptId === input.attemptId) {
					return {
						appended: false,
						duplicate: true,
						message: "Reservation already open for this logical identity (join)",
					};
				}
				return this.denied("fence_active", "A reservation generation is already open for this logical identity");
			}
			if (generation && !generation.open) {
				switch (generation.terminal) {
					case "closed_absent_reauthorized":
						break; // fresh generation permitted
					default:
						return this.denied("generation_closed", "The logical identity reached a terminal resolution");
				}
			}
			const result = await this.appendRecord("reserve", {
				logicalIdentity: input.logicalIdentity,
				logicalActionId: input.logicalActionId,
				attemptId: input.attemptId,
				actorId: identity.actorId,
				operation: identity.operation,
				resource: identity.resource,
				argumentHash: identity.argumentHash,
			});
			return { appended: true, duplicate: false, record: result.record };
		});
	}

	/**
	 * Additive read accessor for the recovery sweep (design §7): the current
	 * lease owner binding {attemptId, epoch, pid, processStartTimeMs} for a
	 * logical identity, or undefined when no lease is currently held.
	 * Read-only: performs no appends and cannot be used to fence or extend.
	 */
	async leaseOwnerFor(identity: ReservationLogicalIdentity | string): Promise<
		| {
				logicalIdentity: string;
				attemptId: string;
				epoch: number;
				ownerPid: number;
				ownerProcessStartTimeMs: number;
		  }
		| undefined
	> {
		const logicalIdentity = typeof identity === "string" ? identity : computeLogicalIdentity(identity);
		return this.withReservationLock(async () => {
			const snapshot = await this.snapshot();
			const generation = this.deriveGenerations(snapshot.records).get(logicalIdentity);
			if (!generation || !generation.leaseAttemptId || generation.leaseEpoch === undefined) return undefined;
			if (generation.leaseKind === "lease_release") return undefined;
			const ownerPid = generation.leaseOwnerPid;
			const ownerProcessStartTimeMs = generation.leaseOwnerProcessStartTimeMs;
			if (ownerPid === undefined || ownerProcessStartTimeMs === undefined) return undefined;
			return {
				logicalIdentity,
				attemptId: generation.leaseAttemptId,
				epoch: generation.leaseEpoch,
				ownerPid,
				ownerProcessStartTimeMs,
			};
		});
	}

	/** P4 lease acquire: one live lease per logical identity; epoch strictly increases. */
	async acquireLease(input: {
		logicalIdentity: string;
		attemptId: string;
		leaseTokenHash: string;
		ownerPid: number;
		ownerProcessStartTimeMs: number;
		leaseExpiryMs?: number;
	}): Promise<ReservationAppendResult> {
		if (!isNonEmptyString(input.attemptId) || !isNonEmptyString(input.leaseTokenHash)) {
			throw new ActionReservationJournalError("missing_field", "attemptId and leaseTokenHash are required");
		}
		if (!Number.isInteger(input.ownerPid) || !Number.isInteger(input.ownerProcessStartTimeMs)) {
			throw new ActionReservationJournalError(
				"missing_field",
				"lease owner pid and process start time are required",
			);
		}
		return this.withReservationLock(async () => {
			const snapshot = await this.snapshot();
			const generation = this.deriveGenerations(snapshot.records).get(input.logicalIdentity);
			if (!generation || !generation.open) {
				return this.denied(
					"generation_not_open",
					"No open reservation generation; reserve (or reauthorize) before acquiring a lease",
				);
			}
			if (await this.leaseLive(generation)) {
				return this.denied("fence_active", "A live lease holds this logical identity");
			}
			// I-10: released-unacked (a clean lease_release with no ack ever) — the SAME
			// attemptId may resume at a strictly greater epoch; a NEW attemptId is fenced
			// until reconciliation. Effect-start is happens-after ack, so a released
			// but never-acked attempt provably never began (§3.4/§7.3).
			if (generation.leaseKind === "lease_release") {
				if (input.attemptId !== generation.leaseAttemptId) {
					return this.denied(
						"reconciliation_required",
						"Released-unacked reservation: only the same attemptId may resume (I-10); a new attempt requires reconciliation",
					);
				}
				const acked = generation.projections.some(
					(p) => p.eojAttemptId === generation.leaseAttemptId && p.eojKind === "attempt_started",
				);
				if (acked) {
					return this.denied(
						"attempt_join_denied",
						"An acked attempt cannot re-join after a clean release; a new attemptId with retry_permitted is required (I-7/I-10)",
					);
				}
				const epoch = generation.maxEpoch + 1;
				const result = await this.appendRecord("lease_acquire", {
					logicalIdentity: input.logicalIdentity,
					logicalActionId: generation.logicalActionId,
					attemptId: input.attemptId,
					epoch,
					leaseTokenHash: input.leaseTokenHash,
					ownerPid: input.ownerPid,
					ownerProcessStartTimeMs: input.ownerProcessStartTimeMs,
					leaseExpiryMs: input.leaseExpiryMs,
				});
				return { appended: true, duplicate: false, record: result.record };
			}
			const abandonObserved =
				(generation.abandonedAttemptId === generation.leaseAttemptId &&
					generation.abandonedEpoch === generation.leaseEpoch) ||
				generation.projections.some(
					(p) => p.eojKind === "attempt_uncertain" && p.eojAttemptId === generation.leaseAttemptId,
				);
			if (
				generation.leaseAttemptId &&
				generation.leaseEpoch !== undefined &&
				!abandonObserved &&
				!(await this.leaseLive(generation))
			) {
				// dead lease with NO journal observation of the abandon: recovery must observe
				// first (AT-16/R5). Keyed on journal facts, not liveness: an attempt_uncertain
				// projection (I-5 pair) already records the abandon, so the gate must not fire
				// again and deadlock the W1 join (AT-10).
				return this.denied(
					"abandon_observation_required",
					"A dead lease exists; recovery must commit abandon_observed before any re-acquire",
				);
			}
			if (generation.abandonedAttemptId) {
				const abandoned = generation.abandonedAttemptId;
				const retryPermitted = generation.retryPermittedForAttempt.get(abandoned);
				if (input.attemptId === abandoned) {
					const acked = generation.projections.some(
						(p) => p.eojAttemptId === abandoned && p.eojKind === "attempt_started",
					);
					if (acked) {
						return this.denied(
							"attempt_join_denied",
							"An acked attempt cannot be re-joined even after abandon; a new attemptId with retry_permitted is required (W4, I-7/I-10)",
						);
					}
				}
				if (retryPermitted) {
					if (input.attemptId === abandoned) {
						return this.denied(
							"attempt_join_denied",
							"Same-attempt reuse is denied after reconciliation; a fresh attemptId is required (AT-11)",
						);
					}
					// fresh attempt permitted only with prevAttemptId binding verified by the caller
					// (broker cross-checks prevAttemptId against the reservation state before calling)
				} else if (input.attemptId !== abandoned) {
					const reconciled = generation.reconciledAttempts.has(abandoned);
					return this.denied(
						reconciled ? "reconciliation_required" : "attempt_join_denied",
						reconciled
							? "Reconciled attempt requires retry_permitted authorization for a new attempt"
							: "Only the abandoned attempt may re-acquire before reconciliation (W1 join)",
					);
				}
			}
			const epoch = generation.maxEpoch + 1;
			const result = await this.appendRecord("lease_acquire", {
				logicalIdentity: input.logicalIdentity,
				logicalActionId: generation.logicalActionId,
				attemptId: input.attemptId,
				epoch,
				leaseTokenHash: input.leaseTokenHash,
				ownerPid: input.ownerPid,
				ownerProcessStartTimeMs: input.ownerProcessStartTimeMs,
				leaseExpiryMs: input.leaseExpiryMs,
			});
			return { appended: true, duplicate: false, record: result.record };
		});
	}

	/** P5 lease extend by the current epoch holder only. */
	async extendLease(input: {
		logicalIdentity: string;
		attemptId: string;
		epoch: number;
		leaseTokenHash: string;
		leaseExpiryMs?: number;
	}): Promise<ReservationAppendResult> {
		return this.withReservationLock(async () => {
			const snapshot = await this.snapshot();
			const generation = this.deriveGenerations(snapshot.records).get(input.logicalIdentity);
			if (!generation) return this.denied("generation_not_open", "No generation for this logical identity");
			if (
				generation.leaseAttemptId !== input.attemptId ||
				generation.leaseEpoch !== input.epoch ||
				generation.leaseTokenHash !== input.leaseTokenHash
			) {
				return this.denied("lease_mismatch", "lease_extend requires the current attemptId, epoch and token");
			}
			if (!(await this.leaseLive(generation))) {
				return this.denied("epoch_stale", "The lease owner is no longer live; extend is denied");
			}
			const result = await this.appendRecord("lease_extend", {
				logicalIdentity: input.logicalIdentity,
				logicalActionId: generation.logicalActionId,
				attemptId: input.attemptId,
				epoch: input.epoch,
				leaseTokenHash: input.leaseTokenHash,
				leaseExpiryMs: input.leaseExpiryMs,
			});
			return { appended: true, duplicate: false, record: result.record };
		});
	}

	/** P8 lease release by the current epoch holder only. */
	async releaseLease(input: {
		logicalIdentity: string;
		attemptId: string;
		epoch: number;
		leaseTokenHash: string;
		/**
		 * "abandoned" retires the lease as OBSERVED-ABANDONED (§6 P6): use it when the
		 * effect may have happened and the attempt is left unresolved. Default is a
		 * clean release, lawful only for a cleanly closed attempt.
		 */
		closeAs?: "clean" | "abandoned";
	}): Promise<ReservationAppendResult> {
		return this.withReservationLock(async () => {
			const snapshot = await this.snapshot();
			const generation = this.deriveGenerations(snapshot.records).get(input.logicalIdentity);
			if (!generation) return this.denied("generation_not_open", "No generation for this logical identity");
			if (generation.leaseAttemptId !== input.attemptId || generation.leaseEpoch !== input.epoch) {
				return this.denied("lease_mismatch", "lease_release requires the current attemptId and epoch");
			}
			if (generation.leaseKind === "lease_release") {
				return {
					appended: false,
					duplicate: true,
					message: "Lease already released for this epoch",
				};
			}
			if (generation.leaseTokenHash !== input.leaseTokenHash) {
				return this.denied("lease_mismatch", "lease_release requires the lease token");
			}
			const result = await this.appendRecord("lease_release", {
				logicalIdentity: input.logicalIdentity,
				logicalActionId: generation.logicalActionId,
				attemptId: input.attemptId,
				epoch: input.epoch,
				leaseTokenHash: input.leaseTokenHash,
				// never write an undefined-valued key: the content hash covers the payload
				...(input.closeAs === "abandoned" ? ({ leaseClosedAs: "abandoned" } as const) : {}),
			});
			return { appended: true, duplicate: false, record: result.record };
		});
	}

	/**
	 * P7a observation (recovery ONLY — I-10/AT-17): records that a lease owner is
	 * dead. Refuses while the owner is live (AT-16). First-writer per
	 * (attemptId, epoch); duplicates are idempotent no-ops (X7).
	 */
	async appendAbandonObserved(input: {
		logicalIdentity: string;
		attemptId: string;
		epoch: number;
		observerId: string;
		reason: "owner_dead" | "expired_unextended" | "restart_detected";
	}): Promise<ReservationAppendResult> {
		if (!isNonEmptyString(input.observerId)) {
			throw new ActionReservationJournalError("missing_field", "abandon_observed requires an observerId");
		}
		return this.withReservationLock(async () => {
			const snapshot = await this.snapshot();
			const generation = this.deriveGenerations(snapshot.records).get(input.logicalIdentity);
			if (!generation) return this.denied("generation_not_open", "No generation for this logical identity");
			if (generation.leaseAttemptId === input.attemptId && generation.leaseEpoch === input.epoch) {
				if (await this.leaseLive(generation)) {
					return this.denied("lease_owner_live", "The lease owner is live; recovery writes nothing (R5/AT-16)");
				}
			} else if (generation.abandonedAttemptId === input.attemptId && generation.abandonedEpoch === input.epoch) {
				return { appended: false, duplicate: true, message: "Abandonment already observed for this epoch (X7)" };
			} else {
				return this.denied(
					"epoch_stale",
					"abandon_observed must target the current lease epoch (no stale fencing)",
				);
			}
			// An attempt_uncertain projection (e.g. the broker's impure co-append) marks
			// the OUTCOME uncertain, not the LEASE abandoned. The abandon observation is
			// still owed when the lease owner is dead; its idempotency is enforced by the
			// abandonedAttemptId/abandonedEpoch check above, not by the uncertain projection.
			const result = await this.appendRecord("abandon_observed", {
				logicalIdentity: input.logicalIdentity,
				logicalActionId: generation.logicalActionId,
				attemptId: input.attemptId,
				epoch: input.epoch,
				observationReason: input.reason,
				observerId: input.observerId,
			});
			return { appended: true, duplicate: false, record: result.record };
		});
	}

	/**
	 * Cross-root index line written after each EOJ append (design §3.5).
	 * Revalidates mapping (AT-10/AT-19) and lease state (X6) under the reservation lock.
	 */
	async appendOutcomeRef(projection: {
		logicalIdentity: string;
		eojPath: string;
		eojRecordHash: string;
		eojKind: EojProjectionKind;
		attemptId: string;
		epoch?: number;
		finding?: string;
		authorization?: string;
		reconcilerId?: string;
		effectClass?: string;
		evidencePairHashes?: string[];
		claimLineHash?: string;
		releaseId?: string;
		bindingReference?: string;
		prevResolutionRef?: string;
		attestation?: string;
	}): Promise<ReservationAppendResult> {
		if (!isNonEmptyString(projection.eojRecordHash) || !isNonEmptyString(projection.eojPath)) {
			throw new ActionReservationJournalError("missing_field", "outcome_ref requires eojPath and eojRecordHash");
		}
		return this.withReservationLock(async () => {
			const snapshot = await this.snapshot();
			const generation = this.deriveGenerations(snapshot.records).get(projection.logicalIdentity);
			if (!generation) return this.denied("generation_not_open", "No generation for this logical identity");
			const dup = generation.projections.find(
				(p) =>
					p.eojKind === projection.eojKind &&
					p.eojAttemptId === projection.attemptId &&
					(projection.eojKind !== "reconciled" || p.eojReconcilerId === projection.reconcilerId),
			);
			if (projection.eojKind === "reconciled") {
				const priorForAttempt = generation.projections.filter(
					(p) => p.eojKind === "reconciled" && p.eojAttemptId === projection.attemptId,
				);
				if (priorForAttempt.length > 0) {
					const last = priorForAttempt.at(-1);
					if (projection.prevResolutionRef !== last?.hash) {
						return this.denied(
							"eoj_citation_required",
							"A second reconciled projection must cite the first (X5)",
						);
					}
				}
				if (generation.leaseAttemptId === projection.attemptId && (await this.leaseLive(generation))) {
					return this.denied(
						"reconciled_lease_live",
						"A reconciled projection cannot cite a live attempt (X6/AT-08)",
					);
				}
				const mapping = authorizeMapping(projection.finding, projection.authorization);
				if (!mapping.allowed) {
					return this.denied(
						"resolve_mapping_illegal",
						`Illegal finding×authorization pair: ${projection.finding} -> ${projection.authorization} (§8.3/AT-19)`,
					);
				}
				if (!isNonEmptyString(projection.reconcilerId) || !isNonEmptyString(projection.attestation)) {
					return this.denied(
						"resolve_mapping_illegal",
						"reconciled projection requires reconcilerId and HMAC attestation in the index line (I-11)",
					);
				}
			} else if (dup) {
				return {
					appended: false,
					duplicate: true,
					message: `Duplicate outcome_ref projection for ${projection.eojKind}/${projection.attemptId}`,
				};
			}
			const result = await this.appendRecord("outcome_ref", {
				logicalIdentity: projection.logicalIdentity,
				logicalActionId: generation.logicalActionId,
				attemptId: projection.attemptId,
				epoch: projection.epoch,
				eojKind: projection.eojKind,
				eojPath: resolve(projection.eojPath),
				eojRecordHash: projection.eojRecordHash,
				eojAttemptId: projection.attemptId,
				eojEpoch: projection.epoch,
				eojFinding: projection.finding,
				eojAuthorization: projection.authorization,
				eojReconcilerId: projection.reconcilerId,
				eojEffectClass: projection.effectClass,
				eojEvidencePairHashes: projection.evidencePairHashes,
				eojClaimLineHash: projection.claimLineHash,
				eojReleaseId: projection.releaseId,
				eojBindingReference: projection.bindingReference,
				eojPrevResolutionRef: projection.prevResolutionRef,
				eojAttestation: projection.attestation,
			});
			return { appended: true, duplicate: false, record: result.record };
		});
	}

	/**
	 * P8 lawful resolve. Only classes backed by an indexed, hash-bound outcome_ref
	 * projection may close; lease release must precede a success resolve (P8).
	 */
	async resolve(input: {
		logicalIdentity: string;
		attemptId: string;
		terminalClass: ReservationTerminalClass;
	}): Promise<ReservationAppendResult> {
		return this.withReservationLock(async () => {
			const snapshot = await this.snapshot();
			const generation = this.deriveGenerations(snapshot.records).get(input.logicalIdentity);
			if (!generation) return this.denied("generation_not_open", "No generation for this logical identity");
			if (!generation.open) return this.denied("generation_closed", "Generation already resolved");
			const projection = generation.projections.find(
				(p) => p.eojAttemptId === input.attemptId && projectionForTerminal(p, input.terminalClass),
			);
			if (!projection) {
				return this.denied(
					"resolve_evidence_missing",
					`No attested outcome_ref projection supports resolve(${input.terminalClass}) for this attempt (I-2/I-11)`,
				);
			}
			if (input.terminalClass === "succeeded") {
				// W7 safe close (ruling 7): only the attempt's OWN observed abandonment
				// substitutes for a lease_release it could never write (the crash killed the
				// holder between the succeeded append and the release); a foreign lease never
				// closes a generation. abandon_observed clears the lease binding, so the
				// abandonedAttemptId is the sole ownership proof here.
				const safeClose = generation.abandonedAttemptId === input.attemptId;
				if (
					!safeClose &&
					(generation.leaseAttemptId !== input.attemptId || generation.leaseKind !== "lease_release")
				) {
					return this.denied(
						"lease_mismatch",
						"resolve(succeeded) requires the attempt's own released lease, or its own observed abandonment (P8/W7)",
					);
				}
				if (
					!projection.eojEvidencePairHashes ||
					projection.eojEvidencePairHashes.length < 2 ||
					!projection.eojClaimLineHash
				) {
					return this.denied(
						"resolve_evidence_missing",
						"succeeded resolve requires evidence pair + claim line hash (I-2)",
					);
				}
			}
			if (input.terminalClass === "failed_clean" && projection.eojEffectClass !== "pure") {
				return this.denied(
					"resolve_mapping_illegal",
					"failed_clean closure requires a registered pure effect (I-6/AT-18)",
				);
			}
			const result = await this.appendRecord("resolve", {
				logicalIdentity: input.logicalIdentity,
				logicalActionId: generation.logicalActionId,
				attemptId: input.attemptId,
				epoch: generation.leaseEpoch ?? projection.eojEpoch,
				terminalClass: input.terminalClass,
				prevAttemptId: input.terminalClass === "closed_absent_reauthorized" ? input.attemptId : undefined,
			});
			return { appended: true, duplicate: false, record: result.record };
		});
	}

	/**
	 * Read-only check used by the EOJ before committing attempt_started:
	 * the ack is only lawful under the CURRENT live lease epoch (I-4, X4).
	 */
	async validateAttemptStart(
		attemptId: string,
		epoch: number,
	): Promise<{
		ok: boolean;
		reason?: ReservationDenialReason;
		logicalIdentity?: string;
		leaseRecord?: ReservationRecord;
	}> {
		const snapshot = await this.snapshot();
		for (const [identity, generation] of this.deriveGenerations(snapshot.records)) {
			if (
				generation.leaseAttemptId === attemptId &&
				generation.leaseEpoch === epoch &&
				generation.leaseKind !== "lease_release" &&
				(await this.leaseLive(generation))
			) {
				return { ok: true, logicalIdentity: identity };
			}
		}
		return { ok: false, reason: "no_live_lease" };
	}
}

function projectionForTerminal(projection: ReservationRecord, terminal: ReservationTerminalClass): boolean {
	switch (terminal) {
		case "succeeded":
			return projection.eojKind === "attempt_succeeded";
		case "failed_clean":
			return projection.eojKind === "attempt_failed_clean";
		case "closed_present":
		case "closed_absent":
		case "closed_partial":
		case "blocked_terminal":
		case "closed_absent_reauthorized":
			// I-11: only a reconciled projection can carry these closures; an
			// attempt_uncertain index line never resolves anything by itself.
			return (
				projection.eojKind === "reconciled" && terminalForAuthorization(projection.eojAuthorization) === terminal
			);
		default:
			return false;
	}
}

/** Closed §8.3 pair set — enforced in BOTH the reconciler append and the
 * reservation outcome_ref (D10 restricted authority; NO default, NO silent retry).
 */
export function authorizeMapping(
	finding: string | undefined,
	auth: string | undefined,
): { allowed: boolean; message?: string } {
	const pair = `${String(finding)} -> ${String(auth)}`;
	const table: Partial<Record<ReconciliationFinding, readonly ReconciliationAuthorization[]>> =
		RECONCILIATION_AUTHORITY_MAPPING;
	const allowedAuths = table[finding as ReconciliationFinding];
	if (!allowedAuths) {
		return {
			allowed: false,
			message: `Unknown finding: ${pair} (closed §8.2 set enforced; NO default, NO silent retry)`,
		};
	}
	if (!allowedAuths.includes(auth as ReconciliationAuthorization)) {
		return {
			allowed: false,
			message: `Illegal pair: ${pair} (§8.3 restricted authority; NO default, NO silent retry)`,
		};
	}
	return { allowed: true };
}

function terminalForAuthorization(auth: string | undefined): ReservationTerminalClass | undefined {
	switch (auth) {
		case "resolve_absent":
			return "closed_absent";
		case "resolve_present":
		case "closed_present":
			return "closed_present";
		case "resolve_partial":
		case "closed_partial":
			return "closed_partial";
		case "block_terminal":
			return "blocked_terminal";
		case "retry_permitted":
		case "closed_absent_reauthorized":
			return "closed_absent_reauthorized";
		default:
			// includes escalate_open: no terminal; the generation stays fenced open (ruling 5)
			return undefined;
	}
}

const RESERVATION_KINDS = new Set<ReservationKind>([
	"reserve",
	"lease_acquire",
	"lease_extend",
	"lease_release",
	"abandon_observed",
	"resolve",
	"outcome_ref",
]);
