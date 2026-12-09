import { createHash } from "node:crypto";
import { dirname, resolve } from "node:path";
import {
	type ActionReservationJournal,
	authorizeMapping,
	type ReconciliationAuthorization,
	type ReconciliationFinding,
	type ReservationAppendResult,
	type ReservationVerificationCondition,
} from "./action-reservation-journal.js";
import {
	type FileLockDomain,
	type JournalFileHandle,
	type JournalIO,
	nodeJournalIO,
	scanJournalLines,
	sha256Canonical,
	withFileLock,
	writeAll,
} from "./journal-lock.js";

function sha256Hex(value: string): string {
	return createHash("sha256").update(value, "utf8").digest("hex");
}

/**
 * Stage 2C Execution Outcome Journal (design REV-1 §3.4/§6/§8.4/§10).
 *
 * The ONLY place execution outcomes are asserted. One shared cross-root
 * journal, its own prevHash chain, mirroring the ARJ append discipline
 * (lock, torn-tail recovery, fsync file + directory, commit marker).
 * Every accepted outcome is projected into the Action Reservation Journal
 * as an outcome_ref index line AFTER the EOJ append (resyncIndex() heals a
 * missing projection idempotently; the ARJ dedups by kind/attempt/reconciler).
 *
 * Enforced invariants:
 *  I-4 an attempt_started ack is lawful only under the CURRENT live lease
 *      epoch — gated through reservation.validateAttemptStart(); a stale or
 *      forged writer never writes the ack.
 *  I-6 an impure attempt_failed co-appends attempt_uncertain in the same
 *      critical section; a bare impure failed line cannot bound the world.
 *  I-9 attempt_succeeded requires >= 2 distinct evidence pair hashes + a
 *      claimLineHash, verified by an INJECTED evidenceVerifier; with no
 *      verifier wired the append fails closed (AT-02).
 *  I-11 reconciliation closure travels only on a reconciled line: closed
 *      §8.3 mapping (authorizeMapping), evidenceRefs >= 1, reconcilerId +
 *      attestation verified by an INJECTED attestationVerifier (fail closed),
 *      X6 live-lease rejection (pre-gate here; ARJ re-enforces at the index),
 *      X5 second-reconciled chaining enforced by the ARJ index.
 *  D10 the reconciler's only lawful write is this reconciled append.
 */

export const EXECUTION_OUTCOME_SCHEMA_VERSION = "maat.execution-outcome.v1";
export const EXECUTION_OUTCOME_GENESIS_HASH = sha256Hex("maat:execution-outcome:genesis:v1");

export const EOJ_KINDS = new Set([
	"attempt_started",
	"attempt_succeeded",
	"attempt_failed",
	"attempt_uncertain",
	"reconciled",
]);
export type EojKind = "attempt_started" | "attempt_succeeded" | "attempt_failed" | "attempt_uncertain" | "reconciled";

export type EojEffectClass = "pure" | "impure";
export const EOJ_EFFECT_CLASSES = new Set<EojEffectClass>(["pure", "impure"]);

export type EojUncertainReason =
	| "abandoned_lease"
	| "impure_exception"
	| "handler_refused"
	| "release_unacked_timeout"
	| "external_effect_unverified";
export const EOJ_UNCERTAIN_REASONS = new Set<EojUncertainReason>([
	"abandoned_lease",
	"impure_exception",
	"handler_refused",
	"release_unacked_timeout",
	"external_effect_unverified",
]);

export interface EojRecord {
	schemaVersion: string;
	sequence: number;
	previousHash: string;
	kind: EojKind;
	logicalIdentity: string;
	attemptId: string;
	createdAt: string;
	epoch?: number;
	effectClass?: EojEffectClass;
	finding?: ReconciliationFinding;
	authorization?: ReconciliationAuthorization;
	reconcilerId?: string;
	attestation?: string;
	evidenceRefs?: string[];
	evidencePairHashes?: string[];
	claimLineHash?: string;
	reasonCode?: EojUncertainReason;
	releaseId?: string;
	bindingReference?: string;
	hash: string;
}

export interface EojCommitMarker {
	schemaVersion: string;
	sequence: number;
	recordHash: string;
	kind: EojKind;
	logicalIdentity: string;
	committedAt: string;
}

export interface EojVerificationResult {
	valid: boolean;
	fileExists: boolean;
	records: number;
	lastValidSequence: number;
	lastHash: string;
	condition?: ReservationVerificationCondition;
	message?: string;
	storageDurability: "not-provable-from-record";
}

export type EojDenialReason =
	| "missing_field"
	| "no_live_lease"
	| "evidence_missing"
	| "evidence_unverified"
	| "attestation_missing"
	| "attestation_invalid"
	| "reconciler_not_allowlisted"
	| "reconciled_lease_live"
	| "mapping_illegal"
	| "already_closed_terminal"
	| "already_reconciled"
	| "not_uncertain"
	| "chain_required"
	| "journal_unverifiable";

export interface EojAppendResult {
	/** Success shape: appended OR idempotent duplicate. Denials are ok:false (D10/AT-20). */
	ok: boolean;
	appended: boolean;
	duplicate: boolean;
	/**
	 * Durable-commit confirmation (I-1, owner ruling 2026-11-28): true only when
	 * the record is proven committed -- freshly appended WITH its commit marker, or
	 * a duplicate whose commit marker is present on disk. Chain visibility alone
	 * never sets this. An uncommitted duplicate (record bytes visible, marker
	 * missing after a failed synchronization + failed rollback) reports false so a
	 * pre-execution acknowledgment gate cannot accept it.
	 */
	committed?: boolean;
	record?: EojRecord;
	reason?: EojDenialReason;
	message?: string;
	/** Projection into the ARJ (attempted after a successful EOJ append). */
	index?: ReservationAppendResult;
}

export type EvidenceVerifier = (input: {
	logicalIdentity: string;
	attemptId: string;
	evidenceRefs: string[];
	evidencePairHashes: string[];
	claimLineHash: string;
}) => Promise<boolean>;

export type ReconcilerAttestationVerifier = (input: {
	logicalIdentity: string;
	attemptId: string;
	finding: ReconciliationFinding;
	authorization: ReconciliationAuthorization;
	evidenceRefs: string[];
	reconcilerId: string;
	attestation: string;
}) => Promise<boolean>;

export interface ExecutionOutcomeJournalOptions {
	path: string;
	reservation: ActionReservationJournal;
	io?: JournalIO;
	now?: () => Date;
	recoverIncompleteTail?: boolean;
	lockTimeoutMs?: number;
	lockRetryMs?: number;
	/** AT-02/I-9 fail-closed: absent verifier means succeeded is refused. */
	evidenceVerifier?: EvidenceVerifier;
	/** D10/I-11 fail-closed: absent verifier means reconciled is refused. */
	attestationVerifier?: ReconcilerAttestationVerifier;
	reconcilerAllowlist?: string[];
}

export class ExecutionOutcomeJournalError extends Error {
	constructor(
		readonly condition: "journal_unverifiable" | "durability_failure",
		message: string,
	) {
		super(message);
		this.name = "ExecutionOutcomeJournalError";
	}
}

// ------------------------------------------------------------------
// Projection mapping: EOJ kind -> ARJ outcome_ref kind (I-6 purity split)
// ------------------------------------------------------------------

/** The ARJ-facing outcome kinds; a pure failure projects as attempt_failed_clean. */
export type EojProjectionKind =
	| "attempt_started"
	| "attempt_succeeded"
	| "attempt_failed"
	| "attempt_failed_clean"
	| "attempt_uncertain"
	| "reconciled";

function recordKindToProjectionKind(record: EojRecord): EojProjectionKind {
	if (record.kind === "attempt_failed") {
		return record.effectClass === "pure" ? "attempt_failed_clean" : "attempt_failed";
	}
	return record.kind;
}

export function eojRecordHash(record: Omit<EojRecord, "hash">): string {
	return sha256Canonical(record);
}

function isNonEmptyString(value: unknown): value is string {
	return typeof value === "string" && value.trim().length > 0;
}

function isHex64(value: unknown): value is string {
	return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}

function distinctHex64(values: unknown): values is string[] {
	return Array.isArray(values) && values.length > 0 && values.every(isHex64) && new Set(values).size === values.length;
}

interface EojSnapshot {
	raw: string;
	records: EojRecord[];
	verification: EojVerificationResult;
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

export class ExecutionOutcomeJournal {
	private readonly path: string;

	/** Public read-only journal path (for outcome_ref cross-indexing). */
	get journalPath(): string {
		return this.path;
	}

	private readonly reservation: ActionReservationJournal;
	private readonly io: JournalIO;
	private readonly now: () => Date;
	private readonly recoverIncompleteTail: boolean;
	private readonly lockDomain: FileLockDomain;
	private readonly commitMarkerPath: string;
	private readonly evidenceVerifier?: EvidenceVerifier;
	private readonly attestationVerifier?: ReconcilerAttestationVerifier;
	private readonly reconcilerAllowlist: Set<string> | undefined;

	constructor(options: ExecutionOutcomeJournalOptions) {
		this.path = resolve(options.path);
		this.reservation = options.reservation;
		this.io = options.io ?? nodeJournalIO;
		this.now = options.now ?? (() => new Date());
		this.recoverIncompleteTail = options.recoverIncompleteTail ?? true;
		this.commitMarkerPath = `${this.path}.commit-markers`;
		this.lockDomain = {
			io: this.io,
			path: this.path,
			now: this.now,
			lockTimeoutMs: options.lockTimeoutMs ?? 5_000,
			lockRetryMs: options.lockRetryMs ?? 10,
		};
		this.evidenceVerifier = options.evidenceVerifier;
		this.attestationVerifier = options.attestationVerifier;
		this.reconcilerAllowlist = options.reconcilerAllowlist ? new Set(options.reconcilerAllowlist) : undefined;
	}

	// ------------------------------------------------------------------
	// Chain verification (mirrors the ARJ/2B discipline; AT-01/AT-03)
	// ------------------------------------------------------------------

	async verify(): Promise<EojVerificationResult> {
		return (await this.snapshot()).verification;
	}

	private async snapshot(): Promise<EojSnapshot> {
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
						lastValidSequence: 0,
						lastHash: EXECUTION_OUTCOME_GENESIS_HASH,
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
					lastValidSequence: 0,
					lastHash: EXECUTION_OUTCOME_GENESIS_HASH,
					condition: "read_error",
					message: error instanceof Error ? error.message : String(error),
					storageDurability: "not-provable-from-record",
				},
			};
		}

		const scan = scanJournalLines(raw);
		const records: EojRecord[] = [];
		const recordEndOffsets: number[] = [];
		let previousHash = EXECUTION_OUTCOME_GENESIS_HASH;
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
				message = "Execution outcome journal contains malformed JSON";
				break;
			}
			const validated = this.validateEojRecord(parsed, records.length + 1, previousHash);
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
				const validatedTail = this.validateEojRecord(parsedTail, records.length + 1, previousHash);
				unterminatedTailValid = validatedTail.record !== undefined;
			} catch {
				unterminatedTailValid = false;
			}
		}
		if (!condition && scan.hasIncompleteTail) {
			condition = "incomplete_tail";
			message = "Execution outcome journal ends with an incomplete record";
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
				lastValidSequence: last?.sequence ?? 0,
				lastHash: last?.hash ?? EXECUTION_OUTCOME_GENESIS_HASH,
				condition,
				message,
				storageDurability: "not-provable-from-record",
			},
		};
	}

	private validateEojRecord(
		record: unknown,
		expectedSequence: number,
		previousHash: string,
	): { record?: EojRecord; condition?: ReservationVerificationCondition; message?: string } {
		if (record === null || typeof record !== "object") {
			return { condition: "corrupt_record", message: "Execution outcome record is not an object" };
		}
		const candidate = record as Partial<EojRecord>;
		if (candidate.schemaVersion !== EXECUTION_OUTCOME_SCHEMA_VERSION) {
			return {
				condition: "unsupported_schema",
				message: "Execution outcome record has an unsupported schema version",
			};
		}
		if (!isNonEmptyString(candidate.logicalIdentity)) {
			return { condition: "missing_field", message: "Execution outcome record is missing logicalIdentity" };
		}
		if (!isNonEmptyString(candidate.attemptId)) {
			return { condition: "missing_field", message: "Execution outcome record is missing attemptId" };
		}
		if (!isNonEmptyString(candidate.createdAt) || Number.isNaN(Date.parse(candidate.createdAt))) {
			return { condition: "missing_field", message: "Execution outcome record timestamp is invalid" };
		}
		if (!candidate.kind || !EOJ_KINDS.has(candidate.kind)) {
			return { condition: "corrupt_record", message: "Execution outcome record kind is invalid" };
		}
		if (!Number.isInteger(candidate.sequence) || candidate.sequence !== expectedSequence) {
			return { condition: "sequence_gap", message: "Execution outcome journal sequence is not contiguous" };
		}
		if (!isNonEmptyString(candidate.previousHash) || candidate.previousHash !== previousHash) {
			return {
				condition: "broken_chain",
				message: "Execution outcome previous hash does not match the preceding record",
			};
		}
		if (!isNonEmptyString(candidate.hash) || !/^[a-f0-9]{64}$/.test(candidate.hash)) {
			return { condition: "broken_chain", message: "Execution outcome record hash is malformed" };
		}
		const typed = candidate as EojRecord;
		const { hash, ...payload } = typed;
		if (eojRecordHash(payload) !== hash) {
			return { condition: "broken_chain", message: "Execution outcome record hash does not match its content" };
		}
		return { record: typed };
	}

	// ------------------------------------------------------------------
	// Reads (recovery and reconciliation consumers)
	// ------------------------------------------------------------------

	/** All records for one logical identity, in chain order. */
	async outcomesFor(logicalIdentity: string): Promise<EojRecord[]> {
		const snapshot = await this.snapshot();
		return snapshot.records.filter((record) => record.logicalIdentity === logicalIdentity);
	}

	/**
	 * The FIRST attempt ever acked for this logical identity (I-7/W4: the
	 * original attempt, not the latest). Returns undefined if never acked.
	 */
	async firstAckedAttempt(logicalIdentity: string): Promise<EojRecord | undefined> {
		const snapshot = await this.snapshot();
		return snapshot.records.find(
			(record) => record.logicalIdentity === logicalIdentity && record.kind === "attempt_started",
		);
	}

	/** True when a reconciled line already exists for this attempt (X5 chain input). */
	async hasReconciledAttempt(logicalIdentity: string, attemptId: string): Promise<boolean> {
		const snapshot = await this.snapshot();
		return snapshot.records.some(
			(record) =>
				record.kind === "reconciled" &&
				record.logicalIdentity === logicalIdentity &&
				record.attemptId === attemptId,
		);
	}

	/**
	 * Durable-commit proof (I-1/I-10): true only when the commit-marker sidecar
	 * contains the (sequence, recordHash) marker written AFTER the record line was
	 * successfully synchronized. Used to decide whether a chain-visible duplicate
	 * is a genuine acknowledgment or leftover bytes from a failed append.
	 */
	async hasCommitMarker(sequence: number, recordHash: string): Promise<boolean> {
		let raw: string;
		try {
			raw = await this.io.readFile(this.commitMarkerPath);
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
			throw error;
		}
		for (const line of raw.split("\n")) {
			if (!line.trim()) continue;
			let marker: EojCommitMarker;
			try {
				marker = JSON.parse(line) as EojCommitMarker;
			} catch {
				// A malformed marker line proves nothing.
				continue;
			}
			if (marker.sequence === sequence && marker.recordHash === recordHash) return true;
		}
		return false;
	}

	// ------------------------------------------------------------------
	// Attempt outcome appends
	// ------------------------------------------------------------------

	/**
	 * X1/X4: the attempt_started ack is written ONLY after the shared
	 * reservation journal confirms the CURRENT live lease epoch owns this
	 * attempt (I-4). A stale or forged writer never reaches the journal.
	 */
	async appendAttemptStarted(input: {
		logicalIdentity: string;
		attemptId: string;
		epoch: number;
		releaseId?: string;
		bindingReference?: string;
	}): Promise<EojAppendResult> {
		if (
			!isNonEmptyString(input.logicalIdentity) ||
			!isNonEmptyString(input.attemptId) ||
			!Number.isInteger(input.epoch)
		) {
			return this.denied("missing_field", "attempt_started requires logicalIdentity, attemptId and epoch");
		}
		const check = await this.reservation.validateAttemptStart(input.attemptId, input.epoch);
		if (!check.ok || check.logicalIdentity !== input.logicalIdentity) {
			return this.denied(
				"no_live_lease",
				`attempt_started is lawful only under the current live lease epoch (I-4/X4): ${check.reason ?? "no_live_lease"}`,
			);
		}
		return this.appendOutcome("attempt_started", {
			logicalIdentity: input.logicalIdentity,
			attemptId: input.attemptId,
			epoch: input.epoch,
			releaseId: input.releaseId,
			bindingReference: input.bindingReference,
		});
	}

	/**
	 * I-9/AT-02: succeeded requires a verified evidence pair (>= 2 distinct
	 * pair hashes + claimLineHash) via the INJECTED verifier; no verifier
	 * wired means refused, never assumed.
	 */
	async appendAttemptSucceeded(input: {
		logicalIdentity: string;
		attemptId: string;
		epoch?: number;
		evidenceRefs: string[];
		evidencePairHashes: string[];
		claimLineHash: string;
	}): Promise<EojAppendResult> {
		if (!isNonEmptyString(input.logicalIdentity) || !isNonEmptyString(input.attemptId)) {
			return this.denied("missing_field", "attempt_succeeded requires logicalIdentity and attemptId");
		}
		if (
			!distinctHex64(input.evidenceRefs) ||
			!distinctHex64(input.evidencePairHashes) ||
			input.evidencePairHashes.length < 2 ||
			!isHex64(input.claimLineHash)
		) {
			return this.denied(
				"evidence_missing",
				"attempt_succeeded requires >= 2 distinct evidence pair hashes, distinct evidenceRefs and a claimLineHash (I-9)",
			);
		}
		if (!this.evidenceVerifier) {
			return this.denied(
				"evidence_unverified",
				"attempt_succeeded refused: no evidenceVerifier wired (AT-02/I-9 fail closed)",
			);
		}
		const verified = await this.evidenceVerifier({
			logicalIdentity: input.logicalIdentity,
			attemptId: input.attemptId,
			evidenceRefs: input.evidenceRefs,
			evidencePairHashes: input.evidencePairHashes,
			claimLineHash: input.claimLineHash,
		});
		if (!verified) {
			return this.denied(
				"evidence_unverified",
				"attempt_succeeded refused: evidence pair failed verification (I-9)",
			);
		}
		return this.appendOutcome("attempt_succeeded", {
			logicalIdentity: input.logicalIdentity,
			attemptId: input.attemptId,
			epoch: input.epoch,
			evidenceRefs: input.evidenceRefs,
			evidencePairHashes: input.evidencePairHashes,
			claimLineHash: input.claimLineHash,
		});
	}

	/**
	 * I-6: a pure failed stands alone (failed_clean closure path, AT-18);
	 * an impure failed co-appends attempt_uncertain inside the same lock —
	 * both lines land or neither does.
	 */
	async appendAttemptFailed(input: {
		logicalIdentity: string;
		attemptId: string;
		epoch?: number;
		effectClass: EojEffectClass;
		reasonCode?: EojUncertainReason;
	}): Promise<EojAppendResult> {
		if (!isNonEmptyString(input.logicalIdentity) || !isNonEmptyString(input.attemptId)) {
			return this.denied("missing_field", "attempt_failed requires logicalIdentity and attemptId");
		}
		if (!EOJ_EFFECT_CLASSES.has(input.effectClass)) {
			return this.denied("missing_field", `Unknown effect class: ${String(input.effectClass)}`);
		}
		const impure = input.effectClass === "impure";
		const first = await this.appendOutcome("attempt_failed", {
			logicalIdentity: input.logicalIdentity,
			attemptId: input.attemptId,
			epoch: input.epoch,
			effectClass: input.effectClass,
		});
		if (!first.appended || !impure) {
			return first;
		}
		// Co-append (I-6): the uncertain line bounds the open world.
		const uncertain = await this.appendOutcome("attempt_uncertain", {
			logicalIdentity: input.logicalIdentity,
			attemptId: input.attemptId,
			epoch: input.epoch,
			reasonCode: input.reasonCode ?? "impure_exception",
		});
		// The failed line is authoritative for the caller; uncertain failure
		// is a chain fault and surfaces as a journal error upstream.
		if (!uncertain.appended && !uncertain.duplicate) {
			throw new ExecutionOutcomeJournalError(
				"journal_unverifiable",
				`impure attempt_failed landed but its mandatory attempt_uncertain co-append was refused: ${uncertain.message ?? uncertain.reason ?? "unknown"}`,
			);
		}
		return first;
	}

	/** attempt_uncertain observation (recovery or impure exception). */
	async appendAttemptUncertain(input: {
		logicalIdentity: string;
		attemptId: string;
		epoch?: number;
		reasonCode: EojUncertainReason;
		releaseId?: string;
		bindingReference?: string;
	}): Promise<EojAppendResult> {
		if (!isNonEmptyString(input.logicalIdentity) || !isNonEmptyString(input.attemptId)) {
			return this.denied("missing_field", "attempt_uncertain requires logicalIdentity and attemptId");
		}
		if (!EOJ_UNCERTAIN_REASONS.has(input.reasonCode)) {
			return this.denied("missing_field", `Unknown uncertain reason: ${String(input.reasonCode)}`);
		}
		return this.appendOutcome("attempt_uncertain", {
			logicalIdentity: input.logicalIdentity,
			attemptId: input.attemptId,
			epoch: input.epoch,
			reasonCode: input.reasonCode,
			releaseId: input.releaseId,
			bindingReference: input.bindingReference,
		});
	}

	// ------------------------------------------------------------------
	// Reconciled append (D10: the reconciler's ONLY lawful write)
	// ------------------------------------------------------------------

	async appendReconciled(input: {
		logicalIdentity: string;
		attemptId: string;
		finding: ReconciliationFinding;
		authorization: ReconciliationAuthorization;
		evidenceRefs: string[];
		reconcilerId: string;
		attestation: string;
	}): Promise<EojAppendResult> {
		if (
			!isNonEmptyString(input.logicalIdentity) ||
			!isNonEmptyString(input.attemptId) ||
			!isNonEmptyString(input.reconcilerId) ||
			!isNonEmptyString(input.attestation)
		) {
			return this.denied(
				"missing_field",
				"reconciled requires logicalIdentity, attemptId, reconcilerId, attestation",
			);
		}
		if (!distinctHex64(input.evidenceRefs)) {
			return this.denied("evidence_missing", "reconciled requires >= 1 distinct evidenceRef (D10/I-11)");
		}
		const mapping = authorizeMapping(input.finding, input.authorization);
		if (!mapping.allowed) {
			return this.denied(
				"mapping_illegal",
				`Illegal finding×authorization pair: ${input.finding} -> ${input.authorization} (§8.3/AT-19)`,
			);
		}
		if (this.reconcilerAllowlist && !this.reconcilerAllowlist.has(input.reconcilerId)) {
			return this.denied("reconciler_not_allowlisted", `Reconciler ${input.reconcilerId} is not allowlisted (D10)`);
		}
		if (!this.attestationVerifier) {
			return this.denied(
				"attestation_missing",
				"reconciled refused: no attestationVerifier wired (D10/I-11 fail closed)",
			);
		}
		const attested = await this.attestationVerifier({
			logicalIdentity: input.logicalIdentity,
			attemptId: input.attemptId,
			finding: input.finding,
			authorization: input.authorization,
			evidenceRefs: input.evidenceRefs,
			reconcilerId: input.reconcilerId,
			attestation: input.attestation,
		});
		if (!attested) {
			return this.denied("attestation_invalid", "reconciled refused: attestation failed verification (D10/I-11)");
		}
		// I-11 / AT-21: only an attempt closed uncertain is reconcilable.
		// A closed terminal (attempt_succeeded) is immutable; a re-reconcile
		// is refused; an attempt with no uncertain observation is refused.
		const priorOutcomes = await this.outcomesFor(input.logicalIdentity);
		const priorForAttempt = priorOutcomes.filter((rec) => rec.attemptId === input.attemptId);
		if (priorForAttempt.some((rec) => rec.kind === "attempt_succeeded")) {
			return this.denied(
				"already_closed_terminal",
				"reconciled cannot cite an attempt with a closed terminal (I-11/AT-21)",
			);
		}
		if (priorForAttempt.some((rec) => rec.kind === "reconciled")) {
			return this.denied("already_reconciled", "attempt already reconciled (I-11)");
		}
		if (!priorForAttempt.some((rec) => rec.kind === "attempt_uncertain")) {
			return this.denied(
				"not_uncertain",
				"reconciled requires an attempt_uncertain observation for this attempt (I-5/I-11)",
			);
		}
		// X6 pre-gate: a live attempt is not reconcilable (the ARJ index
		// re-enforces; refusing here avoids writing a line we cannot project).
		const state = await this.reservation.stateFor(input.logicalIdentity);
		if (state.leaseLive && state.activeAttemptId === input.attemptId) {
			return this.denied("reconciled_lease_live", "a reconciled append cannot cite a live attempt (X6/AT-08)");
		}
		return this.appendOutcome("reconciled", {
			logicalIdentity: input.logicalIdentity,
			attemptId: input.attemptId,
			finding: input.finding,
			authorization: input.authorization,
			evidenceRefs: input.evidenceRefs,
			evidencePairHashes: input.evidenceRefs,
			reconcilerId: input.reconcilerId,
			attestation: input.attestation,
		});
	}

	// ------------------------------------------------------------------
	// Projection index sync into the ARJ (AT-25: crash between the two
	// appends is healed idempotently; the ARJ dedups)
	// ------------------------------------------------------------------

	async resyncIndex(
		logicalIdentity?: string,
	): Promise<{ checked: number; projected: number; duplicates: number; denied: number }> {
		const snapshot = await this.snapshot();
		if (!snapshot.verification.valid) {
			throw new ExecutionOutcomeJournalError(
				"journal_unverifiable",
				snapshot.verification.message ?? "Execution outcome journal is not verifiable",
			);
		}
		let checked = 0;
		let projected = 0;
		let duplicates = 0;
		let denied = 0;
		for (const record of snapshot.records) {
			if (logicalIdentity && record.logicalIdentity !== logicalIdentity) continue;
			checked += 1;
			const result = await this.projectToReservation(record);
			if (result.appended) projected += 1;
			else if (result.duplicate) duplicates += 1;
			else denied += 1;
		}
		return { checked, projected, duplicates, denied };
	}

	// ------------------------------------------------------------------
	// Internal
	// ------------------------------------------------------------------

	private async appendOutcome(
		kind: EojKind,
		fields: Omit<EojRecord, "schemaVersion" | "sequence" | "previousHash" | "kind" | "createdAt" | "hash">,
	): Promise<EojAppendResult> {
		// Dedup against our own chain first (same kind+attempt / reconciled).
		const snapshot = await this.snapshot();
		const duplicate = snapshot.records.find(
			(existing) =>
				existing.logicalIdentity === fields.logicalIdentity &&
				existing.attemptId === fields.attemptId &&
				existing.kind === kind &&
				(kind !== "reconciled" || existing.reconcilerId === fields.reconcilerId),
		);
		if (duplicate) {
			// A duplicate is an acknowledgment ONLY if its commit marker proves durable
			// commit. Record bytes visible on disk after a failed synchronization (with
			// a failed rollback) are NOT an acknowledgment (I-1/AT-26).
			const committed = await this.hasCommitMarker(duplicate.sequence, duplicate.hash);
			return {
				ok: true,
				appended: false,
				duplicate: true,
				committed,
				record: duplicate,
				message: committed
					? `Duplicate ${kind} outcome for ${duplicate.attemptId}`
					: `Duplicate ${kind} outcome for ${duplicate.attemptId} is NOT durably committed (no commit marker)`,
			};
		}
		const record = await this.withEojLock(() => this.appendRecordLocked(kind, fields));
		const index = await this.projectToReservation(record);
		// appendRecordLocked only returns after the record AND its commit marker
		// were written and synchronized; durability is therefore proven here.
		return { ok: true, appended: true, duplicate: false, committed: true, record, index };
	}

	private async projectToReservation(record: EojRecord): Promise<ReservationAppendResult> {
		return this.reservation.appendOutcomeRef({
			logicalIdentity: record.logicalIdentity,
			eojPath: this.path,
			eojRecordHash: record.hash,
			eojKind: recordKindToProjectionKind(record),
			attemptId: record.attemptId,
			epoch: record.epoch,
			finding: record.finding,
			authorization: record.authorization,
			reconcilerId: record.reconcilerId,
			effectClass: record.effectClass,
			evidencePairHashes: record.evidencePairHashes,
			claimLineHash: record.claimLineHash,
			releaseId: record.releaseId,
			bindingReference: record.bindingReference,
			attestation: record.attestation,
		});
	}

	private withEojLock<T>(fn: () => Promise<T>): Promise<T> {
		return withFileLock(this.lockDomain, fn);
	}

	private async appendRecordLocked(
		kind: EojKind,
		fields: Omit<EojRecord, "schemaVersion" | "sequence" | "previousHash" | "kind" | "createdAt" | "hash">,
	): Promise<EojRecord> {
		await this.io.mkdir(dirname(this.path));
		let snapshot = await this.snapshot();
		if (snapshot.verification.condition === "incomplete_tail" && this.recoverIncompleteTail) {
			await this.recoverIncompleteTailRecord(snapshot);
			snapshot = await this.snapshot();
		}
		if (!snapshot.verification.valid) {
			throw new ExecutionOutcomeJournalError(
				"journal_unverifiable",
				snapshot.verification.message ?? "Execution outcome journal is not verifiable",
			);
		}
		const sequence = snapshot.records.length + 1;
		const previousHash = snapshot.records.at(-1)?.hash ?? EXECUTION_OUTCOME_GENESIS_HASH;
		const unsigned: Omit<EojRecord, "hash"> = {
			schemaVersion: EXECUTION_OUTCOME_SCHEMA_VERSION,
			sequence,
			previousHash,
			kind,
			...fields,
			createdAt: this.now().toISOString(),
		};
		const record: EojRecord = { ...unsigned, hash: eojRecordHash(unsigned) };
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
			return record;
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
			// acknowledgment). The previous sizeBefore > 0 gate skipped exactly
			// that cleanup for the first record of a new journal.
			try {
				await this.io.truncate(this.path, sizeBefore);
				await this.io.syncDirectory(dirname(this.path));
			} catch {
				// Tail recovery on next open handles a partial record.
			}
			if (error instanceof ExecutionOutcomeJournalError) throw error;
			throw new ExecutionOutcomeJournalError(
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
	 * Repair a PROVEN incomplete trailing record (D2/D3).
	 *
	 * The caller has already proven the journal's prefix is a valid hash chain
	 * (`condition === "incomplete_tail"` means every terminated line validated), so nothing
	 * here can touch interior corruption: an interior bad line surfaces as
	 * `corrupt_record`/`broken_chain` and the append fails closed instead.
	 *
	 * The truncation target is the byte END OFFSET of the last VALIDATED record, accumulated
	 * while scanning the file — NOT the byte length of one serialized record. `ftruncate`
	 * keeps the FIRST N bytes, so the old arithmetic kept the head of the journal and cut it
	 * mid-record whenever >= 2 records existed, destroying committed history and leaving a
	 * chain whose first line is neither genesis-linked nor sequence 1.
	 */
	private async recoverIncompleteTailRecord(snapshot: EojSnapshot): Promise<void> {
		const size = await this.fileSize();
		const targetSize = snapshot.recordEndOffsets.at(-1) ?? 0;
		if (!Number.isInteger(targetSize) || targetSize < 0 || targetSize > size) {
			// Never truncate to an offset that is not a proven in-file record boundary.
			throw new ExecutionOutcomeJournalError(
				"journal_unverifiable",
				`Execution outcome journal tail repair refused: record boundary ${targetSize} is not inside the journal (size ${size})`,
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

	private async appendCommitMarker(record: EojRecord): Promise<void> {
		const marker: EojCommitMarker = {
			schemaVersion: EXECUTION_OUTCOME_SCHEMA_VERSION,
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

	private denied(reason: EojDenialReason, message: string): EojAppendResult {
		return { ok: false, appended: false, duplicate: false, reason, message };
	}
}
