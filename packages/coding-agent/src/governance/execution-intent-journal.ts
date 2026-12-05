/**
 * Isolated durable execution-intent journal for Stage 2A.
 *
 * Storage model: append-only JSONL, one complete record per line, protected by
 * a single-process write lock. Each append writes the full line, fsyncs the
 * file, closes it, and fsyncs the containing directory before returning a
 * DurableIntentAcknowledgment.
 *
 * Recovery: a final line without a newline is treated as incomplete and is
 * truncated only when the journal is reopened for append. Other malformed,
 * chained, or duplicate records are treated as unverifiable and are never
 * overwritten automatically.
 *
 * Limitation: this is application-level evidence durability, not tamper
 * resistance, OS containment, broker release authority, or proof of execution.
 */
import { dirname, resolve } from "node:path";
import {
	withFileLock as acquireSharedFileLock,
	type JournalFileHandle,
	type JournalIO,
	JournalLockError,
	nodeJournalIO,
	sha256Canonical,
	withPathLock,
	writeAll,
} from "./journal-lock.js";

export const EXECUTION_INTENT_SCHEMA_VERSION = "maat.execution-intent.v1" as const;
export const EXECUTION_INTENT_GENESIS_HASH = "0".repeat(64);

export type VerificationCondition =
	| "incomplete_tail"
	| "corrupt_record"
	| "broken_chain"
	| "sequence_gap"
	| "duplicate_intent_id"
	| "missing_field"
	| "unsupported_schema"
	| "read_error"
	| "missing_intent";

export interface ExecutionIntent {
	schemaVersion: typeof EXECUTION_INTENT_SCHEMA_VERSION;
	actionId: string;
	intentId: string;
	correlationId: string;
	actorId: string;
	actorRing: string;
	operation: string;
	resource: string;
	argumentHash: string;
	guardDecisionReference: string;
	policyVersion: string;
	bindingReference: string;
	timestamp: string;
}

export interface ExecutionIntentRecord extends ExecutionIntent {
	sequence: number;
	previousHash: string;
	hash: string;
}

export interface DurableIntentAcknowledgment {
	durable: true;
	intentId: string;
	sequence: number;
	hash: string;
	committedAt: string;
	record: ExecutionIntentRecord;
	commitState: "COMMITTED_ACKNOWLEDGED";
}

export type CommitClassification = "DEFINITELY_UNCOMMITTED" | "COMMITTED_ACKNOWLEDGED" | "COMMIT_UNCERTAIN";

export interface CommitRecoveryResult {
	state: CommitClassification;
	intentId: string;
	record?: ExecutionIntentRecord;
	verification: VerificationResult;
	action: "retry_allowed" | "do_not_retry" | "quarantined";
	message: string;
}

export interface VerificationResult {
	valid: boolean;
	fileExists: boolean;
	records: number;
	committedRecords: number;
	lastValidSequence: number;
	lastHash: string;
	condition?: VerificationCondition;
	message?: string;
	storageDurability: "not-provable-from-record";
}

export interface IntentVerificationResult {
	valid: boolean;
	condition?: VerificationCondition;
	record?: ExecutionIntentRecord;
	journal: VerificationResult;
}

export interface ExecutionIntentVerifier {
	verify(): Promise<VerificationResult>;
	verifyIntent(intentId: string): Promise<IntentVerificationResult>;
}

export interface ExecutionIntentStore {
	append(intent: ExecutionIntent): Promise<DurableIntentAcknowledgment>;
	read(intentId: string): Promise<ExecutionIntentRecord | undefined>;
	all(): Promise<readonly ExecutionIntentRecord[]>;
	verify(): Promise<VerificationResult>;
}

export interface ReleaseClaimExpectation {
	intentId: string;
	releaseId: string;
	actionId: string;
	correlationId: string;
	actorId: string;
	actorRing: string;
	operation: string;
	resource: string;
	argumentHash: string;
	guardDecisionReference: string;
	policyVersion: string;
	bindingReference: string;
}

export interface ReleaseClaimResult {
	claimed: boolean;
	duplicate: boolean;
	uncertain: boolean;
	releaseId: string;
	reason: string;
	record?: ExecutionIntentRecord;
}

export interface ExecutionIntentReleaseStore {
	claimRelease(expectation: ReleaseClaimExpectation): Promise<ReleaseClaimResult>;
}

export type { JournalFileHandle, JournalIO } from "./journal-lock.js";

export const nodeExecutionIntentIO: JournalIO = nodeJournalIO;

export class ExecutionIntentJournalError extends Error {
	constructor(
		readonly condition:
			| VerificationCondition
			| "invalid_intent"
			| "duplicate_intent"
			| "durability_failure"
			| "journal_unverifiable"
			| "lock_timeout"
			| "lock_failure",
		message: string,
		readonly commitState?: CommitClassification,
	) {
		super(message);
		this.name = "ExecutionIntentJournalError";
	}
}

export interface ExecutionIntentJournalOptions {
	path: string;
	io?: JournalIO;
	now?: () => Date;
	recoverIncompleteTail?: boolean;
	lockTimeoutMs?: number;
	lockRetryMs?: number;
}

interface Snapshot {
	raw: string;
	fileExists: boolean;
	records: ExecutionIntentRecord[];
	verification: VerificationResult;
}

function recordHash(record: Omit<ExecutionIntentRecord, "hash">): string {
	return sha256Canonical(record);
}

function isNonEmptyString(value: unknown): value is string {
	return typeof value === "string" && value.trim().length > 0;
}

function validateIntent(intent: ExecutionIntent): void {
	if (intent.schemaVersion !== EXECUTION_INTENT_SCHEMA_VERSION) {
		throw new ExecutionIntentJournalError("unsupported_schema", "Unsupported execution-intent schema version");
	}
	const required: Array<[keyof ExecutionIntent, unknown]> = [
		["actionId", intent.actionId],
		["intentId", intent.intentId],
		["correlationId", intent.correlationId],
		["actorId", intent.actorId],
		["actorRing", intent.actorRing],
		["operation", intent.operation],
		["resource", intent.resource],
		["argumentHash", intent.argumentHash],
		["guardDecisionReference", intent.guardDecisionReference],
		["policyVersion", intent.policyVersion],
		["bindingReference", intent.bindingReference],
		["timestamp", intent.timestamp],
	];
	for (const [field, value] of required) {
		if (!isNonEmptyString(value)) {
			throw new ExecutionIntentJournalError("missing_field", `Execution intent field is missing: ${field}`);
		}
	}
	if (Number.isNaN(Date.parse(intent.timestamp))) {
		throw new ExecutionIntentJournalError("missing_field", "Execution intent timestamp is invalid");
	}
}

function validateRecord(
	record: unknown,
	expectedSequence: number,
	previousHash: string,
	seen: Set<string>,
): {
	record?: ExecutionIntentRecord;
	condition?: VerificationCondition;
	message?: string;
} {
	if (record === null || typeof record !== "object") {
		return { condition: "corrupt_record", message: "Journal record is not an object" };
	}
	const candidate = record as Partial<ExecutionIntentRecord>;
	if (candidate.schemaVersion !== EXECUTION_INTENT_SCHEMA_VERSION) {
		return { condition: "unsupported_schema", message: "Journal record has an unsupported schema version" };
	}
	for (const field of [
		"actionId",
		"intentId",
		"correlationId",
		"actorId",
		"actorRing",
		"operation",
		"resource",
		"argumentHash",
		"guardDecisionReference",
		"policyVersion",
		"bindingReference",
		"timestamp",
	] as const) {
		if (!isNonEmptyString(candidate[field])) {
			return { condition: "missing_field", message: `Journal record is missing ${field}` };
		}
	}
	if (!Number.isInteger(candidate.sequence) || candidate.sequence !== expectedSequence) {
		return { condition: "sequence_gap", message: "Journal sequence is not contiguous" };
	}
	if (!isNonEmptyString(candidate.previousHash) || candidate.previousHash !== previousHash) {
		return { condition: "broken_chain", message: "Journal previous hash does not match the preceding record" };
	}
	if (!isNonEmptyString(candidate.hash) || !/^[a-f0-9]{64}$/.test(candidate.hash)) {
		return { condition: "broken_chain", message: "Journal record hash is malformed" };
	}
	const typed = candidate as ExecutionIntentRecord;
	const { hash, ...payload } = typed;
	if (recordHash(payload) !== hash) {
		return { condition: "broken_chain", message: "Journal record hash does not match its content" };
	}
	if (seen.has(typed.intentId)) {
		return { condition: "duplicate_intent_id", message: `Duplicate intent ID: ${typed.intentId}` };
	}
	if (Number.isNaN(Date.parse(typed.timestamp))) {
		return { condition: "missing_field", message: "Journal record timestamp is invalid" };
	}
	seen.add(typed.intentId);
	return { record: typed };
}

export class FileExecutionIntentVerifier implements ExecutionIntentVerifier {
	private readonly path: string;
	private readonly io: JournalIO;

	constructor(path: string, io: JournalIO = nodeExecutionIntentIO) {
		this.path = resolve(path);
		this.io = io;
	}

	async verify(): Promise<VerificationResult> {
		return (await this.snapshot()).verification;
	}

	async verifyIntent(intentId: string): Promise<IntentVerificationResult> {
		const snapshot = await this.snapshot();
		if (!snapshot.verification.valid) {
			return {
				valid: false,
				condition: snapshot.verification.condition,
				journal: snapshot.verification,
			};
		}
		const record = snapshot.records.find((entry) => entry.intentId === intentId);
		if (!record) {
			return { valid: false, condition: "missing_intent", journal: snapshot.verification };
		}
		return { valid: true, record, journal: snapshot.verification };
	}

	async snapshot(): Promise<Snapshot> {
		let raw: string;
		try {
			raw = await this.io.readFile(this.path);
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code === "ENOENT") {
				return {
					raw: "",
					fileExists: false,
					records: [],
					verification: {
						valid: true,
						fileExists: false,
						records: 0,
						committedRecords: 0,
						lastValidSequence: 0,
						lastHash: EXECUTION_INTENT_GENESIS_HASH,
						storageDurability: "not-provable-from-record",
					},
				};
			}
			return {
				raw: "",
				fileExists: true,
				records: [],
				verification: {
					valid: false,
					fileExists: true,
					records: 0,
					committedRecords: 0,
					lastValidSequence: 0,
					lastHash: EXECUTION_INTENT_GENESIS_HASH,
					condition: "read_error",
					message: error instanceof Error ? error.message : String(error),
					storageDurability: "not-provable-from-record",
				},
			};
		}

		const lines = raw.split("\n");
		let incompleteTail = false;
		if (raw.length > 0 && !raw.endsWith("\n")) {
			const tail = lines.pop() ?? "";
			incompleteTail = tail.trim().length > 0;
		}
		const records: ExecutionIntentRecord[] = [];
		const seen = new Set<string>();
		let previousHash = EXECUTION_INTENT_GENESIS_HASH;
		let condition: VerificationCondition | undefined;
		let message: string | undefined;
		for (const line of lines) {
			if (!line.trim()) continue;
			let parsed: unknown;
			try {
				parsed = JSON.parse(line);
			} catch {
				condition = "corrupt_record";
				message = "Journal contains malformed JSON";
				break;
			}
			const validated = validateRecord(parsed, records.length + 1, previousHash, seen);
			if (!validated.record) {
				condition = validated.condition;
				message = validated.message;
				break;
			}
			records.push(validated.record);
			previousHash = validated.record.hash;
		}
		if (!condition && incompleteTail) {
			condition = "incomplete_tail";
			message = "Journal ends with an incomplete record";
		}
		const last = records.at(-1);
		return {
			raw,
			fileExists: true,
			records,
			verification: {
				valid: condition === undefined,
				fileExists: true,
				records: records.length,
				committedRecords: records.length,
				lastValidSequence: last?.sequence ?? 0,
				lastHash: last?.hash ?? EXECUTION_INTENT_GENESIS_HASH,
				condition,
				message,
				storageDurability: "not-provable-from-record",
			},
		};
	}
}

export class FileExecutionIntentJournal
	implements ExecutionIntentStore, ExecutionIntentVerifier, ExecutionIntentReleaseStore
{
	private readonly path: string;
	private readonly io: JournalIO;
	private readonly now: () => Date;
	private readonly recoverIncompleteTail: boolean;
	private readonly lockTimeoutMs: number;
	private readonly lockRetryMs: number;
	private readonly commitMarkerPath: string;

	constructor(options: ExecutionIntentJournalOptions) {
		this.path = resolve(options.path);
		this.io = options.io ?? nodeExecutionIntentIO;
		this.now = options.now ?? (() => new Date());
		this.recoverIncompleteTail = options.recoverIncompleteTail ?? true;
		this.lockTimeoutMs = options.lockTimeoutMs ?? 5_000;
		this.lockRetryMs = options.lockRetryMs ?? 10;
		this.commitMarkerPath = `${this.path}.commit-markers`;
	}

	async append(intent: ExecutionIntent): Promise<DurableIntentAcknowledgment> {
		validateIntent(intent);
		await this.io.mkdir(dirname(this.path));
		return await withPathLock(this.path, async () => {
			return await this.withFileLock(async () => {
				let snapshot = await this.snapshot();
				if (snapshot.verification.condition === "incomplete_tail" && this.recoverIncompleteTail) {
					await this.recoverIncompleteTailRecord(snapshot);
					snapshot = await this.snapshot();
				}
				if (!snapshot.verification.valid) {
					throw new ExecutionIntentJournalError(
						"journal_unverifiable",
						snapshot.verification.message ?? "Execution-intent journal is not verifiable",
					);
				}
				if (snapshot.records.some((record) => record.intentId === intent.intentId)) {
					throw new ExecutionIntentJournalError("duplicate_intent", `Duplicate intent ID: ${intent.intentId}`);
				}
				const sequence = snapshot.records.length + 1;
				const previousHash = snapshot.records.at(-1)?.hash ?? EXECUTION_INTENT_GENESIS_HASH;
				const unsigned: Omit<ExecutionIntentRecord, "hash"> = {
					...intent,
					sequence,
					previousHash,
				};
				const record: ExecutionIntentRecord = { ...unsigned, hash: recordHash(unsigned) };
				const line = `${JSON.stringify(record)}\n`;
				const bytes = Buffer.from(line, "utf8");
				const sizeBefore = await this.fileSize();
				let handle: JournalFileHandle | undefined;
				let attemptedMutation = false;
				try {
					handle = await this.io.open(this.path, "a");
					attemptedMutation = true;
					await writeAll(handle, bytes);
					await handle.sync();
					await handle.close();
					handle = undefined;
					await this.io.syncDirectory(dirname(this.path));
					await this.appendCommitMarker(record);
					return {
						durable: true,
						intentId: record.intentId,
						sequence: record.sequence,
						hash: record.hash,
						committedAt: this.now().toISOString(),
						record,
						commitState: "COMMITTED_ACKNOWLEDGED",
					};
				} catch (error) {
					if (handle) {
						try {
							await handle.close();
						} catch {
							// Preserve the original durability failure.
						}
					}
					let commitState: CommitClassification = "DEFINITELY_UNCOMMITTED";
					if (attemptedMutation) {
						try {
							await this.io.truncate(this.path, sizeBefore);
							await this.syncFile();
							await this.io.syncDirectory(dirname(this.path));
						} catch {
							// Recovery below may still find a valid or partial record.
						}
						commitState = (await this.inspectCommit(intent.intentId)).state;
					}
					if (error instanceof ExecutionIntentJournalError) {
						throw new ExecutionIntentJournalError(error.condition, error.message, commitState);
					}
					throw new ExecutionIntentJournalError(
						"durability_failure",
						error instanceof Error ? error.message : String(error),
						commitState,
					);
				}
			});
		});
	}

	async recoverCommit(intentId: string): Promise<CommitRecoveryResult> {
		try {
			return await withPathLock(this.path, async () => {
				return await this.withFileLock(async () => this.inspectCommit(intentId));
			});
		} catch (error) {
			return {
				state: "COMMIT_UNCERTAIN",
				intentId,
				verification: {
					valid: false,
					fileExists: true,
					records: 0,
					committedRecords: 0,
					lastValidSequence: 0,
					lastHash: EXECUTION_INTENT_GENESIS_HASH,
					condition: "read_error",
					message: `Recovery coordination unavailable: ${error instanceof Error ? error.message : String(error)}`,
					storageDurability: "not-provable-from-record",
				},
				action: "quarantined",
				message: "Recovery could not acquire exclusive journal coordination; no retry is permitted",
			};
		}
	}

	private async appendCommitMarker(record: ExecutionIntentRecord): Promise<void> {
		const transactionId = `${record.intentId}:${record.hash}`;
		const base = { transactionId, intentId: record.intentId, sequence: record.sequence, hash: record.hash };
		await this.appendMarkerLine({ ...base, phase: "begin" });
		await this.appendMarkerLine({ ...base, phase: "marker" });
		await this.appendMarkerLine({ ...base, phase: "finish" });
	}

	private async appendMarkerLine(entry: {
		transactionId: string;
		intentId: string;
		sequence: number;
		hash: string;
		phase: string;
	}): Promise<void> {
		let handle: JournalFileHandle | undefined;
		try {
			handle = await this.io.open(this.commitMarkerPath, "a");
			await writeAll(handle, Buffer.from(`${JSON.stringify(entry)}\n`, "utf8"));
			await handle.sync();
			await handle.close();
			handle = undefined;
			await this.io.syncDirectory(dirname(this.path));
		} catch (error) {
			if (handle) {
				try {
					await handle.close();
				} catch {
					/* best-effort close during error unwinding; the original failure is preserved and reported */
				}
			}
			throw error;
		}
	}

	private async readCommitMarkers(): Promise<{
		transactions: Array<{
			intentId: string;
			sequence: number;
			hash: string;
			transactionId: string;
			begin: boolean;
			marker: boolean;
			finish: boolean;
		}>;
		uncertain: boolean;
	}> {
		let text = "";
		try {
			text = await this.io.readFile(this.commitMarkerPath);
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code === "ENOENT") return { transactions: [], uncertain: false };
			return { transactions: [], uncertain: true };
		}
		const transactions = new Map<
			string,
			{
				intentId: string;
				sequence: number;
				hash: string;
				transactionId: string;
				begin: boolean;
				marker: boolean;
				finish: boolean;
			}
		>();
		for (const line of text.split("\n")) {
			if (!line.trim()) continue;
			try {
				const entry = JSON.parse(line) as {
					transactionId?: string;
					intentId?: string;
					sequence?: number;
					hash?: string;
					phase?: string;
				};
				if (
					!entry.transactionId ||
					!entry.intentId ||
					!Number.isInteger(entry.sequence) ||
					!entry.hash ||
					(entry.phase !== "begin" && entry.phase !== "marker" && entry.phase !== "finish")
				) {
					return { transactions: [], uncertain: true };
				}
				const transaction = transactions.get(entry.transactionId) ?? {
					intentId: entry.intentId,
					sequence: entry.sequence as number,
					hash: entry.hash,
					transactionId: entry.transactionId,
					begin: false,
					marker: false,
					finish: false,
				};
				transaction[entry.phase] = true;
				transactions.set(entry.transactionId, transaction);
			} catch {
				return { transactions: [], uncertain: true };
			}
		}
		return { transactions: Array.from(transactions.values()), uncertain: false };
	}
	private async inspectCommit(intentId: string): Promise<CommitRecoveryResult> {
		const verification = await this.verify();
		if (!verification.valid) {
			return {
				state: "COMMIT_UNCERTAIN",
				intentId,
				verification,
				action: "quarantined",
				message: "Journal is not verifiable; no blind retry is permitted",
			};
		}
		const verified = await new FileExecutionIntentVerifier(this.path, this.io).verifyIntent(intentId);
		if (verified.valid && verified.record) {
			return {
				state: "COMMIT_UNCERTAIN",
				intentId,
				record: verified.record,
				verification,
				action: "do_not_retry",
				message: "A valid record exists but no durable acknowledgment was returned",
			};
		}
		return {
			state: "DEFINITELY_UNCOMMITTED",
			intentId,
			verification,
			action: "retry_allowed",
			message: "No valid persisted record exists for this intent",
		};
	}

	async claimRelease(expected: ReleaseClaimExpectation): Promise<ReleaseClaimResult> {
		await this.io.mkdir(dirname(this.path));
		return await withPathLock(this.path, async () => {
			return await this.withFileLock(async () => {
				const snapshot = await this.snapshot();
				if (!snapshot.verification.valid) {
					return {
						claimed: false,
						duplicate: false,
						uncertain: true,
						releaseId: expected.releaseId,
						reason: "Journal is not verifiable; release denied",
					};
				}
				const record = snapshot.records.find((entry) => entry.intentId === expected.intentId);
				if (!record) {
					return {
						claimed: false,
						duplicate: false,
						uncertain: false,
						releaseId: expected.releaseId,
						reason: "Execution intent not found",
					};
				}
				const mismatch =
					record.actionId !== expected.actionId ||
					record.correlationId !== expected.correlationId ||
					record.actorId !== expected.actorId ||
					record.actorRing !== expected.actorRing ||
					record.operation !== expected.operation ||
					record.resource !== expected.resource ||
					record.argumentHash !== expected.argumentHash ||
					record.guardDecisionReference !== expected.guardDecisionReference ||
					record.policyVersion !== expected.policyVersion ||
					record.bindingReference !== expected.bindingReference;
				if (mismatch) {
					return {
						claimed: false,
						duplicate: false,
						uncertain: false,
						releaseId: expected.releaseId,
						reason: "Execution intent does not match broker request",
					};
				}
				const markers = await this.readCommitMarkers();
				if (markers.uncertain) {
					return {
						claimed: false,
						duplicate: false,
						uncertain: true,
						releaseId: expected.releaseId,
						reason: "Commit-marker state is uncertain; release denied",
					};
				}
				const marker = markers.transactions.find(
					(entry) =>
						entry.intentId === record.intentId &&
						entry.sequence === record.sequence &&
						entry.hash === record.hash &&
						entry.begin &&
						entry.marker &&
						entry.finish,
				);
				if (!marker) {
					return {
						claimed: false,
						duplicate: false,
						uncertain: true,
						releaseId: expected.releaseId,
						reason: "No complete durable commit-marker transaction; release denied",
					};
				}
				const claimPath = `${this.path}.release-claims`;
				let existing = "";
				try {
					existing = await this.io.readFile(claimPath);
				} catch (error) {
					if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
						return {
							claimed: false,
							duplicate: false,
							uncertain: true,
							releaseId: expected.releaseId,
							reason: "Release-claim journal is unavailable",
						};
					}
				}
				for (const line of existing.split("\n")) {
					if (!line.trim()) continue;
					try {
						const claim = JSON.parse(line) as { intentId?: string; releaseId?: string };
						if (claim.intentId === expected.intentId || claim.releaseId === expected.releaseId) {
							return {
								claimed: false,
								duplicate: true,
								uncertain: false,
								releaseId: expected.releaseId,
								reason: "Execution intent already claimed for release",
							};
						}
					} catch {
						return {
							claimed: false,
							duplicate: false,
							uncertain: true,
							releaseId: expected.releaseId,
							reason: "Release-claim journal is corrupt",
						};
					}
				}
				let handle: JournalFileHandle | undefined;
				try {
					handle = await this.io.open(claimPath, "a");
					await writeAll(
						handle,
						Buffer.from(`${JSON.stringify({ ...expected, claimedAt: this.now().toISOString() })}\n`, "utf8"),
					);
					await handle.sync();
					await handle.close();
					handle = undefined;
					await this.io.syncDirectory(dirname(this.path));
					return {
						claimed: true,
						duplicate: false,
						uncertain: false,
						releaseId: expected.releaseId,
						reason: "Durable release claim established",
						record,
					};
				} catch {
					if (handle) {
						try {
							await handle.close();
						} catch {
							/* best-effort close during error unwinding; the original failure is preserved and reported */
						}
					}
					return {
						claimed: false,
						duplicate: false,
						uncertain: true,
						releaseId: expected.releaseId,
						reason: "Release-claim persistence is uncertain; execution denied",
					};
				}
			});
		});
	}

	async read(intentId: string): Promise<ExecutionIntentRecord | undefined> {
		const snapshot = await this.snapshot();
		if (!snapshot.verification.valid) {
			throw new ExecutionIntentJournalError(
				"journal_unverifiable",
				snapshot.verification.message ?? "Execution-intent journal is not verifiable",
			);
		}
		return snapshot.records.find((record) => record.intentId === intentId);
	}

	async all(): Promise<readonly ExecutionIntentRecord[]> {
		const snapshot = await this.snapshot();
		if (!snapshot.verification.valid) {
			throw new ExecutionIntentJournalError(
				"journal_unverifiable",
				snapshot.verification.message ?? "Execution-intent journal is not verifiable",
			);
		}
		return snapshot.records;
	}

	async verify(): Promise<VerificationResult> {
		return (await this.snapshot()).verification;
	}

	async verifyIntent(intentId: string): Promise<IntentVerificationResult> {
		const verifier = new FileExecutionIntentVerifier(this.path, this.io);
		return await verifier.verifyIntent(intentId);
	}

	private async withFileLock<T>(operation: () => Promise<T>): Promise<T> {
		try {
			return await acquireSharedFileLock(
				{
					io: this.io,
					path: this.path,
					now: this.now,
					lockTimeoutMs: this.lockTimeoutMs,
					lockRetryMs: this.lockRetryMs,
				},
				operation,
			);
		} catch (error) {
			if (error instanceof JournalLockError) {
				if (error.kind === "lock_failure") {
					throw new ExecutionIntentJournalError("lock_failure", error.message, "DEFINITELY_UNCOMMITTED");
				}
				throw new ExecutionIntentJournalError("lock_timeout", "Timed out acquiring execution-intent journal lock");
			}
			throw error;
		}
	}

	private async snapshot(): Promise<Snapshot> {
		const verifier = new FileExecutionIntentVerifier(this.path, this.io);
		return await verifier.snapshot();
	}

	private async recoverIncompleteTailRecord(snapshot: Snapshot): Promise<void> {
		const finalNewline = snapshot.raw.lastIndexOf("\n");
		const keep = finalNewline >= 0 ? finalNewline + 1 : 0;
		await this.io.truncate(this.path, keep);
		await this.syncFile();
		await this.io.syncDirectory(dirname(this.path));
	}

	private async syncFile(): Promise<void> {
		const handle = await this.io.open(this.path, "r");
		try {
			await handle.sync();
		} finally {
			await handle.close();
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
}
