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
import { createHash } from "node:crypto";
import {
	mkdir as mkdirFs,
	open as openFile,
	readFile as readFileFs,
	stat as statFs,
	truncate as truncateFs,
} from "node:fs/promises";
import { dirname, resolve } from "node:path";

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

export interface JournalFileHandle {
	write(data: Uint8Array): Promise<{ bytesWritten: number }>;
	sync(): Promise<void>;
	close(): Promise<void>;
}

export interface JournalIO {
	mkdir(path: string): Promise<void>;
	open(path: string, flags: "a" | "r"): Promise<JournalFileHandle>;
	readFile(path: string): Promise<string>;
	stat(path: string): Promise<{ size: number }>;
	truncate(path: string, length: number): Promise<void>;
	syncDirectory(path: string): Promise<void>;
}

export const nodeExecutionIntentIO: JournalIO = {
	async mkdir(path) {
		await mkdirFs(path, { recursive: true });
	},
	async open(path, flags) {
		const handle = await openFile(path, flags);
		return {
			async write(data) {
				const result = await handle.write(data);
				return { bytesWritten: result.bytesWritten };
			},
			async sync() {
				await handle.sync();
			},
			async close() {
				await handle.close();
			},
		};
	},
	async readFile(path) {
		return await readFileFs(path, "utf8");
	},
	async stat(path) {
		const result = await statFs(path);
		return { size: result.size };
	},
	async truncate(path, length) {
		await truncateFs(path, length);
	},
	async syncDirectory(path) {
		const handle = await openFile(path, "r");
		try {
			await handle.sync();
		} finally {
			await handle.close();
		}
	},
};

export class ExecutionIntentJournalError extends Error {
	constructor(
		readonly condition:
			| VerificationCondition
			| "invalid_intent"
			| "duplicate_intent"
			| "durability_failure"
			| "journal_unverifiable",
		message: string,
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
}

interface Snapshot {
	raw: string;
	fileExists: boolean;
	records: ExecutionIntentRecord[];
	verification: VerificationResult;
}

const locks = new Map<string, Promise<void>>();

async function withPathLock<T>(path: string, operation: () => Promise<T>): Promise<T> {
	const previous = locks.get(path) ?? Promise.resolve();
	let release!: () => void;
	const gate = new Promise<void>((resolveGate) => {
		release = resolveGate;
	});
	const queued = previous.then(() => gate);
	locks.set(path, queued);
	await previous;
	try {
		return await operation();
	} finally {
		release();
		if (locks.get(path) === queued) locks.delete(path);
	}
}

function canonicalJson(value: unknown): string {
	if (value === null || typeof value !== "object") return JSON.stringify(value);
	if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
	const record = value as Record<string, unknown>;
	return (
		"{" +
		Object.keys(record)
			.sort()
			.map((key) => JSON.stringify(key) + ":" + canonicalJson(record[key]))
			.join(",") +
		"}"
	);
}

function recordHash(record: Omit<ExecutionIntentRecord, "hash">): string {
	return createHash("sha256").update(canonicalJson(record)).digest("hex");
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
			throw new ExecutionIntentJournalError("missing_field", "Execution intent field is missing: " + field);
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
			return { condition: "missing_field", message: "Journal record is missing " + field };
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
		return { condition: "duplicate_intent_id", message: "Duplicate intent ID: " + typed.intentId };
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

export class FileExecutionIntentJournal implements ExecutionIntentStore, ExecutionIntentVerifier {
	private readonly path: string;
	private readonly io: JournalIO;
	private readonly now: () => Date;
	private readonly recoverIncompleteTail: boolean;

	constructor(options: ExecutionIntentJournalOptions) {
		this.path = resolve(options.path);
		this.io = options.io ?? nodeExecutionIntentIO;
		this.now = options.now ?? (() => new Date());
		this.recoverIncompleteTail = options.recoverIncompleteTail ?? true;
	}

	async append(intent: ExecutionIntent): Promise<DurableIntentAcknowledgment> {
		validateIntent(intent);
		return await withPathLock(this.path, async () => {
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
				throw new ExecutionIntentJournalError("duplicate_intent", "Duplicate intent ID: " + intent.intentId);
			}
			const sequence = snapshot.records.length + 1;
			const previousHash = snapshot.records.at(-1)?.hash ?? EXECUTION_INTENT_GENESIS_HASH;
			const unsigned: Omit<ExecutionIntentRecord, "hash"> = {
				...intent,
				sequence,
				previousHash,
			};
			const record: ExecutionIntentRecord = { ...unsigned, hash: recordHash(unsigned) };
			const line = JSON.stringify(record) + "\n";
			const bytes = Buffer.from(line, "utf8");
			const sizeBefore = await this.fileSize();
			let handle: JournalFileHandle | undefined;
			try {
				await this.io.mkdir(dirname(this.path));
				handle = await this.io.open(this.path, "a");
				await writeAll(handle, bytes);
				await handle.sync();
				await handle.close();
				handle = undefined;
				await this.io.syncDirectory(dirname(this.path));
				return {
					durable: true,
					intentId: record.intentId,
					sequence: record.sequence,
					hash: record.hash,
					committedAt: this.now().toISOString(),
					record,
				};
			} catch (error) {
				if (handle) {
					try {
						await handle.close();
					} catch {
						// Preserve the original durability failure.
					}
				}
				try {
					await this.io.truncate(this.path, sizeBefore);
					await this.syncFile();
					await this.io.syncDirectory(dirname(this.path));
				} catch {
					// A failed rollback means the on-disk state is uncertain.
				}
				if (error instanceof ExecutionIntentJournalError) throw error;
				throw new ExecutionIntentJournalError(
					"durability_failure",
					error instanceof Error ? error.message : String(error),
				);
			}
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

async function writeAll(handle: JournalFileHandle, bytes: Uint8Array): Promise<void> {
	let offset = 0;
	while (offset < bytes.length) {
		const result = await handle.write(bytes.subarray(offset));
		if (result.bytesWritten <= 0) throw new Error("Durable journal write made no progress");
		offset += result.bytesWritten;
	}
}
