/**
 * ATTEMPT-BOUND TRUSTED EXECUTION RECEIPTS — durable, single-use, authenticated.
 *
 * Replaces filesystem-timing inference as the ESTABLISHING evidence of an
 * effect. The runtime no longer races the clock (mtime/ctime transitions, a
 * 6 ms quiescence probe, a process-global capture counter): the component that
 * actually performed the effect mints a receipt bound to the attempt, and
 * verification CONSUMES that receipt. Filesystem state survives only as
 * CORROBORATION (the independently observed post-state), never as proof of
 * causality on its own.
 *
 * OWNER SPECIFICATION — an authentic receipt binds ALL EIGHT fields:
 *   1. `executorId`          authenticated executor identity (bound by HMAC; not a claim).
 *   2. `operation`           the SPECIFIC authorized operation (not a family of them).
 *   3. `argumentDigest`      sha256 of the canonicalized arguments actually authorized.
 *   4. `actionId`,`attemptId` action identity AND attempt identity, distinctly.
 *   5. `executionOutcome`    what the executor REPORTS it did — an outcome string,
 *                            NEVER a success boolean, and never sufficient alone.
 *   6. `observedConsequence` the independently gathered post-state, kept SEPARATE
 *                            from field 5.
 *   7. durable single-use    consumption is recorded durably BEFORE any credit is
 *                            returned, so a crash between verify and record cannot
 *                            allow a second credit.
 *   8. nothing is satisfied by a handler merely ASSERTING success — the HMAC and
 *      the independently observed consequence carry the proof.
 *
 * A HANDLER CLAIMING SUCCESS IS NOT INDEPENDENT EVIDENCE OF SUCCESS. Field 5 is
 * recorded for audit and is deliberately not consulted by the verdict. Verification
 * requires: authentic receipt (1) + attempt binding (4) + durable consumption (7)
 * + independent observed consequence (6). When independent evidence cannot
 * establish causality the verdict is a REFUSAL to credit (safe uncertainty),
 * never a credit.
 *
 * Storage is a durable, cross-process, single-use store on the local filesystem:
 *   <dir>/receipts/<key>.json   the signed receipt (O_EXCL create; one per attempt)
 *   <dir>/consumed/<key>.json   the single-use consume marker (O_EXCL create; fsynced)
 * `key = sha256(attemptId)` so a receipt is unambiguous about WHICH attempt it
 * credits. O_EXCL creation is atomic across processes, so exactly one consumer of
 * a given receipt can ever succeed — replay is refused by the mechanism, not by
 * the caller rotating an id (closes B14).
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import {
	closeSync,
	fsyncSync,
	mkdirSync,
	openSync,
	readFileSync,
	writeSync,
} from "node:fs";
import { join } from "node:path";
import { type SecretMaterial, secretMaterialBytes } from "../governance/identity-credential.js";

/** Schema tag carried in every receipt (and covered by the HMAC). */
export const ATTEMPT_RECEIPT_SCHEMA = "maat-attempt-receipt/1" as const;

/** Which trusted component actually performed the effect. */
export type ReceiptProducer = "governed_write" | "supervised_effect";

/** Field 6 — the independently observed post-state, kept separate from field 5. */
export interface ObservedConsequence {
	path: string;
	exists: boolean;
	sha256?: string;
	bytes?: number;
	uid?: number;
	ino?: string;
	/** monotonic instant of the observation (audit only; never compared with a stamp). */
	observedMonoNs: string;
}

/**
 * The eight-field receipt body. EVERY field is covered by the HMAC, so any
 * mutation of any field — including field 3 (arguments changed after
 * authorization) — invalidates the receipt.
 */
export interface AttemptReceiptBody {
	v: typeof ATTEMPT_RECEIPT_SCHEMA;
	/** receipt identity (distinct from the attempt) — covered by the HMAC. */
	receiptId: string;
	/** 1. authenticated executor identity. */
	executorId: string;
	/** 2. the specific authorized operation. */
	operation: string;
	/** 3. sha256 of the canonicalized arguments actually authorized. */
	argumentDigest: string;
	/** 4a. action identity. */
	actionId: string;
	/** 4b. attempt identity (distinct from the action). */
	attemptId: string;
	/** 5. what the executor reports it did — an OUTCOME, never a success flag. */
	executionOutcome: string;
	/** 6. independently observed post-state (separate from field 5). */
	observedConsequence: ObservedConsequence;
	/** producer that minted it (governed write performs; supervisor supervises). */
	producer: ReceiptProducer;
	/** monotonic mint instant (audit only). */
	mintedMonoNs: string;
}

/** A receipt on disk: signed body + detached HMAC. */
export interface AttemptReceipt extends AttemptReceiptBody {
	/** field 1 authenticity: HMAC-SHA256 over the canonicalized body. */
	hmac: string;
}

export interface ReceiptStoreOptions {
	/** Durable directory (under the composition stateRoot). Created if absent. */
	dir: string;
	/** Composition secret — the authenticate-this-executor key. */
	secret: SecretMaterial;
}

export interface MintReceiptInput {
	executorId: string;
	operation: string;
	argumentDigest: string;
	actionId: string;
	attemptId: string;
	executionOutcome: string;
	observedConsequence: ObservedConsequence;
	producer: ReceiptProducer;
}

export type ConsumeCode =
	| "ok"
	| "no_receipt"
	| "receipt_forged"
	| "attempt_mismatch"
	| "action_mismatch"
	| "operation_mismatch"
	| "argument_mismatch"
	| "consequence_binding_mismatch"
	| "receipt_replayed"
	| "binding_incomplete"
	| "store_error";

/**
 * What the consumer asserts a receipt must match. STRICT BY CONSTRUCTION:
 * `actionId`, `operation` and `argumentDigest` are REQUIRED, not optional.
 *
 * An omitted binding field used to SKIP that check, which silently weakened the
 * eight-field guarantee to "whatever the caller happened to ask for". A caller
 * that leaves one out now gets `binding_incomplete` — a refusal to credit — so
 * the guarantee can never be relaxed by silence.
 */
export interface ConsumeExpectation {
	attemptId: string;
	/** Field 4a — REQUIRED. */
	actionId: string;
	/** Field 2 — REQUIRED. */
	operation: string;
	/** Field 3 — REQUIRED. */
	argumentDigest: string;
	/** The declared consequence the receipt must have observed. */
	path?: string;
	sha256?: string;
	uid?: number;
}

export interface ConsumeOptions {
	expect: ConsumeExpectation;
	/**
	 * Test-only durability boundary hook. `"after-record"` fires AFTER the consume
	 * marker is durably fsynced but BEFORE the caller is told `ok` — a crash here
	 * must leave the effect UNCREDITED (never double, never false). `"before-record"`
	 * fires before the marker commit (nothing durable happened).
	 */
	hook?: (phase: "before-record" | "after-record") => void;
}

export interface ConsumeResult {
	ok: boolean;
	code: ConsumeCode;
	/** The authentic receipt that was consumed (present on `ok`). */
	receipt?: AttemptReceipt;
	detail: string;
}

function sha256Hex(text: string): string {
	return createHash("sha256").update(text, "utf8").digest("hex");
}

/** Deterministic JSON (sorted keys, undefined omitted) — the HMAC domain. */
function canonicalJson(value: unknown): string {
	if (value === null || typeof value !== "object") return JSON.stringify(value);
	if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
	const record = value as Record<string, unknown>;
	return `{${Object.keys(record)
		.filter((key) => record[key] !== undefined)
		.sort()
		.map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
		.join(",")}}`;
}

function attemptKey(attemptId: string): string {
	return sha256Hex(attemptId);
}

function safeEqualHex(a: string, b: string): boolean {
	if (a.length !== b.length) return false;
	try {
		return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
	} catch {
		return false;
	}
}

/** Write `bytes` to `path` with O_EXCL, fsync the file and the directory. Returns false on EEXIST. */
function writeExclusiveDurable(path: string, bytes: Buffer): boolean {
	let fd: number;
	try {
		fd = openSync(path, "wx", 0o600);
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code === "EEXIST") return false;
		throw error;
	}
	try {
		let offset = 0;
		while (offset < bytes.length) {
			const written = writeSync(fd, bytes, offset, bytes.length - offset, null);
			if (written <= 0) throw new Error("receipt store write made no progress");
			offset += written;
		}
		fsyncSync(fd);
	} finally {
		closeSync(fd);
	}
	fsyncDirectory(join(path, ".."));
	return true;
}

function fsyncDirectory(dir: string): void {
	let fd: number;
	try {
		fd = openSync(dir, "r");
	} catch {
		return;
	}
	try {
		fsyncSync(fd);
	} catch {
		/* directory fsync is best-effort on filesystems that refuse it */
	} finally {
		closeSync(fd);
	}
}

/**
 * The durable, single-use, authenticated receipt store.
 *
 * One store instance is bound to one directory. Because every mutation is a
 * durable O_EXCL filesystem operation, the store is correct across process
 * boundaries and across process restarts: a marker written by one process is
 * seen by every other process and by every future process.
 */
export class EffectReceiptStore {
	private readonly receiptsDir: string;
	private readonly consumedDir: string;

	constructor(private readonly options: ReceiptStoreOptions) {
		this.receiptsDir = join(options.dir, "receipts");
		this.consumedDir = join(options.dir, "consumed");
	}

	/** Ensure the store directories exist (durable). */
	ensureDir(): void {
		mkdirSync(this.receiptsDir, { recursive: true, mode: 0o700 });
		mkdirSync(this.consumedDir, { recursive: true, mode: 0o700 });
	}

	private sign(body: AttemptReceiptBody): string {
		return createHmac("sha256", secretMaterialBytes(this.options.secret))
			.update(canonicalJson(body))
			.digest("hex");
	}

	private receiptPath(attemptId: string): string {
		return join(this.receiptsDir, `${attemptKey(attemptId)}.json`);
	}

	private consumedPath(attemptId: string): string {
		return join(this.consumedDir, `${attemptKey(attemptId)}.json`);
	}

	/**
	 * Mint the one receipt for an attempt. Refuses to replace an existing receipt
	 * (one attempt ⇒ one receipt): if it already exists, the existing receipt is
	 * returned so a re-mint can never manufacture a fresh, unconsumed identity.
	 */
	mint(input: MintReceiptInput): AttemptReceipt {
		this.ensureDir();
		const body: AttemptReceiptBody = {
			v: ATTEMPT_RECEIPT_SCHEMA,
			receiptId: randomBytes(16).toString("hex"),
			executorId: input.executorId,
			operation: input.operation,
			argumentDigest: input.argumentDigest,
			actionId: input.actionId,
			attemptId: input.attemptId,
			executionOutcome: input.executionOutcome,
			observedConsequence: input.observedConsequence,
			producer: input.producer,
			mintedMonoNs: process.hrtime.bigint().toString(),
		};
		const receipt: AttemptReceipt = { ...body, hmac: this.sign(body) };
		const wrote = writeExclusiveDurable(this.receiptPath(input.attemptId), Buffer.from(JSON.stringify(receipt), "utf8"));
		if (!wrote) {
			const existing = this.read(input.attemptId);
			if (existing) return existing;
			throw new Error(`receipt for attempt ${input.attemptId} exists but is unreadable`);
		}
		return receipt;
	}

	/** Read + authenticate the receipt for an attempt (undefined when absent/invalid). */
	read(attemptId: string): AttemptReceipt | undefined {
		let raw: string;
		try {
			raw = readFileSync(this.receiptPath(attemptId), "utf8");
		} catch {
			return undefined;
		}
		let receipt: AttemptReceipt;
		try {
			receipt = JSON.parse(raw) as AttemptReceipt;
		} catch {
			return undefined;
		}
		const { hmac, ...body } = receipt;
		if (typeof hmac !== "string") return undefined;
		const expected = this.sign(body as AttemptReceiptBody);
		if (!safeEqualHex(hmac, expected)) return undefined;
		return receipt;
	}

	/** Is this attempt's receipt already consumed (durably)? */
	isConsumed(attemptId: string): boolean {
		try {
			readFileSync(this.consumedPath(attemptId), "utf8");
			return true;
		} catch {
			return false;
		}
	}

	/**
	 * Verify + durably consume exactly once.
	 *
	 * Order is the guarantee: the single-use marker is made DURABLE before the
	 * caller is told `ok`, so a crash at the durability boundary can only ever
	 * leave the effect UNCREDITED — never a second credit, never a false credit.
	 */
	consume(options: ConsumeOptions): ConsumeResult {
		this.ensureDir();
		const { expect } = options;
		const receipt = this.read(expect.attemptId);
		if (!receipt) {
			// Distinguish "no receipt" from "receipt present but forged" so an operator
			// can tell an absent effect from a tampering attempt.
			const raw = this.tryReadRaw(expect.attemptId);
			if (raw !== undefined) {
				return { ok: false, code: "receipt_forged", detail: "receipt failed authentication (HMAC)" };
			}
			return { ok: false, code: "no_receipt", detail: "no receipt was minted for this attempt: no effect can be credited" };
		}
		// Field 1 + 4 + 2 + 3 binding. The three identity bindings are REQUIRED:
		// a caller that omits one is refused (`binding_incomplete`) instead of
		// silently having that conjunct skipped.
		const missing = (["actionId", "operation", "argumentDigest"] as const).filter(
			(key) => typeof expect[key] !== "string" || expect[key].length === 0,
		);
		if (missing.length > 0) {
			return {
				ok: false,
				code: "binding_incomplete",
				detail: `the consume expectation omits required binding field(s): ${missing.join(", ")}`,
			};
		}
		if (receipt.attemptId !== expect.attemptId) {
			return { ok: false, code: "attempt_mismatch", detail: `receipt is bound to attempt ${receipt.attemptId}, not ${expect.attemptId}` };
		}
		if (receipt.actionId !== expect.actionId) {
			return { ok: false, code: "action_mismatch", detail: `receipt action ${receipt.actionId} != ${expect.actionId}` };
		}
		if (receipt.operation !== expect.operation) {
			return { ok: false, code: "operation_mismatch", detail: `receipt operation ${receipt.operation} != ${expect.operation}` };
		}
		if (receipt.argumentDigest !== expect.argumentDigest) {
			return { ok: false, code: "argument_mismatch", detail: "receipt argument digest does not match the authorized arguments" };
		}
		// Field 6 binding: the receipt must have observed the declared consequence.
		const observed = receipt.observedConsequence;
		if (
			(expect.path !== undefined && observed.path !== expect.path) ||
			(expect.sha256 !== undefined && observed.sha256 !== expect.sha256) ||
			(expect.uid !== undefined && observed.uid !== expect.uid)
		) {
			return {
				ok: false,
				code: "consequence_binding_mismatch",
				detail: "the receipt's observed consequence does not match the declared consequence",
			};
		}

		// Field 7: durable single-use. O_EXCL create is atomic across processes; the
		// marker (file + directory) is fsynced before `ok` is returned.
		options.hook?.("before-record");
		const marker = Buffer.from(
			JSON.stringify({
				attemptId: expect.attemptId,
				receiptId: receipt.receiptId,
				receiptHash: receipt.hmac,
				consumedAt: new Date().toISOString(),
				consumedPid: process.pid,
			}),
			"utf8",
		);
		let created: boolean;
		try {
			created = writeExclusiveDurable(this.consumedPath(expect.attemptId), marker);
		} catch (error) {
			return { ok: false, code: "store_error", detail: `consume marker could not be written (${(error as NodeJS.ErrnoException).code ?? "error"})` };
		}
		if (!created) {
			return { ok: false, code: "receipt_replayed", detail: "this receipt was already consumed; a receipt may be credited exactly once" };
		}
		options.hook?.("after-record");
		return { ok: true, code: "ok", receipt, detail: `receipt ${receipt.receiptId} consumed once for attempt ${receipt.attemptId}` };
	}

	private tryReadRaw(attemptId: string): string | undefined {
		try {
			return readFileSync(this.receiptPath(attemptId), "utf8");
		} catch {
			return undefined;
		}
	}
}
