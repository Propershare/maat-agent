/**
 * Stage 2C — torn-tail repair is BYTE-OFFSET exact (D2/D3 regression lane).
 *
 * Product defect being pinned here (D2 = EOJ, D3 = ARJ): recoverIncompleteTailRecord
 * truncated the journal to `Buffer.byteLength(JSON.stringify(lastVerifiedRecord) + "\n")`
 * — the byte length of ONE serialized record — instead of the byte END OFFSET of the last
 * VALIDATED record inside the file. `ftruncate` keeps the FIRST N bytes, so on any journal
 * holding >= 2 records the repair kept the journal's head, cut it mid-record, destroyed
 * committed history and left a chain that could never be verified again (every later append
 * then failed journal_unverifiable).
 *
 * Fix under test: snapshot() accumulates `recordEndOffsets[]` (byte end offset of each
 * validated record, accumulated with Buffer.byteLength so multi-byte UTF-8 cannot shift the
 * boundary) plus `unterminatedTailValid` (a complete record that only lost its 0x0A).
 * Recovery truncates to `recordEndOffsets.at(-1)`, appends the missing newline instead of
 * deleting a hashed record, and REFUSES (journal_unverifiable) when the offset is not a
 * proven in-file record boundary.
 *
 * Matrix (run for BOTH journals — ARJ and EOJ):
 *  1. empty journal                            -> first append lands, chain valid
 *  2. single valid record + torn tail          -> repaired to that record's byte end offset
 *  3. multiple valid records + torn tail       -> no committed record lost
 *  4. multi-byte UTF-8 content                 -> byte offsets, never char counts
 *  5. corrupt INTERIOR record                  -> refused, fail-closed, file untouched
 *  6. concurrent recovery (two OS processes)   -> both appends land, chain valid
 *  7. interrupted recovery (sync fails after a successful truncate) -> consistent on retry
 *  8. repeated recovery                        -> idempotent, no double apply
 *  9. failed truncate                          -> no corruption, no false success
 * 10. complete-but-unterminated record         -> terminator repaired, record NOT deleted
 *
 * Determinism notes: no wall-clock assertions, no random ordering. Case 6 uses two real
 * spawned processes and relies on the product's O_EXCL advisory file lock (not on timing).
 */
import { spawn } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { ActionReservationJournal, computeLogicalIdentity } from "../src/governance/action-reservation-journal.js";
import { ExecutionOutcomeJournal } from "../src/governance/execution-outcome-journal.js";
import { type JournalIO, nodeJournalIO } from "../src/governance/journal-lock.js";

const here = resolve(import.meta.dirname);
const tsx = resolve(here, "..", "..", "..", "node_modules", ".bin", "tsx");

type JournalKind = "arj" | "eoj";

const TORN_FRAGMENT: Record<JournalKind, string> = {
	arj: '{"schemaVersion":"maat.action-reservation.v1","sequence":99,"previousHash":"',
	eoj: '{"schemaVersion":"maat.execution-outcome.v1","sequence":99,"previousHash":"',
};

const TORN_MULTIBYTE: Record<JournalKind, string> = {
	arj: '{"schemaVersion":"maat.action-reservation.v1","sequence":99,"note":"中文-é-😀',
	eoj: '{"schemaVersion":"maat.execution-outcome.v1","sequence":99,"note":"中文-é-😀',
};

interface Appended {
	appended: boolean;
	duplicate?: boolean;
	reason?: string;
	message?: string;
}

interface Verified {
	valid: boolean;
	condition?: string;
	records: number;
	lastHash: string;
}

interface Driver {
	path: string;
	append(tag: string, text?: string): Promise<Appended>;
	verify(): Promise<Verified>;
}

/**
 * One adapter per journal so the SAME matrix runs against ARJ and EOJ.
 *
 * ARJ records come from reserve() (first-writer per logical identity).
 * EOJ records come from appendAttemptUncertain(), which is deliberately lease-free (I-6
 * observation) — it never certifies success, so it needs no live lease, and it lets the
 * lane produce EOJ records without dragging the whole lease protocol into a byte-offset
 * test. Its outcome_ref projection targets a throwaway reservation journal.
 */
function makeDriver(kind: JournalKind, path: string, io?: JournalIO): Driver {
	if (kind === "arj") {
		const arj = new ActionReservationJournal({
			path,
			io,
			recoverIncompleteTail: true,
			lockTimeoutMs: 15_000,
			lockRetryMs: 5,
		});
		return {
			path,
			async append(tag, text) {
				const resource = text ? `${text}-${tag}` : `res-${tag}`;
				const identity = {
					actorId: "torn-tail-lane",
					operation: "op-byte-offset",
					resource,
					argumentHash: `sha256:arg-${tag}`,
				};
				const result = await arj.reserve({
					logicalIdentity: computeLogicalIdentity(identity),
					logicalActionId: `la-${tag}`,
					attemptId: `att-${tag}`,
					identity,
				});
				return { appended: result.appended, duplicate: result.duplicate, reason: result.reason, message: result.message };
			},
			async verify() {
				const result = await arj.verify();
				return { valid: result.valid, condition: result.condition, records: result.records, lastHash: result.lastHash };
			},
		};
	}
	const reservation = new ActionReservationJournal({ path: `${path}.reservations` });
	const eoj = new ExecutionOutcomeJournal({
		path,
		reservation,
		io,
		recoverIncompleteTail: true,
		lockTimeoutMs: 15_000,
		lockRetryMs: 5,
	});
	return {
		path,
		async append(tag, text) {
			const result = await eoj.appendAttemptUncertain({
				logicalIdentity: `li-${tag}`,
				attemptId: text ? `att-${text}-${tag}` : `att-${tag}`,
				reasonCode: "impure_exception",
			});
			return { appended: result.appended, duplicate: result.duplicate, reason: result.reason, message: result.message };
		},
		async verify() {
			const result = await eoj.verify();
			return { valid: result.valid, condition: result.condition, records: result.records, lastHash: result.lastHash };
		},
	};
}

function freshDir(prefix: string): string {
	return mkdtempSync(join(tmpdir(), prefix));
}

function readBytes(path: string): Buffer {
	return readFileSync(path);
}

function jsonLines(path: string): Record<string, unknown>[] {
	const text = readFileSync(path, "utf8");
	const out: Record<string, unknown>[] = [];
	for (const line of text.split("\n")) {
		if (!line.trim()) continue;
		out.push(JSON.parse(line) as Record<string, unknown>);
	}
	return out;
}

/** Independent chain check (does not trust the product's verify()). */
function chainValidOnDisk(path: string): boolean {
	const records = jsonLines(path);
	if (records.length === 0) return false;
	for (let index = 0; index < records.length; index++) {
		const record = records[index] as Record<string, unknown>;
		if (typeof record.hash !== "string" || !/^[a-f0-9]{64}$/.test(record.hash)) return false;
		if (record.sequence !== index + 1) return false;
		if (index === 0) {
			if (typeof record.previousHash !== "string" || !/^[a-f0-9]{64}$/.test(record.previousHash)) return false;
		} else if (record.previousHash !== records[index - 1]?.hash) {
			return false;
		}
	}
	return true;
}

/**
 * JournalIO that shares the real filesystem but injects storage faults at the exact points
 * recovery touches: `truncate` (before any byte changes) or the directory fsync that FOLLOWS
 * a successful truncate (recovery interrupted between truncate and its durability barrier).
 */
function faultIO(plan: { truncateFailures?: number; syncFailuresAfterTruncate?: number }): {
	io: JournalIO;
	stats: { truncates: number; syncFailures: number };
} {
	const stats = { truncates: 0, syncFailures: 0 };
	let truncateFailures = plan.truncateFailures ?? 0;
	let pendingSyncFailures = 0;
	const io: JournalIO = {
		mkdir: (path) => nodeJournalIO.mkdir(path),
		open: (path, flags) => nodeJournalIO.open(path, flags),
		readFile: (path) => nodeJournalIO.readFile(path),
		stat: (path) => nodeJournalIO.stat(path),
		unlink: (path) => nodeJournalIO.unlink(path),
		async truncate(path, length) {
			if (truncateFailures > 0) {
				truncateFailures -= 1;
				throw Object.assign(new Error("injected truncate failure (EIO)"), { code: "EIO" });
			}
			await nodeJournalIO.truncate(path, length);
			stats.truncates += 1;
			pendingSyncFailures += plan.syncFailuresAfterTruncate ?? 0;
		},
		async syncDirectory(path) {
			if (pendingSyncFailures > 0) {
				pendingSyncFailures -= 1;
				stats.syncFailures += 1;
				throw Object.assign(new Error("injected syncDirectory failure after truncate (EIO)"), { code: "EIO" });
			}
			return nodeJournalIO.syncDirectory(path);
		},
	};
	return { io, stats };
}

function childSource(kind: JournalKind): string {
	const arjUrl = pathToFileURL(join(here, "..", "src", "governance", "action-reservation-journal.js")).href;
	const eojUrl = pathToFileURL(join(here, "..", "src", "governance", "execution-outcome-journal.js")).href;
	const imports =
		kind === "arj"
			? [`import { ActionReservationJournal, computeLogicalIdentity } from ${JSON.stringify(arjUrl)};`]
			: [
					`import { ActionReservationJournal } from ${JSON.stringify(arjUrl)};`,
					`import { ExecutionOutcomeJournal } from ${JSON.stringify(eojUrl)};`,
				];
	const open =
		kind === "arj"
			? [
					`  const journal = new ActionReservationJournal({ path: journalPath, recoverIncompleteTail: true, lockTimeoutMs: 20000, lockRetryMs: 5 });`,
				]
			: [
					`  const reservation = new ActionReservationJournal({ path: journalPath + ".reservations" });`,
					`  const journal = new ExecutionOutcomeJournal({ path: journalPath, reservation, recoverIncompleteTail: true, lockTimeoutMs: 20000, lockRetryMs: 5 });`,
				];
	const call =
		kind === "arj"
			? [
					`  const identity = { actorId: "torn-tail-lane", operation: "op-byte-offset", resource: "concurrent-" + tag, argumentHash: "sha256:arg-" + tag };`,
					`  const result = await journal.reserve({ logicalIdentity: computeLogicalIdentity(identity), logicalActionId: "la-" + tag, attemptId: "att-" + tag, identity });`,
				]
			: [
					`  const result = await journal.appendAttemptUncertain({ logicalIdentity: "li-concurrent-" + tag, attemptId: "att-concurrent-" + tag, reasonCode: "impure_exception" });`,
				];
	return [
		...imports,
		`const [journalPath, tag] = process.argv.slice(2);`,
		`(async () => {`,
		...open,
		...call,
		`  console.log(JSON.stringify({ tag, appended: result.appended, reason: result.reason, message: result.message }));`,
		`})().catch((error) => { console.error("child-error " + String(error && error.message)); process.exit(1); });`,
	].join("\n");
}

function runChild(scriptPath: string, args: string[]): Promise<{ code: number | null; stdout: string; stderr: string }> {
	return new Promise((resolveRun, rejectRun) => {
		const child = spawn(tsx, [scriptPath, ...args], { cwd: process.cwd(), stdio: ["ignore", "pipe", "pipe"] });
		let stdout = "";
		let stderr = "";
		child.stdout.on("data", (chunk: unknown) => {
			stdout += String(chunk);
		});
		child.stderr.on("data", (chunk: unknown) => {
			stderr += String(chunk);
		});
		child.once("error", rejectRun);
		child.once("exit", (code) => resolveRun({ code, stdout, stderr }));
	});
}

describe.each<JournalKind>(["arj", "eoj"])("torn-tail byte-offset repair (%s)", (kind) => {
	const torn = TORN_FRAGMENT[kind];

	it("empty journal: no torn tail, first append lands and the chain is valid", async () => {
		const dir = freshDir(`torn-${kind}-empty-`);
		try {
			const path = join(dir, "journal.jsonl");
			const driver = makeDriver(kind, path);
			const empty = await driver.verify();
			expect({ valid: empty.valid, records: empty.records }, "empty journal verifies clean").toEqual({
				valid: true,
				records: 0,
			});
			const first = await driver.append("empty-1");
			expect(first.appended, `first append on an empty journal refused: ${JSON.stringify(first)}`).toBe(true);
			const after = await driver.verify();
			expect({ valid: after.valid, records: after.records }).toEqual({ valid: true, records: 1 });
			expect(readFileSync(path, "utf8").endsWith("\n"), "record is newline-terminated").toBe(true);
			expect(chainValidOnDisk(path), "chain valid on disk").toBe(true);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	it("single valid record + torn tail: repaired to that record's byte end offset", async () => {
		const dir = freshDir(`torn-${kind}-single-`);
		try {
			const path = join(dir, "journal.jsonl");
			const driver = makeDriver(kind, path);
			expect((await driver.append("single-1")).appended).toBe(true);
			const committed = await driver.verify();
			expect(committed.records).toBe(1);
			const committedBytes = readBytes(path);
			const committedSize = statSync(path).size;
			expect(committedSize).toBe(committedBytes.length);

			appendFileSync(path, torn);
			const tornSize = statSync(path).size;
			expect(tornSize - committedSize, "torn fragment really on disk").toBe(Buffer.byteLength(torn, "utf8"));

			const detected = await driver.verify();
			expect(
				{ valid: detected.valid, condition: detected.condition, records: detected.records },
				"torn tail detected and excluded from the verified count",
			).toEqual({ valid: false, condition: "incomplete_tail", records: 1 });

			const appended = await driver.append("single-2");
			expect(appended.appended, `append after recovery refused: ${JSON.stringify(appended)}`).toBe(true);
			const recovered = readBytes(path);
			expect(
				recovered.subarray(0, committedSize).equals(committedBytes),
				"the committed record bytes are untouched (byte-exact prefix)",
			).toBe(true);
			expect(recovered.subarray(committedSize).toString("utf8").includes('"sequence":99'), "torn bytes removed").toBe(
				false,
			);
			const after = await driver.verify();
			expect({ valid: after.valid, records: after.records }).toEqual({ valid: true, records: 2 });
			expect(chainValidOnDisk(path)).toBe(true);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	it("multiple valid records + torn tail: every committed record survives", async () => {
		const dir = freshDir(`torn-${kind}-multi-`);
		try {
			const path = join(dir, "journal.jsonl");
			const driver = makeDriver(kind, path);
			for (const tag of ["m1", "m2", "m3"]) {
				const result = await driver.append(tag);
				expect(result.appended, `baseline append ${tag} refused: ${JSON.stringify(result)}`).toBe(true);
			}
			const committed = await driver.verify();
			expect(committed.records, "three committed records").toBe(3);
			const committedBytes = readBytes(path);
			const committedSize = committedBytes.length;
			const committedHashes = jsonLines(path).map((record) => record.hash);

			appendFileSync(path, torn);
			expect(statSync(path).size).toBe(committedSize + Buffer.byteLength(torn, "utf8"));

			const appended = await driver.append("m4");
			expect(appended.appended, `append after recovery refused: ${JSON.stringify(appended)}`).toBe(true);

			const after = await driver.verify();
			expect({ valid: after.valid, records: after.records }, "records 3 -> 4, chain valid").toEqual({
				valid: true,
				records: 4,
			});
			const records = jsonLines(path);
			expect(
				records.slice(0, 3).map((record) => record.hash),
				"the three committed records survive in order (no history loss)",
			).toEqual(committedHashes);
			expect(records.at(-1)?.previousHash, "new record links to the last committed hash").toBe(committed.lastHash);
			expect(readBytes(path).subarray(0, committedSize).equals(committedBytes), "byte-exact surviving prefix").toBe(
				true,
			);
			expect(chainValidOnDisk(path), "chain valid on disk").toBe(true);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	it("multi-byte UTF-8 content: truncation targets BYTE offsets, never char counts", async () => {
		const dir = freshDir(`torn-${kind}-utf8-`);
		try {
			const path = join(dir, "journal.jsonl");
			const driver = makeDriver(kind, path);
			const multibyte = "多字节-é-😀-naïve";
			expect((await driver.append("u1", multibyte)).appended).toBe(true);
			expect((await driver.append("u2", `${multibyte}-二`)).appended).toBe(true);

			const committedBytes = readBytes(path);
			const committedText = committedBytes.toString("utf8");
			const committedSize = committedBytes.length;
			// Guard the test itself: if byte length equalled char length the case would prove nothing.
			expect(committedSize, "multi-byte content: byte length exceeds UTF-16 code-unit length").toBeGreaterThan(
				committedText.length,
			);
			expect(committedText, "multi-byte content really serialized into the record").toContain("😀");

			appendFileSync(path, TORN_MULTIBYTE[kind]);
			const detected = await driver.verify();
			expect({ condition: detected.condition, records: detected.records }).toEqual({
				condition: "incomplete_tail",
				records: 2,
			});

			const appended = await driver.append("u3");
			expect(appended.appended, `append after multibyte recovery refused: ${JSON.stringify(appended)}`).toBe(true);
			const recovered = readBytes(path);
			expect(
				recovered.subarray(0, committedSize).equals(committedBytes),
				`byte-exact prefix: a char-count truncation would cut at ${committedText.length} chars instead of ${committedSize} bytes`,
			).toBe(true);
			expect(recovered.toString("utf8").includes("中文-é-😀"), "torn multibyte tail removed").toBe(false);
			const after = await driver.verify();
			expect({ valid: after.valid, records: after.records }).toEqual({ valid: true, records: 3 });
			expect(chainValidOnDisk(path)).toBe(true);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	it("corrupt INTERIOR record: recovery refuses and touches nothing (fail closed)", async () => {
		const dir = freshDir(`torn-${kind}-interior-`);
		try {
			const path = join(dir, "journal.jsonl");
			const driver = makeDriver(kind, path);
			for (const tag of ["i1", "i2", "i3"]) {
				expect((await driver.append(tag)).appended).toBe(true);
			}
			// Tamper the MIDDLE line only: structurally valid JSON, wrong content => hash mismatch.
			const lines = readFileSync(path, "utf8").split("\n");
			const victim = JSON.parse(lines[1] as string) as Record<string, unknown>;
			victim.logicalIdentity = `${String(victim.logicalIdentity)}-TAMPERED`;
			lines[1] = JSON.stringify(victim);
			writeFileSync(path, lines.join("\n"));
			const corrupted = readBytes(path);
			const corruptedSize = corrupted.length;

			const verified = await driver.verify();
			expect(verified.valid, "corrupt interior record invalidates the chain").toBe(false);
			expect(
				["broken_chain", "corrupt_record"],
				`interior corruption condition is ${String(verified.condition)}`,
			).toContain(verified.condition);

			let threw = false;
			let condition = "";
			let message = "";
			try {
				await driver.append("i4", "should-not-append");
			} catch (error) {
				threw = true;
				const typed = error as { condition?: string; message?: string };
				condition = typed.condition ?? "";
				message = typed.message ?? String(error);
			}
			expect(threw, `append onto an interior-corrupt journal must throw (message=${message})`).toBe(true);
			expect(condition, "refusal is journal_unverifiable, not a silent repair").toBe("journal_unverifiable");
			const untouched = readBytes(path);
			expect(untouched.length, "refusal must not truncate or extend the journal").toBe(corruptedSize);
			expect(untouched.equals(corrupted), "refusal must leave every byte in place").toBe(true);
			expect(jsonLines(path).length, "no record was appended").toBe(3);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	it("concurrent recovery from two OS processes: both appends land, chain valid", async () => {
		const dir = freshDir(`torn-${kind}-concurrent-`);
		try {
			const path = join(dir, "journal.jsonl");
			const driver = makeDriver(kind, path);
			expect((await driver.append("c1")).appended).toBe(true);
			expect((await driver.append("c2")).appended).toBe(true);
			const committed = await driver.verify();
			expect(committed.records).toBe(2);
			appendFileSync(path, torn);

			const scriptPath = join(dir, "concurrent-child.ts");
			writeFileSync(scriptPath, childSource(kind));
			const [left, right] = await Promise.all([
				runChild(scriptPath, [path, "left"]),
				runChild(scriptPath, [path, "right"]),
			]);
			expect(left.code, `left child failed: ${left.stderr.slice(0, 400)}`).toBe(0);
			expect(right.code, `right child failed: ${right.stderr.slice(0, 400)}`).toBe(0);
			const leftResult = JSON.parse(left.stdout.trim().split("\n").at(-1) ?? "{}") as Appended & { tag?: string };
			const rightResult = JSON.parse(right.stdout.trim().split("\n").at(-1) ?? "{}") as Appended & { tag?: string };
			expect(
				{ left: leftResult.appended, right: rightResult.appended },
				`both concurrent recoveries must admit their append (left=${JSON.stringify(leftResult)} right=${JSON.stringify(rightResult)})`,
			).toEqual({ left: true, right: true });

			const after = await driver.verify();
			expect({ valid: after.valid, records: after.records }, "two appends land on top of two committed records").toEqual({
				valid: true,
				records: 4,
			});
			const records = jsonLines(path);
			expect(new Set(records.map((record) => record.sequence)).size, "sequences are unique (no interleaved write)").toBe(
				4,
			);
			expect(readFileSync(path, "utf8").includes('"sequence":99'), "torn bytes are gone").toBe(false);
			expect(readFileSync(path, "utf8").endsWith("\n"), "journal fully terminated").toBe(true);
			expect(chainValidOnDisk(path), "chain valid on disk").toBe(true);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	it("interrupted recovery (fsync fails after a successful truncate): consistent and idempotent on retry", async () => {
		const dir = freshDir(`torn-${kind}-interrupted-`);
		try {
			const path = join(dir, "journal.jsonl");
			const setup = makeDriver(kind, path);
			expect((await setup.append("x1")).appended).toBe(true);
			expect((await setup.append("x2")).appended).toBe(true);
			const committedBytes = readBytes(path);
			expect(committedBytes.length).toBe(statSync(path).size);
			appendFileSync(path, torn);

			const { io, stats } = faultIO({ syncFailuresAfterTruncate: 1 });
			const faulty = makeDriver(kind, path, io);
			let threw = false;
			let message = "";
			try {
				await faulty.append("x3");
			} catch (error) {
				threw = true;
				message = error instanceof Error ? error.message : String(error);
			}
			expect(stats.truncates, "the truncate itself succeeded before the fsync fault").toBe(1);
			expect(stats.syncFailures, "the directory fsync after the truncate was the injected fault").toBe(1);
			expect(threw, "an interrupted recovery must not report success").toBe(true);
			expect(message).toContain("injected syncDirectory failure");

			// The torn bytes are gone (that part WAS durable-ordered) and the prefix is intact.
			const afterFault = readBytes(path);
			expect(afterFault.equals(committedBytes), "truncation applied exactly to the last committed byte end offset").toBe(
				true,
			);

			// Retry with a healthy io: recovery is a no-op now, ONE record is appended, no double apply.
			const retried = await makeDriver(kind, path).append("x3");
			expect(retried.appended, `retry after interrupted recovery refused: ${JSON.stringify(retried)}`).toBe(true);
			const afterRetry = await makeDriver(kind, path).verify();
			expect({ valid: afterRetry.valid, records: afterRetry.records }, "2 committed -> 3, not 4").toEqual({
				valid: true,
				records: 3,
			});
			expect(chainValidOnDisk(path)).toBe(true);
			expect(readBytes(path).subarray(0, committedBytes.length).equals(committedBytes)).toBe(true);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	it("repeated recovery is idempotent: one record per append, nothing re-applied or duplicated", async () => {
		const dir = freshDir(`torn-${kind}-repeat-`);
		try {
			const path = join(dir, "journal.jsonl");
			const driver = makeDriver(kind, path);
			expect((await driver.append("r1")).appended).toBe(true);
			const baseSize = statSync(path).size;
			appendFileSync(path, torn);
			const tornSize = statSync(path).size;

			expect((await driver.append("r2")).appended).toBe(true);
			const afterFirst = jsonLines(path);
			const line2Bytes = Buffer.byteLength(`${JSON.stringify(afterFirst.at(-1))}\n`, "utf8");
			const sizeAfterFirst = statSync(path).size;
			expect(
				sizeAfterFirst,
				"exact byte accounting: committed prefix + exactly ONE new record line (torn bytes removed, nothing re-applied)",
			).toBe(baseSize + line2Bytes);
			expect(sizeAfterFirst).toBeLessThan(tornSize + line2Bytes);

			// Second (and third) recovery passes: no torn tail remains, so nothing is truncated.
			expect((await driver.append("r3")).appended).toBe(true);
			expect((await driver.append("r4")).appended).toBe(true);
			const afterThird = jsonLines(path);
			const sizeAfterThird = statSync(path).size;
			const lines3And4 =
				Buffer.byteLength(`${JSON.stringify(afterThird.at(-2))}\n`, "utf8") +
				Buffer.byteLength(`${JSON.stringify(afterThird.at(-1))}\n`, "utf8");
			expect(sizeAfterThird, "each further append adds exactly one record line").toBe(sizeAfterFirst + lines3And4);
			const records = afterThird;
			expect(records.length, "one record per append, never a duplicate").toBe(4);
			expect(new Set(records.map((record) => String(record.hash))).size, "no duplicated record hash").toBe(4);
			const after = await driver.verify();
			expect({ valid: after.valid, records: after.records }).toEqual({ valid: true, records: 4 });
			expect(chainValidOnDisk(path)).toBe(true);
			expect(readFileSync(path, "utf8").includes('"sequence":99')).toBe(false);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	it("failed truncate: no corruption, no false success", async () => {
		const dir = freshDir(`torn-${kind}-truncatefail-`);
		try {
			const path = join(dir, "journal.jsonl");
			const setup = makeDriver(kind, path);
			expect((await setup.append("t1")).appended).toBe(true);
			expect((await setup.append("t2")).appended).toBe(true);
			appendFileSync(path, torn);
			const tornBytes = readBytes(path);
			const tornSize = tornBytes.length;

			const { io, stats } = faultIO({ truncateFailures: 1 });
			const faulty = makeDriver(kind, path, io);
			let threw = false;
			let message = "";
			let result: Appended | undefined;
			try {
				result = await faulty.append("t3");
			} catch (error) {
				threw = true;
				message = error instanceof Error ? error.message : String(error);
			}
			expect(stats.truncates, "no truncate reached the filesystem").toBe(0);
			expect(threw, `a failed truncate must surface as a failure, not as ${JSON.stringify(result)}`).toBe(true);
			expect(message).toContain("injected truncate failure");

			const afterFailure = readBytes(path);
			expect(afterFailure.length, "the journal was not truncated and not extended").toBe(tornSize);
			expect(afterFailure.equals(tornBytes), "every byte (committed prefix AND torn tail) is unchanged").toBe(true);
			expect(
				readFileSync(path, "utf8").split("\n").filter((line) => line.length > 0).length,
				"no record was appended (2 committed lines + the torn fragment)",
			).toBe(3);

			// Retry with a healthy io: recovery + append succeed exactly once.
			const retried = await makeDriver(kind, path).append("t3");
			expect(retried.appended, `retry refused: ${JSON.stringify(retried)}`).toBe(true);
			const after = await makeDriver(kind, path).verify();
			expect({ valid: after.valid, records: after.records }, "2 committed -> 3 (no double apply)").toEqual({
				valid: true,
				records: 3,
			});
			expect(chainValidOnDisk(path)).toBe(true);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	it("complete-but-unterminated record: the terminator is repaired, the hashed record is NOT deleted", async () => {
		const dir = freshDir(`torn-${kind}-unterminated-`);
		try {
			const path = join(dir, "journal.jsonl");
			const driver = makeDriver(kind, path);
			for (const tag of ["n1", "n2", "n3"]) {
				expect((await driver.append(tag)).appended).toBe(true);
			}
			const full = readFileSync(path, "utf8");
			expect(full.endsWith("\n")).toBe(true);
			// Lose ONLY the terminating newline: the last record is complete and hash-chained.
			const stripped = full.slice(0, -1);
			writeFileSync(path, stripped);
			const strippedBytes = readBytes(path);
			const strippedSize = strippedBytes.length;
			const lastRecordHash = jsonLines(path).at(-1)?.hash;

			const detected = await driver.verify();
			expect(
				{ valid: detected.valid, condition: detected.condition, records: detected.records },
				"unterminated tail is reported as incomplete_tail and excluded from the verified count",
			).toEqual({ valid: false, condition: "incomplete_tail", records: 2 });

			const appended = await driver.append("n4");
			expect(appended.appended, `append after terminator repair refused: ${JSON.stringify(appended)}`).toBe(true);

			const after = await driver.verify();
			expect(
				{ valid: after.valid, records: after.records },
				"the unterminated record is KEPT (3 committed) and one record is appended (4)",
			).toEqual({ valid: true, records: 4 });
			const records = jsonLines(path);
			expect(
				records.map((record) => record.hash),
				"the formerly unterminated record is still present (never deleted)",
			).toContain(lastRecordHash);
			expect(records).toHaveLength(4);
			// Byte accounting: +1 for the repaired 0x0A, +exactly one new record line.
			const finalSize = statSync(path).size;
			expect(finalSize, "size = stripped size + repaired newline + one appended record line").toBe(
				strippedSize + 1 + Buffer.byteLength(`${JSON.stringify(records.at(-1))}\n`, "utf8"),
			);
			expect(chainValidOnDisk(path), "chain valid after terminator repair").toBe(true);
			expect(readFileSync(path, "utf8").endsWith("\n")).toBe(true);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});
});
