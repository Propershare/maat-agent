import { appendFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
	EXECUTION_INTENT_SCHEMA_VERSION,
	type ExecutionIntent,
	ExecutionIntentJournalError,
	FileExecutionIntentJournal,
	FileExecutionIntentVerifier,
	type JournalIO,
	nodeExecutionIntentIO,
} from "../src/governance/execution-intent-journal.js";

const tempDirs: string[] = [];

afterEach(() => {
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempJournalPath(): string {
	const dir = mkdtempSync(join(tmpdir(), "maat-intent-journal-"));
	tempDirs.push(dir);
	return join(dir, "intents.jsonl");
}

function intent(intentId: string, overrides: Partial<ExecutionIntent> = {}): ExecutionIntent {
	return {
		schemaVersion: EXECUTION_INTENT_SCHEMA_VERSION,
		actionId: "action-" + intentId,
		intentId,
		correlationId: "corr-" + intentId,
		actorId: "outer-agent",
		actorRing: "outer-ring",
		operation: "fixture_write",
		resource: "/tmp/target-" + intentId,
		argumentHash: "sha256:argument-" + intentId,
		guardDecisionReference: "guard-" + intentId,
		policyVersion: "1",
		bindingReference: "binding-" + intentId,
		timestamp: new Date("2026-11-26T12:00:00.000Z").toISOString(),
		...overrides,
	};
}

class FaultyIO implements JournalIO {
	private syncCalls = 0;
	private directoryCalls = 0;

	constructor(
		private readonly base: JournalIO,
		private readonly mode: "sync" | "directory" | "write" | "open" | "partial" | "read" | "uncertain",
	) {}

	async mkdir(path: string): Promise<void> {
		await this.base.mkdir(path);
	}

	async open(path: string, flags: "a" | "r" | "wx") {
		if (this.mode === "open") {
			throw Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" });
		}
		const handle = await this.base.open(path, flags);
		if (path.endsWith(".lock")) return handle;
		return {
			write: async (data: Uint8Array) => {
				if (this.mode === "write") {
					throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
				}
				if (this.mode === "partial") {
					await handle.write(data.subarray(0, Math.max(1, data.length - 2)));
					throw new Error("simulated partial write");
				}
				return await handle.write(data);
			},
			sync: async () => {
				if ((this.mode === "sync" || this.mode === "uncertain") && this.syncCalls++ === 0) {
					throw new Error("simulated fsync failure");
				}
				await handle.sync();
			},
			close: async () => {
				await handle.close();
			},
		};
	}

	async readFile(path: string): Promise<string> {
		if (this.mode === "read") throw Object.assign(new Error("EIO: read failed"), { code: "EIO" });
		return await this.base.readFile(path);
	}

	async stat(path: string) {
		return await this.base.stat(path);
	}

	async truncate(path: string, length: number): Promise<void> {
		if (this.mode === "uncertain") throw new Error("simulated rollback failure");
		await this.base.truncate(path, length);
	}

	async unlink(path: string): Promise<void> {
		await this.base.unlink(path);
	}

	async syncDirectory(path: string): Promise<void> {
		if (this.mode === "directory" && this.directoryCalls++ > 0) {
			throw new Error("simulated data-directory sync failure");
		}
		await this.base.syncDirectory(path);
	}
}

describe("durable execution-intent journal", () => {
	it("commits a durable acknowledgment and independently verifies the record", async () => {
		const path = tempJournalPath();
		const journal = new FileExecutionIntentJournal({ path });
		const ack = await journal.append(intent("intent-1"));

		expect(ack.durable).toBe(true);
		expect(ack.sequence).toBe(1);
		expect(ack.hash).toMatch(/^[a-f0-9]{64}$/);
		expect(ack.record.resource).toBe("/tmp/target-intent-1");
		expect(existsSync(path)).toBe(true);

		const verifier = new FileExecutionIntentVerifier(path);
		const verification = await verifier.verify();
		expect(verification).toMatchObject({
			valid: true,
			records: 1,
			committedRecords: 1,
			lastValidSequence: 1,
			storageDurability: "not-provable-from-record",
		});
		const verifiedIntent = await verifier.verifyIntent("intent-1");
		expect(verifiedIntent.valid).toBe(true);
		expect(verifiedIntent.record?.hash).toBe(ack.hash);
	});

	it("rejects duplicate intent identities", async () => {
		const path = tempJournalPath();
		const journal = new FileExecutionIntentJournal({ path });
		await journal.append(intent("intent-1"));
		await expect(journal.append(intent("intent-1"))).rejects.toMatchObject({
			condition: "duplicate_intent",
		});
		const verification = await new FileExecutionIntentVerifier(path).verify();
		expect(verification.records).toBe(1);
	});

	it("restarts and verifies committed records from disk", async () => {
		const path = tempJournalPath();
		const first = new FileExecutionIntentJournal({ path });
		await first.append(intent("intent-1"));
		await first.append(intent("intent-2"));

		const restarted = new FileExecutionIntentJournal({ path });
		const records = await restarted.all();
		expect(records.map((record) => record.intentId)).toEqual(["intent-1", "intent-2"]);
		expect(records[1]?.previousHash).toBe(records[0]?.hash);
		await expect(restarted.verify()).resolves.toMatchObject({ valid: true, records: 2 });
	});

	it("serializes concurrent writers and preserves one hash chain", async () => {
		const path = tempJournalPath();
		const left = new FileExecutionIntentJournal({ path });
		const right = new FileExecutionIntentJournal({ path });
		await Promise.all(
			Array.from({ length: 20 }, (_, index) => (index % 2 === 0 ? left : right).append(intent("intent-" + index))),
		);
		const verification = await new FileExecutionIntentVerifier(path).verify();
		expect(verification.valid).toBe(true);
		expect(verification.records).toBe(20);
		const records = await left.all();
		expect(records.map((record) => record.sequence)).toEqual(Array.from({ length: 20 }, (_, index) => index + 1));
	});

	it("detects an incomplete final record and recovers before the next append", async () => {
		const path = tempJournalPath();
		const journal = new FileExecutionIntentJournal({ path });
		await journal.append(intent("intent-1"));
		appendFileSync(path, '{"schemaVersion":"maat.execution-intent.v1"');

		const verifier = new FileExecutionIntentVerifier(path);
		await expect(verifier.verify()).resolves.toMatchObject({
			valid: false,
			condition: "incomplete_tail",
			records: 1,
		});
		await expect(journal.append(intent("intent-2"))).resolves.toMatchObject({ durable: true, sequence: 2 });
		await expect(verifier.verify()).resolves.toMatchObject({ valid: true, records: 2 });
	});

	it("detects corrupt records and broken hash chains", async () => {
		const corruptPath = tempJournalPath();
		writeFileSync(corruptPath, "{not valid json}\n");
		await expect(new FileExecutionIntentVerifier(corruptPath).verify()).resolves.toMatchObject({
			valid: false,
			condition: "corrupt_record",
		});

		const chainPath = tempJournalPath();
		await new FileExecutionIntentJournal({ path: chainPath }).append(intent("intent-1"));
		const record = JSON.parse(readFileSync(chainPath, "utf8").trim()) as Record<string, unknown>;
		record.previousHash = "f".repeat(64);
		writeFileSync(chainPath, JSON.stringify(record) + "\n");
		await expect(new FileExecutionIntentVerifier(chainPath).verify()).resolves.toMatchObject({
			valid: false,
			condition: "broken_chain",
		});
	});

	it("detects missing intents, invalid schemas, and missing fields", async () => {
		const path = tempJournalPath();
		const journal = new FileExecutionIntentJournal({ path });
		await journal.append(intent("intent-1"));
		await expect(journal.verifyIntent("missing")).resolves.toMatchObject({
			valid: false,
			condition: "missing_intent",
		});
		await expect(journal.append(intent("intent-2", { schemaVersion: "other" as never }))).rejects.toMatchObject({
			condition: "unsupported_schema",
		});
		await expect(journal.append(intent("intent-3", { intentId: "" }))).rejects.toMatchObject({
			condition: "missing_field",
		});
	});

	it("does not trust a runtime assertion after the journal is tampered", async () => {
		const path = tempJournalPath();
		const journal = new FileExecutionIntentJournal({ path });
		await journal.append(intent("intent-1"));
		expect((await journal.verify()).valid).toBe(true);
		const raw = readFileSync(path, "utf8");
		writeFileSync(path, raw.replace("target-intent-1", "target-tampered"));
		await expect(new FileExecutionIntentVerifier(path).verify()).resolves.toMatchObject({
			valid: false,
			condition: "broken_chain",
		});
	});
});

describe("durable execution-intent journal failure injection", () => {
	it("returns no acknowledgment when fsync fails", async () => {
		const path = tempJournalPath();
		const journal = new FileExecutionIntentJournal({ path, io: new FaultyIO(nodeExecutionIntentIO, "sync") });
		await expect(journal.append(intent("intent-1"))).rejects.toBeInstanceOf(ExecutionIntentJournalError);
		await expect(new FileExecutionIntentVerifier(path).verify()).resolves.toMatchObject({ valid: true, records: 0 });
	});

	it("returns no acknowledgment on storage exhaustion", async () => {
		const path = tempJournalPath();
		const journal = new FileExecutionIntentJournal({ path, io: new FaultyIO(nodeExecutionIntentIO, "write") });
		await expect(journal.append(intent("intent-1"))).rejects.toMatchObject({ condition: "durability_failure" });
		await expect(new FileExecutionIntentVerifier(path).verify()).resolves.toMatchObject({ valid: true, records: 0 });
	});

	it("returns no acknowledgment on permission failure", async () => {
		const path = tempJournalPath();
		const journal = new FileExecutionIntentJournal({ path, io: new FaultyIO(nodeExecutionIntentIO, "open") });
		await expect(journal.append(intent("intent-1"))).rejects.toBeInstanceOf(ExecutionIntentJournalError);
		await expect(new FileExecutionIntentVerifier(path).verify()).resolves.toMatchObject({ valid: true, records: 0 });
	});

	it("returns no acknowledgment on a partial write and recovers the incomplete tail", async () => {
		const path = tempJournalPath();
		const failing = new FileExecutionIntentJournal({ path, io: new FaultyIO(nodeExecutionIntentIO, "partial") });
		await expect(failing.append(intent("intent-1"))).rejects.toBeInstanceOf(ExecutionIntentJournalError);
		await expect(new FileExecutionIntentVerifier(path).verify()).resolves.toMatchObject({ valid: true, records: 0 });

		const good = new FileExecutionIntentJournal({ path });
		await expect(good.append(intent("intent-2"))).resolves.toMatchObject({ durable: true, sequence: 1 });
		await expect(good.verify()).resolves.toMatchObject({ valid: true, records: 1 });
	});

	it("returns no acknowledgment on a directory sync failure", async () => {
		const path = tempJournalPath();
		const journal = new FileExecutionIntentJournal({ path, io: new FaultyIO(nodeExecutionIntentIO, "directory") });
		await expect(journal.append(intent("intent-1"))).rejects.toMatchObject({ condition: "durability_failure" });
		await expect(new FileExecutionIntentVerifier(path).verify()).resolves.toMatchObject({ valid: true, records: 0 });
	});

	it("reports a read failure through the independent verifier", async () => {
		const path = tempJournalPath();
		const verifier = new FileExecutionIntentVerifier(path, new FaultyIO(nodeExecutionIntentIO, "read"));
		await expect(verifier.verify()).resolves.toMatchObject({ valid: false, condition: "read_error" });
	});
});
