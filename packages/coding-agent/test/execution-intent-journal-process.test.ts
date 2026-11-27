import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
	EXECUTION_INTENT_SCHEMA_VERSION,
	type ExecutionIntent,
	FileExecutionIntentJournal,
	FileExecutionIntentVerifier,
} from "../src/governance/execution-intent-journal.js";

const tempDirs: string[] = [];
const tsx = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "node_modules", ".bin", "tsx");
const fixture = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "execution-intent-journal-writer.ts");

afterEach(() => {
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempJournalPath(): string {
	const dir = mkdtempSync(join(tmpdir(), "maat-process-journal-"));
	tempDirs.push(dir);
	return join(dir, "intents.jsonl");
}

function intent(intentId: string): ExecutionIntent {
	return {
		schemaVersion: EXECUTION_INTENT_SCHEMA_VERSION,
		actionId: "action-" + intentId,
		intentId,
		correlationId: "corr-" + intentId,
		actorId: "parent-verifier",
		actorRing: "outer-ring",
		operation: "fixture_write",
		resource: "/tmp/" + intentId,
		argumentHash: "sha256:argument-" + intentId,
		guardDecisionReference: "guard-" + intentId,
		policyVersion: "1",
		bindingReference: "binding-" + intentId,
		timestamp: new Date("2026-11-26T12:00:00.000Z").toISOString(),
	};
}

interface WriterResult {
	code: number | null;
	signal: NodeJS.Signals | null;
	stdout: string;
	stderr: string;
}

function runWriter(args: string[], timeoutMs = 20_000): Promise<WriterResult> {
	return new Promise((resolve, reject) => {
		const child = spawn(tsx, [fixture, ...args], {
			cwd: process.cwd(),
			stdio: ["ignore", "pipe", "pipe"],
		});
		let stdout = "";
		let stderr = "";
		child.stdout.on("data", (chunk) => {
			stdout += String(chunk);
		});
		child.stderr.on("data", (chunk) => {
			stderr += String(chunk);
		});
		const timer = setTimeout(() => {
			child.kill("SIGKILL");
			reject(new Error("writer process timed out: " + stderr));
		}, timeoutMs);
		child.on("error", (error) => {
			clearTimeout(timer);
			reject(error);
		});
		child.on("close", (code, signal) => {
			clearTimeout(timer);
			resolve({ code, signal, stdout, stderr });
		});
	});
}

describe("separate-process execution-intent journal", () => {
	it("commits in one process and independently verifies in the parent process", async () => {
		const path = tempJournalPath();
		const writer = await runWriter([path, "proc-", "3"]);
		expect(writer.code, writer.stderr).toBe(0);
		const verification = await new FileExecutionIntentVerifier(path).verify();
		expect(verification).toMatchObject({ valid: true, records: 3, committedRecords: 3 });
		const ids = (await new FileExecutionIntentJournal({ path }).all()).map((record) => record.intentId);
		expect(ids).toEqual(["proc-0", "proc-1", "proc-2"]);
	});

	it("serializes two separate writer processes", async () => {
		const path = tempJournalPath();
		const [left, right] = await Promise.all([runWriter([path, "left-", "10"]), runWriter([path, "right-", "10"])]);
		expect(left.code, left.stderr).toBe(0);
		expect(right.code, right.stderr).toBe(0);
		const verification = await new FileExecutionIntentVerifier(path).verify();
		expect(verification).toMatchObject({ valid: true, records: 20, committedRecords: 20 });
		const ids = (await new FileExecutionIntentJournal({ path }).all()).map((record) => record.intentId);
		expect(new Set(ids).size).toBe(20);
	});

	it("recovers an interrupted partial write without accepting malformed data", async () => {
		const path = tempJournalPath();
		const writer = await runWriter([path, "crash-partial-", "1", "partial-write"]);
		expect(writer.code === 137 || writer.signal === "SIGKILL").toBe(true);
		const before = await new FileExecutionIntentVerifier(path).verify();
		expect(before.valid).toBe(false);
		expect(before.condition).toBe("incomplete_tail");

		const restarted = new FileExecutionIntentJournal({ path });
		await expect(restarted.append(intent("recovery"))).resolves.toMatchObject({ durable: true, sequence: 1 });
		await expect(restarted.verify()).resolves.toMatchObject({ valid: true, records: 1 });
	});

	it("preserves a valid record from a crashed writer as COMMIT_UNCERTAIN", async () => {
		const path = tempJournalPath();
		const writer = await runWriter([path, "crash-sync-", "1", "after-file-sync"]);
		expect(writer.code === 137 || writer.signal === "SIGKILL").toBe(true);
		const verification = await new FileExecutionIntentVerifier(path).verify();
		expect(verification).toMatchObject({ valid: true, records: 1 });

		const recovery = await new FileExecutionIntentJournal({ path }).recoverCommit("crash-sync-0");
		expect(recovery).toMatchObject({
			state: "COMMIT_UNCERTAIN",
			action: "do_not_retry",
		});
		expect(recovery.record?.intentId).toBe("crash-sync-0");
	});

	it("fails closed on malformed lock ownership instead of removing by timeout", async () => {
		const path = tempJournalPath();
		writeFileSync(path + ".lock", "{not valid ownership json}");
		const journal = new FileExecutionIntentJournal({ path, lockTimeoutMs: 200, lockRetryMs: 10 });
		await expect(journal.append(intent("blocked"))).rejects.toMatchObject({ condition: "lock_timeout" });
		expect(existsSync(path)).toBe(false);
	});

	it("recovers a lock only when the recorded process is provably gone", async () => {
		const path = tempJournalPath();
		writeFileSync(
			path + ".lock",
			JSON.stringify({
				pid: 999999,
				processStartTime: "1",
				token: "dead-owner",
				acquiredAt: new Date().toISOString(),
			}),
		);
		const journal = new FileExecutionIntentJournal({ path, lockTimeoutMs: 2_000, lockRetryMs: 10 });
		await expect(journal.append(intent("after-stale"))).resolves.toMatchObject({ durable: true, sequence: 1 });
		expect(existsSync(path + ".lock")).toBe(false);
	});
});
