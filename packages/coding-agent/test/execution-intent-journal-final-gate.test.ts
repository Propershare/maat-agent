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
	const dir = mkdtempSync(join(tmpdir(), "maat-final-gate-"));
	tempDirs.push(dir);
	return join(dir, "intents.jsonl");
}

function intent(intentId: string): ExecutionIntent {
	return {
		schemaVersion: EXECUTION_INTENT_SCHEMA_VERSION,
		actionId: "action-" + intentId,
		intentId,
		correlationId: "corr-" + intentId,
		actorId: "final-gate-verifier",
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

function startHeldLock(path: string): Promise<{
	child: ReturnType<typeof spawn>;
	close: Promise<WriterResult>;
}> {
	return new Promise((resolve, reject) => {
		const child = spawn(tsx, [fixture, path, "hold-", "0", "hold-lock"], {
			cwd: process.cwd(),
			detached: true,
			stdio: ["ignore", "pipe", "pipe"],
		});
		let stdout = "";
		let stderr = "";
		const close = new Promise<WriterResult>((resolveClose) => {
			child.on("close", (code, signal) => resolveClose({ code, signal, stdout, stderr }));
		});
		child.stderr.on("data", (chunk) => {
			stderr += String(chunk);
		});
		const timer = setTimeout(() => {
			child.kill("SIGKILL");
			reject(new Error("hold-lock process timed out: " + stderr));
		}, 10_000);
		let settled = false;
		child.stdout.on("data", (chunk) => {
			stdout += String(chunk);
			if (!settled && stdout.includes("LOCKED")) {
				settled = true;
				clearTimeout(timer);
				resolve({ child, close });
			}
		});
		child.on("error", (error) => {
			if (!settled) {
				clearTimeout(timer);
				reject(error);
			}
		});
		child.on("close", () => {
			if (!settled) {
				clearTimeout(timer);
				reject(new Error("hold-lock process exited before locking: " + stderr));
			}
		});
	});
}

describe("final hardening gate", () => {
	it("serializes simultaneous stale-lock recovery and does not delete a successor lock", async () => {
		const path = tempJournalPath();
		writeFileSync(
			path + ".lock",
			JSON.stringify({
				pid: 999999,
				processStartTime: "1",
				token: "stale-owner",
				acquiredAt: new Date().toISOString(),
			}),
		);
		const [left, right] = await Promise.all([
			runWriter([path, "race-left-", "4"]),
			runWriter([path, "race-right-", "4"]),
		]);
		expect(left.code, left.stderr).toBe(0);
		expect(right.code, right.stderr).toBe(0);
		const verification = await new FileExecutionIntentVerifier(path).verify();
		expect(verification).toMatchObject({ valid: true, records: 8, committedRecords: 8 });
		const records = await new FileExecutionIntentJournal({ path }).all();
		expect(new Set(records.map((record) => record.intentId)).size).toBe(8);
		expect(records.map((record) => record.sequence)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
		expect(existsSync(path + ".lock")).toBe(false);
	});

	it("refuses to classify an intent as definitely uncommitted while another process owns the lock", async () => {
		const path = tempJournalPath();
		const held = await startHeldLock(path);
		try {
			const journal = new FileExecutionIntentJournal({ path, lockTimeoutMs: 200, lockRetryMs: 10 });
			const recovery = await journal.recoverCommit("not-committed");
			expect(recovery.state).toBe("COMMIT_UNCERTAIN");
			expect(recovery.action).toBe("quarantined");
			expect(recovery.message).toContain("coordination");
		} finally {
			if (held.child.pid) {
				try {
					process.kill(-held.child.pid, "SIGKILL");
				} catch {
					held.child.kill("SIGKILL");
				}
			}
			await held.close;
		}
	});

	it("recovers a crash before the record write without accepting malformed data", async () => {
		const path = tempJournalPath();
		const writer = await runWriter([path, "crash-before-", "1", "before-write"]);
		expect(writer.code === 137 || writer.signal === "SIGKILL").toBe(true);
		const before = await new FileExecutionIntentVerifier(path).verify();
		expect(before.valid).toBe(true);
		expect(before.records).toBe(0);
		const restarted = new FileExecutionIntentJournal({ path });
		await expect(restarted.append(intent("recovered-before"))).resolves.toMatchObject({ sequence: 1 });
		await expect(restarted.verify()).resolves.toMatchObject({ valid: true, records: 1 });
	});

	it("preserves uncertain state after directory synchronization and before acknowledgment", async () => {
		for (const mode of ["after-directory-sync", "after-durable-before-ack"]) {
			const path = tempJournalPath();
			const prefix = mode + "-";
			const writer = await runWriter([path, prefix, "1", mode]);
			expect(writer.code === 137 || writer.signal === "SIGKILL").toBe(true);
			const verification = await new FileExecutionIntentVerifier(path).verify();
			expect(verification).toMatchObject({ valid: true, records: 1 });
			const recovery = await new FileExecutionIntentJournal({ path, lockTimeoutMs: 2_000 }).recoverCommit(
				prefix + "0",
			);
			expect(recovery).toMatchObject({ state: "COMMIT_UNCERTAIN", action: "do_not_retry" });
		}
	});
});
