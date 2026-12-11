/**
 * REPLAY ACROSS PROCESS RESTARTS — the durable store outlives the process.
 *
 * The single-use consume marker is an O_EXCL file on disk, fsynced. This suite
 * uses REAL spawned OS processes (each a fresh `node --import tsx` interpreter,
 * not a mock and not a shared module instance) to prove the property the store
 * claims:
 *
 *   1. A child process consumes the receipt and EXITS.
 *   2. A SECOND, independent child process — with its own memory and its own
 *      module instance — attempting the SAME attempt id fails closed
 *      (`receipt_replayed`).
 *
 * Before the receipt store this property did not exist: the verdict held no
 * memory, so the same attemptId verified twice (B14). Here the refusal is a
 * filesystem fact (`<dir>/consumed/<sha>.json`), not caller discipline.
 */
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { EffectReceiptStore, type MintReceiptInput } from "../src/maat/attempt-receipts.js";
import { sha256Text } from "../src/maat/pilot-effect-verification.js";

const RECEIPT_MODULE = fileURLToPath(new URL("../src/maat/attempt-receipts.ts", import.meta.url));
const UID = process.getuid?.() ?? 0;
const SECRET = `restart-test-secret-${process.pid}-${Date.now()}`;

const dirs: string[] = [];
afterAll(() => {
	for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function workdir(tag: string): string {
	const dir = mkdtempSync(join(tmpdir(), `maat-receipt-restart-${tag}-`));
	dirs.push(dir);
	return dir;
}

const WORKER_SRC = `
(async () => {
	const fs = await import("node:fs");
	const job = JSON.parse(fs.readFileSync(process.env.RECEIPT_JOB, "utf8"));
	const { EffectReceiptStore } = await import(process.env.RECEIPT_MODULE);
	const store = new EffectReceiptStore({ dir: job.dir, secret: job.secret });
	if (job.mode === "consume") {
		const res = store.consume({ expect: job.expect });
		process.stdout.write(JSON.stringify({ ok: res.ok, code: res.code }) + "\\n");
		return;
	}
	if (job.mode === "mint") {
		const r = store.mint(job.mint);
		process.stdout.write(JSON.stringify({ ok: true, receiptId: r.receiptId }) + "\\n");
		return;
	}
	throw new Error("unknown mode " + job.mode);
})().catch((e) => {
	process.stderr.write(String((e && e.stack) || e) + "\\n");
	process.exit(3);
});
`;

interface WorkerResult {
	exitCode: number | null;
	stdout: string;
	stderr: string;
	json?: { ok: boolean; code?: string; receiptId?: string };
}

function runWorker(dir: string, job: Record<string, unknown>): Promise<WorkerResult> {
	const jobPath = join(dir, `job-${Math.random().toString(16).slice(2)}.json`);
	writeFileSync(jobPath, JSON.stringify(job), "utf8");
	const workerPath = join(dir, `worker-${Math.random().toString(16).slice(2)}.ts`);
	writeFileSync(workerPath, WORKER_SRC, "utf8");
	return new Promise<WorkerResult>((resolve, reject) => {
		const child = spawn(process.execPath, ["--import", "tsx", workerPath], {
			cwd: process.cwd(),
			env: { ...process.env, RECEIPT_MODULE, RECEIPT_JOB: jobPath },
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
		child.on("error", reject);
		child.on("exit", (exitCode) => {
			const lastLine = stdout.trim().split("\n").filter(Boolean).pop();
			let json: WorkerResult["json"];
			if (lastLine) {
				try {
					json = JSON.parse(lastLine);
				} catch {
					json = undefined;
				}
			}
			resolve({ exitCode, stdout, stderr, json });
		});
	});
}

/**
 * Seed one authentic receipt. Returns the FULL identity, not just the attempt id:
 * a consume expectation that names only `attemptId` is refused as
 * `binding_incomplete` (attempt-receipts.ts:370-379 — `actionId`, `operation`
 * and `argumentDigest` are REQUIRED on the expectation, not optional).
 */
function seedReceipt(
	store: EffectReceiptStore,
	targetPath: string,
	content: string,
): { attemptId: string; actionId: string; operation: string; argumentDigest: string } {
	const attemptId = `attempt-restart-${Math.random().toString(16).slice(2)}`;
	const actionId = `action-${Math.random().toString(16).slice(2)}`;
	const operation = "tool.write_file";
	const argumentDigest = sha256Text(`{\"path\":\"${targetPath}\",\"content\":\"${content}\"}`);
	const input: MintReceiptInput = {
		executorId: `executor-${UID}`,
		operation,
		argumentDigest,
		actionId,
		attemptId,
		executionOutcome: "written",
		observedConsequence: {
			path: targetPath,
			exists: true,
			sha256: sha256Text(content),
			uid: UID,
			observedMonoNs: process.hrtime.bigint().toString(),
		},
		producer: "governed_write",
	};
	store.mint(input);
	return { attemptId, actionId, operation, argumentDigest };
}

describe("attempt receipt — replay across process restarts (B14)", () => {
	it("a consumed receipt is refused by a fresh process after the consumer exits", async () => {
		const dir = workdir("restart");
		const targetPath = join(dir, "target.txt");
		const content = "durable single use across restarts\n";
		writeFileSync(targetPath, content, "utf8");

		const store = new EffectReceiptStore({ dir: join(dir, "effect-receipts"), secret: SECRET });
		store.ensureDir();
		const ids = seedReceipt(store, targetPath, content);
		const attemptId = ids.attemptId;
		const expectation = {
			attemptId,
			actionId: ids.actionId,
			operation: ids.operation,
			argumentDigest: ids.argumentDigest,
			path: targetPath,
			sha256: sha256Text(content),
			uid: UID,
		};
		const storeDir = join(dir, "effect-receipts");

		// Child #1: a fresh interpreter consumes the receipt, then exits.
		const first = await runWorker(dir, { mode: "consume", dir: storeDir, secret: SECRET, expect: expectation });
		expect(first.stderr).toBe("");
		expect(first.exitCode).toBe(0);
		expect(first.json?.ok).toBe(true);
		expect(first.json?.code).toBe("ok");

		// The marker is visible to THIS process too — it is a filesystem fact,
		// not process memory.
		expect(store.isConsumed(attemptId)).toBe(true);

		// Child #2: a DIFFERENT, later process — its own memory, its own module
		// instance — must be refused. If the store lived only in the first
		// process's memory this would return ok:true (the B14 defect).
		const second = await runWorker(dir, { mode: "consume", dir: storeDir, secret: SECRET, expect: expectation });
		expect(second.stderr).toBe("");
		expect(second.exitCode).toBe(0);
		expect(second.json?.ok).toBe(false);
		expect(second.json?.code).toBe("receipt_replayed");
	}, 60_000);

	it("a receipt minted in one process is consumable exactly once by another", async () => {
		const dir = workdir("mint-cross");
		const targetPath = join(dir, "target.txt");
		const content = "minted elsewhere, consumed here\n";
		writeFileSync(targetPath, content, "utf8");
		const storeDir = join(dir, "effect-receipts");
		const attemptId = `attempt-cross-${Math.random().toString(16).slice(2)}`;
		const actionId = `action-cross-${Math.random().toString(16).slice(2)}`;
		const argumentDigest = sha256Text("cross-argument");

		// Mint in a child process.
		const minted = await runWorker(dir, {
			mode: "mint",
			dir: storeDir,
			secret: SECRET,
			mint: {
				executorId: `executor-${UID}`,
				operation: "tool.write_file",
				argumentDigest,
				actionId,
				attemptId,
				executionOutcome: "written",
				observedConsequence: {
					path: targetPath,
					exists: true,
					sha256: sha256Text(content),
					uid: UID,
					observedMonoNs: process.hrtime.bigint().toString(),
				},
				producer: "governed_write",
			},
		});
		expect(minted.stderr).toBe("");
		expect(minted.json?.ok).toBe(true);

		// Consume in this process (a different execution of the module).
		const store = new EffectReceiptStore({ dir: storeDir, secret: SECRET });
		const expectation = { attemptId, actionId, operation: "tool.write_file", argumentDigest, path: targetPath, sha256: sha256Text(content), uid: UID };
		const first = store.consume({ expect: expectation });
		expect(first.ok).toBe(true);
		const second = store.consume({ expect: expectation });
		expect(second.ok).toBe(false);
		expect(second.code).toBe("receipt_replayed");
	}, 60_000);
});
