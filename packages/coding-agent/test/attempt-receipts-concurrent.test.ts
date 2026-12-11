/**
 * CONCURRENT EXECUTION — two (many) real processes racing the SAME receipt.
 *
 * No mocked race and no shared module instance: N independent `node --import tsx`
 * child processes are spawned, released through a wall-clock start barrier, and
 * all attempt to consume one attempt's receipt at the same instant. The consume
 * marker is created with O_EXCL, which is atomic in the kernel across processes,
 * so EXACTLY ONE child can ever win.
 *
 * Asserted outcome counts:
 *   ok === 1              (exactly one credit)
 *   receipt_replayed === N-1 (every other racer fails closed)
 *
 * Before the durable store there was no cross-process fence at all: each process
 * held its own memory, so N processes could each "verify" the same effect (B9,
 * B14). This test is the mechanism proof that the fence is the filesystem, not
 * the caller.
 */
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { EffectReceiptStore } from "../src/maat/attempt-receipts.js";
import { sha256Text } from "../src/maat/pilot-effect-verification.js";

const RECEIPT_MODULE = fileURLToPath(new URL("../src/maat/attempt-receipts.ts", import.meta.url));
const UID = process.getuid?.() ?? 0;
const SECRET = `concurrent-test-secret-${process.pid}-${Date.now()}`;
const RACERS = 16;

const dirs: string[] = [];
afterAll(() => {
	for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const WORKER_SRC = `
(async () => {
	const fs = await import("node:fs");
	const job = JSON.parse(fs.readFileSync(process.env.RECEIPT_JOB, "utf8"));
	const { EffectReceiptStore } = await import(process.env.RECEIPT_MODULE);
	const store = new EffectReceiptStore({ dir: job.dir, secret: job.secret });
	// Wall-clock start barrier: every racer spins until the same instant so the
	// O_EXCL attempts genuinely overlap in the kernel.
	if (job.startAt) { while (Date.now() < job.startAt) {} }
	const res = store.consume({ expect: job.expect });
	process.stdout.write(JSON.stringify({ ok: res.ok, code: res.code }) + "\\n");
})().catch((e) => {
	process.stderr.write(String((e && e.stack) || e) + "\\n");
	process.exit(3);
});
`;

function spawnRacer(dir: string, job: Record<string, unknown>): Promise<{ ok: boolean; code?: string; stderr: string; exitCode: number | null }> {
	const jobPath = join(dir, `job-${Math.random().toString(16).slice(2)}.json`);
	writeFileSync(jobPath, JSON.stringify(job), "utf8");
	const workerPath = join(dir, `worker-${Math.random().toString(16).slice(2)}.ts`);
	writeFileSync(workerPath, WORKER_SRC, "utf8");
	return new Promise((resolve, reject) => {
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
			const line = stdout.trim().split("\n").filter(Boolean).pop();
			let parsed: { ok: boolean; code?: string } = { ok: false };
			if (line) {
				try {
					parsed = JSON.parse(line);
				} catch {
					/* leave default */
				}
			}
			resolve({ ...parsed, stderr, exitCode });
		});
	});
}

describe("attempt receipt — concurrent execution (exactly-one, B9/B14)", () => {
	it(`${RACERS} real processes racing one receipt yield exactly one ok and N-1 replay refusals`, async () => {
		const dir = mkdtempSync(join(tmpdir(), "maat-receipt-concurrent-"));
		dirs.push(dir);
		const targetPath = join(dir, "target.txt");
		const content = "exactly one credit\n";
		writeFileSync(targetPath, content, "utf8");

		const storeDir = join(dir, "effect-receipts");
		const store = new EffectReceiptStore({ dir: storeDir, secret: SECRET });
		store.ensureDir();

		const attemptId = `attempt-concurrent-${Math.random().toString(16).slice(2)}`;
		const actionId = `action-concurrent-${Math.random().toString(16).slice(2)}`;
		const argumentDigest = sha256Text("concurrent-args");
		store.mint({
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
		});

		const expectation = {
			attemptId,
			actionId,
			operation: "tool.write_file",
			argumentDigest,
			path: targetPath,
			sha256: sha256Text(content),
			uid: UID,
		};
		const startAt = Date.now() + 600; // release all racers together
		const results = await Promise.all(
			Array.from({ length: RACERS }, () => spawnRacer(dir, { dir: storeDir, secret: SECRET, expect: expectation, startAt })),
		);

		for (const r of results) expect(r.stderr).toBe("");
		const okCount = results.filter((r) => r.ok).length;
		const replayCount = results.filter((r) => r.code === "receipt_replayed").length;

		expect(okCount).toBe(1);
		expect(replayCount).toBe(RACERS - 1);
		// No other outcome may appear: a racer is either the single winner or a
		// closed refusal.
		expect(results.every((r) => r.ok || r.code === "receipt_replayed")).toBe(true);
	}, 90_000);
});
