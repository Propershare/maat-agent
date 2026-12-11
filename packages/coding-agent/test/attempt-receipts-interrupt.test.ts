/**
 * INTERRUPTED VERIFICATION — a crash exactly at the durability boundary can
 * ONLY leave the effect uncredited; it can never double-credit or false-credit.
 *
 * The store commits the single-use marker (O_EXCL create + fsync of the file AND
 * the directory) BEFORE it returns `ok`. The `hook` option exposes that boundary:
 *
 *   "before-record"  fires before the marker exists   → nothing durable yet
 *   "after-record"   fires AFTER the marker is durable, BEFORE `ok` is returned
 *
 * This suite injects a failure at "after-record" two ways and asserts the state
 * afterwards:
 *
 *   (c1) an in-process throw at "after-record" — the caller is never told ok;
 *   (c2) a real child process SIGKILLed at "after-record" — it never printed ok.
 *
 * In both cases the effect is UNCREDITED/UNCERTAIN afterwards: the marker is
 * durable, so a retry is refused (`receipt_replayed`). Therefore a double credit
 * is impossible (second consume is refused) and a false credit is impossible
 * (the interrupted caller never received `ok`).
 */
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { EffectReceiptStore, type ConsumeExpectation } from "../src/maat/attempt-receipts.js";
import { sha256Text } from "../src/maat/pilot-effect-verification.js";

const RECEIPT_MODULE = fileURLToPath(new URL("../src/maat/attempt-receipts.ts", import.meta.url));
const UID = process.getuid?.() ?? 0;
const SECRET = `interrupt-test-secret-${process.pid}-${Date.now()}`;

const dirs: string[] = [];
afterAll(() => {
	for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function setup(tag: string): { dir: string; storeDir: string; store: EffectReceiptStore; attemptId: string; expectation: ConsumeExpectation } {
	const dir = mkdtempSync(join(tmpdir(), `maat-receipt-interrupt-${tag}-`));
	dirs.push(dir);
	const targetPath = join(dir, "target.txt");
	const content = "interrupt boundary\n";
	writeFileSync(targetPath, content, "utf8");
	const storeDir = join(dir, "effect-receipts");
	const store = new EffectReceiptStore({ dir: storeDir, secret: SECRET });
	store.ensureDir();
	const attemptId = `attempt-interrupt-${Math.random().toString(16).slice(2)}`;
	const actionId = `action-interrupt-${Math.random().toString(16).slice(2)}`;
	const argumentDigest = sha256Text("interrupt-args");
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
	return { dir, storeDir, store, attemptId, expectation };
}

const KILL_WORKER_SRC = `
(async () => {
	const fs = await import("node:fs");
	const job = JSON.parse(fs.readFileSync(process.env.RECEIPT_JOB, "utf8"));
	const { EffectReceiptStore } = await import(process.env.RECEIPT_MODULE);
	const store = new EffectReceiptStore({ dir: job.dir, secret: job.secret });
	store.consume({
		expect: job.expect,
		hook: (phase) => {
			if (phase === "after-record") {
				// Marker is durable NOW. Signal the parent, then hang so the parent
				// can SIGKILL us BEFORE this consume returns ok.
				fs.writeFileSync(job.readyPath, "durable", "utf8");
				const sab = new Int32Array(new SharedArrayBuffer(4));
				Atomics.wait(sab, 0, 0, 600000);
			}
		},
	});
	process.stdout.write("ok\\n");
})().catch((e) => {
	process.stderr.write(String((e && e.stack) || e) + "\\n");
	process.exit(3);
});
`;

describe("attempt receipt — interrupted verification leaves the effect uncredited", () => {
	it("(c1) a throw at the after-record hook: caller never told ok, retry is refused", () => {
		const { store, attemptId, expectation } = setup("throw");
		let threw = false;
		let returnedOk = false;
		try {
			const res = store.consume({
				expect: expectation,
				hook: (phase) => {
					if (phase === "after-record") throw new Error("injected crash at durability boundary");
				},
			});
			returnedOk = res.ok;
		} catch {
			threw = true;
		}

		// False credit impossible: the interrupted consume did not return ok.
		expect(threw).toBe(true);
		expect(returnedOk).toBe(false);
		// The marker is durable regardless of the crash.
		expect(store.isConsumed(attemptId)).toBe(true);
		// Double credit impossible: a retry is refused.
		const retry = store.consume({ expect: expectation });
		expect(retry.ok).toBe(false);
		expect(retry.code).toBe("receipt_replayed");
	});

	it("(c2) a child SIGKILLed at after-record: the marker survives, retry is refused", async () => {
		const { dir, storeDir, store, attemptId, expectation } = setup("sigkill");
		const readyPath = join(dir, "recorded.flag");
		const jobPath = join(dir, "job.json");
		writeFileSync(jobPath, JSON.stringify({ dir: storeDir, secret: SECRET, expect: expectation, readyPath }), "utf8");
		const workerPath = join(dir, "kill-worker.ts");
		writeFileSync(workerPath, KILL_WORKER_SRC, "utf8");

		const child = spawn(process.execPath, ["--import", "tsx", workerPath], {
			cwd: process.cwd(),
			env: { ...process.env, RECEIPT_MODULE, RECEIPT_JOB: jobPath },
			stdio: ["ignore", "pipe", "pipe"],
		});
		let stdout = "";
		child.stdout.on("data", (chunk) => {
			stdout += String(chunk);
		});
		const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => {
			child.on("exit", (code, signal) => resolve({ code, signal }));
		});

		// Wait until the marker has been committed (hook fired), then kill hard.
		const deadline = Date.now() + 20_000;
		while (!existsSync(readyPath)) {
			if (Date.now() > deadline) throw new Error("child never reached the after-record boundary");
			await new Promise((r) => setTimeout(r, 15));
		}
		child.kill("SIGKILL");
		const result = await exited;

		// Killed at the boundary: it never printed ok.
		expect(stdout.trim()).toBe("");
		expect(result.signal === "SIGKILL" || result.code !== 0).toBe(true);
		// The durable marker outlived the killed process.
		expect(store.isConsumed(attemptId)).toBe(true);
		// Retry refused: no double credit.
		const retry = store.consume({ expect: expectation });
		expect(retry.ok).toBe(false);
		expect(retry.code).toBe("receipt_replayed");
	}, 60_000);
});
