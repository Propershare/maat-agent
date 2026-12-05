/**
 * Stage 2C acceptance — AT-04 LIVE EXECUTION FENCING.
 *
 * Property: while an execution holds a LIVE lease (a real, independent OS
 * process owns it), recovery and competing execution cannot interfere.
 *
 * Proves:
 *   1. Active ownership remains protected (the live lease stays the owner).
 *   2. Recovery remains observational (disposition live_report_only; writes []).
 *   3. No unauthorized journal mutation (journal bytes/record count unchanged
 *      across a recovery sweep).
 *   4. No competing execution is authorized (a second attempt is fence_active).
 *   5. Lease expiry does NOT automatically unfence (advisory leaseExpiryMs
 *      lapsing while the owner is still alive leaves the fence intact).
 *
 * Runtime-state artifacts use an ext4 temporary directory (owner ruling D3).
 */

import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, statfsSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { afterAll, describe, expect, test } from "vitest";
import { ActionReservationJournal, computeLogicalIdentity } from "../src/governance/action-reservation-journal.js";
import { ExecutionOutcomeJournal } from "../src/governance/execution-outcome-journal.js";
import { OutcomeRecovery } from "../src/governance/outcome-recovery.js";

const EXT4_MAGIC = 0xef53;
function assertExt4(path: string): void {
	const type = Number(statfsSync(path).type);
	if (type !== EXT4_MAGIC) {
		throw new Error(`AT-04: runtime state must be on ext4, got f_type=0x${type.toString(16)} at ${path}`);
	}
}

const packageRoot = resolve(import.meta.dirname, "..");
const tsx = resolve(packageRoot, "..", "..", "node_modules", ".bin", "tsx");
const holderFixture = resolve(packageRoot, "test", "fixtures", "arj-live-lease-holder.ts");

const baseDir = resolve(tmpdir(), `stage2c-at04-${process.pid}`);

function waitForFile(path: string, timeoutMs: number): Promise<void> {
	return new Promise((res, rej) => {
		const deadline = Date.now() + timeoutMs;
		const tick = () => {
			if (existsSync(path)) return res();
			if (Date.now() > deadline) return rej(new Error("timeout waiting for " + path));
			setTimeout(tick, 25);
		};
		tick();
	});
}

let holder: ChildProcess | undefined;

afterAll(async () => {
	if (holder && !holder.killed) holder.kill("SIGKILL");
	rmSync(baseDir, { recursive: true, force: true });
}, 15_000);

describe("AT-04 live execution fencing", () => {
	test("recovery cannot interfere with a live lease, and expiry does not unfence", async () => {
		rmSync(baseDir, { recursive: true, force: true });
		const dir = resolve(baseDir, "live");
		const journalPath = resolve(dir, "arj.jsonl");
		const eojPath = resolve(dir, "eoj.jsonl");
		const readyFile = resolve(dir, "ready.json");
		const stopFile = resolve(dir, "stop");
		mkdirSync(dir, { recursive: true });
		assertExt4(dir);

		const actionId = "act-at04-live";
		// Short advisory expiry so we can prove expiry does not unfence while alive.
		const leaseExpiryMs = 50;

		holder = spawn(
			tsx,
			[
				holderFixture,
				"--journal",
				journalPath,
				"--action-id",
				actionId,
				"--ready-file",
				readyFile,
				"--stop-file",
				stopFile,
				"--lease-expiry-ms",
				String(leaseExpiryMs),
				"--hold-ms",
				"20000",
			],
			{ cwd: process.cwd(), stdio: ["ignore", "pipe", "pipe"] },
		);
		let holderErr = "";
		holder.stderr?.on("data", (c: unknown) => {
			holderErr += String(c);
		});

		// Wait until the holder owns a live lease.
		await waitForFile(readyFile, 20_000);
		expect(holderErr, holderErr).toBe("");
		const ready = JSON.parse(readFileSync(readyFile, "utf8")) as {
			pid: number;
			logicalIdentity: string;
			attemptId: string;
		};

		// Let the advisory leaseExpiryMs lapse while the owner is STILL alive.
		await new Promise((r) => setTimeout(r, leaseExpiryMs + 150));

		// In-process journals on the SAME files (default liveness probe sees the
		// holder process as alive).
		const arj = new ActionReservationJournal({ path: journalPath });
		const eoj = new ExecutionOutcomeJournal({ path: eojPath, reservation: arj });

		// Snapshot the durable journal bytes before recovery.
		const before = readFileSync(journalPath, "utf8");
		const beforeMtime = statSync(journalPath).mtimeMs;

		// (2) Recovery is observational only on a live lease.
		const recovery = new OutcomeRecovery({ reservation: arj, outcomeJournal: eoj, observerId: "at04-observer" });
		const report = await recovery.recoverOne(ready.logicalIdentity);
		expect(report.disposition, JSON.stringify(report)).toBe("live_report_only");
		expect(report.writes).toEqual([]);

		// (3) No unauthorized journal mutation by recovery.
		const after = readFileSync(journalPath, "utf8");
		expect(after).toBe(before);
		expect(statSync(journalPath).mtimeMs).toBe(beforeMtime);
		expect(existsSync(eojPath)).toBe(false); // recovery wrote no outcome

		// (1) Active ownership remains protected: view stays executing_live.
		const view = await arj.stateFor(ready.logicalIdentity);
		expect(view.state).toBe("executing_live");
		expect(view.leaseLive).toBe(true);
		expect(view.activeAttemptId).toBe(ready.attemptId);

		// (4) No competing execution authorized: a DIFFERENT attempt cannot lease.
		const identity = {
			actorId: "actor-" + actionId,
			operation: "targeted_execution",
			resource: "/target/" + actionId,
			argumentHash: "sha256:argument-" + actionId,
		};
		expect(computeLogicalIdentity(identity)).toBe(ready.logicalIdentity);
		const rival = await arj.acquireLease({
			logicalIdentity: ready.logicalIdentity,
			attemptId: "rival-attempt",
			leaseTokenHash: "rival-lease",
			ownerPid: process.pid,
			ownerProcessStartTimeMs: 1,
			leaseExpiryMs: 60_000,
		});
		expect(rival.appended).toBe(false);
		expect(rival.reason).toBe("fence_active");

		// (5) Still fenced AFTER expiry lapsed: owner alive => fence intact.
		const viewAfterRival = await arj.stateFor(ready.logicalIdentity);
		expect(viewAfterRival.state).toBe("executing_live");
		expect(viewAfterRival.leaseLive).toBe(true);

		// Release the holder.
		writeFileSync(stopFile, "stop");
		const exitCode = await new Promise<number | null>((res) => {
			holder?.on("close", (code) => res(code));
		});
		expect(exitCode).toBe(0);
	}, 120_000);
});
