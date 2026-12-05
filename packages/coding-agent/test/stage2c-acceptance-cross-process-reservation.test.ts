/**
 * Stage 2C acceptance — AT-03 CROSS-PROCESS RESERVATION.
 *
 * Property: against ONE shared reservation journal, N INDEPENDENT OS processes
 * race reserve() for the SAME logical execution identity (distinct attemptIds),
 * released together through a filesystem readiness barrier.
 *
 * Proves:
 *   1. Exactly one reservation is acquired (one reserve record wins).
 *   2. Competing ownership is denied (fence_active / duplicate, never executed).
 *   3. No duplicate execution occurs (exactly one authorized side effect).
 *   4. Persistent records agree with observed effects (journal reserve count,
 *      lease count, and effect-file line count all agree; journal verifies).
 *
 * Runtime-state artifacts are placed under an ext4 temporary directory (owner
 * ruling D3); the exFAT source repo is never used for authoritative state.
 */

import { spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, statfsSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { afterAll, describe, expect, test } from "vitest";
import { ActionReservationJournal } from "../src/governance/action-reservation-journal.js";

const EXT4_MAGIC = 0xef53;
function assertExt4(path: string): void {
	const type = Number(statfsSync(path).type);
	if (type !== EXT4_MAGIC) {
		throw new Error(`AT-03: runtime state must be on ext4, got f_type=0x${type.toString(16)} at ${path}`);
	}
}

const packageRoot = resolve(import.meta.dirname, "..");
const tsx = resolve(packageRoot, "..", "..", "node_modules", ".bin", "tsx");
const reserveFixture = resolve(packageRoot, "test", "fixtures", "arj-reserve-executor.ts");

const baseDir = resolve(tmpdir(), `stage2c-at03-${process.pid}`);
const raceDir = resolve(baseDir, "race");

interface ReserveReport {
	pid: number;
	logicalIdentity: string;
	reserved: boolean;
	duplicate: boolean;
	reason?: string;
	leased: boolean;
	handlerExecuted: boolean;
}

function runFixture(args: string[]): Promise<{ status: number | null; stdout: string; stderr: string }> {
	return new Promise((runResolve, runReject) => {
		const child = spawn(tsx, [reserveFixture, ...args], { cwd: process.cwd(), stdio: ["ignore", "pipe", "pipe"] });
		let stdout = "";
		let stderr = "";
		child.stdout.on("data", (c: unknown) => {
			stdout += String(c);
		});
		child.stderr.on("data", (c: unknown) => {
			stderr += String(c);
		});
		const timer = setTimeout(() => {
			child.kill("SIGKILL");
			runReject(new Error("AT-03 fixture timed out: " + stderr));
		}, 60_000);
		child.on("error", (e) => {
			clearTimeout(timer);
			runReject(e);
		});
		child.on("close", (code) => {
			clearTimeout(timer);
			runResolve({ status: code, stdout, stderr });
		});
	});
}

function parseReport(stdout: string): ReserveReport {
	const line = stdout
		.trim()
		.split("\n")
		.filter((l) => l.trim())
		.at(-1);
	if (!line) throw new Error("AT-03 fixture produced no JSON report");
	return JSON.parse(line) as ReserveReport;
}

function durableLines(path: string): string[] {
	if (!existsSync(path)) return [];
	return readFileSync(path, "utf8")
		.split("\n")
		.filter((l) => l.trim());
}

afterAll(() => {
	rmSync(baseDir, { recursive: true, force: true });
}, 15_000);

describe("AT-03 cross-process reservation exclusivity", () => {
	test("N independent processes racing reserve() on one identity yield exactly one reservation", async () => {
		rmSync(raceDir, { recursive: true, force: true });
		const journalPath = resolve(raceDir, "arj.jsonl");
		const effectPath = resolve(raceDir, "effect.txt");
		const gateDir = resolve(raceDir, "gate");
		mkdirSync(gateDir, { recursive: true });
		assertExt4(raceDir);

		const actionId = "act-at03-race";
		const participants = 4;
		const commonArgs = [
			"--journal",
			journalPath,
			"--effect-file",
			effectPath,
			"--gate-dir",
			gateDir,
			"--participants",
			String(participants),
			"--action-id",
			actionId,
		];

		// Four INDEPENDENT OS processes released together.
		const runs = await Promise.all(Array.from({ length: participants }, () => runFixture(commonArgs)));
		for (const run of runs) expect(run.stderr, run.stderr).toBe("");
		const reports = runs.map((r) => parseReport(r.stdout));

		// Independent OS pids.
		expect(new Set(reports.map((r) => r.pid)).size).toBe(participants);

		// (1) Exactly one reservation acquired.
		const winners = reports.filter((r) => r.reserved === true);
		expect(winners, JSON.stringify(reports)).toHaveLength(1);

		// (2) Competing ownership denied — every loser is denied, never executed.
		const losers = reports.filter((r) => r.reserved !== true);
		expect(losers).toHaveLength(participants - 1);
		for (const loser of losers) {
			expect(loser.handlerExecuted).toBe(false);
			expect(loser.leased).toBe(false);
			// fence_active (distinct attempt) or duplicate (same attempt join) — both are denial.
			expect(loser.reason === "fence_active" || loser.duplicate === true).toBe(true);
		}

		// (3) No duplicate execution: exactly one authorized side effect.
		expect(durableLines(effectPath)).toHaveLength(1);
		expect(winners[0].handlerExecuted).toBe(true);

		// (4) Persistent records agree with observed effects.
		// Read the raw durable JSONL (the persistent record of truth).
		const arj = new ActionReservationJournal({ path: journalPath });
		const records = durableLines(journalPath).map((line) => JSON.parse(line) as { kind?: string; hash?: string });
		const reserveRecords = records.filter((r) => r.kind === "reserve");
		const leaseRecords = records.filter((r) => r.kind === "lease_acquire");
		expect(reserveRecords).toHaveLength(1); // one reservation
		expect(leaseRecords).toHaveLength(1); // winner's single lease
		const verification = await arj.verify();
		expect(verification.valid).toBe(true);

		// The winner's reservation owns the durable effect line.
		const effectLine = durableLines(effectPath)[0];
		expect(effectLine).toContain("executed-by-pid-" + winners[0].pid);

		// A post-race independent observer sees a single unresolved generation
		// (the winner PID exited after executing, so its lease reads dead =>
		// abandoned_joinable is the correct post-exit view — NOT a duplicate).
		const view = await arj.stateFor(reports[0].logicalIdentity);
		expect(["reserved_open", "executing_live", "abandoned_joinable"]).toContain(view.state);
		expect(view.lastSequence).toBe(2); // exactly reserve + lease_acquire
	}, 120_000);
});
