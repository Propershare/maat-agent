// Stage 2B targeted acceptance: cross-process release-claim exclusivity and
// combined durability failure, evidenced by independent OS processes.
//
// Property 1 (CROSS-PROCESS EXECUTION EXCLUSIVITY): two independent processes
// claim-AND-execute the SAME authorized intent, released together through a
// readiness barrier. Exactly one durable release claim, at most one handler
// execution, exactly one durable side effect, the competitor denied, and a
// restart cannot permit duplicate execution.
//
// Property 2 (COMBINED DURABILITY FAILURE): one process commits while the
// final marker synchronization fails and the journal-record rollback also
// fails; persisted artifacts remain visible; the process terminates; a second
// independent process attempts release; uncertain persisted evidence cannot
// authorize handler execution and handler invocations are zero.
//
// Scope: these tests prove release-claim exclusivity and fail-closed
// reconciliation of the journal/gate layer only. OS-level containment belongs
// to Milestone 1C; Stage 2C concerns execution outcomes and reconciliation,
// not kernel-level containment.

import { spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, statfsSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { afterAll, describe, expect, test } from "vitest";
import { FileExecutionIntentJournal } from "../src/governance/execution-intent-journal.js";

// Same pattern as execution-intent-journal-process.test.ts: fixture children
// are TS files launched through the repo-local tsx binary as independent OS
// processes.
const packageRoot = resolve(import.meta.dirname, "..");
const tsx = resolve(packageRoot, "..", "..", "node_modules", ".bin", "tsx");
const executorFixture = resolve(packageRoot, "test", "fixtures", "execution-intent-claim-executor.ts");
const collapseFixture = resolve(packageRoot, "test", "fixtures", "execution-intent-durability-collapse.ts");

// STORAGE CORRECTION (owner ruling D3): runtime-state artifacts MUST NOT live on
// the source repository's filesystem — that tree is the exFAT stash mount
// (Windows D:\clawd), which silently ignores chmod (mode stays 0o777) and gives
// no real fsync durability. Place every cross-process artifact under an ext4
// temporary directory instead, and assert the filesystem at run time.
const EXT4_MAGIC = 0xef53; // statfs f_type for ext2/3/4.

function assertExt4(path: string): void {
	const stats = statfsSync(path);
	// statfsSync returns f_type as a bigint; normalize for comparison.
	const type = Number(stats.type);
	if (type !== EXT4_MAGIC) {
		throw new Error(
			`refusing to place authoritative runtime state on non-ext4 fs at ${path} (f_type=0x${type.toString(16)}); ` +
				"owner ruling D3 requires a verified POSIX filesystem",
		);
	}
}

const baseDir = resolve(tmpdir(), `stage2b-runtime-${process.pid}`);
const xprocDir = resolve(baseDir, `xproc-${process.pid}`);
const durfailDir = resolve(baseDir, `durfail-${process.pid}`);

interface FixtureReport {
	pid: number;
	restartAttempt?: boolean;
	appendOutcome?: { appended: boolean; duplicate: boolean; error: string };
	claim?: {
		claimed: boolean;
		duplicate: boolean;
		uncertain: boolean;
		reason?: string;
	};
	handlerExecuted?: boolean;
}

interface CollapseReport {
	appendError?: { message: string; condition?: string };
	injections: {
		markerSyncFailureAt: number;
		markerSyncs: number;
		markerSyncFailureFired: boolean;
		journalTruncateAttempts: number;
		rollbackFailureFired: boolean;
	};
	artifacts: {
		journalFileExists: boolean;
		journalRecordLineCount: number;
		markerFileExists: boolean;
		markerPhasesVisible: string[];
		claimsFileExists: boolean;
		claimsLineCount: number;
	};
	inspection: { state?: string; message?: string };
}

function runFixture(
	fixture: string,
	args: string[],
): Promise<{
	status: number | null;
	stdout: string;
	stderr: string;
}> {
	return new Promise((runResolve, runReject) => {
		const child = spawn(tsx, [fixture, ...args], {
			cwd: process.cwd(),
			stdio: ["ignore", "pipe", "pipe"],
		});
		let stdout = "";
		let stderr = "";
		child.stdout.on("data", (chunk: unknown) => {
			stdout += String(chunk);
		});
		child.stderr.on("data", (chunk: unknown) => {
			stderr += String(chunk);
		});
		const timer = setTimeout(() => {
			child.kill("SIGKILL");
			runReject(new Error("fixture process timed out: " + stderr));
		}, 60_000);
		child.on("error", (error) => {
			clearTimeout(timer);
			runReject(error);
		});
		child.on("close", (code) => {
			clearTimeout(timer);
			runResolve({ status: code, stdout, stderr });
		});
	});
}

function parseReport(stdout: string): FixtureReport {
	const line = stdout
		.trim()
		.split("\n")
		.filter((entry) => entry.trim())
		.at(-1);
	if (!line) {
		throw new Error("fixture produced no JSON report line");
	}
	return JSON.parse(line) as FixtureReport;
}

function parseCollapseReport(stdout: string): CollapseReport {
	const line = stdout
		.trim()
		.split("\n")
		.filter((entry) => entry.trim())
		.at(-1);
	if (!line) {
		throw new Error("collapse fixture produced no JSON report line");
	}
	return JSON.parse(line) as CollapseReport;
}

function durableLines(path: string): string[] {
	if (!existsSync(path)) return [];
	return readFileSync(path, "utf8")
		.split("\n")
		.filter((line) => line.trim());
}

afterAll(() => {
	rmSync(baseDir, { recursive: true, force: true });
}, 15_000);

describe("execution intent cross-process acceptance", () => {
	// -------------------------------------------------------------------
	// Property 1: CROSS-PROCESS EXECUTION EXCLUSIVITY
	// -------------------------------------------------------------------

	test("cross-process release claim exclusivity admits exactly one handler execution", async () => {
		rmSync(xprocDir, { recursive: true, force: true });
		const journalPath = resolve(xprocDir, "journal.jsonl");
		const effectPath = resolve(xprocDir, "effect.txt");
		const gatePath = resolve(xprocDir, "gate");
		mkdirSync(gatePath, { recursive: true });
		assertExt4(xprocDir);

		const commonArgs = [
			"--journal",
			journalPath,
			"--action-id",
			"act-xproc-exclusive",
			"--effect-file",
			effectPath,
			"--gate-dir",
			gatePath,
			"--participants",
			"2",
		];

		// Two INDEPENDENT OS processes, released simultaneously.
		const first = runFixture(executorFixture, commonArgs);
		const second = runFixture(executorFixture, commonArgs);
		const [rawFirst, rawSecond] = await Promise.all([first, second]);

		expect(rawFirst.stderr, rawFirst.stderr).toBe("");
		expect(rawSecond.stderr, rawSecond.stderr).toBe("");

		const reports = [parseReport(rawFirst.stdout), parseReport(rawSecond.stdout)];

		// Independent processes: distinct OS pids.
		expect(reports[0].pid).not.toBe(reports[1].pid);

		const winners = reports.filter((report) => report.claim?.claimed === true);
		const losers = reports.filter((report) => report.claim?.claimed !== true);

		// Exactly one successful durable release claim.
		expect(winners, JSON.stringify(reports)).toHaveLength(1);
		expect(losers, JSON.stringify(reports)).toHaveLength(1);

		// At most one actual handler execution (exactly one here, since
		// the claim gate authorized it).
		const executed = reports.filter((report) => report.handlerExecuted === true);
		expect(executed).toHaveLength(1);
		expect(winners[0].handlerExecuted).toBe(true);

		// The competing process is denied: duplicate, not uncertain.
		const loser = losers[0];
		expect(loser.claim?.duplicate).toBe(true);
		expect(loser.claim?.uncertain).toBe(false);
		expect(loser.claim?.reason).toContain("already claimed");
		expect(loser.handlerExecuted).toBe(false);

		// Exactly one authorized side effect on disk.
		expect(durableLines(effectPath)).toHaveLength(1);

		// Exactly one durable release-claim record on disk.
		expect(durableLines(journalPath + ".release-claims")).toHaveLength(1);

		// One durable intent record only (the competitor's append is a
		// duplicate; concurrent journal writing is not the gate).
		expect(durableLines(journalPath)).toHaveLength(1);

		// Restart cannot permit duplicate execution.
		const restart = await runFixture(executorFixture, [
			...commonArgs.slice(0, commonArgs.length - 2),
			"--restart",
			"--participants",
			"1",
		]);
		expect(restart.stderr, restart.stderr).toBe("");
		expect(restart.status).toBe(2);
		const restartReport = parseReport(restart.stdout);
		expect(restartReport.restartAttempt).toBe(true);
		expect(restartReport.appendOutcome?.duplicate).toBe(true);
		expect(restartReport.claim?.claimed).toBe(false);
		expect(restartReport.claim?.duplicate).toBe(true);
		expect(restartReport.claim?.uncertain).toBe(false);
		expect(restartReport.handlerExecuted).toBe(false);

		// Durable artifacts unchanged by the restart attempt.
		expect(durableLines(effectPath)).toHaveLength(1);
		expect(durableLines(journalPath + ".release-claims")).toHaveLength(1);
		expect(durableLines(journalPath)).toHaveLength(1);

		// The journal remains verifiable after the race.
		const observer = new FileExecutionIntentJournal({ path: journalPath });
		const verification = await observer.verify();
		expect(verification.valid).toBe(true);
	}, 150_000);

	// -------------------------------------------------------------------
	// Property 2: COMBINED DURABILITY FAILURE, ZERO HANDLER INVOCATIONS
	// -------------------------------------------------------------------

	test("combined durability failure authorizes no handler execution in a second process", async () => {
		rmSync(durfailDir, { recursive: true, force: true });
		const journalPath = resolve(durfailDir, "journal.jsonl");
		const effectPath = resolve(durfailDir, "effect.txt");
		const gatePath = resolve(durfailDir, "gate");
		mkdirSync(gatePath, { recursive: true });
		assertExt4(durfailDir);

		// Process 1: commit with final marker sync failure + rollback failure.
		const collapse = await runFixture(collapseFixture, ["--journal", journalPath, "--action-id", "act-durfail-zero"]);
		expect(collapse.stderr, collapse.stderr).toBe("");
		expect(collapse.status).toBe(0);
		const report = parseCollapseReport(collapse.stdout);

		// Both injections fired at real durability points.
		expect(report.injections.markerSyncFailureFired).toBe(true);
		expect(report.injections.rollbackFailureFired).toBe(true);
		expect(report.injections.journalTruncateAttempts).toBeGreaterThanOrEqual(1);
		expect(report.appendError?.condition).toBe("durability_failure");
		expect(report.appendError?.message).toContain("injected marker transaction synchronization failure");

		// Uncertain persisted evidence remains visible after termination.
		expect(report.artifacts.journalFileExists).toBe(true);
		expect(report.artifacts.journalRecordLineCount).toBe(1);
		expect(report.artifacts.claimsLineCount).toBe(0);
		expect(report.inspection.state).toBe("COMMIT_UNCERTAIN");

		// The committing process has terminated (exit status observed
		// above); Process 2: an INDEPENDENT process attempts release.
		const attemptArgs = [
			"--journal",
			journalPath,
			"--action-id",
			"act-durfail-zero",
			"--effect-file",
			effectPath,
			"--gate-dir",
			gatePath,
			"--participants",
			"1",
			"--restart",
		];
		const attempt = await runFixture(executorFixture, attemptArgs);
		expect(attempt.stderr, attempt.stderr).toBe("");
		expect(attempt.status).toBe(2);
		const attemptReport = parseReport(attempt.stdout);
		expect(attemptReport.claim?.claimed).toBe(false);
		expect(attemptReport.claim?.uncertain).toBe(true);
		expect(attemptReport.handlerExecuted).toBe(false);

		// A third independent attempt stays fail-closed.
		const repeat = await runFixture(executorFixture, attemptArgs);
		expect(repeat.stderr, repeat.stderr).toBe("");
		expect(repeat.status).toBe(2);
		expect(parseReport(repeat.stdout).handlerExecuted).toBe(false);

		// Actual handler invocations across the whole scenario: ZERO.
		// Durable proof: the side-effect file was never created.
		expect(existsSync(effectPath)).toBe(false);

		// No durable release claim exists for the uncertain intent.
		expect(durableLines(journalPath + ".release-claims")).toHaveLength(0);

		// In-process confirmation from a fresh journal instance: uncertain
		// evidence cannot authorize a claim.
		const observer = new FileExecutionIntentJournal({ path: journalPath });
		const inspection = await observer.recoverCommit("act-durfail-zero");
		expect(inspection.state).toBe("COMMIT_UNCERTAIN");
		const claim = await observer.claimRelease({
			intentId: "act-durfail-zero",
			releaseId: "post-restart-observer",
			actionId: "act-durfail-zero",
			correlationId: "corr-act-durfail-zero",
			actorId: "actor-act-durfail-zero",
			actorRing: "ring1",
			operation: "targeted_exclusivity",
			resource: "/target/act-durfail-zero",
			argumentHash: "sha256:argument-act-durfail-zero",
			guardDecisionReference: "guard-act-durfail-zero",
			policyVersion: "1",
			bindingReference: "binding-act-durfail-zero",
		});
		expect(claim.claimed).toBe(false);
		expect(claim.uncertain).toBe(true);
		expect(claim.reason).toContain("durable commit-marker transaction");
	}, 150_000);
});
