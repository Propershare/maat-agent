// Stage 2C acceptance — evidence log lane (deleg_ae9f5f06):
// AT-26: four spawned child processes x six records appending CONCURRENTLY to the SAME
//        GitMaatEvidenceLog file: all 24 records present, chain verifies, no torn or
//        duplicated lines, and the quarantine/duplicate guards do not fire.
// AT-26-hardening-a: an attemptId+epoch-bound v2 evidence receipt round-trips and the exact
//        pair verifier binds it without ever seeing the identity secret.
// AT-26-hardening-b: a tampered mid-file evidence line is detected (verify failure per the
//        "mid-file tampering: escalate, never rewrite" semantics in src/governance/index.ts).
import { spawn } from "node:child_process";
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
	deriveEvidenceBindingHash,
	type EvidenceInput,
	GitMaatEvidenceLog,
	verifyEvidencePair,
} from "../src/governance/index.js";
import type { ActionBinding } from "../src/governance/security.js";

const packageRoot = resolve(import.meta.dirname, "..");
const tsx = resolve(packageRoot, "..", "..", "node_modules", ".bin", "tsx");
const baseDir = resolve(packageRoot, "scratch", `stage2c-evlog-${process.pid}`);

afterAll(() => {
	rmSync(baseDir, { recursive: true, force: true });
});

function tempDir(tag: string): string {
	const dir = resolve(baseDir, tag);
	mkdirSync(dir, { recursive: true });
	return dir;
}

// Independent OS processes (same idiom as execution-intent-cross-process-acceptance.test.ts):
// fixture children are TS files launched through the repo-local tsx binary.
const CHILD_SOURCE = [
	// fixture lives at scratch/<run>/<case>/evlog-child.ts → three levels up to package root
	'import { GitMaatEvidenceLog } from "../../../src/governance/index.js";',
	"",
	"const [logPath, childIdx, countArg] = process.argv.slice(2);",
	"const log = new GitMaatEvidenceLog(logPath);",
	"const count = Number(countArg);",
	"const sequences = [];",
	"for (let i = 0; i < count; i++) {",
	"\tconst receipt = await log.append({",
	'\t\tactorId: "child-" + childIdx,',
	'\t\tactorRing: "inner-ring",',
	'\t\taction: "act-" + childIdx + "-" + i,',
	'\t\tresource: "shared-evidence-log",',
	'\t\ttoolName: "evlog-concurrency",',
	'\t\tdecision: "allow",',
	'\t\toutcome: "executed",',
	'\t\treason: "child-" + childIdx + "-record-" + i,',
	'\t\tcorrelationId: "corr-" + childIdx + "-" + i,',
	'\t\tpolicyVersion: "policy-v1",',
	'\t\targumentHash: "sha256:" + childIdx + ":" + i,',
	"\t});",
	"\tsequences.push(receipt.sequence);",
	"}",
	"console.log(JSON.stringify({ childIdx, appended: sequences.length, sequences }));",
].join("\n");

function runChild(fixture: string, args: string[]): Promise<{ status: number | null; stdout: string; stderr: string }> {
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
			runReject(new Error(`fixture process timed out: ${stderr}`));
		}, 90_000);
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

function baseInput(action: string, reason: string): EvidenceInput {
	return {
		actorId: "actor-evlog",
		actorRing: "inner-ring",
		action,
		resource: "res-evlog",
		toolName: "evlog-hardening",
		decision: "allow",
		outcome: "executed",
		reason,
		correlationId: `corr-${action}`,
		policyVersion: "policy-v1",
		argumentHash: `sha256:${action}`,
	};
}

describe("stage2c acceptance: evidence log", () => {
	it("AT-26 four spawned children x six records append concurrently to one evidence log: 24 records, chain verifies, no tears/duplicates, guards silent", async () => {
		const dir = tempDir("at26");
		const logPath = resolve(dir, "evidence.jsonl");
		const fixture = resolve(dir, "evlog-child.ts");
		writeFileSync(fixture, CHILD_SOURCE);

		// Four independent processes released together — the same window as the
		// cross-process acceptance idiom (barrier-free race; the journal lock must hold).
		const results = await Promise.all(
			Array.from({ length: 4 }, (_unused, k) => runChild(fixture, [logPath, String(k), "6"])),
		);
		for (const result of results) {
			expect(result.status, `child exited non-zero: ${result.stderr}`).toBe(0);
			const report = JSON.parse(result.stdout.trim().split("\n").filter(Boolean).at(-1) ?? "{}");
			expect(report.appended, "every child appended its six records").toBe(6);
		}

		const log = new GitMaatEvidenceLog(logPath);
		const verification = await log.verify();
		expect(verification.valid, "chain verifies after the concurrent storm").toBe(true);
		expect(verification.records).toBe(24);

		const stats = await log.stats();
		expect(stats.quarantinedLines, "torn-tail quarantine guard must not fire on clean concurrent appends").toBe(0);
		expect(stats.quarantineBlocked, "quarantine guard must not block appends").toBe(false);

		const all = await log.all();
		expect(all).toHaveLength(24);
		expect(new Set(all.map((record) => record.hash)).size, "no duplicated lines").toBe(24);
		expect(new Set(all.map((record) => record.reason)).size, "all 4x6 records present exactly once").toBe(24);
		expect(new Set(all.map((record) => record.sequence)).size, "sequences unique").toBe(24);
		expect(
			all.map((record) => record.sequence).sort((a, b) => a - b),
			"sequences form one gapless chain 1..24",
		).toEqual(Array.from({ length: 24 }, (_unused, k) => k + 1));
		for (let k = 0; k < 4; k++) {
			expect(
				all.filter((record) => record.actorId === `child-${k}`),
				`child ${k} contributed 6 records`,
			).toHaveLength(6);
		}

		// Raw file: no torn lines — every line is a whole JSON record.
		const raw = readFileSync(logPath, "utf8");
		expect(raw.endsWith("\n"), "file ends on a complete line").toBe(true);
		const lines = raw.split("\n").filter((line) => line.length > 0);
		expect(lines).toHaveLength(24);
		for (const line of lines) {
			JSON.parse(line);
		}

		// No quarantine artifacts landed beside the log, and the duplicate/replay guard
		// never refused any of the 24 distinct appends.
		expect(
			readdirSync(dir).filter((name) => name.includes("quarantined")),
			"no quarantine files",
		).toEqual([]);
	}, 120_000);

	it("AT-26-hardening-a attemptId+epoch-bound v2 evidence receipt round-trips and pair-verifies without the secret", async () => {
		const dir = tempDir("at26-v2");
		const log = new GitMaatEvidenceLog(resolve(dir, "evidence.jsonl"));
		const identitySecret = "composition-root-identity-secret-0123456789abcdef";
		const binding = {
			actionId: "act-v2-bound",
			correlationId: "corr-v2-bound",
			argumentHash: "sha256:v2-bound",
			signature: "sig-v2-bound",
		} as ActionBinding;
		const bindingHash = deriveEvidenceBindingHash(identitySecret, binding);

		const receipt = await log.append({
			...baseInput("act-v2-bound", "v2-bound-attempt"),
			attemptId: "att-v2-bound",
			epoch: 3,
			bindingHash,
			logicalIdentity: "li-v2-bound",
			evidenceRef: "evref-v2-bound",
		});
		expect(receipt.version, "presence of binding fields stamps v2").toBe("maat-gitmaat-receipt:v2");
		expect(receipt.attemptId).toBe("att-v2-bound");
		expect(receipt.epoch).toBe(3);
		expect(receipt.bindingHash).toBe(bindingHash);

		const roundTripped = (await log.all()).at(-1);
		expect(roundTripped, "v2 record durable in the log").toBeTruthy();
		expect(roundTripped?.attemptId).toBe("att-v2-bound");
		expect(roundTripped?.epoch).toBe(3);
		expect(roundTripped?.bindingHash).toBe(bindingHash);
		expect(roundTripped?.hash).toBe(receipt.hash);
		expect((await log.verify()).valid).toBe(true);

		// Exact pair verifier: the caller re-derives from the secret; the log never stores it.
		const expectation = {
			// baseInput() stamps correlationId as "corr-" + action
			correlationId: "corr-act-v2-bound",
			attemptId: "att-v2-bound",
			epoch: 3,
			bindingHash: deriveEvidenceBindingHash(identitySecret, binding),
		};
		const pair = verifyEvidencePair(roundTripped as never, expectation);
		expect(pair.mismatches).toEqual([]);
		expect(pair.ok, "receipt binds to the exact attempt identity").toBe(true);

		const wrongAttempt = verifyEvidencePair(roundTripped as never, { ...expectation, attemptId: "att-other" });
		expect(wrongAttempt.ok, "a different attemptId must NOT match").toBe(false);
		const wrongBinding = verifyEvidencePair(roundTripped as never, { ...expectation, bindingHash: "0".repeat(64) });
		expect(wrongBinding.ok, "a foreign binding hash must NOT match").toBe(false);
	}, 60_000);

	it("AT-26-hardening-b a tampered mid-file evidence line is detected by chain verification, never silently rewritten", async () => {
		const dir = tempDir("at26-tamper");
		const logPath = resolve(dir, "evidence.jsonl");
		const log = new GitMaatEvidenceLog(logPath);
		for (const action of ["act-a", "act-mid", "act-z"]) {
			await log.append(baseInput(action, `tamper-probe-${action}`));
		}
		const lines = readFileSync(logPath, "utf8")
			.split("\n")
			.filter((line) => line.length > 0);
		expect(lines).toHaveLength(3);
		const tampered = lines.map((line, index) => (index === 1 ? line.replace("act-mid", "act-mid-X") : line));
		expect(tampered[1]).not.toBe(lines[1]);
		writeFileSync(logPath, `${tampered.join("\n")}\n`);

		const reopened = new GitMaatEvidenceLog(logPath);
		const verification = await reopened.verify();
		expect(verification.valid, "tampered middle line must fail chain verification").toBe(false);
		expect(verification.brokenAt, "verification must pinpoint the broken record").toBeDefined();
	}, 60_000);
});
