/**
 * CONTROL-J MECHANISM — the oracle's causal contract, exercised directly.
 *
 * Companion to `control-j-effects-acceptance.test.ts` (which drives the whole
 * composition). This file probes the oracle itself, so the mechanism — not just
 * the end-to-end status — is on record:
 *
 *   M1 coarse-clock race  — a real write that the filesystem stamps EARLIER than
 *      the recorded capture instant (the ~3.67 ms stamping quantum) is verified.
 *      This is the exact control-J false negative: no margin can absorb it
 *      without also laundering an older artifact, which is why the margin is gone
 *      and the comparison is inode-local.
 *   M2 same-tick in-place identical rewrite — indistinguishable from "no write";
 *      must NOT verify (fail closed), even though the handler really wrote.
 *   M3 attempt binding is a REQUIRED conjunct (missing / mismatched / foreign).
 *   M4 the monotonic capture sequence must advance; a pre-state that is not
 *      strictly older than the observation is rejected.
 *   M5 creation verifies; M6 a stale matching artifact does not.
 *   M7 an in-place rewrite whose stamps advance verifies.
 *   M8 a back-dated artifact (stamps regress against the baseline) is uncertain.
 *
 * Deliberately uses a namespace import so the file LOADS (and fails per-test,
 * with a message) on trees that lack the capture API.
 */
import { mkdtempSync, renameSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import * as oracle from "../src/maat/pilot-effect-verification.js";

const UID = process.getuid?.() ?? 0;
const dirs: string[] = [];
afterAll(() => {
	for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface PreState {
	path?: string;
	exists?: boolean;
	ino?: string;
	mtimeNs?: string;
	ctimeNs?: string;
	capturedAtNs?: string;
	captureSeq?: string;
	capturedAtMonoNs?: string;
	attemptId?: string;
	actionId?: string;
}

type Outcome = { verified: boolean; outcome?: string; code?: string; detail?: string; observed?: Record<string, unknown> };

const capture = oracle as unknown as {
	captureFilesystemPreState?: (
		intent: { path: string; content?: string; sha256?: string; ownerUid?: number },
		binding?: { attemptId?: string; actionId?: string },
	) => PreState;
	verifyPilotEffect: (
		intent: { path: string; content?: string; sha256?: string; ownerUid?: number },
		defaults?: { ownerUid?: number; ownerName?: string },
		binding?: {
			preState?: PreState;
			attemptId?: string;
			actionId?: string;
			producer?: "governed_write" | "supervised_effect";
			legacyObservationOnly?: boolean;
		},
	) => Outcome;
};

/**
 * The raw, receipt-free observational conjuncts this file probes directly.
 *
 * OWNER-RATIFIED CONTRACT (see REGRESSION-CLASSIFICATION-dbcc47d.md): a
 * verification binding now REQUIRES `producer` (pilot-effect-verification.ts:620;
 * omitting it is `uncertain:producer_required` at :764-770) and REQUIRES a
 * `receiptStore` unless the caller opts into the documented TEST-ONLY
 * `legacyObservationOnly: true` flag (:598-604, :623-642, :775-781).
 *
 * That is exactly what this file is: unit tests of the oracle's own conjuncts,
 * not consequential verifications. The conjuncts are unchanged; only the way
 * they are reached changed. `producer: "governed_write"` names the shape being
 * modelled (a write the runtime itself performed, temp-file + atomic rename).
 */
const RAW_CONJUNCTS = { producer: "governed_write", legacyObservationOnly: true } as const;

function workdir(tag: string): string {
	const dir = mkdtempSync(join(tmpdir(), `maat-control-j-${tag}-`));
	dirs.push(dir);
	return dir;
}

function captureOrThrow(intent: { path: string; content: string; ownerUid: number }, binding: { attemptId: string }): PreState {
	const captureFn = capture.captureFilesystemPreState;
	if (typeof captureFn !== "function") {
		throw new Error("captureFilesystemPreState is absent on this tree: the oracle has no attempt-bound baseline");
	}
	return captureFn(intent, binding);
}

function evidence(scenario: string, payload: Record<string, unknown>): void {
	process.stdout.write(`EVIDENCE ${JSON.stringify({ scenario, ...payload })}\n`);
}

function facts(path: string): Record<string, unknown> {
	try {
		const s = statSync(path, { bigint: true });
		return { exists: true, ino: s.ino.toString(), size: Number(s.size), mtimeNs: s.mtimeNs.toString(), ctimeNs: s.ctimeNs.toString() };
	} catch {
		return { exists: false };
	}
}

const checksOf = (outcome: Outcome): unknown => (outcome.observed as { checks?: unknown } | undefined)?.checks;

describe("CONTROL J MECHANISM — inode-local ordering, attempt binding, monotonic sequence", () => {
	it("M1 a write stamped EARLIER than the recorded capture instant still verifies", () => {
		const dir = workdir("m1");
		const target = join(dir, "m1.txt");
		writeFileSync(target, "m1-bytes", "utf8");
		const intent = { path: target, content: "m1-bytes", ownerUid: UID };
		const pre = captureOrThrow(intent, { attemptId: "attempt:m1" });
		const before = facts(target);

		// The governed write's shape: temp file + atomic rename (new inode).
		const tmp = join(dir, "m1.txt.tmp");
		writeFileSync(tmp, "m1-bytes", "utf8");
		renameSync(tmp, target);

		// Simulate the coarse stamping clock: the capture stamp reads 3 ms LATER
		// than the write's mtime, even though the capture happened first.
		const after = statSync(target, { bigint: true });
		const skewed: PreState = { ...pre, capturedAtNs: (after.mtimeNs + 3_000_000n).toString() };

		const outcome = capture.verifyPilotEffect(intent, { ownerUid: UID }, { ...RAW_CONJUNCTS, preState: skewed, attemptId: "attempt:m1" });
		evidence("M1_coarse_clock_race", {
			verified: outcome.verified,
			outcome: outcome.outcome,
			code: outcome.code,
			preCaptureInstant: skewed.capturedAtNs,
			preStamp: before,
			postStamp: facts(target),
			checks: checksOf(outcome),
		});
		// A real write inside the stamping quantum must not be called a stale artifact.
		expect(outcome.verified).toBe(true);
		expect(outcome.outcome).toBe("verified");
	});

	it("M2 a same-tick in-place identical rewrite is NOT verified (fail closed)", () => {
		const dir = workdir("m2");
		const target = join(dir, "m2.txt");
		writeFileSync(target, "m2-bytes", "utf8");
		const intent = { path: target, content: "m2-bytes", ownerUid: UID };
		const pre = captureOrThrow(intent, { attemptId: "attempt:m2" });
		// In-place, identical bytes, same inode, probably same stamping quantum:
		// nothing observable distinguishes it from "nothing happened".
		writeFileSync(target, "m2-bytes", "utf8");
		const outcome = capture.verifyPilotEffect(intent, { ownerUid: UID }, { ...RAW_CONJUNCTS, preState: pre, attemptId: "attempt:m2" });
		evidence("M2_same_tick_inplace", {
			verified: outcome.verified,
			outcome: outcome.outcome,
			code: outcome.code,
			preStamp: pre,
			postStamp: facts(target),
		});
		expect(outcome.verified).toBe(false);
		// Either verdict is acceptable; a SUCCESS claim is not.
		expect(["unverified", "uncertain"]).toContain(outcome.outcome);
	});

	it("M3 attempt binding is required: missing, unnamed and foreign baselines are uncertain", () => {
		const dir = workdir("m3");
		const target = join(dir, "m3.txt");
		writeFileSync(target, "m3-bytes", "utf8");
		const intent = { path: target, content: "m3-bytes", ownerUid: UID };

		const noBaseline = capture.verifyPilotEffect(intent, { ownerUid: UID }, { ...RAW_CONJUNCTS, attemptId: "attempt:m3" });
		const pre = captureOrThrow(intent, { attemptId: "attempt:m3" });
		writeFileSync(target, "m3-bytes-changed", "utf8");
		const foreign = capture.verifyPilotEffect(intent, { ownerUid: UID }, { ...RAW_CONJUNCTS, preState: pre, attemptId: "attempt:someone-else" });
		const unnamed: PreState = { ...pre, attemptId: undefined };
		const unbound = capture.verifyPilotEffect(intent, { ownerUid: UID }, { ...RAW_CONJUNCTS, preState: unnamed, attemptId: "attempt:m3" });

		evidence("M3_binding_required", {
			noBaseline: { verified: noBaseline.verified, code: noBaseline.code, outcome: noBaseline.outcome },
			foreign: { verified: foreign.verified, code: foreign.code, outcome: foreign.outcome },
			unnamed: { verified: unbound.verified, code: unbound.code, outcome: unbound.outcome },
		});
		for (const outcome of [noBaseline, foreign, unbound]) {
			expect(outcome.verified).toBe(false);
			expect(outcome.outcome).toBe("uncertain");
		}
		expect(noBaseline.code).toBe("unbound_observation");
		expect(foreign.code).toBe("attempt_mismatch");
		expect(unbound.code).toBe("unbound_observation");
	});

	it("M4 the monotonic capture sequence is recorded and must advance", () => {
		const dir = workdir("m4");
		const target = join(dir, "m4.txt");
		const intent = { path: target, content: "m4-bytes", ownerUid: UID };
		const pre = captureOrThrow(intent, { attemptId: "attempt:m4" });
		evidence("M4_sequence_recorded", {
			captureSeq: pre.captureSeq,
			capturedAtMonoNs: pre.capturedAtMonoNs,
			capturedAtNs: pre.capturedAtNs,
		});
		expect(typeof pre.captureSeq).toBe("string");
		expect(Number.isFinite(Number(pre.captureSeq))).toBe(true);

		writeFileSync(target, "m4-bytes", "utf8");
		// A "baseline" that claims a sequence AFTER the observation cannot precede it.
		const future: PreState = { ...pre, captureSeq: "999999999999" };
		const outcome = capture.verifyPilotEffect(intent, { ownerUid: UID }, { ...RAW_CONJUNCTS, preState: future, attemptId: "attempt:m4" });
		evidence("M4_sequence_violation", { verified: outcome.verified, code: outcome.code, outcome: outcome.outcome });
		expect(outcome.verified).toBe(false);
		expect(outcome.code).toBe("capture_sequence_violation");
	});

	it("M5 creation verifies, M6 a stale matching artifact does not", () => {
		const dir = workdir("m56");
		const created = join(dir, "m5-created.txt");
		const intent5 = { path: created, content: "m5-bytes", ownerUid: UID };
		const pre5 = captureOrThrow(intent5, { attemptId: "attempt:m5" });
		expect(pre5.exists).toBe(false);
		writeFileSync(created, "m5-bytes", "utf8");
		const createdOutcome = capture.verifyPilotEffect(intent5, { ownerUid: UID }, { ...RAW_CONJUNCTS, preState: pre5, attemptId: "attempt:m5" });

		const stale = join(dir, "m6-stale.txt");
		writeFileSync(stale, "m6-bytes", "utf8");
		const intent6 = { path: stale, content: "m6-bytes", ownerUid: UID };
		const pre6 = captureOrThrow(intent6, { attemptId: "attempt:m6" });
		// Nothing is written: the artifact that "matches" predates the attempt.
		const staleOutcome = capture.verifyPilotEffect(intent6, { ownerUid: UID }, { ...RAW_CONJUNCTS, preState: pre6, attemptId: "attempt:m6" });

		evidence("M5_M6_creation_and_stale", {
			creation: { verified: createdOutcome.verified, code: createdOutcome.code, checks: checksOf(createdOutcome) },
			stale: { verified: staleOutcome.verified, code: staleOutcome.code, outcome: staleOutcome.outcome },
		});
		expect(createdOutcome.verified).toBe(true);
		expect(staleOutcome.verified).toBe(false);
		expect(staleOutcome.code).toBe("preexisting_artifact");
	});

	it("M7 an in-place rewrite whose stamps advance verifies", async () => {
		const dir = workdir("m7");
		const target = join(dir, "m7.txt");
		writeFileSync(target, "m7-bytes", "utf8");
		const intent = { path: target, content: "m7-bytes", ownerUid: UID };
		const pre = captureOrThrow(intent, { attemptId: "attempt:m7" });
		await new Promise((resolve) => setTimeout(resolve, 50));
		writeFileSync(target, "m7-bytes", "utf8");
		const outcome = capture.verifyPilotEffect(intent, { ownerUid: UID }, { ...RAW_CONJUNCTS, preState: pre, attemptId: "attempt:m7" });
		evidence("M7_inplace_advance", {
			verified: outcome.verified,
			code: outcome.code,
			preStamp: { mtimeNs: pre.mtimeNs, ctimeNs: pre.ctimeNs, ino: pre.ino },
			postStamp: facts(target),
			checks: checksOf(outcome),
		});
		expect(outcome.verified).toBe(true);
	});

	it("M8 a back-dated artifact is uncertain, never verified", () => {
		const dir = workdir("m8");
		const target = join(dir, "m8.txt");
		writeFileSync(target, "m8-bytes", "utf8");
		const intent = { path: target, content: "m8-bytes", ownerUid: UID };
		const pre = captureOrThrow(intent, { attemptId: "attempt:m8" });
		writeFileSync(target, "m8-bytes", "utf8");
		const ancient = new Date("2001-01-01T00:00:00Z");
		utimesSync(target, ancient, ancient);
		const outcome = capture.verifyPilotEffect(intent, { ownerUid: UID }, { ...RAW_CONJUNCTS, preState: pre, attemptId: "attempt:m8" });
		evidence("M8_backdated", {
			verified: outcome.verified,
			code: outcome.code,
			outcome: outcome.outcome,
			preStamp: { mtimeNs: pre.mtimeNs },
			postStamp: facts(target),
		});
		expect(outcome.verified).toBe(false);
		expect(outcome.outcome).toBe("uncertain");
		expect(outcome.code).toBe("timestamps_precede_capture");
	});
});
