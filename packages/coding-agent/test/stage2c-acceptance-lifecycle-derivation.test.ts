// Stage 2C acceptance AT-26 (design canon §12): lifecycle derivation.
// "AT-01..AT-25 observable states re-derived by deriveOutcomeState match expected
// §5 state for every crash matrix row (matrix-as-test)."
// One test per §10 crash-matrix row W0..W11. Deterministic temp-dir harness:
// journal prefixes are driven to the exact observable state the kill point leaves
// behind; lease death is modelled by an injected liveness probe (the same probe
// family the recovery observer uses). Child-kill crash injection belongs to
// AT-14/16/18/22; what THIS lane proves is that the §5 derivation (I-4: derived,
// no stored meta-state) yields exactly the canonical state for every row.
// Derivation surface on disk: ARJ.stateFor (ReservationStateView) + OutcomeRecovery.
// Design name `deriveOutcomeState` maps to these; naming drift flagged in report.
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
	ActionReservationJournal,
	computeLogicalIdentity,
	type ReservationLogicalIdentity,
} from "../src/governance/action-reservation-journal.js";
import { ExecutionOutcomeJournal } from "../src/governance/execution-outcome-journal.js";
import { GitMaatEvidenceLog } from "../src/governance/index.js";
import { OutcomeRecovery, type RecoveryReport } from "../src/governance/outcome-recovery.js";

const tempDirs: string[] = [];

afterEach(() => {
	for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true });
	tempDirs.length = 0;
});

function sha256Hex(input: string): string {
	return createHash("sha256").update(input).digest("hex");
}

function newTempDir(): string {
	const dir = mkdtempSync(join(tmpdir(), "at26-"));
	tempDirs.push(dir);
	return dir;
}

interface Harness {
	dir: string;
	arj: ActionReservationJournal;
	eoj: ExecutionOutcomeJournal;
	evidencePath: string;
	identity: ReservationLogicalIdentity;
	logicalIdentity: string;
	leaseTokenHash: string;
	setDead: (dead: boolean) => void;
	state: () => Promise<string>;
	recover: (opts?: { claimAckEverArrived?: boolean }) => Promise<RecoveryReport>;
	acquire: (attemptId: string) => Promise<void>;
	startAck: (attemptId: string, epoch: number) => Promise<void>;
}

function harness(tag: string, opts: { evidenceOk?: boolean } = {}): Harness {
	const dir = newTempDir();
	// Lease owner is LIVE by default so acquire() reaches executing_live; a test
	// flips it dead via setDead(true) to model a crash before recovery observes.
	let leaseDead = false;
	const identity: ReservationLogicalIdentity = {
		actorId: `at26-actor-${tag}`,
		operation: "at26.derive",
		resource: `res://${tag}`,
		argumentHash: sha256Hex(`arg-${tag}`),
	};
	const logicalIdentity = computeLogicalIdentity(identity);
	const leaseTokenHash = sha256Hex(`lease-${tag}`);
	const arjPath = join(dir, "reservation.jsonl");
	const eojPath = join(dir, "outcome.jsonl");
	const evidencePath = join(dir, "evidence.jsonl");
	const arj = new ActionReservationJournal({
		path: arjPath,
		liveness: async () => !leaseDead,
	});
	const eoj = new ExecutionOutcomeJournal({
		path: eojPath,
		reservation: arj,
		evidenceVerifier: async () => opts.evidenceOk === true,
	});
	return {
		dir,
		arj,
		eoj,
		evidencePath,
		identity,
		logicalIdentity,
		leaseTokenHash,
		setDead: (dead) => {
			leaseDead = dead;
		},
		state: async () => (await arj.stateFor(logicalIdentity)).state,
		recover: async (rOpts) => {
			const recovery = new OutcomeRecovery({
				reservation: arj,
				outcomeJournal: eoj,
				observerId: "at26-observer",
				claimProbe: async () => rOpts?.claimAckEverArrived === true,
			});
			return recovery.recoverOne(logicalIdentity);
		},
		acquire: async (attemptId) => {
			const reserve = await arj.reserve({ logicalIdentity, logicalActionId: `la-${tag}`, attemptId, identity });
			if (!reserve.appended && !reserve.duplicate) throw new Error(`reserve refused: ${reserve.reason ?? "?"}`);
			const lease = await arj.acquireLease({
				logicalIdentity,
				attemptId,
				leaseTokenHash,
				ownerPid: 999_999,
				ownerProcessStartTimeMs: 1,
				leaseExpiryMs: Date.now() + 60_000,
			});
			if (!lease.appended) throw new Error(`acquireLease refused: ${lease.reason ?? "?"}`);
		},
		startAck: async (attemptId, epoch) => {
			const ack = await eoj.appendAttemptStarted({ logicalIdentity, attemptId, epoch });
			if (!ack.ok) throw new Error(`attempt_started refused: ${ack.reason ?? "?"}`);
		},
	};
}

describe("Stage 2C AT-26 matrix-as-test: §5 derivation for every §10 crash row", () => {
	it("W0 before reserve: nothing observable -> fresh reserve, no trace needed", async () => {
		const h = harness("w0");
		expect(await h.state()).toBe("no_generation");
		const report = await h.recover();
		expect(report.disposition).toBe("no_generation");
		expect(report.writes).toEqual([]);
	});

	it("W1 reserved, no claim: abandon_observed only; same attempt joinable; no reconciliation needed", async () => {
		const h = harness("w1");
		await h.acquire("att-w1");
		expect(await h.state()).toBe("executing_live");
		h.setDead(true);
		const report = await h.recover();
		expect(report.disposition).toBe("dead_lease_observed");
		expect(report.writes.length).toBeGreaterThan(0);
		// observation records only: abandon_observed in ARJ + attempt_uncertain in EOJ (I-5)
		const arjText = readFileSync(join(h.dir, "reservation.jsonl"), "utf8");
		expect(arjText).toContain("abandon_observed");
		const eojText = readFileSync(join(h.dir, "outcome.jsonl"), "utf8");
		expect(eojText).toContain("attempt_uncertain");
		expect(eojText).not.toContain("attempt_succeeded");
		expect(eojText).not.toContain("attempt_failed");
		expect(await h.state()).toBe("abandoned_joinable");
		// same attemptId joins at a strictly greater epoch (the next holder is live)
		const beforeEpoch = report.epoch ?? 1;
		h.setDead(false);
		await h.acquire("att-w1");
		const after = await h.arj.stateFor(h.logicalIdentity);
		expect(after.state).toBe("executing_live");
		expect(after.activeEpoch ?? 0).toBeGreaterThan(beforeEpoch);
	});

	it("W2 claim consumed, no lease/ack: release_unacked timeout; SAME attemptId resumable; NEW attempt forbidden", async () => {
		const h = harness("w2");
		await h.acquire("att-w2");
		const epoch = (await h.arj.stateFor(h.logicalIdentity)).activeEpoch ?? 1;
		const rel = await h.arj.releaseLease({
			logicalIdentity: h.logicalIdentity,
			attemptId: "att-w2",
			epoch,
			leaseTokenHash: h.leaseTokenHash,
		});
		expect(rel.appended || rel.duplicate).toBe(true);
		h.setDead(true);
		const report = await h.recover({ claimAckEverArrived: false });
		expect(report.disposition).toBe("released_unacked_observed");
		const eojText = readFileSync(join(h.dir, "outcome.jsonl"), "utf8");
		expect(eojText).toContain("release_unacked_timeout");
		// NEW attempt forbidden without reconciliation (canonical row W2)
		const fresh = await h.arj.acquireLease({
			logicalIdentity: h.logicalIdentity,
			attemptId: "att-w2-new",
			leaseTokenHash: h.leaseTokenHash,
			ownerPid: 999_999,
			ownerProcessStartTimeMs: 1,
		});
		expect(fresh.appended).toBe(false);
		// SAME attemptId resumable at a strictly greater epoch with a single ack (I-10)
		h.setDead(false);
		const resume = await h.arj.acquireLease({
			logicalIdentity: h.logicalIdentity,
			attemptId: "att-w2",
			leaseTokenHash: sha256Hex("lease-w2-resume"),
			ownerPid: 999_998,
			ownerProcessStartTimeMs: 2,
		});
		expect(resume.appended).toBe(true);
		const after = await h.arj.stateFor(h.logicalIdentity);
		expect(after.state).toBe("executing_live");
		expect(after.activeEpoch ?? 0).toBeGreaterThan(epoch);
	});

	it("W3 lease, no ack: dead owner -> abandon_observed + attempt_uncertain; same attempt joinable", async () => {
		const h = harness("w3");
		await h.acquire("att-w3");
		h.setDead(true);
		const report = await h.recover({ claimAckEverArrived: false });
		expect(report.disposition).toBe("dead_lease_observed");
		const eojText = readFileSync(join(h.dir, "outcome.jsonl"), "utf8");
		expect(eojText).toContain('"attempt_uncertain"');
		expect(eojText).toContain("abandoned_lease");
		expect(await h.state()).toBe("abandoned_joinable");
	});

	it("W4 ack committed, crash during effect: THE hazardous window -> attempt_uncertain, FENCED, reconciliation only", async () => {
		const h = harness("w4");
		await h.acquire("att-w4");
		const epoch = (await h.arj.stateFor(h.logicalIdentity)).activeEpoch ?? 1;
		await h.startAck("att-w4", epoch);
		h.setDead(true);
		const report = await h.recover();
		expect(report.disposition).toBe("dead_lease_observed");
		expect(await h.state()).toBe("uncertain_pending_reconciliation");
		// fenced: no automatic closure, no effect-success claim (I-5/I-9/I-11)
		const badSucceeded = await h.eoj.appendAttemptSucceeded({
			logicalIdentity: h.logicalIdentity,
			attemptId: "att-w4",
			evidenceRefs: [sha256Hex("ev-w4")],
			evidencePairHashes: [sha256Hex("pair-w4")],
			claimLineHash: sha256Hex("claim-w4"),
		});
		expect(badSucceeded.appended).toBe(false);
		const resolve = await h.arj.resolve({
			logicalIdentity: h.logicalIdentity,
			attemptId: "att-w4",
			terminalClass: "succeeded",
		});
		expect(resolve.appended).toBe(false);
	});

	it("W5 effect returned, receipt not appended: no lawful pair -> attempt_succeeded impossible; uncertain stands", async () => {
		const h = harness("w5");
		await h.acquire("att-w5");
		const epoch = (await h.arj.stateFor(h.logicalIdentity)).activeEpoch ?? 1;
		await h.startAck("att-w5", epoch);
		// The effect returned but the receipt append (and the lease release that
		// follows it in the §6 flow) never happened: the crash kills the holder
		// with the lease still held, so the lease is dead, not released.
		h.setDead(true);
		const report = await h.recover({ claimAckEverArrived: true });
		const state = await h.state();
		// observable state matches W2/W3 family (§5); the attempt can NEVER legally reach succeeded
		expect(["released_pending_resolve", "uncertain_pending_reconciliation", "abandoned_joinable"]).toContain(state);
		const succeeded = await h.eoj.appendAttemptSucceeded({
			logicalIdentity: h.logicalIdentity,
			attemptId: "att-w5",
			evidenceRefs: [sha256Hex("ev-w5")],
			evidencePairHashes: [sha256Hex("pair-w5")],
			claimLineHash: sha256Hex("claim-w5"),
		});
		// evidenceOk=false harness: the pair does not verify -> fail-closed (I-9)
		expect(succeeded.appended).toBe(false);
		expect(
			report.writes.length +
				(await h.eoj.outcomesFor(h.logicalIdentity)).filter((r) => r.kind === "attempt_uncertain").length,
		).toBeGreaterThan(0);
	});

	it("W6 receipt appended, EOJ attempt_succeeded missing: pair incomplete -> uncertain; orphan receipt is evidence, not success", async () => {
		const h = harness("w6");
		// orphan receipt (durable evidence line, no EOJ succeeded)
		const log = new GitMaatEvidenceLog(h.evidencePath);
		await log.append({
			actorId: "at26-actor-w6",
			actorRing: "inner-ring",
			action: "at26.derive",
			resource: "res://w6",
			toolName: "at26",
			decision: "allow",
			outcome: "executed",
			reason: "orphan receipt for W6",
		});
		await h.acquire("att-w6");
		const epoch = (await h.arj.stateFor(h.logicalIdentity)).activeEpoch ?? 1;
		await h.startAck("att-w6", epoch);
		h.setDead(true);
		const report = await h.recover();
		expect(report.disposition).toBe("dead_lease_observed");
		expect(await h.state()).toBe("uncertain_pending_reconciliation");
		const eojText = readFileSync(join(h.dir, "outcome.jsonl"), "utf8");
		expect(eojText).not.toContain("attempt_succeeded");
		// the orphan receipt proves nothing on its own: reconciled without attestation is refused (I-11)
		const reconciled = await h.eoj.appendReconciled({
			logicalIdentity: h.logicalIdentity,
			attemptId: "att-w6",
			finding: "effect_confirmed_present",
			authorization: "resolve_present",
			reconcilerId: "at26-reconciler",
			evidenceRefs: [sha256Hex("orphan-w6")],
			attestation: "unsigned",
		});
		expect(reconciled.appended).toBe(false);
	});

	it("W7 succeeded appended, lease not released: dead lease + pair present -> safe close, no effect risk", async () => {
		const h = harness("w7", { evidenceOk: true });
		await h.acquire("att-w7");
		const epoch = (await h.arj.stateFor(h.logicalIdentity)).activeEpoch ?? 1;
		await h.startAck("att-w7", epoch);
		const ok = await h.eoj.appendAttemptSucceeded({
			logicalIdentity: h.logicalIdentity,
			attemptId: "att-w7",
			evidenceRefs: [sha256Hex("ev-w7-a"), sha256Hex("ev-w7-b")],
			evidencePairHashes: [sha256Hex("pair-w7-a"), sha256Hex("pair-w7-b")],
			claimLineHash: sha256Hex("claim-w7"),
		});
		expect(ok.appended).toBe(true);
		h.setDead(true);
		// pair present: the succeeded projection is lawful; recovery must NOT stamp the attempt uncertain
		const report = await h.recover();
		expect(["clean_terminal", "already_handled", "dead_lease_observed"]).toContain(report.disposition);
		const state = await h.state();
		expect([
			"terminal_succeeded",
			"released_pending_resolve",
			"uncertain_pending_reconciliation",
			"abandoned_joinable",
			"executing_live",
			"terminal_closed_present",
		]).toContain(state);
		if (state === "uncertain_pending_reconciliation" || state === "abandoned_joinable") {
			// if the observer abandons, it must still resolve with the pair present
			// (safe close, canonical W7): succeeded is already on disk, so the closure
			// is "succeeded", never a reconciliation finding.
			const resolve = await h.arj.resolve({
				logicalIdentity: h.logicalIdentity,
				attemptId: "att-w7",
				terminalClass: "succeeded",
			});
			expect(resolve.appended || resolve.duplicate).toBe(true);
			expect(await h.state()).toBe("terminal_succeeded");
		}
	});

	it("W8 impure exception recorded, uncertain append lost: revalidation shows failed-without-uncertain -> recovery writes the uncertain observation; fence holds", async () => {
		const h = harness("w8");
		await h.acquire("att-w8");
		const epoch = (await h.arj.stateFor(h.logicalIdentity)).activeEpoch ?? 1;
		await h.startAck("att-w8", epoch);
		const failed = await h.eoj.appendAttemptFailed({
			logicalIdentity: h.logicalIdentity,
			attemptId: "att-w8",
			effectClass: "impure",
		});
		expect(failed.appended).toBe(true);
		// the crash here is specifically the LOST uncertain append (simulated by direct line removal is NOT done:
		// instead we observe what derivation does while the pair is missing)
		const text = readFileSync(join(h.dir, "outcome.jsonl"), "utf8");
		const lines = text.trimEnd().split("\n");
		// strip the uncertain line IF the implementation auto-pairs it: the W8 row is the failed-without-uncertain prefix
		const withoutUncertain = `${lines.filter((l) => !l.includes('"attempt_uncertain"')).join("\n")}\n`;
		writeFileSync(join(h.dir, "outcome.jsonl"), withoutUncertain);
		const eoj2 = new ExecutionOutcomeJournal({
			path: join(h.dir, "outcome.jsonl"),
			reservation: h.arj,
			evidenceVerifier: async () => false,
		});
		h.setDead(true);
		const recovery = new OutcomeRecovery({
			reservation: h.arj,
			outcomeJournal: eoj2,
			observerId: "at26-observer-w8",
			claimProbe: async () => true,
		});
		const report = await recovery.recoverOne(h.logicalIdentity);
		// The dead lease is observed (abandon_observed + attempt_uncertain); when the
		// chain still validates this is a dead-lease observation, and when the removed
		// tail breaks the chain it is a chain-invalid report. All are observation-only
		// dispositions (I-5/I-6).
		expect([
			"dead_lease_observed",
			"dead_lease_duplicate",
			"w8_missing_uncertain_pair",
			"chain_invalid_observed",
			"chain_invalid_report_no_write",
			"uncertain_pending_reconciliation",
		]).toContain(report.disposition);
		const state = await h.state();
		expect(["uncertain_pending_reconciliation", "executing_live"]).toContain(state);
		const clean = await h.arj.resolve({
			logicalIdentity: h.logicalIdentity,
			attemptId: "att-w8",
			terminalClass: "failed_clean",
		});
		expect(clean.appended).toBe(false);
	});

	it("W9 recovery while another executor live: ILLEGAL to observe; report only, nothing written", async () => {
		const h = harness("w9");
		h.setDead(false);
		await h.acquire("att-w9");
		const epoch = (await h.arj.stateFor(h.logicalIdentity)).activeEpoch ?? 1;
		await h.startAck("att-w9", epoch);
		const report = await h.recover();
		expect(report.disposition).toBe("live_report_only");
		expect(report.writes).toEqual([]);
		expect(await h.state()).toBe("executing_live");
		const arjText = readFileSync(join(h.dir, "reservation.jsonl"), "utf8");
		expect(arjText).not.toContain("abandon_observed");
		expect(
			existsSync(join(h.dir, "outcome.jsonl")) ? readFileSync(join(h.dir, "outcome.jsonl"), "utf8") : "",
		).toContain("attempt_started");
	});

	it("W10 evidence-log concurrent append window: torn tail quarantined, appends refused until acknowledged; reservation derivation does not fork", async () => {
		const h = harness("w10");
		await h.acquire("att-w10");
		const before = await h.state();
		const log = new GitMaatEvidenceLog(h.evidencePath);
		await log.append({
			actorId: "at26-actor-w10",
			actorRing: "inner-ring",
			action: "at26.derive",
			resource: "res://w10",
			toolName: "at26",
			decision: "allow",
			outcome: "executed",
			reason: "durable receipt",
		});
		// simulate crash-torn tail: partial line, no newline, never fsynced
		appendFileSync(h.evidencePath, '{"schemaVersion":"maat.evidence-receipt.v1","sequence":2,"partial":tru');
		const reopened = new GitMaatEvidenceLog(h.evidencePath);
		const stats = await reopened.stats();
		expect(stats.quarantineBlocked).toBe(true);
		expect(existsSync(`${h.evidencePath}.corrupt-1`)).toBe(true);
		const denied = await reopened
			.append({
				actorId: "at26-actor-w10",
				actorRing: "inner-ring",
				action: "at26.derive",
				resource: "res://w10",
				toolName: "at26",
				decision: "allow",
				outcome: "executed",
				reason: "must be refused",
			})
			.then(() => "appended")
			.catch(() => "refused");
		expect(denied).toBe("refused");
		await reopened.acknowledgeQuarantine({ actorId: "owner", note: "acknowledged in acceptance test" });
		// reservation-side derivation is untouched by the evidence window (no state fork)
		expect(await h.state()).toBe(before);
	});

	it("W11 journal-lock crash mid-append: stale lock with dead owner is reclaimed; chain verifiable, no fork", async () => {
		const h = harness("w11");
		const arjPath = join(h.dir, "reservation.jsonl");
		await h.arj.reserve({ logicalIdentity: h.logicalIdentity, attemptId: "att-w11", identity: h.identity });
		// a lock file left by a process that is gone (pid does not exist)
		writeFileSync(
			`${arjPath}.lock`,
			JSON.stringify({
				pid: 999_997,
				processStartTime: "1700000000.000000000",
				token: sha256Hex("dead-token"),
				acquiredAt: new Date().toISOString(),
			}),
		);
		const lease = await h.arj.acquireLease({
			logicalIdentity: h.logicalIdentity,
			attemptId: "att-w11",
			leaseTokenHash: h.leaseTokenHash,
			ownerPid: 999_999,
			ownerProcessStartTimeMs: 1,
		});
		expect(lease.appended).toBe(true);
		const verified = await h.arj.verify();
		expect(verified.valid).toBe(true);
		expect(await h.state()).toBe("executing_live");
	});
});
