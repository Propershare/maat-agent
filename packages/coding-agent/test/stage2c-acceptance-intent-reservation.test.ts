// Stage 2C acceptance — intent/reservation lane (deleg_ae9f5f06):
// AT-23: a truncated Stage 2A intent-journal line plus a truncated ARJ line; after BOTH
//        journals reopen with recoverIncompleteTail, reserve + acquireLease appends cleanly
//        and neither chain verifies broken.
// AT-24: committed claim/release lines for an attempt but NO reservation records for that
//        logical identity: recovery must report a no_generation-style disposition and must
//        NOT fabricate a succeeded outcome; then after reserve+acquireLease for a fresh
//        attempt, state derives cleanly.
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
	ActionReservationJournal,
	computeLogicalIdentity,
	currentLeaseOwnerToken,
	type ReservationLogicalIdentity,
} from "../src/governance/action-reservation-journal.js";
import {
	EXECUTION_INTENT_SCHEMA_VERSION,
	type ExecutionIntent,
	FileExecutionIntentJournal,
} from "../src/governance/execution-intent-journal.js";
import { ExecutionOutcomeJournal } from "../src/governance/execution-outcome-journal.js";
import { OutcomeRecovery } from "../src/governance/outcome-recovery.js";

const dirs: string[] = [];
function tempDir(tag: string): string {
	const dir = mkdtempSync(join(tmpdir(), `stage2c-${tag}-`));
	dirs.push(dir);
	return dir;
}
afterAll(() => {
	for (const dir of dirs) {
		rmSync(dir, { recursive: true, force: true });
	}
});

/** Cut the final line mid-body: leaves a torn (incomplete) tail with no trailing newline. */
function truncateMidLine(path: string): void {
	const raw = readFileSync(path, "utf8");
	const penult = raw.lastIndexOf("\n", raw.length - 2);
	const lastLen = raw.length - penult - 2;
	const keep = penult + 1 + Math.max(1, Math.floor(lastLen / 2));
	writeFileSync(path, raw.slice(0, keep));
}

function makeIntent(n: number): ExecutionIntent {
	return {
		schemaVersion: EXECUTION_INTENT_SCHEMA_VERSION,
		actionId: `act-int-${n}`,
		intentId: `int-${n}`,
		correlationId: `corr-int-${n}`,
		actorId: `actor-${n}`,
		actorRing: "inner-ring",
		operation: "write",
		resource: `res-${n}`,
		argumentHash: `sha256:arg-${n}`,
		guardDecisionReference: `guard-ref-${n}`,
		policyVersion: "policy-v1",
		bindingReference: `binding-ref-${n}`,
		timestamp: new Date().toISOString(),
	};
}

async function reserveAndLease(
	arj: ActionReservationJournal,
	identity: ReservationLogicalIdentity,
	logicalActionId: string,
	attemptId: string,
	leaseTokenHash: string,
): Promise<string> {
	const logicalIdentity = computeLogicalIdentity(identity);
	const reserve = await arj.reserve({ logicalIdentity, logicalActionId, attemptId, identity });
	expect(reserve.appended, `reserve ${attemptId} must append (reason: ${reserve.reason})`).toBe(true);
	const token = await currentLeaseOwnerToken();
	const lease = await arj.acquireLease({
		logicalIdentity,
		attemptId,
		leaseTokenHash,
		ownerPid: token.pid,
		ownerProcessStartTimeMs: token.processStartTimeMs,
		leaseExpiryMs: Date.now() + 600_000,
	});
	expect(lease.appended, `acquireLease ${attemptId} must append (reason: ${lease.reason})`).toBe(true);
	return logicalIdentity;
}

describe("stage2c acceptance: intent/reservation integrity", () => {
	it("AT-23 torn intent-journal tail + torn ARJ tail recover via recoverIncompleteTail and append cleanly", async () => {
		const dir = tempDir("at23");
		const intentPath = join(dir, "intent.jsonl");
		const arjPath = join(dir, "arj.jsonl");

		// Pre-crash: two Stage 2A intent lines and one open reservation generation.
		const intentJournal = new FileExecutionIntentJournal({ path: intentPath });
		await intentJournal.append(makeIntent(1));
		await intentJournal.append(makeIntent(2));
		const identityA: ReservationLogicalIdentity = {
			actorId: "actor-23",
			operation: "write",
			resource: "res-23-A",
			argumentHash: "sha256:arg-23-A",
		};
		const arjInitial = new ActionReservationJournal({ path: arjPath });
		await reserveAndLease(arjInitial, identityA, "la-23-A", "att-23-A", "a".repeat(64));

		// Crash simulation: the LAST line of each journal is cut mid-body.
		truncateMidLine(intentPath);
		truncateMidLine(arjPath);

		// Reopen both with tail recovery; appends must land cleanly.
		const intentReopened = new FileExecutionIntentJournal({ path: intentPath, recoverIncompleteTail: true });
		const ack3 = await intentReopened.append(makeIntent(3));
		expect(ack3.durable, "intent append after tail recovery is durably acknowledged").toBe(true);

		const arjReopened = new ActionReservationJournal({ path: arjPath, recoverIncompleteTail: true });
		const identityB: ReservationLogicalIdentity = {
			actorId: "actor-23",
			operation: "write",
			resource: "res-23-B",
			argumentHash: "sha256:arg-23-B",
		};
		const logicalIdentityB = await reserveAndLease(arjReopened, identityB, "la-23-B", "att-23-B", "b".repeat(64));

		// Neither chain verifies broken.
		const intentVerification = await intentReopened.verify();
		expect(intentVerification.valid, "intent journal chain verifies after tail recovery").toBe(true);
		const arjVerification = await arjReopened.verify();
		expect(arjVerification.valid, "ARJ chain verifies after tail recovery").toBe(true);

		// The post-recovery reservation derives cleanly from the repaired journal.
		const stateB = await arjReopened.stateFor(logicalIdentityB);
		expect(stateB.state).toBe("executing_live");
		expect(stateB.leaseLive).toBe(true);
	}, 30_000);

	it("AT-24 committed claim/release without any reservation record yields no_generation and never a fabricated success", async () => {
		const dir = tempDir("at24");
		const identity: ReservationLogicalIdentity = {
			actorId: "actor-24",
			operation: "exec",
			resource: "res-24",
			argumentHash: "sha256:arg-24",
		};
		const logicalIdentity = computeLogicalIdentity(identity);

		// Claim side: an intent commits and its release claim is durable — committed
		// claim/release evidence for this attempt exists (Stage 2A/2B journals).
		const intentJournal = new FileExecutionIntentJournal({ path: join(dir, "intent.jsonl") });
		const intent = makeIntent(24);
		await intentJournal.append(intent);
		const release = await intentJournal.claimRelease({
			intentId: intent.intentId,
			releaseId: "rel-24",
			actionId: intent.actionId,
			correlationId: intent.correlationId,
			actorId: intent.actorId,
			actorRing: intent.actorRing,
			operation: intent.operation,
			resource: intent.resource,
			argumentHash: intent.argumentHash,
			guardDecisionReference: intent.guardDecisionReference,
			policyVersion: intent.policyVersion,
			bindingReference: intent.bindingReference,
		});
		expect(release.claimed, `claim/release line must commit durably (reason: ${release.reason})`).toBe(true);

		// Reservation plane: no reserve/acquireLease ever happened for this identity.
		const arj = new ActionReservationJournal({ path: join(dir, "arj.jsonl") });
		const idleState = await arj.stateFor(logicalIdentity);
		expect(idleState.state, "no records means no generation").toBe("no_generation");

		// Recovery sweep even though a claim probe says an ack once arrived: it must report
		// a no_generation-style disposition and write nothing — no fabricated terminal success.
		const recovery = new OutcomeRecovery({
			reservation: arj,
			outcomeJournal: new ExecutionOutcomeJournal({ path: join(dir, "outcome.jsonl"), reservation: arj }),
			observerId: "observer-24",
			claimProbe: async () => true,
		});
		const reports = await recovery.sweep([logicalIdentity]);
		expect(reports).toHaveLength(1);
		expect(reports[0].disposition, "recovery must classify as no_generation").toBe("no_generation");
		expect(reports[0].state).toBe("no_generation");
		expect(reports[0].attemptId, "recovery must not bind an attempt it never reserved").toBeUndefined();
		expect(reports[0].writes, "no_generation recovery writes nothing").toEqual([]);

		// Then a fresh attempt for the same logical identity: state derives cleanly.
		const freshLogical = await reserveAndLease(arj, identity, "la-24", "att-24-fresh", "d".repeat(64));
		const fresh = await arj.stateFor(freshLogical);
		expect(fresh.state).toBe("executing_live");
		expect(fresh.activeAttemptId).toBe("att-24-fresh");
		expect(fresh.activeEpoch).toBe(1);
		expect(fresh.leaseLive).toBe(true);
	}, 30_000);
});
