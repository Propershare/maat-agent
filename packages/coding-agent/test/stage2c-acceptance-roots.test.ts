// Stage 2C acceptance — cross-root path isolation lane (deleg_ae9f5f06), AT-12:
// ONE shared reservation journal PATH, two roots/labels. One logical identity must not be
// able to hold two live leases simultaneously: the second acquireLease with a different
// lease token is refused. Two ActionReservationJournal instances over the SAME file path
// (different root labels/clocks) still form ONE fence.
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
	ActionReservationJournal,
	assertSharedReservationPath,
	computeLogicalIdentity,
	currentLeaseOwnerToken,
	type ReservationLogicalIdentity,
} from "../src/governance/action-reservation-journal.js";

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

function lineCount(path: string): number {
	return readFileSync(path, "utf8")
		.split("\n")
		.filter((line) => line.length > 0).length;
}

describe("stage2c acceptance: cross-root path isolation", () => {
	it("AT-12 two roots over one shared reservation path form one fence: one identity, one live lease", async () => {
		const dir = tempDir("at12");
		const rootAlpha = join(dir, "root-alpha");
		const rootBeta = join(dir, "root-beta");
		mkdirSync(rootAlpha);
		mkdirSync(rootBeta);
		// One shared reservation journal path — both root configs resolve to this SAME file.
		const sharedDir = join(dir, "shared");
		mkdirSync(sharedDir);
		const sharedPath = join(sharedDir, "action-reservations.jsonl");

		// Composition guard (AT-02): both roots must resolve the SAME reservation path.
		expect(assertSharedReservationPath(sharedPath, sharedPath)).toBe(sharedPath);
		expect(() => assertSharedReservationPath(join(rootAlpha, "arj.jsonl"), join(rootBeta, "arj.jsonl"))).toThrow(
			/fail-closed/,
		);

		const identity: ReservationLogicalIdentity = {
			actorId: "actor-12",
			operation: "write",
			resource: "res-12",
			argumentHash: "sha256:arg-12",
		};
		const logicalIdentity = computeLogicalIdentity(identity);
		const owner = await currentLeaseOwnerToken();

		// Two ARJ instances — one per root label — distinct clocks, SAME shared path.
		const arjAlpha = new ActionReservationJournal({
			path: sharedPath,
			now: () => new Date("2026-11-28T00:00:00.000Z"),
		});
		const arjBeta = new ActionReservationJournal({
			path: sharedPath,
			now: () => new Date("2026-11-28T12:00:00.000Z"),
		});

		// Root alpha opens the generation and takes the only live lease.
		const reserve = await arjAlpha.reserve({
			logicalIdentity,
			logicalActionId: "la-12",
			attemptId: "att-12",
			identity,
		});
		expect(reserve.appended, `reserve must append (reason: ${reserve.reason})`).toBe(true);
		const leaseAlpha = await arjAlpha.acquireLease({
			logicalIdentity,
			attemptId: "att-12",
			leaseTokenHash: "a".repeat(64),
			ownerPid: owner.pid,
			ownerProcessStartTimeMs: owner.processStartTimeMs,
			leaseExpiryMs: Date.now() + 600_000,
		});
		expect(leaseAlpha.appended, `alpha acquireLease must append (reason: ${leaseAlpha.reason})`).toBe(true);
		const linesAfterAlpha = lineCount(sharedPath);

		// Root beta tries a SECOND live lease with a DIFFERENT lease token on the same
		// logical identity — the shared fence must refuse it.
		const leaseBeta = await arjBeta.acquireLease({
			logicalIdentity,
			attemptId: "att-12",
			leaseTokenHash: "b".repeat(64),
			ownerPid: owner.pid,
			ownerProcessStartTimeMs: owner.processStartTimeMs,
			leaseExpiryMs: Date.now() + 600_000,
		});
		expect(
			leaseBeta.appended,
			`beta acquireLease with a different token must be refused (reason: ${leaseBeta.reason})`,
		).toBe(false);
		expect(
			["lease_mismatch", "lease_owner_live", "fence_active", "epoch_stale"],
			`refusal reason must be a fencing reason, got: ${leaseBeta.reason}`,
		).toContain(leaseBeta.reason);

		// Refusals write NOTHING to the chain: the fence is one shared chain, not two copies.
		expect(lineCount(sharedPath), "denied lease must not append").toBe(linesAfterAlpha);

		// Both instances observe the SAME live lease through the one chain.
		const stateAlpha = await arjAlpha.stateFor(logicalIdentity);
		const stateBeta = await arjBeta.stateFor(logicalIdentity);
		expect(stateAlpha.state).toBe("executing_live");
		expect(stateBeta.state, "beta sees alpha's lease through the shared journal").toBe("executing_live");
		expect(stateBeta.leaseLive).toBe(true);
		expect(stateBeta.activeAttemptId).toBe("att-12");
		expect(stateBeta.activeEpoch, "one epoch across both roots").toBe(stateAlpha.activeEpoch);
		expect(stateBeta.lastSequence, "both instances sit on the same chain head").toBe(stateAlpha.lastSequence);

		// Beta cannot fence itself a second generation either while alpha's lease is live.
		const betaReserve = await arjBeta.reserve({
			logicalIdentity,
			logicalActionId: "la-12",
			attemptId: "att-12-beta",
			identity,
		});
		expect(
			betaReserve.appended,
			`second reservation for a fenced identity must be refused (reason: ${betaReserve.reason})`,
		).toBe(false);
		expect(
			["fence_active", "generation_not_open", "attempt_join_denied"],
			`reserve refusal reason, got: ${betaReserve.reason}`,
		).toContain(betaReserve.reason);
		expect(lineCount(sharedPath), "denied reserve must not append either").toBe(linesAfterAlpha);

		// The lease owner recorded by beta's view is alpha's attempt/epoch/pid — one fence.
		// (leaseOwnerFor deliberately never surfaces the lease token hash.)
		const betaOwner = await arjBeta.leaseOwnerFor(logicalIdentity);
		expect(betaOwner, "beta observes the single lease owner").toBeTruthy();
		expect(betaOwner?.attemptId).toBe("att-12");
		expect(betaOwner?.epoch, "same epoch seen through both roots").toBe(stateAlpha.activeEpoch);
		expect(betaOwner?.ownerPid).toBe(owner.pid);

		// One chain, both verifiers green.
		expect((await arjAlpha.verify()).valid, "alpha verifies the shared chain").toBe(true);
		expect((await arjBeta.verify()).valid, "beta verifies the same shared chain").toBe(true);
	}, 30_000);
});
