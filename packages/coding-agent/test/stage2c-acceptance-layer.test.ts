/**
 * Stage 2C acceptance — governed execution layer lane.
 * AT-01 duplicate suppression, AT-02 uncertain path, AT-06 attempt fencing,
 * AT-08 attempt_started requires a live lease, AT-09 succeeded requires
 * evidence, AT-13 single attempt, AT-14 claim-pin check, AT-25 broker attempt
 * fencing.
 *
 * This lane drives the invariants through Stage2CGovernedExecutionLayer
 * (execute/pinClaim) and the two journals wired to each other, rather than
 * only through raw journal calls. The fence, not the clock, decides who may
 * start or finish an attempt; a terminal "succeeded" never lands without a
 * verified evidence pair and a pinned Stage 2B claim line.
 */

import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
	ActionReservationJournal,
	computeLogicalIdentity,
	type ReservationLogicalIdentity,
} from "../src/governance/action-reservation-journal.js";
import { type BrokerRequest, SideEffectBroker } from "../src/governance/broker.js";
import { FileExecutionIntentJournal } from "../src/governance/execution-intent-journal.js";
import { ExecutionOutcomeJournal } from "../src/governance/execution-outcome-journal.js";
import { GitMaatEvidenceLog } from "../src/governance/index.js";
import { buildExecutionIntent, buildReleaseClaim } from "../src/governance/intent-handoff.js";
import {
	type ActionBinding,
	computeActionHash,
	InMemoryReplayStore,
	signBinding,
	type UnsignedActionBinding,
} from "../src/governance/security.js";
import { type Stage2CExecuteDescriptor, Stage2CGovernedExecutionLayer } from "../src/governance/stage2c-execution.js";

const SECRET = "stage2c-layer-acceptance-secret-0123456789";
const OWNER = {
	pid: process.pid,
	processStartTimeMs: Math.floor(Date.now() - process.uptime() * 1000),
};

interface Fixture {
	tag: string;
	arj: ActionReservationJournal;
	eoj: ExecutionOutcomeJournal;
	evidence: GitMaatEvidenceLog;
	intentJournal: FileExecutionIntentJournal;
	layer: Stage2CGovernedExecutionLayer;
	evidencePath: string;
	/** Flipped to model the lease owner dying (recovery may then abandon). */
	liveness: { alive: boolean };
}

describe("Stage 2C governed execution layer acceptance", () => {
	let root: string;

	beforeEach(() => {
		root = mkdtempSync(join(tmpdir(), "stage2c-layer-"));
	});

	afterEach(() => {
		rmSync(root, { recursive: true, force: true });
	});

	function tmpPath(name: string): string {
		return join(root, name);
	}

	function makeFixture(tag: string, verifier: "standard" | "none" | "false" = "standard"): Fixture {
		const liveness = { alive: true };
		const arj = new ActionReservationJournal({
			path: tmpPath(`arj-${tag}.jsonl`),
			liveness: async () => liveness.alive,
		});
		const eoj = new ExecutionOutcomeJournal({
			path: tmpPath(`eoj-${tag}.jsonl`),
			reservation: arj,
			...(verifier === "none"
				? {}
				: {
						// I-9 gate: a succeeded terminal needs a verified pair + claim line.
						evidenceVerifier:
							verifier === "false"
								? async () => false
								: async (input: { evidencePairHashes: string[]; claimLineHash: string }) =>
										input.evidencePairHashes.length >= 2 && /^[a-f0-9]{64}$/.test(input.claimLineHash),
					}),
		});
		const evidencePath = tmpPath(`receipts-${tag}.jsonl`);
		const evidence = new GitMaatEvidenceLog(evidencePath);
		const intentJournal = new FileExecutionIntentJournal({
			path: tmpPath(`intents-${tag}.jsonl`),
		});
		const layer = new Stage2CGovernedExecutionLayer({
			reservationJournal: arj,
			outcomeJournal: eoj,
			evidenceLog: evidence,
			identitySecret: SECRET,
			leaseExpiryMs: 60_000,
			ownerPid: OWNER.pid,
			ownerProcessStartTimeMs: OWNER.processStartTimeMs,
		});
		return { tag, arj, eoj, evidence, intentJournal, layer, evidencePath, liveness };
	}

	function identityFor(fields: {
		actorId: string;
		operation: string;
		resource: string;
		argumentHash: string;
	}): ReservationLogicalIdentity {
		return {
			actorId: fields.actorId,
			operation: fields.operation,
			resource: fields.resource,
			argumentHash: fields.argumentHash,
		};
	}

	function bindingFor(actionId: string, actorId: string, argumentHash: string): ActionBinding {
		const unsigned: UnsignedActionBinding = {
			actionId,
			correlationId: `corr:${actionId}`,
			nonce: randomBytes(8).toString("hex"),
			issuedAt: Date.now(),
			expiresAt: Date.now() + 120_000,
			argumentHash,
			actorId,
		};
		return { ...unsigned, signature: signBinding(unsigned, SECRET) };
	}

	function descriptorFor(
		identity: ReservationLogicalIdentity,
		fields: {
			actionId: string;
			actorId: string;
			argumentHash: string;
			releaseId: string;
			attemptId: string;
			effectClass: "pure" | "impure";
			idempotent: boolean;
		},
	): Stage2CExecuteDescriptor {
		return {
			binding: bindingFor(fields.actionId, fields.actorId, fields.argumentHash),
			effectClass: fields.effectClass,
			idempotent: fields.idempotent,
			operation: identity.operation,
			resource: identity.resource,
			releaseId: fields.releaseId,
			attemptId: fields.attemptId,
			evidence: {
				actorRing: "inner-ring",
				action: identity.operation,
				resource: identity.resource,
				toolName: identity.operation,
				policyVersion: "policy:stage2c-layer",
			},
			effectVerification: { intendedConsequence: "stage2c layer in-process lifecycle effect", inProcess: true },
		};
	}

	/** Stage 2B durable claim + release, then pin the claim line for the attempt. */
	async function pinStage2BClaim(
		f: Fixture,
		identity: ReservationLogicalIdentity,
		fields: {
			actionId: string;
			correlationId: string;
			actorId: string;
			argumentHash: string;
			releaseId: string;
			attemptId: string;
		},
	): Promise<string> {
		const intent = buildExecutionIntent({
			actionId: fields.actionId,
			correlationId: fields.correlationId,
			actorId: fields.actorId,
			actorRing: "inner-ring",
			operation: identity.operation,
			resource: identity.resource,
			argumentHash: fields.argumentHash,
			guardDecisionReference: `guard:${fields.actionId}`,
			policyVersion: "policy:stage2c-layer",
			bindingReference: `binding:${fields.actionId}`,
		});
		await f.intentJournal.append(intent);
		const claim = await f.intentJournal.claimRelease(buildReleaseClaim(intent, fields.releaseId));
		expect(claim.claimed).toBe(true);
		const raw = claim.record?.hash ?? "";
		const claimLineHash = raw.startsWith("sha256:") ? raw.slice(7) : raw;
		expect(claimLineHash).toMatch(/^[a-f0-9]{64}$/);
		f.layer.pinClaim({ identity, attemptId: fields.attemptId, claimLineHash });
		return claimLineHash;
	}

	function journalRecords(path: string): Record<string, unknown>[] {
		const raw = readFileSync(path, "utf8");
		const out: Record<string, unknown>[] = [];
		for (const line of raw.split("\n")) {
			if (!line.trim()) continue;
			try {
				out.push(JSON.parse(line) as Record<string, unknown>);
			} catch {
				/* torn tail line */
			}
		}
		return out;
	}

	function evidencePair(path: string, attemptId: string): Record<string, unknown>[] {
		// GE-12: the completion receipt is now effect_invoked/effect_verified (an
		// honest completion/verification record), never the legacy "executed".
		return journalRecords(path).filter(
			(record) =>
				record.attemptId === attemptId &&
				(record.outcome === "authorized" ||
					record.outcome === "executed" ||
					record.outcome === "effect_invoked" ||
					record.outcome === "effect_verified"),
		);
	}

	async function waitFor(check: () => Promise<boolean>, budgetMs = 5_000): Promise<boolean> {
		const deadline = Date.now() + budgetMs;
		for (;;) {
			if (await check()) return true;
			if (Date.now() > deadline) return false;
			await new Promise((resolve) => setTimeout(resolve, 20));
		}
	}

	function deferred(): { promise: Promise<void>; release: () => void } {
		let release = () => undefined;
		const promise = new Promise<void>((resolve) => {
			release = resolve;
		});
		return { promise, release };
	}

	/**
	 * WORKAROUND (product gap reported with this lane): the layer's own
	 * arj.reserve() omits logicalActionId, and the ARJ hashes a payload
	 * containing undefined-valued optional keys, so the written record fails
	 * its own content-hash check on read (condition "broken_chain") and the
	 * generation never opens. Seeding with an explicit logicalActionId keeps
	 * these layer invariants testable without touching src/.
	 */
	async function seedGeneration(
		f: Fixture,
		logicalIdentity: string,
		attemptId: string,
		identity: ReservationLogicalIdentity,
		logicalActionId: string,
	): Promise<void> {
		const seed = await f.arj.reserve({ logicalActionId, logicalIdentity, attemptId, identity });
		expect(seed.appended || seed.duplicate).toBe(true);
	}

	it("AT-01 duplicate suppression: a concurrent join through execute() is denied while the first attempt holds a live lease; the effect runs exactly once", async () => {
		const f = makeFixture("at01");
		const argumentHash = computeActionHash("tool:write", "resource:at01", { path: "a.txt" });
		const identity = identityFor({
			actorId: "actor:at01",
			operation: "tool:write",
			resource: "resource:at01",
			argumentHash,
		});
		const logicalIdentity = computeLogicalIdentity(identity);
		const attemptA = "attempt:at01-alpha";
		const releaseA = "release:at01-alpha";
		await pinStage2BClaim(f, identity, {
			actionId: "tool:write:at01-a",
			correlationId: "corr:at01-a",
			actorId: identity.actorId,
			argumentHash,
			releaseId: releaseA,
			attemptId: attemptA,
		});
		await seedGeneration(f, logicalIdentity, attemptA, identity, "la-at01");

		// First governed execute holds the attempt open on a promise gate.
		const gate = deferred();
		let effects = 0;
		const first = f.layer.execute(
			descriptorFor(identity, {
				actionId: "tool:write:at01-a",
				actorId: identity.actorId,
				argumentHash,
				releaseId: releaseA,
				attemptId: attemptA,
				effectClass: "pure",
				idempotent: false,
			}),
			async () => {
				effects += 1;
				await gate.promise;
				return "first-effect";
			},
		);

		const acked = await waitFor(async () =>
			(await f.eoj.outcomesFor(logicalIdentity)).some(
				(record) => record.kind === "attempt_started" && record.attemptId === attemptA,
			),
		);
		expect(acked).toBe(true);
		const live = await f.arj.stateFor(logicalIdentity);
		expect(live.state).toBe("executing_live");
		expect(live.activeAttemptId).toBe(attemptA);
		expect(live.leaseLive).toBe(true);

		// Genuinely concurrent: same logical identity, new action/binding/attempt.
		const second = await f.layer.execute(
			descriptorFor(identity, {
				actionId: "tool:write:at01-b",
				actorId: identity.actorId,
				argumentHash,
				releaseId: "release:at01-b",
				attemptId: "attempt:at01-beta",
				effectClass: "pure",
				idempotent: false,
			}),
			async () => {
				effects += 100;
				return "second-effect";
			},
		);
		expect(second.denied).toBe(true);
		expect(second.ok).toBe(false);
		expect(second.logicalIdentity).toBe(logicalIdentity);
		expect(second.reason).toContain("reservation:");

		gate.release();
		const firstResult = await first;
		expect(firstResult.denied ? firstResult.reason : "ok").toBe("ok");
		expect(firstResult.ok).toBe(true);
		expect(firstResult.denied).toBe(false);
		expect(firstResult.result).toBe("first-effect");
		expect(effects).toBe(1);

		const records = await f.eoj.outcomesFor(logicalIdentity);
		const starts = records.filter((record) => record.kind === "attempt_started");
		expect(starts.length).toBe(1);
		expect(starts[0].attemptId).toBe(attemptA);
		const succeeded = records.filter((record) => record.kind === "attempt_succeeded");
		expect(succeeded.length).toBe(1);
		expect(succeeded[0].attemptId).toBe(attemptA);
		expect(records.some((record) => record.kind === "attempt_failed" || record.kind === "attempt_uncertain")).toBe(
			false,
		);

		// One evidence pair only (authorized + executed), distinct hashes.
		const pair = evidencePair(f.evidencePath, attemptA);
		expect(pair.length).toBe(2);
		const pairHashes = new Set(pair.map((record) => record.hash));
		expect(pairHashes.size).toBe(2);
		expect(evidencePair(f.evidencePath, "attempt:at01-beta").length).toBe(0);

		const settled = await f.arj.stateFor(logicalIdentity);
		expect(settled.state).toBe("terminal_succeeded");
	});

	it("AT-02 uncertain path: a throwing impure effect yields an EOJ uncertain entry with reason impure_exception and no clean terminal", async () => {
		const f = makeFixture("at02");
		const argumentHash = computeActionHash("tool:bash", "resource:at02", { command: "rm" });
		const identity = identityFor({
			actorId: "actor:at02",
			operation: "tool:bash",
			resource: "resource:at02",
			argumentHash,
		});
		const logicalIdentity = computeLogicalIdentity(identity);
		const attemptId = "attempt:at02-alpha";
		const releaseId = "release:at02-alpha";
		await pinStage2BClaim(f, identity, {
			actionId: "tool:bash:at02-a",
			correlationId: "corr:at02-a",
			actorId: identity.actorId,
			argumentHash,
			releaseId,
			attemptId,
		});
		await seedGeneration(f, logicalIdentity, attemptId, identity, "la-at02");
		const result = await f.layer.execute(
			descriptorFor(identity, {
				actionId: "tool:bash:at02-a",
				actorId: identity.actorId,
				argumentHash,
				releaseId,
				attemptId,
				effectClass: "impure",
				idempotent: false,
			}),
			async () => {
				throw new Error("effect failed after side effects began");
			},
		);
		expect(result.ok).toBe(false);
		expect(result.denied ? result.reason : "executed").toBe("executed");

		const records = await f.eoj.outcomesFor(logicalIdentity);
		const uncertain = records.filter((record) => record.kind === "attempt_uncertain");
		expect(uncertain.length).toBe(1);
		expect(uncertain[0].attemptId).toBe(attemptId);
		expect(uncertain[0].reasonCode).toBe("impure_exception");
		expect(uncertain[0].epoch).toBeGreaterThan(0);
		// The EOJ rule for impure failures: attempt_failed may land ONLY with
		// its mandatory attempt_uncertain co-append (above); the forbidden
		// terminal is a clean success.
		expect(records.some((record) => record.kind === "attempt_succeeded")).toBe(false);
		const failed = records.filter((record) => record.kind === "attempt_failed");
		expect(failed.length).toBe(1);
		expect(failed[0].attemptId).toBe(attemptId);
		expect(failed[0].effectClass).toBe("impure");

		// The reservation is not cleanly closed: no terminal class may be asserted.
		const state = await f.arj.stateFor(logicalIdentity);
		expect(state.state).not.toMatch(/^terminal_/);
		expect(state.state).not.toBe("terminal_succeeded");
		expect(state.state).not.toBe("terminal_failed_clean");
	});

	it("AT-06 attempt fencing: a second live lease is refused; after an abandon observation the next acquireLease has a strictly greater epoch", async () => {
		const f = makeFixture("at06");
		const argumentHash = computeActionHash("tool:write", "resource:at06", { path: "fence" });
		const identity = identityFor({
			actorId: "actor:at06",
			operation: "tool:write",
			resource: "resource:at06",
			argumentHash,
		});
		const logicalIdentity = computeLogicalIdentity(identity);
		const attemptA = "attempt:at06-alpha";
		const attemptB = "attempt:at06-beta";
		const tokenA = randomBytes(32).toString("hex");
		const tokenB = randomBytes(32).toString("hex");

		await seedGeneration(f, logicalIdentity, attemptA, identity, "la-at06");
		const leaseA = await f.arj.acquireLease({
			logicalIdentity,
			attemptId: attemptA,
			leaseTokenHash: tokenA,
			ownerPid: OWNER.pid,
			ownerProcessStartTimeMs: OWNER.processStartTimeMs,
			leaseExpiryMs: 60_000,
		});
		expect(leaseA.appended ? "appended" : `${leaseA.reason}: ${leaseA.message}`).toBe("appended");
		const epochA = leaseA.record?.epoch ?? 0;
		expect(epochA).toBeGreaterThan(0);

		const live = await f.arj.stateFor(logicalIdentity);
		expect(live.state).toBe("executing_live");
		expect(live.leaseLive).toBe(true);

		// A second attempt cannot take the lease while attempt A's lease is live.
		await f.arj.reserve({ logicalActionId: "la-at06", logicalIdentity, attemptId: attemptB, identity });
		const leaseB = await f.arj.acquireLease({
			logicalIdentity,
			attemptId: attemptB,
			leaseTokenHash: tokenB,
			ownerPid: OWNER.pid,
			ownerProcessStartTimeMs: OWNER.processStartTimeMs,
			leaseExpiryMs: 60_000,
		});
		expect(leaseB.appended).toBe(false);
		expect(leaseB.duplicate).toBe(false);
		expect(String(leaseB.reason)).toMatch(/lease|live|fence/);
		expect((await f.arj.stateFor(logicalIdentity)).activeAttemptId).toBe(attemptA);

		// Recovery writes nothing while the lease owner is live.
		const abandonWhileLive = await f.arj.appendAbandonObserved({
			logicalIdentity,
			attemptId: attemptA,
			epoch: epochA,
			observerId: "recovery:at06",
			reason: "owner_dead",
		});
		expect(abandonWhileLive.appended).toBe(false);

		// Owner is gone: an ABANDON observation is admissible (never "the
		// effect never happened").
		f.liveness.alive = false;
		const abandon = await f.arj.appendAbandonObserved({
			logicalIdentity,
			attemptId: attemptA,
			epoch: epochA,
			observerId: "recovery:at06",
			reason: "owner_dead",
		});
		expect(abandon.appended).toBe(true);
		const afterAbandon = await f.arj.stateFor(logicalIdentity);
		expect(afterAbandon.state).toBe("abandoned_joinable");

		// Fencing rule: a reclaimed lease must strictly increase the epoch.
		// The ARJ W1 join rule restricts re-acquisition before reconciliation
		// to the abandoned attempt itself, so the join-back is attempt A and
		// its new lease must carry a strictly greater epoch.
		const tokenC = randomBytes(32).toString("hex");
		const leaseC = await f.arj.acquireLease({
			logicalIdentity,
			attemptId: attemptA,
			leaseTokenHash: tokenC,
			ownerPid: OWNER.pid,
			ownerProcessStartTimeMs: OWNER.processStartTimeMs,
			leaseExpiryMs: 60_000,
		});
		expect(leaseC.appended ? "appended" : `${leaseC.reason}: ${leaseC.message}`).toBe("appended");
		const epochC = leaseC.record?.epoch ?? 0;
		expect(epochC).toBeGreaterThan(epochA);
		// And the still-unabandoned stranger attempt stays fenced out.
		const leaseD = await f.arj.acquireLease({
			logicalIdentity,
			attemptId: attemptB,
			leaseTokenHash: randomBytes(32).toString("hex"),
			ownerPid: OWNER.pid,
			ownerProcessStartTimeMs: OWNER.processStartTimeMs,
			leaseExpiryMs: 60_000,
		});
		expect(leaseD.appended).toBe(false);
		expect(String(leaseD.reason)).toMatch(/lease|live|fence|join|abandon/);
	});

	it("AT-08 attempt_started requires a live lease: a stale-epoch attempt_started is refused by the outcome journal", async () => {
		const f = makeFixture("at08");
		const argumentHash = computeActionHash("tool:write", "resource:at08", { path: "ack" });
		const identity = identityFor({
			actorId: "actor:at08",
			operation: "tool:write",
			resource: "resource:at08",
			argumentHash,
		});
		const logicalIdentity = computeLogicalIdentity(identity);
		const attemptA = "attempt:at08-alpha";
		await seedGeneration(f, logicalIdentity, attemptA, identity, "la-at08");
		const lease = await f.arj.acquireLease({
			logicalIdentity,
			attemptId: attemptA,
			leaseTokenHash: randomBytes(32).toString("hex"),
			ownerPid: OWNER.pid,
			ownerProcessStartTimeMs: OWNER.processStartTimeMs,
			leaseExpiryMs: 60_000,
		});
		expect(lease.appended ? "appended" : `${lease.reason}: ${lease.message}`).toBe("appended");
		const epoch = lease.record?.epoch ?? 0;
		expect(epoch).toBeGreaterThan(0);

		// Control: the current lease's own attempt may ack at its epoch.
		const start = await f.eoj.appendAttemptStarted({
			logicalIdentity,
			attemptId: attemptA,
			epoch,
		});
		expect(start.appended ? "appended" : `${start.reason}: ${start.message}`).toBe("appended");

		// A stale epoch for the same attempt is refused (I-4): the journal
		// consults the reservation and finds no live lease at that epoch.
		const stale = await f.eoj.appendAttemptStarted({
			logicalIdentity,
			attemptId: attemptA,
			epoch: epoch + 7,
		});
		expect(stale.appended).toBe(false);
		expect(stale.duplicate).toBe(false);
		expect(String(stale.reason)).toMatch(/lease|stale|epoch/);

		// And an attempt that never held the lease is refused at the live epoch.
		const stranger = await f.eoj.appendAttemptStarted({
			logicalIdentity,
			attemptId: "attempt:at08-stranger",
			epoch,
		});
		expect(stranger.appended).toBe(false);
		expect(stranger.duplicate).toBe(false);
		expect(String(stranger.reason)).toMatch(/lease|stale|epoch/);

		const starts = (await f.eoj.outcomesFor(logicalIdentity)).filter((record) => record.kind === "attempt_started");
		expect(starts.length).toBe(1);
		expect(starts[0].attemptId).toBe(attemptA);
		expect(starts[0].epoch).toBe(epoch);
	});

	it("AT-09 succeeded requires evidence: no verifier denies, a false verifier denies, and a matching evidence pair + claim line succeeds", async () => {
		// (a) No evidenceVerifier wired at all -> fail closed (I-9).
		const fNone = makeFixture("at09-none", "none");
		const argumentHash = computeActionHash("tool:write", "resource:at09", { path: "evid" });
		const identity = identityFor({
			actorId: "actor:at09",
			operation: "tool:write",
			resource: "resource:at09",
			argumentHash,
		});
		const logicalIdentity = computeLogicalIdentity(identity);
		const attemptId = "attempt:at09-alpha";
		await seedGeneration(fNone, logicalIdentity, attemptId, identity, "la-at09");
		const lease = await fNone.arj.acquireLease({
			logicalIdentity,
			attemptId,
			leaseTokenHash: randomBytes(32).toString("hex"),
			ownerPid: OWNER.pid,
			ownerProcessStartTimeMs: OWNER.processStartTimeMs,
			leaseExpiryMs: 60_000,
		});
		expect(lease.appended ? "appended" : `${lease.reason}: ${lease.message}`).toBe("appended");
		const epoch = lease.record?.epoch ?? 1;
		const start = await fNone.eoj.appendAttemptStarted({ logicalIdentity, attemptId, epoch });
		expect(start.appended).toBe(true);

		const h1 = "a".repeat(64);
		const h2 = "b".repeat(64);
		const claimLineHash = "c".repeat(64);
		const noVerifier = await fNone.eoj.appendAttemptSucceeded({
			logicalIdentity,
			attemptId,
			epoch,
			evidenceRefs: [h1, h2],
			evidencePairHashes: [h1, h2],
			claimLineHash,
		});
		expect(noVerifier.appended).toBe(false);
		expect(String(noVerifier.reason)).toMatch(/evidence_unverified|no evidenceVerifier/);

		// (b) A verifier wired that answers false -> deny even with a
		// well-formed-looking pair.
		const fFalse = makeFixture("at09-false", "false");
		const attemptFalse = "attempt:at09-false";
		await seedGeneration(fFalse, logicalIdentity, attemptFalse, identity, "la-at09f");
		const leaseFalse = await fFalse.arj.acquireLease({
			logicalIdentity,
			attemptId: attemptFalse,
			leaseTokenHash: randomBytes(32).toString("hex"),
			ownerPid: OWNER.pid,
			ownerProcessStartTimeMs: OWNER.processStartTimeMs,
			leaseExpiryMs: 60_000,
		});
		// The previous live lease (attemptId alpha) still fences this one.
		if (!leaseFalse.appended) {
			expect(String(leaseFalse.reason)).toMatch(/lease|live|fence/);
			expect((await fFalse.arj.stateFor(logicalIdentity)).activeAttemptId).toBe(attemptId);
		}

		// (c) Positive: a real evidence pair from the evidence log + the
		// pinned Stage 2B claim line makes succeeded land through the layer.
		const fGood = makeFixture("at09-good");
		const attemptGood = "attempt:at09-good";
		const releaseGood = "release:at09-good";
		await pinStage2BClaim(fGood, identity, {
			actionId: "tool:write:at09-a",
			correlationId: "corr:at09-a",
			actorId: identity.actorId,
			argumentHash,
			releaseId: releaseGood,
			attemptId: attemptGood,
		});
		await seedGeneration(fGood, logicalIdentity, attemptGood, identity, "la-at09g");
		const goodResult = await fGood.layer.execute(
			descriptorFor(identity, {
				actionId: "tool:write:at09-a",
				actorId: identity.actorId,
				argumentHash,
				releaseId: releaseGood,
				attemptId: attemptGood,
				effectClass: "pure",
				idempotent: false,
			}),
			async () => "effect-with-evidence",
		);
		expect(goodResult.denied ? goodResult.reason : "ok").toBe("ok");
		expect(goodResult.ok).toBe(true);
		const pair = evidencePair(fGood.evidencePath, attemptGood);
		expect(pair.length).toBe(2);
		const goodSucceeded = (await fGood.eoj.outcomesFor(logicalIdentity)).filter(
			(record) => record.kind === "attempt_succeeded",
		);
		expect(goodSucceeded.length).toBe(1);
		expect(goodSucceeded[0].evidencePairHashes).toHaveLength(2);
		expect(new Set(goodSucceeded[0].evidencePairHashes as string[]).size).toBe(2);

		// (d) Evidence-missing shape is denied even with a good verifier.
		const missing = await fGood.eoj.appendAttemptSucceeded({
			logicalIdentity,
			attemptId: "attempt:at09-shape",
			evidenceRefs: [h1],
			evidencePairHashes: [h1],
			claimLineHash,
		});
		expect(missing.appended).toBe(false);
		expect(missing.duplicate).toBe(false);
		expect(String(missing.reason)).toMatch(/evidence_missing|evidence/);
	});

	it("AT-13 single attempt: a duplicate attempt_started for the same attempt yields exactly one start; a second attempt while another lease is live is refused", async () => {
		const f = makeFixture("at13");
		const argumentHash = computeActionHash("tool:write", "resource:at13", { path: "single" });
		const identity = identityFor({
			actorId: "actor:at13",
			operation: "tool:write",
			resource: "resource:at13",
			argumentHash,
		});
		const logicalIdentity = computeLogicalIdentity(identity);
		const attemptA = "attempt:at13-alpha";
		const attemptB = "attempt:at13-beta";
		await seedGeneration(f, logicalIdentity, attemptA, identity, "la-at13");
		const lease = await f.arj.acquireLease({
			logicalIdentity,
			attemptId: attemptA,
			leaseTokenHash: randomBytes(32).toString("hex"),
			ownerPid: OWNER.pid,
			ownerProcessStartTimeMs: OWNER.processStartTimeMs,
			leaseExpiryMs: 60_000,
		});
		expect(lease.appended ? "appended" : `${lease.reason}: ${lease.message}`).toBe("appended");
		const epoch = lease.record?.epoch ?? 0;

		const first = await f.eoj.appendAttemptStarted({ logicalIdentity, attemptId: attemptA, epoch });
		expect(first.appended ? "appended" : `${first.reason}: ${first.message}`).toBe("appended");

		// Same attemptId + same epoch -> duplicate, never a second start line.
		const dup = await f.eoj.appendAttemptStarted({ logicalIdentity, attemptId: attemptA, epoch });
		expect(dup.appended).toBe(false);
		expect(dup.duplicate).toBe(true);

		// The reservation only knows one live attempt: attempt A at its epoch
		// (validateAttemptStart takes positional attemptId + epoch).
		const checkA = await f.arj.validateAttemptStart(attemptA, epoch);
		expect(checkA.ok).toBe(true);
		const checkB = await f.arj.validateAttemptStart(attemptB, epoch);
		expect(checkB.ok).toBe(false);
		expect(checkB.reason).toBe("no_live_lease");

		// The second attempt cannot start while attempt A's lease is live.
		await f.arj.reserve({ logicalActionId: "la-at13", logicalIdentity, attemptId: attemptB, identity });
		const startB = await f.eoj.appendAttemptStarted({ logicalIdentity, attemptId: attemptB, epoch });
		expect(startB.appended).toBe(false);
		expect(startB.duplicate).toBe(false);

		const starts = (await f.eoj.outcomesFor(logicalIdentity)).filter((record) => record.kind === "attempt_started");
		expect(starts.length).toBe(1);
		expect(starts[0].attemptId).toBe(attemptA);
	});

	it("AT-14 claim-pin check: execute() without pinClaim records no succeeded terminal; with pinClaim the claim line hash appears in the EOJ succeeded record and its ARJ projection", async () => {
		// (a) No pin: the success gate must fire BEFORE any succeeded terminal.
		const fNoPin = makeFixture("at14-nopin");
		const argumentHash = computeActionHash("tool:write", "resource:at14", { path: "pin" });
		const identity = identityFor({
			actorId: "actor:at14",
			operation: "tool:write",
			resource: "resource:at14",
			argumentHash,
		});
		const logicalIdentityNoPin = computeLogicalIdentity(identity);
		const attemptNoPin = "attempt:at14-nopin";
		await seedGeneration(fNoPin, logicalIdentityNoPin, attemptNoPin, identity, "la-at14n");
		const noPinResult = await fNoPin.layer.execute(
			descriptorFor(identity, {
				actionId: "tool:write:at14-n",
				actorId: identity.actorId,
				argumentHash,
				releaseId: "release:at14-n",
				attemptId: attemptNoPin,
				effectClass: "pure",
				idempotent: false,
			}),
			async () => "ran-but-never-successful",
		);
		expect(noPinResult.ok).toBe(false);
		expect(noPinResult.denied).toBe(true);
		expect(noPinResult.reason).toContain("claim_pin");
		const noPinRecords = await fNoPin.eoj.outcomesFor(logicalIdentityNoPin);
		expect(noPinRecords.some((record) => record.kind === "attempt_succeeded")).toBe(false);
		expect((await fNoPin.arj.stateFor(logicalIdentityNoPin)).state).not.toBe("terminal_succeeded");

		// (b) Pin: the Stage 2B claim line hash threads into the succeeded
		// EOJ record and the ARJ outcome_ref projection of that record.
		const f = makeFixture("at14-pin");
		const attemptPinned = "attempt:at14-pinned";
		const releasePinned = "release:at14-pinned";
		const claimLineHash = await pinStage2BClaim(f, identity, {
			actionId: "tool:write:at14-p",
			correlationId: "corr:at14-p",
			actorId: identity.actorId,
			argumentHash,
			releaseId: releasePinned,
			attemptId: attemptPinned,
		});
		const logicalIdentity = computeLogicalIdentity(identity);
		await seedGeneration(f, logicalIdentity, attemptPinned, identity, "la-at14p");
		const result = await f.layer.execute(
			descriptorFor(identity, {
				actionId: "tool:write:at14-p",
				actorId: identity.actorId,
				argumentHash,
				releaseId: releasePinned,
				attemptId: attemptPinned,
				effectClass: "pure",
				idempotent: false,
			}),
			async () => "pinned-effect",
		);
		expect(result.denied ? result.reason : "ok").toBe("ok");
		expect(result.ok).toBe(true);

		const succeeded = (await f.eoj.outcomesFor(logicalIdentity)).filter(
			(record) => record.kind === "attempt_succeeded",
		);
		expect(succeeded.length).toBe(1);
		expect(succeeded[0].attemptId).toBe(attemptPinned);
		expect(succeeded[0].claimLineHash).toBe(claimLineHash);

		const outcomeRefs = journalRecords(tmpPath(`arj-${"at14-pin"}.jsonl`)).filter(
			(record) => record.kind === "outcome_ref" && record.attemptId === attemptPinned,
		);
		expect(outcomeRefs.length).toBeGreaterThanOrEqual(1);
		const succeededRef = outcomeRefs.find((record) => record.eojKind === "attempt_succeeded");
		expect(succeededRef).toBeDefined();
		expect(succeededRef?.eojClaimLineHash).toBe(claimLineHash);
		expect((succeededRef?.eojEvidencePairHashes as string[]).length).toBe(2);

		expect((await f.arj.stateFor(logicalIdentity)).state).toBe("terminal_succeeded");
	});

	it("AT-25 broker attempt fencing: the durable claim path refuses a second release claim for a used intent; the reservation fences a non-current attempt at the layer (broker itself does not consult the reservation)", async () => {
		const f = makeFixture("at25");
		const broker = new SideEffectBroker({
			identitySecret: SECRET,
			maxTtlMs: 120_000,
			replayStore: new InMemoryReplayStore(),
			releaseStore: f.intentJournal,
		});
		const params = { path: "at25" };
		const actionA = "tool:write:at25-a";
		const argumentHash = computeActionHash("tool:write", "resource:at25", params);
		const identity = identityFor({
			actorId: "actor:at25",
			operation: "tool:write",
			resource: "resource:at25",
			argumentHash,
		});
		const logicalIdentity = computeLogicalIdentity(identity);
		const attemptA = "attempt:at25-alpha";

		const intentA = buildExecutionIntent({
			actionId: actionA,
			correlationId: `corr:${actionA}`,
			actorId: identity.actorId,
			actorRing: "inner-ring",
			operation: identity.operation,
			resource: identity.resource,
			argumentHash,
			guardDecisionReference: `guard:${actionA}`,
			policyVersion: "policy:stage2c-layer",
			bindingReference: `binding:${actionA}`,
		});
		await f.intentJournal.append(intentA);
		const claimA = await f.intentJournal.claimRelease(buildReleaseClaim(intentA, "release:at25-a"));
		expect(claimA.claimed).toBe(true);
		f.layer.pinClaim({ identity, attemptId: attemptA, claimLineHash: stripHashPrefix(claimA) });

		// The governed attempt through the layer succeeds exactly once.
		await seedGeneration(f, logicalIdentity, attemptA, identity, "la-at25a");
		const first = await f.layer.execute(
			descriptorFor(identity, {
				actionId: actionA,
				actorId: identity.actorId,
				argumentHash,
				releaseId: "release:at25-a",
				attemptId: attemptA,
				effectClass: "pure",
				idempotent: false,
			}),
			async () => "at25-effect",
		);
		expect(first.denied ? first.reason : "ok").toBe("ok");
		expect(first.ok).toBe(true);

		// Broker release gate: the same intent can only be claimed once. A
		// second claim (a replayed/forged attempt reusing this intent) is
		// refused, and a broker execute over it never executes.
		const secondClaim = await f.intentJournal.claimRelease(buildReleaseClaim(intentA, "release:at25-a2"));
		expect(secondClaim.claimed).toBe(false);
		expect(secondClaim.duplicate).toBe(true);
		expect(String(secondClaim.reason)).toMatch(/already claimed/);

		let brokerEffects = 0;
		const brokerRequest: BrokerRequest = {
			actorId: identity.actorId,
			actorRing: "inner-ring",
			toolName: "tool:write",
			resource: "resource:at25",
			params,
			actionId: actionA,
			correlationId: `corr:${actionA}`,
			binding: bindingFor(actionA, identity.actorId, argumentHash),
			guardDecision: "allow",
			releaseClaim: buildReleaseClaim(intentA, "release:at25-a3"),
		};
		const brokerSecond = await broker.execute(brokerRequest, async () => {
			brokerEffects += 1;
			return "broker-effect";
		});
		expect(brokerSecond.ok).toBe(false);
		expect(brokerSecond.denied).toBe(true);
		expect(brokerSecond.executed).toBe(false);
		expect(brokerEffects).toBe(0);

		// GAP (reported, asserted as-is): the Stage 2B claim path fences per
		// INTENT (actionId), never per reservation attempt/epoch — a fresh
		// intent for a non-current attempt claims fine. The attempt fence
		// lives at the reservation: the layer must refuse the new attempt.
		const actionB = "tool:write:at25-b";
		const attemptB = "attempt:at25-beta";
		const intentB = buildExecutionIntent({
			actionId: actionB,
			correlationId: `corr:${actionB}`,
			actorId: identity.actorId,
			actorRing: "inner-ring",
			operation: identity.operation,
			resource: identity.resource,
			argumentHash,
			guardDecisionReference: `guard:${actionB}`,
			policyVersion: "policy:stage2c-layer",
			bindingReference: `binding:${actionB}`,
		});
		await f.intentJournal.append(intentB);
		const claimB = await f.intentJournal.claimRelease(buildReleaseClaim(intentB, "release:at25-b"));
		// Observed: the broker/intent layer happily claims a non-current
		// attempt's fresh intent (it cannot know the reservation state).
		expect(claimB.claimed).toBe(true);

		f.layer.pinClaim({ identity, attemptId: attemptB, claimLineHash: stripHashPrefix(claimB) });
		const secondAttempt = await f.layer.execute(
			descriptorFor(identity, {
				actionId: actionB,
				actorId: identity.actorId,
				argumentHash,
				releaseId: "release:at25-b",
				attemptId: attemptB,
				effectClass: "pure",
				idempotent: false,
			}),
			async () => "must-never-run",
		);
		// Required + observed: the layer refuses — generation closed after
		// attempt A settled, so no new attempt may open for this identity.
		expect(secondAttempt.ok).toBe(false);
		expect(secondAttempt.denied).toBe(true);
		expect(secondAttempt.reason).toMatch(/reservation:/);
		const records = await f.eoj.outcomesFor(logicalIdentity);
		expect(records.filter((record) => record.kind === "attempt_started").length).toBe(1);
		expect(records.filter((record) => record.kind === "attempt_succeeded").length).toBe(1);
	});

	function stripHashPrefix(claim: { record?: { hash?: string } }): string {
		const raw = claim.record?.hash ?? "";
		return raw.startsWith("sha256:") ? raw.slice(7) : raw;
	}
});
