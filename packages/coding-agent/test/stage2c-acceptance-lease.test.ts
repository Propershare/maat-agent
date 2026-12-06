/**
 * Stage 2C acceptance — lease fencing + duplicate suppression.
 * AT-01 duplicate suppression, AT-02 uncertain path, AT-06 attempt fencing,
 * AT-13 single attempt.
 *
 * Central safety rule under test: the fence, not the clock, decides who may
 * start an attempt. While an attempt's lease is live, no second attempt may
 * start for the same logical identity; recovery may only write ABANDON
 * observations, never a claim that the effect never happened.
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
import { FileExecutionIntentJournal } from "../src/governance/execution-intent-journal.js";
import { ExecutionOutcomeJournal } from "../src/governance/execution-outcome-journal.js";
import { GitMaatEvidenceLog } from "../src/governance/index.js";
import { buildExecutionIntent, buildReleaseClaim } from "../src/governance/intent-handoff.js";
import {
	type ActionBinding,
	computeActionHash,
	signBinding,
	type UnsignedActionBinding,
} from "../src/governance/security.js";
import { type Stage2CExecuteDescriptor, Stage2CGovernedExecutionLayer } from "../src/governance/stage2c-execution.js";

const SECRET = "stage2c-lease-acceptance-secret-0123456789";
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

describe("Stage 2C lease + duplicate-suppression acceptance", () => {
	let root: string;

	beforeEach(() => {
		root = mkdtempSync(join(tmpdir(), "stage2c-lease-"));
	});

	afterEach(() => {
		rmSync(root, { recursive: true, force: true });
	});

	function tmpPath(name: string): string {
		return join(root, name);
	}

	function makeFixture(tag: string): Fixture {
		const liveness = { alive: true };
		const arj = new ActionReservationJournal({
			path: tmpPath(`arj-${tag}.jsonl`),
			liveness: async () => liveness.alive,
		});
		const eoj = new ExecutionOutcomeJournal({
			path: tmpPath(`eoj-${tag}.jsonl`),
			reservation: arj,
			// I-9 gate: a succeeded terminal needs a verified pair + claim line.
			evidenceVerifier: async (input) =>
				input.evidencePairHashes.length >= 2 && /^[a-f0-9]{64}$/.test(input.claimLineHash),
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
				policyVersion: "policy:stage2c-lease",
			},
			effectVerification: { intendedConsequence: "stage2c lease in-process lifecycle effect", inProcess: true },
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
			policyVersion: "policy:stage2c-lease",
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

	it("AT-01 duplicate suppression: a concurrent join of a live attempt is denied, the effect runs exactly once", async () => {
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

		// WORKAROUND (product gap reported separately): the layer's own arj.reserve() omits
		// logicalActionId, and the ARJ hashes a payload containing undefined-valued optional
		// keys, so the written record fails its own content-hash check on read (condition
		// "broken_chain") and the generation never opens. Seeding with an explicit
		// logicalActionId keeps this invariant testable without touching src/.
		const seed = await f.arj.reserve({ logicalActionId: "la-at02", logicalIdentity, attemptId, identity });
		expect(seed.appended).toBe(true);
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
		// I-6 (design §4): "impure exception => attempt_failed + attempt_uncertain,
		// never a clean closure". The pair is REQUIRED, not forbidden. What must be
		// absent is any clean/terminal signal.
		expect(records.some((record) => record.kind === "attempt_failed")).toBe(true);
		expect(records.some((record) => record.kind === "attempt_succeeded")).toBe(false);

		// The reservation is not cleanly closed: no terminal class may be asserted.
		const state = await f.arj.stateFor(logicalIdentity);
		expect(state.state).not.toMatch(/^terminal_/);
		expect(state.state).not.toBe("terminal_succeeded");
		expect(state.state).not.toBe("terminal_failed_clean");
	});

	it("AT-06 attempt fencing: a second live acquireLease is refused, and after an abandon observation the next lease gets a strictly greater epoch", async () => {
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

		const reserveA = await f.arj.reserve({
			logicalActionId: "la-seed",
			logicalIdentity,
			attemptId: attemptA,
			identity,
		});
		expect(reserveA.appended || reserveA.duplicate).toBe(true);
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
		await f.arj.reserve({ logicalActionId: "la-seed", logicalIdentity, attemptId: attemptB, identity });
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

		// R5/AT-16: recovery writes nothing while the lease owner is live.
		const abandonWhileLive = await f.arj.appendAbandonObserved({
			logicalIdentity,
			attemptId: attemptA,
			epoch: epochA,
			observerId: "recovery:at06",
			reason: "owner_dead",
		});
		expect(abandonWhileLive.appended).toBe(false);

		// Owner is gone: an ABANDON observation is admissible (never "the effect
		// never happened").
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

		// Post-abandon join: the next attempt takes over the same generation with a fresh, strictly greater epoch.
		f.liveness.alive = true;
		const leaseB2 = await f.arj.acquireLease({
			logicalIdentity,
			attemptId: attemptA,
			leaseTokenHash: tokenB,
			ownerPid: OWNER.pid,
			ownerProcessStartTimeMs: OWNER.processStartTimeMs,
			leaseExpiryMs: 60_000,
		});
		// W1 join: after an abandon observation only the abandoned attempt may re-acquire,
		// and it must do so at a strictly greater epoch.
		expect(leaseB2.appended ? "appended" : `${leaseB2.reason}`).toBe("appended");
		const epochB = leaseB2.record?.epoch ?? 0;
		expect(epochB).toBeGreaterThan(epochA);

		// Recovery only ever wrote abandon_observed; no record asserts absence.
		const arjKinds = journalRecords(f.arj.journalPath)
			.map((record) => record.kind)
			.filter((kind) => typeof kind === "string");
		expect(arjKinds.filter((kind) => kind === "abandon_observed").length).toBe(1);
		expect(arjKinds.some((kind) => String(kind).includes("absent"))).toBe(false);
		const eojRecords = await f.eoj.outcomesFor(logicalIdentity);
		expect(eojRecords.every((record) => record.kind === "attempt_uncertain")).toBe(true);
	});

	it("AT-13 single attempt: a duplicate attempt_started for the same attemptId does not create a second start, and no second attempt may start under a live lease", async () => {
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

		const reserve = await f.arj.reserve({
			logicalActionId: "la-seed",
			logicalIdentity,
			attemptId: attemptA,
			identity,
		});
		expect(reserve.appended || reserve.duplicate).toBe(true);
		const lease = await f.arj.acquireLease({
			logicalIdentity,
			attemptId: attemptA,
			leaseTokenHash: randomBytes(32).toString("hex"),
			ownerPid: OWNER.pid,
			ownerProcessStartTimeMs: OWNER.processStartTimeMs,
			leaseExpiryMs: 60_000,
		});
		expect(lease.appended ? "appended" : `${lease.reason}: ${lease.message}`).toBe("appended");
		const epoch = lease.record?.epoch ?? 1;

		const started = await f.eoj.appendAttemptStarted({
			logicalIdentity,
			attemptId: attemptA,
			epoch,
			releaseId: "release:at13-alpha",
			bindingReference: "binding:at13-alpha",
		});
		expect(started.appended).toBe(true);

		// Same attemptId, same epoch: the ack must not be written twice.
		const duplicateStart = await f.eoj.appendAttemptStarted({
			logicalIdentity,
			attemptId: attemptA,
			epoch,
			releaseId: "release:at13-alpha",
			bindingReference: "binding:at13-alpha",
		});
		expect(duplicateStart.appended).toBe(false);
		expect(duplicateStart.duplicate).toBe(true);
		const afterDuplicate = await f.eoj.outcomesFor(logicalIdentity);
		expect(
			afterDuplicate.filter((record) => record.kind === "attempt_started" && record.attemptId === attemptA).length,
		).toBe(1);

		// Attempt A's own start is admissible; attempt B's is fenced out.
		const okA = await f.arj.validateAttemptStart(attemptA, epoch);
		expect(okA.ok).toBe(true);
		const refusedB = await f.arj.validateAttemptStart(attemptB, epoch);
		expect(refusedB.ok).toBe(false);

		const secondStart = await f.eoj.appendAttemptStarted({
			logicalIdentity,
			attemptId: attemptB,
			epoch: epoch + 1,
			releaseId: "release:at13-beta",
			bindingReference: "binding:at13-beta",
		});
		expect(secondStart.appended).toBe(false);
		const finalRecords = await f.eoj.outcomesFor(logicalIdentity);
		expect(finalRecords.filter((record) => record.kind === "attempt_started").length).toBe(1);
	});
});
