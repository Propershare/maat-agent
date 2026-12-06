/**
 * Stage 2C acceptance — governed outcome safety (AT-08, AT-09, AT-14, AT-25).
 *
 * Central rule under test: attempt_started is lawful ONLY under the current
 * live lease epoch (I-4/X4); attempt_succeeded is lawful ONLY with a wired,
 * passing evidence verifier + >=2 distinct evidence pair hashes + a pinned
 * claim line (I-9/AT-02 fail closed); success without a claim pin is refused
 * fail-closed, never a clean failure.
 *
 * PRODUCT GAPS observed while writing this lane (kept as real assertions):
 * GAP-1 (action-reservation-journal.ts appendRecordLocked ~L752 + verify
 *   ~L511, and the same pattern in execution-outcome-journal.ts): the write
 *   side hashes the in-memory fields object INCLUDING optional keys carrying
 *   `undefined` (e.g. `logicalActionId: input.logicalActionId` when omitted),
 *   but JSON.stringify drops those keys from the serialized line, so verify()
 *   later reports "record hash does not match its content" (broken_chain) for
 *   records the journal itself appended via the DEFAULT reserve() path and via
 *   every EOJ->ARJ outcome_ref projection (eojFinding/eojAuthorization/
 *   eojReconcilerId/eojAttestation/eojPrevResolutionRef are undefined for
 *   non-reconciled kinds). Observed: plain reserve() then verify() ->
 *   valid:false, broken_chain; stateFor -> no_generation; acquireLease ->
 *   generation_not_open. Required: hash must cover exactly the serialized
 *   bytes (drop undefined-valued keys before hashing). Workarounds in this
 *   file reach ONLY the criteria under test: explicit logicalActionId/
 *   leaseExpiryMs/releaseId/bindingReference, and raw-line reads for
 *   projection asserts. No invariant is weakened.
 * GAP-2 (stage2c-execution.ts layer defaults): the default owner token does
 *   not match the ARJ liveness probe, so the layer lease is never live and
 *   execute() returns ack:no_live_lease before the effect. Workaround: pass
 *   ownerPid/ownerProcessStartTimeMs from currentLeaseOwnerToken().
 * GAP-3 (broker.ts): the Stage 2B SideEffectBroker never consults the
 *   reservation journal (grep: 0 hits for ActionReservationJournal /
 *   attemptId / epoch in broker.ts). AT-25 is therefore asserted as the
 *   layer-level attempt fence holding; the broker gap is reported.
 */

import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
	ActionReservationJournal,
	computeLogicalIdentity,
	currentLeaseOwnerToken,
	type ReservationLogicalIdentity,
} from "../src/governance/action-reservation-journal.js";
import { ExecutionOutcomeJournal } from "../src/governance/execution-outcome-journal.js";
import { GitMaatEvidenceLog } from "../src/governance/index.js";
import { Stage2CGovernedExecutionLayer } from "../src/governance/stage2c-execution.js";

const hex64 = (s: string) => createHash("sha256").update(s).digest("hex");

const IDENTITY: ReservationLogicalIdentity = {
	actorId: "actor:tehuti",
	operation: "ops.write-file",
	resource: "res:/tmp/stage2c-outcome-target",
	argumentHash: hex64("stage2c-argument-payload"),
};
const LID = computeLogicalIdentity(IDENTITY);
const CLAIM_LINE_HASH = hex64("claim-line:stage2c-outcome");

describe("stage2c governed outcome acceptance", () => {
	let dir: string;

	beforeEach(async () => {
		dir = await mkdtemp(join(tmpdir(), "stage2c-outcome-"));
	});

	afterEach(async () => {
		await rm(dir, { recursive: true, force: true });
	});

	const tmpPath = (name: string) => join(dir, name);

	/** Raw persisted journal lines. Used where GAP-1 makes verify()/snapshot
	 *  unreliable; the lines themselves are what was durable, so the asserts
	 *  stay on the real persisted state. */
	async function rawRecords(file: string): Promise<Record<string, unknown>[]> {
		const text = await readFile(file, "utf8");
		const out: Record<string, unknown>[] = [];
		for (const line of text.split("\n")) {
			if (!line.trim()) continue;
			try {
				out.push(JSON.parse(line) as Record<string, unknown>);
			} catch {
				out.push({});
			}
		}
		return out;
	}

	/** Seed an open generation + live lease. logicalActionId/leaseExpiryMs are
	 *  passed explicitly ONLY because of GAP-1 (undefined-key hash mismatch). */
	async function openLease(tag: string, attemptId: string) {
		const arj = new ActionReservationJournal({ path: tmpPath(`arj-${tag}.log`) });
		const seed = await arj.reserve({
			logicalIdentity: LID,
			attemptId,
			identity: IDENTITY,
			logicalActionId: `la-${tag}`,
		});
		expect(seed.appended).toBe(true);
		const owner = await currentLeaseOwnerToken();
		const lease = await arj.acquireLease({
			logicalIdentity: LID,
			attemptId,
			leaseTokenHash: hex64(`token-${tag}`),
			ownerPid: owner.pid,
			ownerProcessStartTimeMs: owner.processStartTimeMs,
			leaseExpiryMs: 60_000,
		});
		expect(lease.appended).toBe(true);
		return { arj, epoch: lease.record?.epoch ?? 1 };
	}

	it("AT-08 attempt_started requires a live lease; stale epoch refused", async () => {
		// (a) no lease at all -> refused
		const bare = new ActionReservationJournal({ path: tmpPath("arj-at08-bare.log") });
		await bare.reserve({
			logicalIdentity: LID,
			attemptId: "attempt:at08",
			identity: IDENTITY,
			logicalActionId: "la-at08",
		});
		const bareEoj = new ExecutionOutcomeJournal({
			path: tmpPath("eoj-at08-bare.log"),
			reservation: bare,
		});
		const noLease = await bareEoj.appendAttemptStarted({
			logicalIdentity: LID,
			attemptId: "attempt:at08",
			epoch: 1,
			releaseId: "rel-at08",
			bindingReference: "bref-at08",
		});
		expect(noLease.appended).toBe(false);
		expect(noLease.reason).toBe("no_live_lease");

		// (b) live lease -> admitted (control proving the refusal is lease-state,
		// not a blanket denial)
		const { arj, epoch } = await openLease("at08", "attempt:at08");
		const eoj = new ExecutionOutcomeJournal({
			path: tmpPath("eoj-at08.log"),
			reservation: arj,
		});
		const ok = await eoj.appendAttemptStarted({
			logicalIdentity: LID,
			attemptId: "attempt:at08",
			epoch,
			releaseId: "rel-at08",
			bindingReference: "bref-at08",
		});
		expect(ok.appended).toBe(true);
		expect(ok.index?.appended || ok.index?.duplicate).toBe(true);

		// (c) stale epoch -> refused
		const stale = await eoj.appendAttemptStarted({
			logicalIdentity: LID,
			attemptId: "attempt:at08",
			epoch: epoch + 7,
			releaseId: "rel-at08",
			bindingReference: "bref-at08",
		});
		expect(stale.appended).toBe(false);
		expect(stale.reason).toBe("no_live_lease");
	});

	// Regression guard (was GAP-1, FIXED 2026-11-28): the first EOJ->ARJ
	// outcome_ref projection used to self-poison the ARJ chain because
	// canonicalJson hashed optional keys that were `undefined` on write but
	// dropped by JSON.stringify, so the next appendAttemptSucceeded THREW
	// ActionReservationJournalError: "Reservation record hash does not match
	// its content". Fix: canonicalJson now skips undefined-valued keys, exactly
	// mirroring JSON.stringify serialization. Required here: appended:true with
	// claimLineHash + pair hashes recorded. Do NOT re-mark as it.fails.
	it("AT-09 attempt_succeeded requires evidence: verifier absent/false refused, verified pair admitted", async () => {
		const refs = [hex64("ref-1"), hex64("ref-2")];
		const pairs = [hex64("pair-1"), hex64("pair-2")];

		// (a) no evidenceVerifier wired -> fail closed
		const a = await openLease("at09a", "attempt:at09a");
		const eojNoVerifier = new ExecutionOutcomeJournal({
			path: tmpPath("eoj-at09a.log"),
			reservation: a.arj,
		});
		await eojNoVerifier.appendAttemptStarted({
			logicalIdentity: LID,
			attemptId: "attempt:at09a",
			epoch: a.epoch,
			releaseId: "rel-at09",
			bindingReference: "bref-at09",
		});
		const refused = await eojNoVerifier.appendAttemptSucceeded({
			logicalIdentity: LID,
			attemptId: "attempt:at09a",
			epoch: a.epoch,
			evidenceRefs: refs,
			evidencePairHashes: pairs,
			claimLineHash: CLAIM_LINE_HASH,
		});
		expect(refused.appended).toBe(false);
		expect(refused.reason).toBe("evidence_unverified");

		// (b) verifier returns false -> refused
		const b = await openLease("at09b", "attempt:at09b");
		const eojFalse = new ExecutionOutcomeJournal({
			path: tmpPath("eoj-at09b.log"),
			reservation: b.arj,
			evidenceVerifier: async () => false,
		});
		await eojFalse.appendAttemptStarted({
			logicalIdentity: LID,
			attemptId: "attempt:at09b",
			epoch: b.epoch,
			releaseId: "rel-at09",
			bindingReference: "bref-at09",
		});
		const refusedFalse = await eojFalse.appendAttemptSucceeded({
			logicalIdentity: LID,
			attemptId: "attempt:at09b",
			epoch: b.epoch,
			evidenceRefs: refs,
			evidencePairHashes: pairs,
			claimLineHash: CLAIM_LINE_HASH,
		});
		expect(refusedFalse.appended).toBe(false);
		expect(refusedFalse.reason).toBe("evidence_unverified");

		// (c) matching evidence pair + pinned claim line -> admitted
		const c = await openLease("at09c", "attempt:at09c");
		let verifierSawExactPair = false;
		const eojOk = new ExecutionOutcomeJournal({
			path: tmpPath("eoj-at09c.log"),
			reservation: c.arj,
			evidenceVerifier: async (input) => {
				verifierSawExactPair =
					input.claimLineHash === CLAIM_LINE_HASH &&
					input.attemptId === "attempt:at09c" &&
					input.evidencePairHashes.every((h) => pairs.includes(h)) &&
					input.evidenceRefs.every((h) => refs.includes(h));
				return true;
			},
		});
		await eojOk.appendAttemptStarted({
			logicalIdentity: LID,
			attemptId: "attempt:at09c",
			epoch: c.epoch,
			releaseId: "rel-at09",
			bindingReference: "bref-at09",
		});
		const admitted = await eojOk.appendAttemptSucceeded({
			logicalIdentity: LID,
			attemptId: "attempt:at09c",
			epoch: c.epoch,
			evidenceRefs: refs,
			evidencePairHashes: pairs,
			claimLineHash: CLAIM_LINE_HASH,
		});
		expect(admitted.appended).toBe(true);
		expect(admitted.record?.claimLineHash).toBe(CLAIM_LINE_HASH);
		expect(admitted.record?.evidencePairHashes).toEqual(pairs);
		expect(verifierSawExactPair).toBe(true);
	});

	// Regression guard (was GAP-1 + GAP-2 tripwires, FIXED 2026-11-28).
	// Previously the unpinned path THREW ActionReservationJournalError
	// "Reservation record hash does not match its content" instead of returning
	// the fail-closed claim_pin_missing denial: appendAttemptUncertain's
	// outcome_ref projection tripped the chain already poisoned by the
	// attempt_started projection (undefined optional eoj* keys hashed but not
	// serialized), and separately the layer's default lease owner start token
	// (Date.now() - uptime) never matched the journal's /proc-based start token,
	// so its own lease read as dead and attempt_started acks failed with
	// no_live_lease. Required and asserted here: denied:true + reason
	// "claim_pin_missing", no attempt_succeeded line, and (pinned) succeeded
	// recorded with claimLineHash in the EOJ record AND an outcome_ref
	// projection carrying eojClaimLineHash in the ARJ. Do NOT re-mark as
	// it.fails.
	it("AT-14 claim-pin gate: unpinned success refused fail-closed; pinned success carries the claim hash into EOJ + ARJ projection", async () => {
		const owner = await currentLeaseOwnerToken();
		const makeLayer = (tag: string, attemptId: string) => {
			const arj = new ActionReservationJournal({ path: tmpPath(`arj-at14-${tag}.log`) });
			const eoj = new ExecutionOutcomeJournal({
				path: tmpPath(`eoj-at14-${tag}.log`),
				reservation: arj,
				evidenceVerifier: async () => true,
			});
			const layer = new Stage2CGovernedExecutionLayer({
				reservationJournal: arj,
				outcomeJournal: eoj,
				evidenceLog: new GitMaatEvidenceLog(tmpPath(`evidence-at14-${tag}.jsonl`)),
				identitySecret: hex64("layer-identity-secret"),
				leaseExpiryMs: 60_000,
				ownerPid: owner.pid,
				ownerProcessStartTimeMs: owner.processStartTimeMs,
			});
			// Seed the open generation with explicit logicalActionId (GAP-1):
			// the layer's own reserve() self-poisons the chain on a fresh file.
			const seed = arj.reserve({
				logicalIdentity: LID,
				attemptId,
				identity: IDENTITY,
				logicalActionId: `la-at14-${tag}`,
			});
			return { arj, eoj, layer, attemptId, seed };
		};
		const descriptor = (attemptId: string) =>
			({
				binding: {
					actionId: "action-at14",
					correlationId: "corr-at14",
					nonce: hex64("nonce-at14"),
					issuedAt: Date.now(),
					expiresAt: Date.now() + 60_000,
					argumentHash: IDENTITY.argumentHash,
					actorId: IDENTITY.actorId,
				},
				effectClass: "pure",
				idempotent: true,
				operation: IDENTITY.operation,
				resource: IDENTITY.resource,
				releaseId: "release-at14",
				attemptId,
				evidence: {
					actorRing: "inner-ring",
					action: IDENTITY.operation,
					resource: IDENTITY.resource,
					toolName: "write-file",
				},
				// GE-12: this AT-14 fixture exercises the in-process claim-pin contract;
				// the effect is a pure in-process computation (declared, recorded).
				effectVerification: { intendedConsequence: "at14 in-process effect", inProcess: true },
			}) as never;
		const safeExecute = (layer: Stage2CGovernedExecutionLayer, attemptId: string): Promise<Record<string, unknown>> =>
			layer
				.execute(descriptor(attemptId), () => "done")
				.then(
					(r) => r as unknown as Record<string, unknown>,
					(e: Error) => ({ ok: false, denied: false, reason: `threw: ${e.message}` }),
				);

		// (a) NO pinClaim -> execute() must NOT record succeeded (fail closed)
		const unpinned = makeLayer("unpinned", "attempt:at14-unpinned");
		await unpinned.seed;
		const unpinnedRes = await safeExecute(unpinned.layer, unpinned.attemptId);
		expect(unpinnedRes.ok).toBe(false);
		expect(unpinnedRes.denied).toBe(true);
		expect(unpinnedRes.reason).toBe("claim_pin_missing");
		const unpinnedKinds = (await rawRecords(tmpPath("eoj-at14-unpinned.log"))).map((r) => r.kind);
		expect(unpinnedKinds).not.toContain("attempt_succeeded");

		// (b) pinned -> succeeded recorded, claim hash in EOJ record AND ARJ projection
		const pinned = makeLayer("pinned", "attempt:at14-pinned");
		await pinned.seed;
		pinned.layer.pinClaim({
			identity: IDENTITY,
			attemptId: pinned.attemptId,
			claimLineHash: CLAIM_LINE_HASH,
		});
		const pinnedRes = await safeExecute(pinned.layer, pinned.attemptId);
		// Test correction: the layer contract gives EVERY result a non-empty
		// reason (I-4 no-empty-reason), and the success reason is "succeeded".
		// `reason === undefined` was never a possible state; the AT-14
		// requirement is that the pinned path is NOT denied and its success is
		// recorded with the claim hash (asserted below).
		expect(pinnedRes.denied).toBe(false);
		expect(pinnedRes.reason).toBe("succeeded");
		expect(pinnedRes.ok).toBe(true);
		const pinnedEoj = await rawRecords(tmpPath("eoj-at14-pinned.log"));
		const succeeded = pinnedEoj.find((r) => r.kind === "attempt_succeeded");
		expect(succeeded?.claimLineHash).toBe(CLAIM_LINE_HASH);
		const pinnedArj = await rawRecords(tmpPath("arj-at14-pinned.log"));
		expect(pinnedArj.some((rec) => rec.kind === "outcome_ref" && rec.eojClaimLineHash === CLAIM_LINE_HASH)).toBe(
			true,
		);
	});

	it("AT-25 attempt fence: claims for a non-live reservation attempt refused at the layer fence (broker GAP reported)", async () => {
		// GAP-3: src/governance/broker.ts contains ZERO references to
		// ActionReservationJournal / attemptId / epoch — the Stage 2B broker
		// does NOT consult the reservation, so a claim for a stale attempt is
		// not refused by the broker itself. The attempt fence below is the
		// layer-level (ARJ/EOJ) fence holding instead.
		const { arj, epoch } = await openLease("at25", "attempt:at25-live");
		const eoj = new ExecutionOutcomeJournal({
			path: tmpPath("eoj-at25.log"),
			reservation: arj,
		});
		// ack for an attempt that is NOT the current live reservation attempt
		const staleAttempt = await eoj.appendAttemptStarted({
			logicalIdentity: LID,
			attemptId: "attempt:at25-not-live",
			epoch,
			releaseId: "rel-at25",
			bindingReference: "bref-at25",
		});
		expect(staleAttempt.appended).toBe(false);
		expect(staleAttempt.reason).toBe("no_live_lease");

		// an independent ARJ handle must not let a second attempt take the live
		// lease of the open generation
		const otherHandle = new ActionReservationJournal({ path: tmpPath("arj-at25.log") });
		const hijack = await otherHandle.acquireLease({
			logicalIdentity: LID,
			attemptId: "attempt:at25-hijack",
			leaseTokenHash: hex64("token-hijack"),
			ownerPid: 1,
			ownerProcessStartTimeMs: 1,
			leaseExpiryMs: 60_000,
		});
		expect(hijack.appended).toBe(false);
		expect(["fence_active", "attempt_join_denied", "abandon_observation_required"]).toContain(hijack.reason);

		// the live attempt itself is admitted on a fresh EOJ handle (the fence
		// is attempt-scoped, not a blanket denial)
		const eoj2 = new ExecutionOutcomeJournal({
			path: tmpPath("eoj-at25b.log"),
			reservation: otherHandle,
		});
		const liveAck = await eoj2.appendAttemptStarted({
			logicalIdentity: LID,
			attemptId: "attempt:at25-live",
			epoch,
			releaseId: "rel-at25",
			bindingReference: "bref-at25",
		});
		expect(liveAck.appended).toBe(true);
	});
});
