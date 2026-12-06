/**
 * Stage 2C acceptance — uncertain-acknowledgment proof lane (AT-26, I-1 gate).
 *
 * Owner ruling 2026-11-28: acknowledgment before effect means DURABLY CONFIRMED
 * acknowledgment. Record visibility and hash-chain integrity alone never
 * establish it, and no post-hoc uncertainty classification substitutes for the
 * pre-execution gate. Required behavior:
 *
 *   Unconfirmed durable execution authorization -> NO handler execution.
 *
 * This lane injects REAL fsync/truncate faults into the outcome journal's IO
 * layer (JournalIO wrapper) and asserts the mechanical facts that matter:
 * handler invocation counts, persistent side effects (the handler's own effect
 * file), raw journal bytes, commit-marker sidecar contents, lease lifecycle in
 * the reservation journal, and post-restart behavior. Every assertion is a
 * counted call or a byte-level fact — not a returned status alone.
 */

import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
	ActionReservationJournal,
	type ReservationLogicalIdentity,
} from "../src/governance/action-reservation-journal.js";
import { FileExecutionIntentJournal } from "../src/governance/execution-intent-journal.js";
import { ExecutionOutcomeJournal } from "../src/governance/execution-outcome-journal.js";
import { GitMaatEvidenceLog } from "../src/governance/index.js";
import { buildExecutionIntent, buildReleaseClaim } from "../src/governance/intent-handoff.js";
import { type JournalIO, nodeJournalIO } from "../src/governance/journal-lock.js";
import { type ActionBinding, signBinding, type UnsignedActionBinding } from "../src/governance/security.js";
import { type Stage2CExecuteDescriptor, Stage2CGovernedExecutionLayer } from "../src/governance/stage2c-execution.js";

const SECRET = "stage2c-uncertain-ack-secret-0123456789";
const OWNER = {
	pid: process.pid,
	processStartTimeMs: Math.floor(Date.now() - process.uptime() * 1000),
};

interface FaultSpec {
	/** Nth journal-record fsync to fail (1-indexed per journal). */
	recordSync?: number[];
	/** Nth commit-marker fsync to fail. */
	markerSync?: number[];
	/** Nth truncate (the rollback path) to fail. */
	truncate?: number[];
}

interface Fixture {
	tag: string;
	arj: ActionReservationJournal;
	eoj: ExecutionOutcomeJournal;
	evidence: GitMaatEvidenceLog;
	intentJournal: FileExecutionIntentJournal;
	layer: Stage2CGovernedExecutionLayer;
	evidencePath: string;
	arjPath: string;
	eojPath: string;
	markerPath: string;
	effectPath: string;
	liveness: { alive: boolean };
	faultFired: () => string[];
}

describe("Stage 2C uncertain-acknowledgment proof (AT-26 / I-1 pre-execution gate)", () => {
	let root: string;

	beforeEach(() => {
		root = mkdtempSync(join(tmpdir(), "stage2c-uncertain-"));
	});

	afterEach(() => {
		rmSync(root, { recursive: true, force: true });
	});

	function tmpPath(name: string): string {
		return join(root, name);
	}

	function rawText(path: string): string | null {
		try {
			return readFileSync(path, "utf8");
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
			throw error;
		}
	}

	function parseLines(raw: string | null): Record<string, unknown>[] {
		if (raw === null) return [];
		return raw
			.split("\n")
			.filter((line) => line.trim().length > 0)
			.map((line) => JSON.parse(line) as Record<string, unknown>);
	}

	// Lane-local reader: kinds of the NDJSON records in a journal file, in
	// file order. Byte-level fact; does not consult journal in-memory state.
	function journalRecordKinds(path: string): string[] {
		return parseLines(rawText(path))
			.map((record) => record.kind)
			.filter((kind): kind is string => typeof kind === "string");
	}

	// ------------------------------------------------------------------
	// Faultful IO: wraps nodeJournalIO and fails the Nth sync()/truncate()
	// exactly as a real device would return EIO. One wrapper per journal so
	// the counters are scoped to one storage lane.
	// ------------------------------------------------------------------

	function makeFaultIO(spec: FaultSpec): { io: JournalIO; fired: () => string[] } {
		const counts = { recordSync: 0, markerSync: 0, truncate: 0 };
		const fired: string[] = [];
		function inject(kind: keyof typeof counts, label: string): void {
			counts[kind] += 1;
			const list = spec[kind];
			if (list && list.includes(counts[kind])) {
				fired.push(`${kind}#${counts[kind]}`);
				const error = new Error(`injected ${label} failure (EIO)`) as NodeJS.ErrnoException;
				error.code = "EIO";
				throw error;
			}
		}
		const io: JournalIO = {
			async mkdir(path) {
				await nodeJournalIO.mkdir(path);
			},
			async open(path, flags) {
				const handle = await nodeJournalIO.open(path, flags);
				const isMarkerSidecar = path.endsWith(".commit-markers");
				const isLock = path.endsWith(".lock") || path.endsWith(".lock.recovery");
				return {
					async write(data) {
						return handle.write(data);
					},
					async sync() {
						// The lock file (and its recovery guard) are advisory-exclusion
						// metadata, not journal records; their fsync is not a record/marker
						// commit and must not consume a record/marker fault slot.
						if (isLock) {
							await handle.sync();
							return;
						}
						inject(
							isMarkerSidecar ? "markerSync" : "recordSync",
							isMarkerSidecar ? "marker fsync" : "record fsync",
						);
						await handle.sync();
					},
					async close() {
						await handle.close();
					},
				};
			},
			async readFile(path) {
				return nodeJournalIO.readFile(path);
			},
			async stat(path) {
				return nodeJournalIO.stat(path);
			},
			async truncate(path, length) {
				inject("truncate", "rollback truncate");
				await nodeJournalIO.truncate(path, length);
			},
			async unlink(path) {
				await nodeJournalIO.unlink(path);
			},
			async syncDirectory(path) {
				await nodeJournalIO.syncDirectory(path);
			},
		};
		return { io, fired: () => fired.slice() };
	}

	function makeFixture(tag: string, spec: FaultSpec = {}): Fixture {
		const liveness = { alive: true };
		const arjPath = tmpPath(`arj-${tag}.jsonl`);
		const eojPath = tmpPath(`eoj-${tag}.jsonl`);
		const faults = makeFaultIO(spec);
		const arj = new ActionReservationJournal({
			path: arjPath,
			liveness: async () => liveness.alive,
		});
		const eoj = new ExecutionOutcomeJournal({
			path: eojPath,
			reservation: arj,
			io: faults.io,
			evidenceVerifier: async (input: { evidencePairHashes: string[]; claimLineHash: string }) =>
				input.evidencePairHashes.length >= 2 && /^[a-f0-9]{64}$/.test(input.claimLineHash),
		});
		const evidencePath = tmpPath(`receipts-${tag}.jsonl`);
		const evidence = new GitMaatEvidenceLog(evidencePath);
		const intentJournal = new FileExecutionIntentJournal({ path: tmpPath(`intents-${tag}.jsonl`) });
		const layer = new Stage2CGovernedExecutionLayer({
			reservationJournal: arj,
			outcomeJournal: eoj,
			evidenceLog: evidence,
			identitySecret: SECRET,
			leaseExpiryMs: 60_000,
			ownerPid: OWNER.pid,
			ownerProcessStartTimeMs: OWNER.processStartTimeMs,
		});
		return {
			tag,
			arj,
			eoj,
			evidence,
			intentJournal,
			layer,
			evidencePath,
			arjPath,
			eojPath,
			markerPath: `${eojPath}.commit-markers`,
			effectPath: tmpPath(`effect-${tag}.txt`),
			liveness,
			faultFired: faults.fired,
		};
	}

	/** A restarted process against the SAME files with healthy storage. */
	function reopenFixture(f: Fixture, tagSuffix: string): Fixture {
		const reopened = makeFixture(`${f.tag}-restart-${tagSuffix}`);
		// Point the reopened fixture at the ORIGINAL storage, with clean IO.
		const liveness = { alive: true };
		const arj = new ActionReservationJournal({
			path: f.arjPath,
			liveness: async () => liveness.alive,
		});
		const eoj = new ExecutionOutcomeJournal({
			path: f.eojPath,
			reservation: arj,
			evidenceVerifier: async (input: { evidencePairHashes: string[]; claimLineHash: string }) =>
				input.evidencePairHashes.length >= 2 && /^[a-f0-9]{64}$/.test(input.claimLineHash),
		});
		const layer = new Stage2CGovernedExecutionLayer({
			reservationJournal: arj,
			outcomeJournal: eoj,
			evidenceLog: reopened.evidence,
			identitySecret: SECRET,
			leaseExpiryMs: 60_000,
			ownerPid: OWNER.pid,
			ownerProcessStartTimeMs: OWNER.processStartTimeMs,
		});
		return {
			...f,
			tag: `${f.tag}:restarted`,
			arj,
			eoj,
			layer,
			liveness,
			faultFired: () => [],
		};
	}

	function identityFor(actorId: string): ReservationLogicalIdentity {
		return {
			actorId,
			operation: "net.fetch",
			resource: "https://api.example.test/report",
			argumentHash: `sha256:${"c".repeat(64)}`,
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
		},
	): Stage2CExecuteDescriptor {
		return {
			binding: bindingFor(fields.actionId, fields.actorId, fields.argumentHash),
			// GE-12: in-process completion is only valid for a PURE (no external
			// consequence) effect. This AT-26 fixture proves the ACK gate, which is
			// effect-class-agnostic (it runs BEFORE any effect); the impure-exception
			// path is covered by AT-02 / GE-12-10 / GE-13. The local file effect is
			// declared in-process and the test asserts the side effect directly on disk.
			effectClass: "pure",
			idempotent: false,
			operation: identity.operation,
			resource: identity.resource,
			releaseId: fields.releaseId,
			attemptId: fields.attemptId,
			evidence: {
				actorRing: "inner-ring",
				action: identity.operation,
				resource: identity.resource,
				toolName: identity.operation,
				policyVersion: "policy:stage2c-uncertain-ack",
			},
			// GE-12: this AT-26 ack-gate fixture runs a LOCAL in-process file effect
			// whose side effect the test asserts directly on disk. Declaring
			// inProcess keeps the ack/fence mechanics under test while honestly
			// recording completion (the runtime does not claim external verification).
			effectVerification: { intendedConsequence: "stage2c ack-gate in-process file effect", inProcess: true },
		};
	}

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
			policyVersion: "policy:stage2c-uncertain-ack",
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

	// ------------------------------------------------------------------
	// Scenario 1 — Synchronization failure (record fsync EIO, rollback OK)
	// ------------------------------------------------------------------

	it("AT-26/S1: record fsync EIO on attempt_started -> gate denial, ZERO handler calls, no side effect, journal rolled back, retry succeeds once", async () => {
		const f = makeFixture("s1", { recordSync: [1] });
		const identity = identityFor("ack-s1");
		// Identity coherence (green-lane pattern): the binding must carry the
		// SAME argumentHash value that identityFor() carries, otherwise the
		// pin stored under computeLogicalIdentity(identity) never matches the
		// logical identity execute() derives from the binding, and the success
		// gate fails closed (claim_pin_missing) even when everything else is
		// durable. One value feeds both pinClaim and the binding.
		const argumentHash = identity.argumentHash;
		await pinStage2BClaim(f, identity, {
			actionId: "act:ack-s1",
			correlationId: "corr:act:ack-s1",
			actorId: "ack-s1",
			argumentHash,
			releaseId: "rel:s1:attempt-a",
			attemptId: "attempt:s1:a",
		});

		let handlerCalls = 0;
		const rA = await f.layer.execute(
			descriptorFor(identity, {
				actionId: "act:ack-s1",
				actorId: "ack-s1",
				argumentHash,
				releaseId: "rel:s1:attempt-a",
				attemptId: "attempt:s1:a",
			}),
			async () => {
				handlerCalls += 1;
				// Persistent side effect if the handler ever runs.
				const { appendFile } = await import("node:fs/promises");
				await appendFile(f.effectPath, "A\n", "utf8");
				return "effect-A";
			},
		);

		expect(handlerCalls).toBe(0); // I-1: no handler on unconfirmed ack
		expect(rA.denied).toBe(true);
		expect(rA.reason).toBe("ack:journal_write_failed");
		expect(f.faultFired()).toEqual(["recordSync#1"]);

		// Persistent side effects: NONE.
		expect(rawText(f.effectPath)).toBeNull();

		// Journal bytes: the failed line was rolled back. Null (file absent)
		// or empty (rolled back to zero length) both prove NO record bytes.
		expect(rawText(f.eojPath) ?? "").toBe("");
		expect(rawText(f.markerPath)).toBeNull(); // ack never reached the marker phase
		const verify = await f.eoj.verify();
		expect(verify.records).toBe(0);

		// Gate-failure evidence pair was recorded for audit (allow + deny).
		expect(parseLines(rawText(f.evidencePath))).toHaveLength(2);

		// Lease lifecycle in the reservation journal: acquired then released.
		const arjKinds = journalRecordKinds(f.arjPath);
		expect(arjKinds).toContain("lease_acquire");
		expect(arjKinds[arjKinds.length - 1]).toBe("lease_release");

		// Retry is the SAME attemptId through the full gate (I-10 resume: released
		// but never-acked => effect provably never began; single ack, no duplicate).
		await pinStage2BClaim(f, identity, {
			actionId: "act:ack-s1-retry",
			correlationId: "corr:act:ack-s1-retry",
			actorId: "ack-s1",
			argumentHash,
			releaseId: "rel:s1:attempt-b",
			attemptId: "attempt:s1:a",
		});
		const rB = await f.layer.execute(
			descriptorFor(identity, {
				actionId: "act:ack-s1-retry",
				actorId: "ack-s1",
				argumentHash,
				releaseId: "rel:s1:attempt-b",
				attemptId: "attempt:s1:a",
			}),
			async () => {
				handlerCalls += 1;
				const { appendFile } = await import("node:fs/promises");
				await appendFile(f.effectPath, "B\n", "utf8");
				return "effect-B";
			},
		);
		expect(handlerCalls).toBe(1);
		expect(rB.ok, `retry B must succeed: ${JSON.stringify(rB)}`).toBe(true);
		expect(rawText(f.effectPath)).toBe("B\n"); // exactly one side effect, from B
		const verifyB = await f.eoj.verify();
		expect(verifyB.valid).toBe(true);
		expect(verifyB.records).toBe(2); // started + succeeded; the failed ack never left a record
	});

	// ------------------------------------------------------------------
	// Scenario 2 — Record visible-but-unacknowledged path: record fsync OK,
	// commit-marker fsync EIO (ack protocol incomplete), rollback OK
	// ------------------------------------------------------------------

	it("AT-26/S2: marker fsync EIO (record synced, ack incomplete) -> gate denial, ZERO handler calls; marker bytes visible yet prove nothing; retry once", async () => {
		const f = makeFixture("s2", { markerSync: [1] });
		const identity = identityFor("ack-s2");
		// Identity coherence (green-lane pattern): the binding must carry the
		// SAME argumentHash value that identityFor() carries, otherwise the
		// pin stored under computeLogicalIdentity(identity) never matches the
		// logical identity execute() derives from the binding, and the success
		// gate fails closed (claim_pin_missing) even when everything else is
		// durable. One value feeds both pinClaim and the binding.
		const argumentHash = identity.argumentHash;
		await pinStage2BClaim(f, identity, {
			actionId: "act:ack-s2",
			correlationId: "corr:act:ack-s2",
			actorId: "ack-s2",
			argumentHash,
			releaseId: "rel:s2:attempt-a",
			attemptId: "attempt:s2:a",
		});

		let handlerCalls = 0;
		const rA = await f.layer.execute(
			descriptorFor(identity, {
				actionId: "act:ack-s2",
				actorId: "ack-s2",
				argumentHash,
				releaseId: "rel:s2:attempt-a",
				attemptId: "attempt:s2:a",
			}),
			async () => {
				handlerCalls += 1;
				const { appendFile } = await import("node:fs/promises");
				await appendFile(f.effectPath, "A\n", "utf8");
				return "effect-A";
			},
		);

		expect(handlerCalls).toBe(0);
		expect(rA.denied).toBe(true);
		expect(rA.reason).toBe("ack:journal_write_failed");
		expect(f.faultFired()).toEqual(["markerSync#1"]);

		// The record line synced but the ack protocol (marker fsync) failed:
		// the journal line was rolled back. The PARTIALLY written marker sidecar
		// IS visible on disk — and must establish nothing.
		expect(rawText(f.eojPath) ?? "").toBe("");
		const markerBytes = rawText(f.markerPath);
		expect(markerBytes).not.toBeNull(); // visibility...
		const eojRecords = parseLines(rawText(f.eojPath));
		expect(eojRecords).toHaveLength(0); // ...but no record: no acknowledgment
		const verify = await f.eoj.verify();
		expect(verify.records).toBe(0);
		expect(rawText(f.effectPath)).toBeNull(); // no side effect

		await pinStage2BClaim(f, identity, {
			actionId: "act:ack-s2-retry",
			correlationId: "corr:act:ack-s2-retry",
			actorId: "ack-s2",
			argumentHash,
			releaseId: "rel:s2:attempt-b",
			attemptId: "attempt:s2:a",
		});
		const rB = await f.layer.execute(
			descriptorFor(identity, {
				actionId: "act:ack-s2-retry",
				actorId: "ack-s2",
				argumentHash,
				releaseId: "rel:s2:attempt-b",
				attemptId: "attempt:s2:a",
			}),
			async () => {
				handlerCalls += 1;
				const { appendFile } = await import("node:fs/promises");
				await appendFile(f.effectPath, "B\n", "utf8");
				return "effect-B";
			},
		);
		expect(handlerCalls).toBe(1);
		expect(rB.ok, `S2 retry B must succeed: ${JSON.stringify(rB)}`).toBe(true);
		expect(rawText(f.effectPath)).toBe("B\n");
	});

	// ------------------------------------------------------------------
	// Scenario 3 — Combined synchronization AND rollback failure:
	// attempt_started bytes remain VISIBLE, chain-valid, with NO commit marker
	// ------------------------------------------------------------------

	it("AT-26/S3: fsync EIO + rollback-truncate EIO -> visible chain-valid leftover is NOT an ack: same-attempt re-execute denied at duplicate gate, fresh attempt fenced, ZERO handler calls", async () => {
		const f = makeFixture("s3", { recordSync: [1], truncate: [1] });
		const identity = identityFor("ack-s3");
		// Identity coherence (green-lane pattern): the binding must carry the
		// SAME argumentHash value that identityFor() carries, otherwise the
		// pin stored under computeLogicalIdentity(identity) never matches the
		// logical identity execute() derives from the binding, and the success
		// gate fails closed (claim_pin_missing) even when everything else is
		// durable. One value feeds both pinClaim and the binding.
		const argumentHash = identity.argumentHash;
		await pinStage2BClaim(f, identity, {
			actionId: "act:ack-s3",
			correlationId: "corr:act:ack-s3",
			actorId: "ack-s3",
			argumentHash,
			releaseId: "rel:s3:attempt-a",
			attemptId: "attempt:s3:a",
		});

		let handlerCalls = 0;
		const runHandler = async () => {
			handlerCalls += 1;
			const { appendFile } = await import("node:fs/promises");
			await appendFile(f.effectPath, "ran\n", "utf8");
			return "effect";
		};
		const descriptorA = descriptorFor(identity, {
			actionId: "act:ack-s3",
			actorId: "ack-s3",
			argumentHash,
			releaseId: "rel:s3:attempt-a",
			attemptId: "attempt:s3:a",
		});

		const rA = await f.layer.execute(descriptorA, runHandler);
		expect(handlerCalls).toBe(0);
		expect(rA.denied).toBe(true);
		expect(rA.reason).toBe("ack:journal_write_failed");
		expect(f.faultFired()).toEqual(["recordSync#1", "truncate#1"]);

		// The owner's exact case: record bytes remain on disk, and a chain
		// verification over them SUCCEEDS — yet there is no commit marker, so
		// there is no acknowledgment.
		const leftover = parseLines(rawText(f.eojPath));
		expect(leftover).toHaveLength(1);
		expect(leftover[0]?.kind).toBe("attempt_started");
		expect(leftover[0]?.attemptId).toBe("attempt:s3:a");
		const verifyLeftover = await f.eoj.verify();
		expect(verifyLeftover.valid).toBe(true); // chain integrity alone
		expect(verifyLeftover.records).toBe(1);
		expect(rawText(f.markerPath)).toBeNull(); // NO commit marker -> NO ack
		expect(rawText(f.effectPath)).toBeNull();

		// Re-executing the SAME attemptId: the duplicate gate finds the visible
		// record, probes its durability, finds no marker, and denies.
		const rA2 = await f.layer.execute(descriptorA, runHandler);
		expect(handlerCalls).toBe(0);
		expect(rA2.denied).toBe(true);
		expect(rA2.reason).toBe("ack:duplicate_not_durably_committed");
		expect(rawText(f.effectPath)).toBeNull();

		// A fresh attempt (new attemptId) is fenced: the reservation is still open
		// with no lawful resolve, and a new attempt requires reconciliation
		// (I-7/§3.1). The impure effect must never re-run without it.
		await pinStage2BClaim(f, identity, {
			actionId: "act:ack-s3-fresh",
			correlationId: "corr:act:ack-s3-fresh",
			actorId: "ack-s3",
			argumentHash,
			releaseId: "rel:s3:attempt-b",
			attemptId: "attempt:s3:b",
		});
		const rB = await f.layer.execute(
			descriptorFor(identity, {
				actionId: "act:ack-s3-fresh",
				actorId: "ack-s3",
				argumentHash,
				releaseId: "rel:s3:attempt-b",
				attemptId: "attempt:s3:b",
			}),
			runHandler,
		);
		expect(handlerCalls).toBe(0); // the effect never re-runs (I-3 fence)
		expect(rB.denied).toBe(true);
		expect(rB.reason).toBe("reservation:fence_active");
		expect(rawText(f.effectPath)).toBeNull();

		// Post-restart reader: fresh instances, same bytes — the leftover never
		// reads as a succeeded attempt, and no commit marker was ever written for
		// it, so no reader can ever call it durably committed.
		const r2 = reopenFixture(f, "s3");
		const verifyR2 = await r2.eoj.verify();
		expect(verifyR2.valid).toBe(true);
		const allRecords = parseLines(rawText(f.eojPath));
		const succeededForA = allRecords.filter(
			(record) => record.kind === "attempt_succeeded" && record.attemptId === "attempt:s3:a",
		);
		expect(succeededForA).toHaveLength(0);
		expect(rawText(f.markerPath)).toBeNull();
	});

	// ------------------------------------------------------------------
	// Scenario 4 — Restart following uncertain persistence: the effect ran,
	// the succeeded ack failed to synchronize, the journal is repaired and the
	// attempt classified uncertain; a restart must never invent completion.
	// ------------------------------------------------------------------

	it("AT-26/S4: effect ran + succeeded-ack sync EIO -> uncertain, handler(A)=1; restart: A never succeeded, fresh attempt fenced without reconciliation", async () => {
		const f = makeFixture("s4", { recordSync: [2] }); // start ack OK; succeeded ack EIO
		const identity = identityFor("ack-s4");
		// Identity coherence (green-lane pattern): the binding must carry the
		// SAME argumentHash value that identityFor() carries, otherwise the
		// pin stored under computeLogicalIdentity(identity) never matches the
		// logical identity execute() derives from the binding, and the success
		// gate fails closed (claim_pin_missing) even when everything else is
		// durable. One value feeds both pinClaim and the binding.
		const argumentHash = identity.argumentHash;
		await pinStage2BClaim(f, identity, {
			actionId: "act:ack-s4",
			correlationId: "corr:act:ack-s4",
			actorId: "ack-s4",
			argumentHash,
			releaseId: "rel:s4:attempt-a",
			attemptId: "attempt:s4:a",
		});

		let handlerCalls = 0;
		const rA = await f.layer.execute(
			descriptorFor(identity, {
				actionId: "act:ack-s4",
				actorId: "ack-s4",
				argumentHash,
				releaseId: "rel:s4:attempt-a",
				attemptId: "attempt:s4:a",
			}),
			async () => {
				handlerCalls += 1;
				const { appendFile } = await import("node:fs/promises");
				await appendFile(f.effectPath, "A\n", "utf8");
				return "effect-A";
			},
		);

		// The ack GATE passed (started durable), so the handler ran once.
		expect(handlerCalls).toBe(1);
		expect(rA.ok).toBe(false);
		expect(rA.reason ?? "").toContain("uncertain");
		expect(f.faultFired()).toEqual(["recordSync#2"]);

		// The journal never claims success: started + failed + uncertain, and
		// the partial succeeded bytes were rolled back (truncate succeeds here).
		const records = parseLines(rawText(f.eojPath));
		const kinds = records.map((record) => record.kind);
		expect(kinds).toEqual(["attempt_started", "attempt_failed", "attempt_uncertain"]);
		expect(records.some((record) => record.kind === "attempt_succeeded")).toBe(false);
		// Uncertainty never fabricates completion: the effect side effect exists
		// and is exactly one occurrence.
		expect(rawText(f.effectPath)).toBe("A\n");

		// RESTART: fresh journal instances + fresh layer against the same files.
		const r = reopenFixture(f, "s4");
		const verifyR = await r.eoj.verify();
		expect(verifyR.valid).toBe(true);
		const rRecords = parseLines(rawText(f.eojPath));
		expect(
			rRecords.filter((record) => record.kind === "attempt_succeeded" && record.attemptId === "attempt:s4:a"),
		).toHaveLength(0); // A is NEVER marked succeeded by any reader
		expect(
			rRecords.filter((record) => record.kind === "attempt_uncertain" && record.attemptId === "attempt:s4:a"),
		).toHaveLength(1);

		// A fresh attempt after restart is fenced: the uncertain attempt needs
		// reconciliation before a new attemptId may execute (I-7/§5). The impure
		// effect never re-runs, and no completion is invented.
		await pinStage2BClaim(r, identity, {
			actionId: "act:ack-s4-restart",
			correlationId: "corr:act:ack-s4-restart",
			actorId: "ack-s4",
			argumentHash,
			releaseId: "rel:s4:attempt-c",
			attemptId: "attempt:s4:c",
		});
		const rC = await r.layer.execute(
			descriptorFor(identity, {
				actionId: "act:ack-s4-restart",
				actorId: "ack-s4",
				argumentHash,
				releaseId: "rel:s4:attempt-c",
				attemptId: "attempt:s4:c",
			}),
			async () => {
				handlerCalls += 1;
				const { appendFile } = await import("node:fs/promises");
				await appendFile(f.effectPath, "C\n", "utf8");
				return "effect-C";
			},
		);
		expect(handlerCalls).toBe(1); // A ran once (uncertain); C is fenced before any handler
		expect(rC.denied).toBe(true);
		expect(rC.reason).toBe("reservation:fence_active");
		expect(rawText(f.effectPath)).toBe("A\n"); // one effect per attempt, never more
		const finalRecords = parseLines(rawText(f.eojPath));
		expect(
			finalRecords.filter((record) => record.kind === "attempt_succeeded" && record.attemptId === "attempt:s4:a"),
		).toHaveLength(0);
	});

	// ------------------------------------------------------------------
	// Scenario 5 — Valid acknowledged execution (positive control)
	// ------------------------------------------------------------------

	it("AT-26/S5: valid ack -> handler runs exactly once, side effect exactly once, ack durable with markers, replay denied generation_closed (still 1 call)", async () => {
		const f = makeFixture("s5");
		const identity = identityFor("ack-s5");
		// Identity coherence (green-lane pattern): the binding must carry the
		// SAME argumentHash value that identityFor() carries, otherwise the
		// pin stored under computeLogicalIdentity(identity) never matches the
		// logical identity execute() derives from the binding, and the success
		// gate fails closed (claim_pin_missing) even when everything else is
		// durable. One value feeds both pinClaim and the binding.
		const argumentHash = identity.argumentHash;
		await pinStage2BClaim(f, identity, {
			actionId: "act:ack-s5",
			correlationId: "corr:act:ack-s5",
			actorId: "ack-s5",
			argumentHash,
			releaseId: "rel:s5:attempt-a",
			attemptId: "attempt:s5:a",
		});

		let handlerCalls = 0;
		const rA = await f.layer.execute(
			descriptorFor(identity, {
				actionId: "act:ack-s5",
				actorId: "ack-s5",
				argumentHash,
				releaseId: "rel:s5:attempt-a",
				attemptId: "attempt:s5:a",
			}),
			async () => {
				handlerCalls += 1;
				const { appendFile } = await import("node:fs/promises");
				await appendFile(f.effectPath, "A\n", "utf8");
				return "effect-A";
			},
		);
		expect(rA.ok, `S5 A must pass gate: ${JSON.stringify(rA)}`).toBe(true);
		expect(handlerCalls).toBe(1);
		expect(rawText(f.effectPath)).toBe("A\n"); // persistent side effect: exactly one

		// Durable ack: both the started and succeeded records exist, verify is
		// clean, AND the commit-marker sidecar proves each record's durable commit.
		const verify = await f.eoj.verify();
		expect(verify.valid).toBe(true);
		expect(verify.records).toBe(2);
		const records = parseLines(rawText(f.eojPath));
		expect(records.map((record) => record.kind)).toEqual(["attempt_started", "attempt_succeeded"]);
		const markers = parseLines(rawText(f.markerPath));
		expect(markers).toHaveLength(2);
		for (const record of records) {
			expect(
				markers.some((marker) => marker.sequence === record.sequence && marker.recordHash === record.hash),
			).toBe(true);
		}

		// Replay: a new attempt for the same logical identity is refused at the
		// reservation (the generation reached a terminal state); the handler count
		// never moves.
		const rC = await f.layer.execute(
			descriptorFor(identity, {
				actionId: "act:ack-s5-replay",
				actorId: "ack-s5",
				argumentHash,
				releaseId: "rel:s5:attempt-c",
				attemptId: "attempt:s5:c",
			}),
			async () => {
				handlerCalls += 1;
				const { appendFile } = await import("node:fs/promises");
				await appendFile(f.effectPath, "C\n", "utf8");
				return "effect-C";
			},
		);
		expect(rC.denied).toBe(true);
		expect(rC.reason ?? "").toContain("generation_closed");
		expect(handlerCalls).toBe(1);
		expect(rawText(f.effectPath)).toBe("A\n");
	});
});
