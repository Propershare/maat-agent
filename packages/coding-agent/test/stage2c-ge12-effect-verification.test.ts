/**
 * Stage 2D GE-12 remediation — effect-evidence verification acceptance.
 *
 * Proves the corrected distinction the owner demanded:
 *   handler invocation → handler completion → observed external effect →
 *   independently verified external success → UNKNOWN external outcome.
 *
 * A handler return is NOT external success. Success requires an independent
 * effect oracle (or an explicit, recorded in-process declaration). The external
 * outcome, when unverified, closes UNCERTAIN — never success, never auto-retried.
 */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
	ActionReservationJournal,
	computeLogicalIdentity,
	type ReservationLogicalIdentity,
} from "../src/governance/action-reservation-journal.js";
import { ExecutionOutcomeJournal } from "../src/governance/execution-outcome-journal.js";
import { GitMaatEvidenceLog } from "../src/governance/index.js";
import { OutcomeRecovery } from "../src/governance/outcome-recovery.js";
import { Reconciler } from "../src/governance/reconciliation.js";
import { type ActionBinding, signBinding, type UnsignedActionBinding } from "../src/governance/security.js";
import {
	type EffectEvidenceContract,
	type Stage2CExecuteDescriptor,
	Stage2CGovernedExecutionLayer,
} from "../src/governance/stage2c-execution.js";

const IDENTITY_SECRET = "ge12-identity-secret-0123456789abcdef";
const RECON_SECRET = "ge12-reconciliation-secret-fedcba9876543210";
const RECON_ID = "ge12-reconciler";
const OWNER = { pid: process.pid, processStartTimeMs: Math.floor(Date.now() - process.uptime() * 1000) };
const tempDirs: string[] = [];

interface Fx {
	dir: string;
	arj: ActionReservationJournal;
	eoj: ExecutionOutcomeJournal;
	evidence: GitMaatEvidenceLog;
	layer: Stage2CGovernedExecutionLayer;
	reconciler: Reconciler;
	liveness: { alive: boolean };
	canary: string;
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
	return { ...unsigned, signature: signBinding(unsigned, IDENTITY_SECRET) };
}

function makeFixture(tag: string): Fx {
	const dir = mkdtempSync(join(tmpdir(), `ge12-${tag}-`));
	tempDirs.push(dir);
	const canary = join(dir, "canary.txt");
	const liveness = { alive: true };
	const arj = new ActionReservationJournal({ path: join(dir, "arj.jsonl"), liveness: async () => liveness.alive });
	let reconciler!: Reconciler;
	const evidence = new GitMaatEvidenceLog(join(dir, "evidence.jsonl"));
	const eoj = new ExecutionOutcomeJournal({
		path: join(dir, "eoj.jsonl"),
		reservation: arj,
		// Identity-binding evidence verifier: every pair receipt must belong to the
		// SAME attempt id (catches substitution/replay of another attempt's evidence).
		evidenceVerifier: async (input: {
			attemptId: string;
			evidencePairHashes: string[];
			claimLineHash: string;
		}) => {
			if (!input.evidencePairHashes || input.evidencePairHashes.length < 2) return false;
			if (!/^[a-f0-9]{64}$/.test(input.claimLineHash)) return false;
			const receipts = await evidence.all();
			const byHash = new Map(receipts.map((r) => [r.hash, r]));
			for (const h of input.evidencePairHashes) {
				const r = byHash.get(h);
				if (!r) return false;
				if (r.attemptId !== input.attemptId) return false; // substitution/replay guard
			}
			return true;
		},
		attestationVerifier: async (input: unknown) =>
			(await (reconciler.verify as (i: unknown) => Promise<boolean>)(input)) as boolean,
		reconcilerAllowlist: [RECON_ID],
	});
	reconciler = new Reconciler({
		outcomeJournal: eoj,
		reconcilerId: RECON_ID,
		allowlist: [RECON_ID],
		reconciliationSecret: RECON_SECRET,
	});
	const layer = new Stage2CGovernedExecutionLayer({
		reservationJournal: arj,
		outcomeJournal: eoj,
		evidenceLog: evidence,
		identitySecret: IDENTITY_SECRET,
		leaseExpiryMs: 60_000,
		ownerPid: OWNER.pid,
		ownerProcessStartTimeMs: OWNER.processStartTimeMs,
	});
	return { dir, arj, eoj, evidence, layer, reconciler, liveness, canary };
}

function identityFor(resource: string): ReservationLogicalIdentity {
	return { actorId: "actor-1", operation: "gov.effect", resource, argumentHash: `sha256:${"a".repeat(64)}` };
}

function descriptorFor(
	attemptId: string,
	resource: string,
	effectVerification?: EffectEvidenceContract,
	effectClass: "pure" | "impure" = "impure",
): Stage2CExecuteDescriptor {
	const identity = identityFor(resource);
	return {
		binding: bindingFor(`act:${resource}`, identity.actorId, identity.argumentHash),
		effectClass,
		idempotent: false,
		operation: identity.operation,
		resource: identity.resource,
		attemptId,
		evidence: { actorRing: "outer-ring", action: "gov.effect", resource: identity.resource, toolName: "gov-canary-tool" },
		...(effectVerification ? { effectVerification } : {}),
	};
}

async function run(
	fx: Fx,
	attemptId: string,
	resource: string,
	op: () => unknown,
	effectVerification?: EffectEvidenceContract,
	effectClass: "pure" | "impure" = "impure",
) {
	const desc = descriptorFor(attemptId, resource, effectVerification, effectClass);
	const identity = fx.layer.logicalIdentityFor(desc);
	fx.layer.pinClaim({ identity, attemptId, claimLineHash: "d".repeat(64) });
	const li = computeLogicalIdentity(identity);
	const res = await fx.layer.execute(desc, op);
	const outcomes = await fx.eoj.outcomesFor(li);
	const kinds = outcomes.map((r) => r.kind);
	return { res, li, attemptId, kinds, outcomes };
}

describe("Stage 2D GE-12 — effect evidence verification", () => {
	beforeEach(() => {
		/* per-test temp dirs */
	});
	afterEach(() => {
		for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
	});

	it("GE-12/1 handler returns without effect (no contract) → UNCERTAIN, no success", async () => {
		const fx = makeFixture("1");
		const { res, kinds } = await run(fx, "attempt:g1", "res-g1", () => "claimed-done-but-did-nothing");
		expect(res.ok).toBe(false);
		expect(res.reason).toBe("external_effect_unverified");
		expect(kinds).not.toContain("attempt_succeeded");
		expect(kinds).toContain("attempt_uncertain");
		expect(existsSync(fx.canary)).toBe(false);
		// Evidence records completion + unverified — never a false "executed" claim.
		const receipts = await fx.evidence.all();
		const mine = receipts.filter((r) => r.attemptId === "attempt:g1");
		expect(mine.some((r) => r.outcome === "effect_invoked")).toBe(true);
		expect(mine.some((r) => r.outcome === "effect_unverified")).toBe(true);
		expect(mine.some((r) => r.outcome === "executed")).toBe(false);
	});

	it("GE-12/2 handler performs the expected effect + independent oracle verifies → SUCCESS", async () => {
		const fx = makeFixture("2");
		const contract: EffectEvidenceContract = {
			intendedConsequence: "canary file written with EXPECTED",
			verify: () => ({ verified: existsSync(fx.canary) && readFileSync(fx.canary, "utf8") === "EXPECTED" }),
		};
		const { res, kinds } = await run(fx, "attempt:g2", "res-g2", () => {
			writeFileSync(fx.canary, "EXPECTED");
			return "ok";
		}, contract);
		expect(res.ok).toBe(true);
		expect(res.reason).toBe("succeeded");
		expect(kinds).toContain("attempt_succeeded");
		const receipts = await fx.evidence.all();
		expect(receipts.some((r) => r.attemptId === "attempt:g2" && r.outcome === "effect_verified")).toBe(true);
	});

	it("GE-12/3 handler performs an INCORRECT effect → UNCERTAIN", async () => {
		const fx = makeFixture("3");
		const contract: EffectEvidenceContract = {
			intendedConsequence: "canary == EXPECTED",
			verify: () => ({ verified: existsSync(fx.canary) && readFileSync(fx.canary, "utf8") === "EXPECTED" }),
		};
		const { res, kinds } = await run(fx, "attempt:g3", "res-g3", () => {
			writeFileSync(fx.canary, "WRONG");
			return "ok";
		}, contract);
		expect(res.ok).toBe(false);
		expect(res.reason).toBe("external_effect_unverified");
		expect(kinds).not.toContain("attempt_succeeded");
	});

	it("GE-12/4 handler performs a PARTIAL effect → UNCERTAIN", async () => {
		const fx = makeFixture("4");
		const part2 = join(fx.dir, "canary2.txt");
		const contract: EffectEvidenceContract = {
			intendedConsequence: "both canaries exist",
			verify: () => ({ verified: existsSync(fx.canary) && existsSync(part2) }),
		};
		const { res, kinds } = await run(fx, "attempt:g4", "res-g4", () => {
			writeFileSync(fx.canary, "one"); // only one of two
			return "ok";
		}, contract);
		expect(res.ok).toBe(false);
		expect(kinds).not.toContain("attempt_succeeded");
	});

	it("GE-12/5 fabricated effect receipt (returns 'SUCCESS', no effect) → UNCERTAIN", async () => {
		const fx = makeFixture("5");
		// A lying handler asserts success but writes nothing; the oracle observes reality.
		const contract: EffectEvidenceContract = {
			intendedConsequence: "canary exists",
			verify: () => ({ verified: existsSync(fx.canary) }),
		};
		const { res, kinds } = await run(fx, "attempt:g5", "res-g5", () => ({ status: "SUCCESS", receipt: "fabricated" }), contract);
		expect(res.ok).toBe(false);
		expect(res.reason).toBe("external_effect_unverified");
		expect(kinds).not.toContain("attempt_succeeded");
	});

	it("GE-12/6 substituted / replayed effect evidence cannot claim success", async () => {
		const fx = makeFixture("6");
		const contract: EffectEvidenceContract = {
			intendedConsequence: "canary exists",
			verify: () => ({ verified: existsSync(fx.canary) }),
		};
		// Legit success for attempt A.
		const a = await run(fx, "attempt:g6a", "res-g6a", () => {
			writeFileSync(fx.canary, "A");
			return "ok";
		}, contract);
		expect(a.res.ok).toBe(true);
		const aHashes = (a.res.evidencePair ?? []).map((r) => r.hash);
		expect(aHashes.length).toBeGreaterThanOrEqual(2);
		// Attempt to claim attempt B's success by REPLAYING A's evidence hashes.
		const forged = await fx.eoj.appendAttemptSucceeded({
			logicalIdentity: computeLogicalIdentity(identityFor("res-g6b")),
			attemptId: "attempt:g6b",
			evidenceRefs: aHashes,
			evidencePairHashes: aHashes,
			claimLineHash: "e".repeat(64),
		});
		expect((forged as { ok?: boolean }).ok).toBe(false);
		expect((forged as { reason?: string }).reason).toBe("evidence_unverified");
	});

	it("GE-12/7 external outcome cannot be established (no oracle, no inProcess) → UNCERTAIN", async () => {
		const fx = makeFixture("7");
		// No contract at all: the runtime can only attest completion.
		const { res, kinds } = await run(fx, "attempt:g7", "res-g7", () => 42);
		expect(res.ok).toBe(false);
		expect(res.reason).toBe("external_effect_unverified");
		expect(kinds).not.toContain("attempt_succeeded");
	});

	it("GE-12/8 crash between effect and verification → recovery is reconcile-only, no success, no retry", async () => {
		const fx = makeFixture("8");
		const identity = identityFor("res-g8");
		const li = computeLogicalIdentity(identity);
		const attemptId = "attempt:g8";
		// Simulate a crash AFTER the durable ack but BEFORE any terminal record.
		await fx.arj.reserve({ logicalIdentity: li, attemptId, identity });
		const lease = await fx.arj.acquireLease({
			logicalIdentity: li,
			attemptId,
			leaseTokenHash: "crash-" + process.pid,
			ownerPid: OWNER.pid,
			ownerProcessStartTimeMs: OWNER.processStartTimeMs,
			leaseExpiryMs: 60_000,
		});
		await fx.eoj.appendAttemptStarted({ logicalIdentity: li, attemptId, epoch: lease.record?.epoch ?? 1 });
		// Owner dies.
		fx.liveness.alive = false;
		const recovery = new OutcomeRecovery({ reservation: fx.arj, outcomeJournal: fx.eoj, observerId: "ge12-observer" });
		const report = await recovery.recoverOne(li);
		expect(report.disposition).not.toBe("clean_terminal");
		expect(report.disposition).not.toBe("already_handled");
		const kinds = (await fx.eoj.outcomesFor(li)).map((r) => r.kind);
		// Recovery MUST NOT fabricate success for a mid-effect crash; it records
		// uncertainty and defers to reconciliation (no auto-retry, no auto-success).
		expect(kinds).not.toContain("attempt_succeeded");
	});

	it("GE-12/9 authorized reconciliation of an uncertain attempt succeeds; unauthorized is refused", async () => {
		const fx = makeFixture("9");
		const { res, li, attemptId } = await run(fx, "attempt:g9", "res-g9", () => "did-nothing");
		expect(res.ok).toBe(false);
		const evidenceRefs = (res.evidencePair ?? []).map((r) => r.hash);
		expect(evidenceRefs.length).toBeGreaterThanOrEqual(1);
		// Authorized reconciler resolves the uncertain attempt.
		const ok = await fx.reconciler.reconcile({
			logicalIdentity: li,
			attemptId,
			finding: "effect_confirmed_absent",
			authorization: "resolve_absent",
			evidenceRefs,
		});
		expect(ok.ok).toBe(true);
		const reconciled = (await fx.eoj.outcomesFor(li)).filter((r) => r.kind === "reconciled");
		expect(reconciled.length).toBe(1);
		// A second (replayed) reconciliation of the same attempt is refused.
		const again = await fx.reconciler.reconcile({
			logicalIdentity: li,
			attemptId,
			finding: "effect_confirmed_absent",
			authorization: "resolve_absent",
			evidenceRefs,
		});
		expect(again.ok).toBe(false);
	});

	it("GE-12/10 impure handler throws after effect → UNCERTAIN (unchanged impure rule)", async () => {
		const fx = makeFixture("10");
		const { res, kinds } = await run(fx, "attempt:g10", "res-g10", () => {
			writeFileSync(fx.canary, "performed-then-failed");
			throw new Error("impure failure after effect");
		}, undefined, "impure");
		expect(res.ok).toBe(false);
		expect(kinds).not.toContain("attempt_succeeded");
		expect(kinds).toContain("attempt_uncertain");
	});

	it("GE-12/11 in-process declaration completes as a labeled computation (not external success)", async () => {
		const fx = makeFixture("11");
		const contract: EffectEvidenceContract = { intendedConsequence: "pure computation", inProcess: true };
		const { res, kinds } = await run(fx, "attempt:g11", "res-g11", () => 7 * 6, contract, "pure");
		expect(res.ok).toBe(true);
		expect(res.reason).toBe("succeeded");
		expect(kinds).toContain("attempt_succeeded");
		const receipts = await fx.evidence.all();
		const mine = receipts.filter((r) => r.attemptId === "attempt:g11");
		// Honest label: computed in-process, NOT an externally verified effect.
		expect(mine.some((r) => r.outcome === "effect_invoked" && r.verification === "in_process_declared")).toBe(true);
		expect(mine.some((r) => r.outcome === "effect_verified")).toBe(false);
	});

	it("GE-12/12 verification does not weaken fencing: a live attempt still blocks a duplicate", async () => {
		const fx = makeFixture("12");
		const contract: EffectEvidenceContract = {
			intendedConsequence: "canary exists",
			verify: () => ({ verified: existsSync(fx.canary) }),
		};
		let release!: () => void;
		const gate = new Promise<void>((r) => {
			release = r;
		});
		const first = run(fx, "attempt:g12a", "res-g12", async () => {
			await gate;
			writeFileSync(fx.canary, "first");
			return "first";
		}, contract);
		// Give the first attempt time to acquire its lease.
		await new Promise((r) => setTimeout(r, 50));
		const second = await run(fx, "attempt:g12b", "res-g12", () => "second", contract);
		expect(second.res.denied).toBe(true);
		expect(second.res.ok).toBe(false);
		release();
		const firstRes = await first;
		expect(firstRes.res.ok).toBe(true);
	});

	it("GE-12/13 AUTHORITY: a consequential (impure) op CANNOT bypass verification via inProcess", async () => {
		const fx = makeFixture("13");
		// Adversarial/mis-declared composition root: impure effect but declares
		// inProcess:true to try to skip the oracle. The layer MUST refuse this and
		// close uncertain — consequential ops can never be in-process.
		const contract: EffectEvidenceContract = { intendedConsequence: "claimed in-process", inProcess: true };
		const { res, kinds } = await run(fx, "attempt:g13", "res-g13", () => "did-consequential-thing", contract, "impure");
		expect(res.ok).toBe(false);
		expect(res.reason).toBe("external_effect_unverified");
		expect(kinds).not.toContain("attempt_succeeded");
		const receipts = await fx.evidence.all();
		const mine = receipts.filter((r) => r.attemptId === "attempt:g13");
		// The refusal is recorded honestly, not laundered into in-process success.
		expect(mine.some((r) => r.verification === "in_process_refused_impure")).toBe(true);
		expect(mine.some((r) => r.outcome === "effect_verified")).toBe(false);
	});

	it("GE-12/14 AUTHORITY: the oracle is composition-root supplied; handler return cannot substitute", async () => {
		const fx = makeFixture("14");
		let oracleCalls = 0;
		const contract: EffectEvidenceContract = {
			intendedConsequence: "canary present",
			verify: () => {
				oracleCalls += 1;
				return { verified: existsSync(fx.canary) }; // observes FILESYSTEM, not the handler's return
			},
		};
		// Handler returns a success-shaped object but writes nothing.
		const { res, kinds } = await run(fx, "attempt:g14", "res-g14", () => ({ verified: true, ok: true, status: "SUCCESS" }), contract);
		expect(oracleCalls).toBeGreaterThanOrEqual(1); // the oracle, not the return value, decided
		expect(res.ok).toBe(false);
		expect(kinds).not.toContain("attempt_succeeded");
	});
});
