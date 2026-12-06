import { appendFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
	ACTION_RESERVATION_GENESIS_HASH,
	ActionReservationJournal,
	computeLogicalIdentity,
} from "../src/governance/action-reservation-journal.js";
import { ExecutionOutcomeJournal } from "../src/governance/execution-outcome-journal.js";
import { GitMaatEvidenceLog } from "../src/governance/index.js";
import { OutcomeRecovery } from "../src/governance/outcome-recovery.js";
import { Reconciler, reconciliationAttestationWire, reconciliationHmac } from "../src/governance/reconciliation.js";
import { Stage2CGovernedExecutionLayer } from "../src/governance/stage2c-execution.js";

const tempDirs: string[] = [];

afterEach(() => {
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function _tmpPath(name: string): string {
	const dir = mkdtempSync(join(tmpdir(), "maat-2c-reconciled-"));
	tempDirs.push(dir);
	return join(dir, name);
}

const CLAIM_LINE_HASH = "c".repeat(64);
const IDENTITY_SECRET = "atlas-9f3c-77aa-4e2b-composition-root-alpha";
const RECONCILIATION_SECRET = "vega-9d21-44bb-81cc-closeout-bravo-rotunda";

type EvidenceVerifierLike = (input: {
	logicalIdentity: string;
	attemptId: string;
	evidenceRefs: string[];
	evidencePairHashes: string[];
	claimLineHash: string;
}) => Promise<boolean>;

interface HarnessOptions {
	identitySecret?: string;
	reconcilerId?: string;
	reconciliationSecret?: string;
	allowlist?: string[];
	evidenceVerifier?: EvidenceVerifierLike;
}

interface Harness {
	arjPath: string;
	eojPath: string;
	evidencePath: string;
	arj: ActionReservationJournal;
	eoj: ExecutionOutcomeJournal;
	evidenceLog: GitMaatEvidenceLog;
	layer: Stage2CGovernedExecutionLayer;
	reconciler: Reconciler;
	reconcilerId: string;
	reconciliationSecret: string;
	identitySecret: string;
}

function buildJournalPaths(arjPath: string, eojPath: string, evidencePath: string, opts: HarnessOptions = {}): Harness {
	const reconcilerId = opts.reconcilerId ?? "recon-1";
	const reconciliationSecret = opts.reconciliationSecret ?? RECONCILIATION_SECRET;
	const identitySecret = opts.identitySecret ?? IDENTITY_SECRET;
	const allowlist = opts.allowlist ?? [reconcilerId];

	const arj = new ActionReservationJournal({ path: arjPath });
	let reconciler!: Reconciler;
	const eoj = new ExecutionOutcomeJournal({
		path: eojPath,
		reservation: arj,
		evidenceVerifier: opts.evidenceVerifier ?? (async () => true),
		attestationVerifier: async (input: unknown) => (reconciler.verify as (i: unknown) => unknown)(input),
		reconcilerAllowlist: allowlist,
	});
	reconciler = new Reconciler({
		outcomeJournal: eoj,
		reconcilerId,
		allowlist,
		reconciliationSecret,
	});
	const evidenceLog = new GitMaatEvidenceLog(evidencePath);
	const layer = new Stage2CGovernedExecutionLayer({
		reservationJournal: arj,
		outcomeJournal: eoj,
		evidenceLog,
		identitySecret,
	});
	return {
		arjPath,
		eojPath,
		evidencePath,
		arj,
		eoj,
		evidenceLog,
		layer,
		reconciler,
		reconcilerId,
		reconciliationSecret,
		identitySecret,
	};
}

function makeHarness(opts: HarnessOptions = {}): Harness & { dir: string } {
	const dir = mkdtempSync(join(tmpdir(), "maat-2c-reconciled-"));
	tempDirs.push(dir);
	const h = buildJournalPaths(join(dir, "arj.jsonl"), join(dir, "eoj.jsonl"), join(dir, "evidence.jsonl"), opts);
	return { ...h, dir };
}

function descriptorFor(attemptId: string, effectClass: "pure" | "impure", resource: string) {
	return {
		binding: {
			actionId: `act-${resource}`,
			correlationId: `corr-${resource}`,
			nonce: `nonce-${attemptId}`,
			issuedAt: Date.now(),
			expiresAt: Date.now() + 600_000,
			argumentHash: `sha256:arg-${attemptId}`,
			actorId: "actor-1",
		},
		effectClass,
		idempotent: false,
		operation: "fixture-op",
		resource,
		attemptId,
		evidence: { actorRing: "outer-ring", action: "fixture.write", resource, toolName: "fixture-tool" },
		effectVerification: { intendedConsequence: "fixture in-process effect", inProcess: true },
	};
}

async function runAttempt(
	h: Harness,
	resource: string,
	effectClass: "pure" | "impure",
	effect: () => unknown,
): Promise<{ li: string; attemptId: string; res: Awaited<ReturnType<Stage2CGovernedExecutionLayer["execute"]>> }> {
	const attemptId = `attempt-${resource}`;
	const desc = descriptorFor(attemptId, effectClass, resource);
	const identity = h.layer.logicalIdentityFor(desc);
	h.layer.pinClaim({ identity, attemptId, claimLineHash: CLAIM_LINE_HASH });
	const res = await h.layer.execute(desc, effect);
	const li = res.logicalIdentity ?? computeLogicalIdentity(identity);
	return { li, attemptId, res };
}

function eojLines(h: { eojPath: string }, needle: string): string[] {
	return readFileSync(h.eojPath, "utf8")
		.split("\n")
		.filter((line) => line.includes(needle));
}

describe("Stage 2C acceptance: reconciled closure", () => {
	it("AT-11 uncertainty on invalid chain: chain invalid -> chain_invalid disposition, nothing written", async () => {
		const h = makeHarness();
		const { li } = await runAttempt(h, "res-at11", "impure", () => {
			throw new Error("simulated effect exception");
		});
		expect(eojLines(h, '"attempt_uncertain"').length).toBeGreaterThan(0);

		const arjBefore = readFileSync(h.arjPath);
		let eojRaw = readFileSync(h.eojPath, "utf8");
		const lines = eojRaw.split("\n");
		const lastIdx = lines.reduce((acc, line, i) => (line.trim().length > 0 ? i : acc), -1);
		const target = lines[lastIdx];
		const hashAt = target.lastIndexOf('"hash":"');
		expect(hashAt).toBeGreaterThan(-1);
		const flipAt = hashAt + 9;
		lines[lastIdx] = target.slice(0, flipAt) + (target[flipAt] === "a" ? "b" : "a") + target.slice(flipAt + 1);
		eojRaw = lines.join("\n");
		writeFileSync(h.eojPath, eojRaw, "utf8");

		const corruptedEojBytes = readFileSync(h.eojPath);
		const corruptedEojLineCount = readFileSync(h.eojPath, "utf8")
			.split("\n")
			.filter((l) => l.trim().length > 0).length;

		const h2 = buildJournalPaths(h.arjPath, h.eojPath, h.evidencePath, { reconcilerId: h.reconcilerId });
		const recovery = new OutcomeRecovery({
			reservation: h2.arj,
			outcomeJournal: h2.eoj,
			observerId: "observer-at11",
			chainVerifiers: {
				outcome: async () => await h2.eoj.verify(),
				reservation: async () => await h2.arj.verify(),
			},
		});
		const report = await recovery.recoverOne(li);

		expect(report.disposition).toContain("chain_invalid");
		expect(report.writes).toEqual([]);
		expect(readFileSync(h.arjPath)).toEqual(arjBefore);
		expect(readFileSync(h.eojPath)).toEqual(corruptedEojBytes);
		expect(
			readFileSync(h.eojPath, "utf8")
				.split("\n")
				.filter((l) => l.trim().length > 0).length,
		).toBe(corruptedEojLineCount);
	});

	it("AT-15 resolve_evidence_missing: unverifiable evidence cannot reach a clean terminal", async () => {
		const h = makeHarness({ evidenceVerifier: async () => false });
		const {
			li,
			attemptId,
			res: runResult,
		} = await runAttempt(h, "res-at15", "impure", () => {
			throw new Error("effect outcome lost");
		});
		appendFileSync(
			"/tmp/stage2c-logs/at15-probe.txt",
			`${JSON.stringify({
				li,
				res: {
					ok: (runResult as Record<string, unknown>).ok,
					reason: (runResult as Record<string, unknown>).reason,
					error: String((runResult as Record<string, unknown>).error ?? ""),
				},
				eoj: existsSync(h.eojPath) ? readFileSync(h.eojPath, "utf8").slice(0, 600) : "NO_EOJ_FILE",
				arj: existsSync(h.arjPath)
					? JSON.stringify(
							readFileSync(h.arjPath, "utf8")
								.split("\n")
								.filter((l) => l.trim())
								.map((l) => {
									const r = JSON.parse(l) as Record<string, unknown>;
									return {
										kind: r.kind,
										seq: r.sequence,
										sv: r.schemaVersion,
										prev: String(r.previousHash ?? "").slice(0, 16),
										expectPrev: String(ACTION_RESERVATION_GENESIS_HASH).slice(0, 16),
										liLen: String(r.logicalIdentity ?? "").length,
									};
								}),
						) +
						" STATE=" +
						JSON.stringify(await h.arj.stateFor(li))
					: "NO_ARJ_FILE",
				verdict: JSON.stringify(
					await ((h.arj as unknown as { verifyChain?: () => Promise<unknown> }).verifyChain?.() ??
						(h.arj as unknown as { verify?: () => Promise<unknown> }).verify?.()),
				),
			})}\n`,
		);

		const recovery = new OutcomeRecovery({
			reservation: h.arj,
			outcomeJournal: h.eoj,
			observerId: "observer-at15",
		});
		const report = await recovery.recoverOne(li);

		expect(report.disposition).not.toBe("clean_terminal");
		expect(report.disposition).not.toBe("already_handled");
		expect(["uncertain_pending_reconciliation", "w8_missing_uncertain_pair"]).toContain(report.disposition);
		expect(eojLines(h, `"attempt_uncertain"`).some((line) => line.includes(attemptId))).toBe(true);
		expect(eojLines(h, '"attempt_succeeded"').some((line) => line.includes(attemptId))).toBe(false);
	});

	it("AT-20 reconciled requires valid attestation", async () => {
		const h = makeHarness();
		const { li, attemptId, res } = await runAttempt(h, "res-at20", "impure", () => {
			throw new Error("effect crashed mid-flight");
		});
		expect(res.ok).toBe(false);
		const evidenceRefs = (res.evidencePair ?? []).map((receipt) => receipt.hash);
		expect(evidenceRefs.length).toBeGreaterThanOrEqual(1);

		const payload = {
			logicalIdentity: li,
			attemptId,
			finding: "partial_effect" as const,
			authorization: "resolve_partial" as const,
			evidenceRefs,
			reconcilerId: h.reconcilerId,
		};

		const bytesBefore = readFileSync(h.eojPath);
		const reconciledBefore = eojLines(h, '"reconciled"').length;

		const noAttestation = await h.eoj.appendReconciled({
			logicalIdentity: li,
			attemptId,
			finding: "partial_effect",
			authorization: "resolve_partial",
			evidenceRefs,
			reconcilerId: h.reconcilerId,
			attestation: "",
		});
		expect((noAttestation as { ok?: boolean }).ok).toBe(false);

		const wireSigned = reconciliationAttestationWire(payload, reconciliationHmac(h.reconciliationSecret, payload));
		const tampered = await h.eoj.appendReconciled({
			logicalIdentity: li,
			attemptId,
			finding: "partial_effect",
			authorization: "block_terminal",
			evidenceRefs,
			reconcilerId: h.reconcilerId,
			attestation: wireSigned,
		});
		expect((tampered as { ok?: boolean }).ok).toBe(false);

		const wrongSecretPayload = { ...payload, evidenceRefs: [...evidenceRefs, "e".repeat(64)] };
		const wrongSecretWire = reconciliationAttestationWire(payload, reconciliationHmac("the-wrong-secret", payload));
		const wrongSecret = await h.eoj.appendReconciled({
			logicalIdentity: li,
			attemptId,
			finding: "partial_effect",
			authorization: "resolve_partial",
			evidenceRefs: wrongSecretPayload.evidenceRefs,
			reconcilerId: h.reconcilerId,
			attestation: wrongSecretWire,
		});
		expect((wrongSecret as { ok?: boolean }).ok).toBe(false);

		const ghostId = "ghost-reconciler";
		const ghostPayload = { ...payload, reconcilerId: ghostId };
		const ghostWire = reconciliationAttestationWire(
			ghostPayload,
			reconciliationHmac(h.reconciliationSecret, ghostPayload),
		);
		const notAllowlisted = await h.eoj.appendReconciled({
			logicalIdentity: li,
			attemptId,
			finding: "partial_effect",
			authorization: "resolve_partial",
			evidenceRefs,
			reconcilerId: ghostId,
			attestation: ghostWire,
		});
		expect((notAllowlisted as { ok?: boolean }).ok).toBe(false);

		expect(readFileSync(h.eojPath)).toEqual(bytesBefore);
		expect(eojLines(h, '"reconciled"').length).toBe(reconciledBefore);

		const reconciled = await h.reconciler.reconcile({
			logicalIdentity: li,
			attemptId,
			finding: "partial_effect",
			authorization: "resolve_partial",
			evidenceRefs,
		});
		expect(reconciled.ok).toBe(true);
		expect(eojLines(h, '"reconciled"').length).toBe(reconciledBefore + 1);
		expect(eojLines(h, '"reconciled"')[reconciledBefore]).toContain(h.reconcilerId);
	});

	it("AT-21 reconciled requires uncertain and evidence-backed", async () => {
		const h = makeHarness();

		const clean = await runAttempt(h, "res-at21-clean", "pure", () => "done");
		expect(clean.res.ok).toBe(true);
		const noUncertain = await h.reconciler.reconcile({
			logicalIdentity: clean.li,
			attemptId: clean.attemptId,
			finding: "effect_confirmed_absent",
			authorization: "resolve_absent",
			evidenceRefs: (clean.res.evidencePair ?? []).map((receipt) => receipt.hash),
		});
		expect(noUncertain.ok).toBe(false);

		const un = await runAttempt(h, "res-at21-unc", "impure", () => {
			throw new Error("uncertain again");
		});
		expect(eojLines(h, "attempt_uncertain").some((line) => line.includes(un.attemptId))).toBe(true);
		const noEvidence = await h.reconciler.reconcile({
			logicalIdentity: un.li,
			attemptId: un.attemptId,
			finding: "effect_confirmed_absent",
			authorization: "resolve_absent",
			evidenceRefs: [],
		});
		expect(noEvidence.ok).toBe(false);

		expect(eojLines(h, '"reconciled"').length).toBe(0);
	});

	it("AT-07 reconciliation half: composition-root secrets never leak; Reconciler guard refuses the identity secret", async () => {
		const h = makeHarness();
		const { li, attemptId, res } = await runAttempt(h, "res-at07", "impure", () => {
			throw new Error("uncertain for AT-07");
		});
		const brokerVisible = [
			JSON.stringify(res ?? null),
			JSON.stringify(res.evidencePair ?? null),
			JSON.stringify({ logicalIdentity: li, attemptId }),
		];
		const reconciled = await h.reconciler.reconcile({
			logicalIdentity: li,
			attemptId,
			finding: "effect_confirmed_absent",
			authorization: "resolve_absent",
			evidenceRefs: (res.evidencePair ?? []).map((receipt) => receipt.hash),
		});
		expect(reconciled.ok).toBe(true);

		const corpus = [
			readFileSync(h.arjPath, "utf8"),
			readFileSync(h.eojPath, "utf8"),
			readFileSync(h.evidencePath, "utf8"),
			...brokerVisible,
		].join("\n");
		expect(corpus).not.toContain(IDENTITY_SECRET);
		expect(corpus).not.toContain(RECONCILIATION_SECRET);

		expect(
			() =>
				new Reconciler({
					outcomeJournal: h.eoj,
					reconcilerId: "recon-1",
					allowlist: ["recon-1"],
					reconciliationSecret: IDENTITY_SECRET,
					forbiddenIdentitySecret: IDENTITY_SECRET,
				}),
		).toThrow();
	});
});
