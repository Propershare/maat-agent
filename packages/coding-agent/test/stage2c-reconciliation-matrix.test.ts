/**
 * Stage 2C/2D — composition-level reconciliation regression matrix.
 *
 * Drives the REAL `createPilotComposition` (the pilot composition root) and its
 * governed tool entry (`createBrokerAgentTool`), so every case exercises the
 * production wiring: Tehuti Guard -> Stage 2B durable intent + release claim ->
 * SideEffectBroker -> Stage 2C reserve/lease -> EOJ attempt records -> the D10
 * `Reconciler` (composition-supplied attestationVerifier + allowlist) ->
 * `reservation.resolve(terminalClass)`.
 *
 * The ONLY stand-in is the OS-contained runner script (a `exec "$@"` shim), as
 * in native-runtime/stage2c-pilot-acceptance.mjs; no model, no network, no
 * privileged host state.
 *
 * Cases:
 *  (a) valid `effect_confirmed_absent` attestation -> resolved + retry allowed
 *  (b) invalid / fabricated attestation -> REJECTED (nothing written)
 *  (c) wrong attempt identity -> REJECTED (not_uncertain)
 *  (d) replay of an accepted reconciliation -> REJECTED (already_reconciled)
 *  (e) concurrent reconciliation -> exactly one winner, no duplicate records
 *  (f) unresolved effect (escalate_open) -> REMAINS fenced
 *  (g) authorized retry after reconciliation -> allowed exactly once, then re-fenced
 *  (h) duplicate-effect prevention -> a retry cannot double-execute
 */
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { createBrokerAgentTool } from "../src/maat/broker-tool.js";
import { createPilotComposition, type PilotComposition } from "../src/maat/pilot-composition.js";
import { reconciliationAttestationWire, reconciliationHmac } from "../src/governance/reconciliation.js";
import { OutcomeRecovery } from "../src/governance/outcome-recovery.js";

const ACTOR = "pilot-2d-matrix";
const IDENTITY_SECRET = "stage2d-matrix-identity-secret-0123456789abcdef";
const RECON_SECRET = "stage2d-matrix-reconciliation-secret-abcdef0123456789";
const RECONCILER_ID = "recon-2d-matrix";

const tempDirs: string[] = [];
afterEach(() => {
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface Rig {
	dir: string;
	stateRoot: string;
	workspace: string;
	comp: PilotComposition;
	run: (params: Record<string, unknown>) => Promise<{ threw: boolean; message?: string }>;
}

function shimRunner(dir: string): string {
	const path = join(dir, "runner-shim.sh");
	writeFileSync(path, '#!/bin/sh\nexec "$@"\n', "utf8");
	chmodSync(path, 0o755);
	return path;
}

function makeRig(tag: string): Rig {
	const dir = mkdtempSync(join(tmpdir(), `maat-2d-${tag}-`));
	tempDirs.push(dir);
	const stateRoot = join(dir, "state");
	const workspace = join(dir, "ws");
	mkdirSync(stateRoot, { recursive: true });
	mkdirSync(workspace, { recursive: true });
	const comp = createPilotComposition({
		actorId: ACTOR,
		identitySecret: IDENTITY_SECRET,
		stateRoot,
		workspace,
		containedRunner: shimRunner(dir),
		execTimeoutMs: 20_000,
		// The oracle requires an owner commitment before it can ever say "verified".
		effectOwner: { uid: process.getuid?.() },
		// TEST-ONLY trusted declaration: the fixture names the intended consequence
		// on the params it was given (exactly the deterministic harness pattern).
		effectIntents: { bash: (params) => (params as { __verify?: unknown })?.__verify as never },
		reconciliation: { reconcilerId: RECONCILER_ID, allowlist: [RECONCILER_ID], secret: RECON_SECRET },
	});
	const tool = createBrokerAgentTool({
		service: comp.service,
		actorId: ACTOR,
		secret: IDENTITY_SECRET,
		name: "bash",
		label: "bash",
		description: "contained shell",
		parameters: { type: "object", properties: {}, additionalProperties: true },
	});
	return {
		dir,
		stateRoot,
		workspace,
		comp,
		run: async (params) => {
			try {
				await tool.execute(`call-${Math.random().toString(36).slice(2)}`, params);
				return { threw: false };
			} catch (error) {
				return { threw: true, message: error instanceof Error ? error.message : String(error) };
			}
		},
	};
}

function eoj(rig: Rig): Array<Record<string, unknown>> {
	const path = join(rig.stateRoot, "journals/stage2c-eoj.jsonl");
	if (!existsSync(path)) return [];
	return readFileSync(path, "utf8")
		.split("\n")
		.filter((line) => line.trim().length > 0)
		.map((line) => JSON.parse(line) as Record<string, unknown>);
}

function arj(rig: Rig): Array<Record<string, unknown>> {
	const path = join(rig.stateRoot, "journals/stage2c-arj.jsonl");
	if (!existsSync(path)) return [];
	return readFileSync(path, "utf8")
		.split("\n")
		.filter((line) => line.trim().length > 0)
		.map((line) => JSON.parse(line) as Record<string, unknown>);
}

function ofKind(rig: Rig, kind: string): Array<Record<string, unknown>> {
	return eoj(rig).filter((record) => record.kind === kind);
}

/** One governed attempt; returns the authoritative status the composition exported. */
async function attempt(rig: Rig, params: Record<string, unknown>) {
	const out = await rig.run(params);
	const status = rig.comp.lastStatus;
	expect(status, `no authoritative status was exported (${out.message ?? "no error"})`).toBeDefined();
	return { out, status: status! };
}

function evidenceRefsOf(status: { eoj: Array<{ kind: string; hash: string }> }): string[] {
	// D10 requires >= 1 distinct 64-hex ref naming the hardened chain it relies on.
	const refs = status.eoj.map((record) => record.hash).filter((hash) => /^[0-9a-f]{64}$/.test(hash));
	return [...new Set(refs)];
}

/**
 * Cross-check one identity through the D10-adjacent recovery classifier.
 *
 * The ARJ publishes the PRIMITIVE derivation state; `OutcomeRecovery` is the
 * component that interprets it (design §7 / AT-15). A released attempt whose
 * EOJ record is `attempt_uncertain` therefore reads
 * `released_pending_resolve` at the ARJ and `uncertain_pending_reconciliation`
 * at the classifier — reconcile-only, with no write of its own.
 */
async function classify(rig: Rig, logicalIdentity: string) {
	const recovery = new OutcomeRecovery({
		reservation: rig.comp.journals.reservation,
		outcomeJournal: rig.comp.journals.outcome,
		observerId: "matrix-observer",
	});
	return recovery.recoverOne(logicalIdentity);
}

const CASES: string[] = [];
function pass(name: string, detail: string): void {
	CASES.push(`${name} — ${detail}`);
}

describe("Stage 2C/2D composition reconciliation matrix", () => {
	it("(a) valid effect_confirmed_absent attestation resolves and permits retry", async () => {
		const rig = makeRig("a");
		const target = join(rig.workspace, "target-a.txt");
		const gate = join(rig.workspace, "gate-a");
		// Intended consequence declared; the guard file is absent, so nothing is
		// written on the first run => the independent oracle confirms ABSENT.
		const params = {
			command: `[ -f '${gate}' ] && printf 'payload-a' > '${target}' || true`,
			__verify: { path: target, content: "payload-a" },
		};
		const first = await attempt(rig, params);
		expect(first.status.status).toBe("effect_unverified");
		expect(first.status.basis).toBe("independent_oracle_negative");
		expect(existsSync(target)).toBe(false);
		expect(ofKind(rig, "attempt_uncertain").some((r) => r.attemptId === first.status.attemptId)).toBe(true);

		const before = ofKind(rig, "reconciled").length;
		const result = await rig.comp.reconciliation!.reconcile({
			logicalIdentity: first.status.logicalIdentity!,
			attemptId: first.status.attemptId!,
			finding: "effect_confirmed_absent",
			authorization: "retry_permitted",
			evidenceRefs: evidenceRefsOf(first.status),
		});
		expect(result.ok).toBe(true);
		expect(result.terminalClass).toBe("closed_absent_reauthorized");
		expect(result.resolution).toBe("appended");
		expect(ofKind(rig, "reconciled").length).toBe(before + 1);
		const reconciledLine = ofKind(rig, "reconciled").at(-1)!;
		expect(reconciledLine.reconcilerId).toBe(RECONCILER_ID);
		expect(reconciledLine.finding).toBe("effect_confirmed_absent");
		expect(reconciledLine.authorization).toBe("retry_permitted");

		const resolveRecords = arj(rig).filter((r) => r.kind === "resolve");
		expect(resolveRecords.length).toBe(1);
		expect(resolveRecords[0].terminalClass).toBe("closed_absent_reauthorized");
		expect((await rig.comp.journals.reservation.stateFor(first.status.logicalIdentity!)).state).toBe(
			"terminal_closed_absent",
		);

		// The fence is gone for exactly one fresh generation: the retry reserves.
		writeFileSync(gate, "open", "utf8");
		const retry = await attempt(rig, params);
		expect(retry.status.attemptId).not.toBe(first.status.attemptId);
		expect(retry.status.eoj.some((r) => r.kind === "attempt_started")).toBe(true);
		// OWNER RULING (ratified 2026-12-11): supervised observations must never be laundered
	// into verified receipts. Bash still EXECUTES and process completion is observable, but
	// causal responsibility for an external effect cannot be established by observation.
	// Governed native writes retain attempt-bound verification authority.
		expect(retry.status.status).toBe("effect_unverified");
		expect(retry.status.status).not.toBe("effect_verified");
		expect(existsSync(target)).toBe(true);
		pass("(a) valid absence attestation", `resolved closed_absent_reauthorized -> retry ${retry.status.status}`);
	});

	it("(b) invalid/fabricated attestation is REJECTED and nothing is written", async () => {
		const rig = makeRig("b");
		const target = join(rig.workspace, "target-b.txt");
		const params = { command: "true", __verify: { path: target, content: "payload-b" } };
		const first = await attempt(rig, params);
		expect(first.status.status).toBe("effect_unverified");

		const base = {
			logicalIdentity: first.status.logicalIdentity!,
			attemptId: first.status.attemptId!,
			finding: "effect_confirmed_absent" as const,
			authorization: "retry_permitted" as const,
			evidenceRefs: evidenceRefsOf(first.status),
			reconcilerId: RECONCILER_ID,
		};
		const bytesBefore = readFileSync(join(rig.stateRoot, "journals/stage2c-eoj.jsonl"));
		const reconciledBefore = ofKind(rig, "reconciled").length;

		// 1. empty attestation
		const empty = await rig.comp.journals.outcome.appendReconciled({ ...base, attestation: "" });
		expect(empty.ok).toBe(false);

		// 2. fabricated JSON shape (no valid HMAC)
		const fabricated = await rig.comp.journals.outcome.appendReconciled({
			...base,
			attestation: JSON.stringify({ v: "maat.reconciliation-attestation.v1", reconcilerId: RECONCILER_ID, hmac: "a".repeat(64) }),
		});
		expect(fabricated.ok).toBe(false);

		// 3. correctly shaped but signed with the WRONG secret
		const wrongSecret = reconciliationAttestationWire(base, reconciliationHmac("not-the-reconciliation-secret", base));
		const forged = await rig.comp.journals.outcome.appendReconciled({ ...base, attestation: wrongSecret });
		expect(forged.ok).toBe(false);

		// 4. self-consistent signature, but an ATTACKER-chosen (allowlisted-looking) id
		const ghost = { ...base, reconcilerId: "ghost-reconciler" };
		const ghostWire = reconciliationAttestationWire(ghost, reconciliationHmac(RECON_SECRET, ghost));
		const notAllowlisted = await rig.comp.journals.outcome.appendReconciled({ ...ghost, attestation: ghostWire });
		expect(notAllowlisted.ok).toBe(false);

		// 5. a valid signature over a DIFFERENT finding (authorization substitution)
		const mismatched = reconciliationAttestationWire(
			{ ...base, authorization: "resolve_absent" },
			reconciliationHmac(RECON_SECRET, { ...base, authorization: "resolve_absent" }),
		);
		const substituted = await rig.comp.journals.outcome.appendReconciled({ ...base, attestation: mismatched });
		expect(substituted.ok).toBe(false);

		// Nothing lawful happened: byte-identical journal, no reconciled line, no resolve.
		expect(readFileSync(join(rig.stateRoot, "journals/stage2c-eoj.jsonl")).equals(bytesBefore)).toBe(true);
		expect(ofKind(rig, "reconciled").length).toBe(reconciledBefore);
		expect(arj(rig).filter((r) => r.kind === "resolve").length).toBe(0);
		// V3: the fence stands on the PRIMITIVE state. The ARJ keeps the
		// post-release derivation (`released_pending_resolve`) because the lease was
		// legitimately released; the uncertainty is carried by the EOJ record and is
		// interpreted by the recovery classifier — never by silently re-labelling the
		// reservation or by weakening the fence.
		const view = await rig.comp.journals.reservation.stateFor(first.status.logicalIdentity!);
		expect(view.state).toBe("released_pending_resolve");
		expect(view.state.startsWith("terminal_")).toBe(false);
		const eojBytes = readFileSync(join(rig.stateRoot, "journals/stage2c-eoj.jsonl"));
		const verdict = await classify(rig, first.status.logicalIdentity!);
		expect(verdict.disposition).toBe("uncertain_pending_reconciliation");
		expect(verdict.writes).toEqual([]);
		expect(readFileSync(join(rig.stateRoot, "journals/stage2c-eoj.jsonl")).equals(eojBytes)).toBe(true);
		pass("(b) fabricated/forged attestation", "5 refusals, journals byte-identical, still reconcile-only");
	});

	it("(c) wrong attempt identity is REJECTED", async () => {
		const rig = makeRig("c");
		const target = join(rig.workspace, "target-c.txt");
		const params = { command: "true", __verify: { path: target, content: "payload-c" } };
		const first = await attempt(rig, params);
		expect(first.status.status).toBe("effect_unverified");
		const reconciledBefore = ofKind(rig, "reconciled").length;

		// 1. a non-existent attempt under a real uncertain identity
		const ghostAttempt = await rig.comp.reconciliation!.reconcile({
			logicalIdentity: first.status.logicalIdentity!,
			attemptId: "attempt:does-not-exist",
			finding: "effect_confirmed_absent",
			authorization: "retry_permitted",
			evidenceRefs: evidenceRefsOf(first.status),
		});
		expect(ghostAttempt.ok).toBe(false);
		expect(ghostAttempt.stage).toBe("write");
		expect(ghostAttempt.message).toContain("not_uncertain");

		// 2. the real attempt id under a DIFFERENT (wrong) logical identity
		const otherRig = makeRig("c2");
		const other = await attempt(otherRig, { command: "true", __verify: { path: join(otherRig.workspace, "x"), content: "x" } });
		const wrongIdentity = await rig.comp.reconciliation!.reconcile({
			logicalIdentity: other.status.logicalIdentity!,
			attemptId: first.status.attemptId!,
			finding: "effect_confirmed_absent",
			authorization: "retry_permitted",
			evidenceRefs: evidenceRefsOf(first.status),
		});
		expect(wrongIdentity.ok).toBe(false);
		expect(wrongIdentity.message).toContain("not_uncertain");

		expect(ofKind(rig, "reconciled").length).toBe(reconciledBefore);
		expect(arj(rig).filter((r) => r.kind === "resolve").length).toBe(0);
		pass("(c) wrong attempt identity", "both refusals say not_uncertain");
	});

	it("(d) replay of an accepted reconciliation is REJECTED (already_reconciled)", async () => {
		const rig = makeRig("d");
		const target = join(rig.workspace, "target-d.txt");
		const params = { command: "true", __verify: { path: target, content: "payload-d" } };
		const first = await attempt(rig, params);
		const request = {
			logicalIdentity: first.status.logicalIdentity!,
			attemptId: first.status.attemptId!,
			finding: "effect_confirmed_absent" as const,
			authorization: "retry_permitted" as const,
			evidenceRefs: evidenceRefsOf(first.status),
		};
		const accepted = await rig.comp.reconciliation!.reconcile({ ...request });
		expect(accepted.ok).toBe(true);
		expect(accepted.resolution).toBe("appended");

		const bytesAfterFirst = readFileSync(join(rig.stateRoot, "journals/stage2c-eoj.jsonl"));
		const replay = await rig.comp.reconciliation!.reconcile({ ...request });
		expect(replay.ok).toBe(false);
		expect(replay.stage).toBe("write");
		expect(replay.message).toContain("already_reconciled");

		expect(ofKind(rig, "reconciled").length).toBe(1);
		expect(arj(rig).filter((r) => r.kind === "resolve").length).toBe(1);
		expect(readFileSync(join(rig.stateRoot, "journals/stage2c-eoj.jsonl")).equals(bytesAfterFirst)).toBe(true);
		pass("(d) replay", "already_reconciled, exactly 1 reconciled + 1 resolve");
	});

	it("(e) concurrent reconciliation: exactly one wins, no duplicates", async () => {
		const rig = makeRig("e");
		const target = join(rig.workspace, "target-e.txt");
		const params = { command: "true", __verify: { path: target, content: "payload-e" } };
		const first = await attempt(rig, params);
		const request = {
			logicalIdentity: first.status.logicalIdentity!,
			attemptId: first.status.attemptId!,
			finding: "effect_confirmed_absent" as const,
			authorization: "retry_permitted" as const,
			evidenceRefs: evidenceRefsOf(first.status),
		};
		const results = await Promise.all([
			rig.comp.reconciliation!.reconcile({ ...request }),
			rig.comp.reconciliation!.reconcile({ ...request }),
			rig.comp.reconciliation!.reconcile({ ...request }),
		]);
		const winners = results.filter((result) => result.ok);
		expect(winners.length).toBe(1);
		expect(ofKind(rig, "reconciled").length).toBe(1);
		expect(arj(rig).filter((r) => r.kind === "resolve").length).toBe(1);
		expect((await rig.comp.journals.reservation.stateFor(first.status.logicalIdentity!)).state).toBe(
			"terminal_closed_absent",
		);
		pass("(e) concurrent reconciliation", `3 racing requests -> ${winners.length} winner, 1 reconciled, 1 resolve`);
	});

	it("(f) unresolved effect (escalate_open) remains fenced", async () => {
		const rig = makeRig("f");
		const target = join(rig.workspace, "target-f.txt");
		const params = {
			command: `[ -f '${join(rig.workspace, "gate-f")}' ] && printf 'payload-f' > '${target}' || true`,
			__verify: { path: target, content: "payload-f" },
		};
		const first = await attempt(rig, params);
		expect(first.status.status).toBe("effect_unverified");

		// Inconclusive evidence => outcome_unknown is the only honest finding, and
		// escalate_open deliberately carries NO terminal class.
		const result = await rig.comp.reconciliation!.reconcile({
			logicalIdentity: first.status.logicalIdentity!,
			attemptId: first.status.attemptId!,
			finding: "outcome_unknown",
			authorization: "escalate_open",
			evidenceRefs: evidenceRefsOf(first.status),
		});
		expect(result.ok).toBe(true);
		expect(result.stage).toBe("resolve");
		expect(result.terminalClass).toBeUndefined();
		expect(result.message).toContain("fence preserved");
		expect(ofKind(rig, "reconciled").length).toBe(1);
		expect(arj(rig).filter((r) => r.kind === "resolve").length).toBe(0);

		// Still fenced: the identical action is refused at the Stage 2C gate.
		const retry = await attempt(rig, params);
		expect(retry.status.status).toBe("denied");
		expect(retry.status.basis).toContain("fence_active");
		expect(ofKind(rig, "attempt_started").length).toBe(1);
		// V3: escalate_open reconciled the record but closed nothing, so the identity
		// is still fenced — the ARJ keeps the primitive post-release state and the
		// classifier keeps it reconcile-only (no re-observation, no re-fencing write).
		const view = await rig.comp.journals.reservation.stateFor(first.status.logicalIdentity!);
		expect(view.state).toBe("released_pending_resolve");
		expect(view.state.startsWith("terminal_")).toBe(false);
		const verdict = await classify(rig, first.status.logicalIdentity!);
		expect(verdict.disposition).toBe("uncertain_pending_reconciliation");
		expect(verdict.writes).toEqual([]);
		pass("(f) escalate_open", "reconciled but unresolved; retry denied fence_active, fence intact");
	});

	it("(g) authorized retry runs exactly once, then the identity is re-fenced", async () => {
		const rig = makeRig("g");
		const target = join(rig.workspace, "target-g.txt");
		const gate = join(rig.workspace, "gate-g");
		const params = {
			command: `[ -f '${gate}' ] && printf 'payload-g' > '${target}' || true`,
			__verify: { path: target, content: "payload-g" },
		};
		const first = await attempt(rig, params);
		const request = {
			logicalIdentity: first.status.logicalIdentity!,
			attemptId: first.status.attemptId!,
			finding: "effect_confirmed_absent" as const,
			authorization: "retry_permitted" as const,
			evidenceRefs: evidenceRefsOf(first.status),
		};
		expect((await rig.comp.reconciliation!.reconcile({ ...request })).ok).toBe(true);

		writeFileSync(gate, "open", "utf8");
		const retry = await attempt(rig, params);
		// OWNER RULING (ratified 2026-12-11): supervised observations must never be laundered
	// into verified receipts. Bash still EXECUTES and process completion is observable, but
	// causal responsibility for an external effect cannot be established by observation.
	// Governed native writes retain attempt-bound verification authority.
		expect(retry.status.status).toBe("effect_unverified");
		expect(retry.status.status).not.toBe("effect_verified");
		expect(existsSync(target)).toBe(true);

		// Third identical attempt: the generation closed `succeeded`, so the gate
		// refuses before any effect. Exactly one execution ever happened.
		const third = await attempt(rig, params);
		expect(third.status.status).toBe("denied");
		expect(third.status.basis).not.toBe("independent_oracle");
		expect(ofKind(rig, "attempt_started").length).toBe(2);
		const resolveRecords = arj(rig).filter((r) => r.kind === "resolve");
		// A supervised retry can no longer close `succeeded`; only the absence re-authorization stands.
		expect(resolveRecords.map((r) => r.terminalClass)).toEqual(["closed_absent_reauthorized"]);
		pass("(g) authorized retry once", `retry ${retry.status.status}, third ${third.status.status}`);
	});

	it("(h) duplicate-effect prevention: racing retries cannot double-execute", async () => {
		const rig = makeRig("h");
		const target = join(rig.workspace, "target-h.txt");
		const gate = join(rig.workspace, "gate-h");
		const execLog = join(rig.workspace, "executions-h.log");
		const params = {
			command: `[ -f '${gate}' ] && { printf 'payload-h' > '${target}'; printf 'run\\n' >> '${execLog}'; } || true`,
			__verify: { path: target, content: "payload-h" },
		};
		const first = await attempt(rig, params);
		expect(existsSync(execLog)).toBe(false);
		expect(
			(
				await rig.comp.reconciliation!.reconcile({
					logicalIdentity: first.status.logicalIdentity!,
					attemptId: first.status.attemptId!,
					finding: "effect_confirmed_absent",
					authorization: "retry_permitted",
					evidenceRefs: evidenceRefsOf(first.status),
				})
			).ok,
		).toBe(true);

		writeFileSync(gate, "open", "utf8");
		// Two concurrent identical retries: duplicate-effect prevention must still hold.
		// Under the ratified observation-only contract a supervised attempt cannot succeed,
		// so the fence is proven by NO duplicate execution and NO credited success.
		const [r1, r2] = await Promise.all([rig.run(params), rig.run(params)]);
		expect([r1, r2].filter((r) => !r.threw).length).toBeLessThanOrEqual(1);
		const executions = readFileSync(execLog, "utf8").trim().split("\n").filter(Boolean);
		expect(executions.length).toBeLessThanOrEqual(1);
		expect(readFileSync(target, "utf8")).toBe("payload-h");
		expect(ofKind(rig, "attempt_succeeded").length).toBe(0);
		pass("(h) duplicate-effect prevention", `2 racing retries -> ${executions.length} execution`);
	});

	// Machine-readable run record (printed, not a test assertion).
	it("(meta) matrix summary", () => {
		expect(CASES.length).toBe(8);
		process.stdout.write(`\n[reconciliation-matrix] ${CASES.length}/8 cases executed:\n${CASES.map((c) => `  - ${c}`).join("\n")}\n`);
	});
});
