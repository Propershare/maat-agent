/**
 * Stage 2D — the WIRED reconciler (D10) against disposable fixture journals.
 *
 * Every case drives the REAL `createPilotComposition` composition root end to
 * end: Tehuti Guard -> Stage 2B durable intent -> SideEffectBroker -> Stage 2C
 * reserve/lease -> EOJ attempt records -> the composition-supplied
 * `attestationVerifier` (the accepted `Reconciler`) -> `reservation.resolve`.
 * The only stand-ins are the OS-contained runner (an `exec "$@"` shim) and the
 * temp state root. No model, no network, no live journal, no privileged state.
 *
 * The five properties this file exists to pin:
 *   1. a genuinely ABSENT effect resolves through the wired path, and the
 *      identity is closed — it is NOT retried;
 *   2. a genuinely PRESENT effect is never retried and never re-labelled absent;
 *   3. an UNRESOLVED effect (escalate_open) stays fenced;
 *   4. a fabricated/invalid attestation is rejected and nothing is written;
 *   5. NO code path clears a fence without an attestation — asserted by trying
 *      every exposed surface, including a composition with no reconciler wired
 *      and a perfectly signed attestation it must still refuse.
 */
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { computeLogicalIdentity } from "../src/governance/action-reservation-journal.js";
import { OutcomeRecovery } from "../src/governance/outcome-recovery.js";
import { reconciliationAttestationWire, reconciliationHmac } from "../src/governance/reconciliation.js";
import { createBrokerAgentTool } from "../src/maat/broker-tool.js";
import { createPilotComposition, type PilotComposition } from "../src/maat/pilot-composition.js";
import {
	loadTrustedReconciliation,
	RECONCILER_FILE_ENV,
	RECONCILER_SECRET_FILE_ENV,
} from "../src/maat/reconciliation-config.js";

const ACTOR = "pilot-2d-wired";
const IDENTITY_SECRET = "stage2d-wired-identity-secret-0123456789abcdef";
const RECON_SECRET = "stage2d-wired-reconciliation-secret-abcdef0123456789";
const RECONCILER_ID = "recon-2d-wired";
/** 64 hex, distinct — the shape D10 requires of an evidenceRef. */
const EVIDENCE_A = "a".repeat(64);
const EVIDENCE_B = "b".repeat(64);

const tempDirs: string[] = [];
afterEach(() => {
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tmpDir(tag: string): string {
	const dir = mkdtempSync(join(tmpdir(), `maat-2d-wired-${tag}-`));
	tempDirs.push(dir);
	return dir;
}

function shimRunner(dir: string): string {
	const path = join(dir, "runner-shim.sh");
	writeFileSync(path, '#!/bin/sh\nexec "$@"\n', "utf8");
	chmodSync(path, 0o755);
	return path;
}

interface Rig {
	dir: string;
	stateRoot: string;
	workspace: string;
	comp: PilotComposition;
	run: (params: Record<string, unknown>) => Promise<{ threw: boolean; message?: string }>;
}

/**
 * `withReconciler: false` builds the SAME composition without a reconciliation
 * option — the exact shape the SDK produces when the trusted loader failed.
 */
function makeRig(tag: string, opts: { withReconciler?: boolean } = {}): Rig {
	const dir = tmpDir(tag);
	const stateRoot = join(dir, "state");
	const workspace = join(dir, "ws");
	mkdirSync(workspace, { recursive: true });
	const comp = createPilotComposition({
		actorId: ACTOR,
		identitySecret: IDENTITY_SECRET,
		stateRoot,
		workspace,
		containedRunner: shimRunner(dir),
		execTimeoutMs: 20_000,
		effectOwner: { uid: process.getuid?.() },
		effectIntents: { bash: (params) => (params as { __verify?: unknown })?.__verify as never },
		...(opts.withReconciler === false
			? {}
			: { reconciliation: { reconcilerId: RECONCILER_ID, allowlist: [RECONCILER_ID], secret: RECON_SECRET } }),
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

function readJsonl(path: string): Array<Record<string, unknown>> {
	if (!existsSync(path)) return [];
	return readFileSync(path, "utf8")
		.split("\n")
		.filter((line) => line.trim().length > 0)
		.map((line) => JSON.parse(line) as Record<string, unknown>);
}

const eojPath = (rig: Rig) => join(rig.stateRoot, "journals/stage2c-eoj.jsonl");
const arjPath = (rig: Rig) => join(rig.stateRoot, "journals/stage2c-arj.jsonl");
const eojOf = (rig: Rig) => readJsonl(eojPath(rig));
const arjOf = (rig: Rig) => readJsonl(arjPath(rig));
const ofKind = (rig: Rig, kind: string) => eojOf(rig).filter((record) => record.kind === kind);

interface Attempt {
	status: NonNullable<PilotComposition["lastStatus"]>;
	message?: string;
}

async function attempt(rig: Rig, params: Record<string, unknown>): Promise<Attempt> {
	const out = await rig.run(params);
	const status = rig.comp.lastStatus;
	expect(status, `no authoritative status exported (${out.message ?? "no error"})`).toBeDefined();
	return { status: status!, message: out.message };
}

/** D10 requires >= 1 distinct 64-hex ref naming the chain the finding rests on. */
function refsOf(status: Attempt["status"]): string[] {
	return [...new Set(status.eoj.map((record) => record.hash).filter((hash) => /^[0-9a-f]{64}$/.test(hash)))];
}

/** One lawful reconciled projection carries the attestation the reconciler minted. */
function attestationOf(rig: Rig, attemptId: string): { reconcilerId: string; hmac: string; wire: string } {
	const projection = arjOf(rig).find(
		(record) => record.kind === "outcome_ref" && record.eojKind === "reconciled" && record.eojAttemptId === attemptId,
	);
	expect(projection, `no reconciled projection for ${attemptId}`).toBeDefined();
	const wire = String(projection!.eojAttestation ?? "");
	expect(wire.length).toBeGreaterThan(0);
	const parsed = JSON.parse(wire) as { v: string; reconcilerId: string; hmac: string };
	expect(parsed.v).toBe("maat.reconciliation-attestation.v1");
	expect(parsed.hmac).toMatch(/^[0-9a-f]{64}$/);
	return { reconcilerId: parsed.reconcilerId, hmac: parsed.hmac, wire };
}

async function classify(rig: Rig, logicalIdentity: string) {
	const recovery = new OutcomeRecovery({
		reservation: rig.comp.journals.reservation,
		outcomeJournal: rig.comp.journals.outcome,
		observerId: "wired-observer",
	});
	return recovery.recoverOne(logicalIdentity);
}

/**
 * An attempt whose intended consequence is legitimately ABSENT: the gate file
 * does not exist, so the command runs and writes nothing, and the independent
 * oracle says so (basis `independent_oracle_negative`).
 */
function absentParams(rig: Rig, name: string) {
	const target = join(rig.workspace, `${name}.txt`);
	return {
		params: {
			command: `[ -f '${join(rig.workspace, `${name}.gate`)}' ] && printf 'payload-${name}' > '${target}' || true`,
			__verify: { path: target, content: `payload-${name}` },
		},
		target,
	};
}

describe("Stage 2D wired reconciliation (composition root + D10 reconciler)", () => {
	it("(1) a genuinely ABSENT attempt resolves through the wired path and is not retried", async () => {
		const rig = makeRig("absent");
		const { params, target } = absentParams(rig, "absent");
		const first = await attempt(rig, params);
		expect(first.status.status).toBe("effect_unverified");
		expect(first.status.basis).toBe("independent_oracle_negative");
		expect(existsSync(target)).toBe(false);
		const attemptId = first.status.attemptId!;
		const logicalIdentity = first.status.logicalIdentity!;
		expect(ofKind(rig, "attempt_uncertain").some((r) => r.attemptId === attemptId)).toBe(true);
		expect(ofKind(rig, "reconciled").length).toBe(0);

		// The wired surface exists (a trusted reconciler was supplied).
		expect(rig.comp.reconciliation).toBeDefined();
		expect(rig.comp.reconciliation!.reconcilerId).toBe(RECONCILER_ID);
		expect(rig.comp.reconciliation!.allowlisted(RECONCILER_ID)).toBe(true);

		const result = await rig.comp.reconciliation!.reconcile({
			logicalIdentity,
			attemptId,
			finding: "effect_confirmed_absent",
			authorization: "resolve_absent",
			evidenceRefs: refsOf(first.status),
		});
		expect(result).toMatchObject({ ok: true, stage: "resolve", terminalClass: "closed_absent" });
		expect(result.resolution).toBe("appended");
		expect(result.eoj?.hash).toMatch(/^[0-9a-f]{64}$/);

		// The EOJ gained exactly one reconciled line, naming this attempt.
		const reconciled = ofKind(rig, "reconciled");
		expect(reconciled.length).toBe(1);
		expect(reconciled[0].attemptId).toBe(attemptId);
		expect(reconciled[0].reconcilerId).toBe(RECONCILER_ID);
		expect(reconciled[0].finding).toBe("effect_confirmed_absent");
		expect(reconciled[0].authorization).toBe("resolve_absent");
		expect(reconciled[0].hash).toBe(result.eoj?.hash);

		// The ARJ gained the attested projection AND the resolve record.
		const attested = attestationOf(rig, attemptId);
		expect(attested.reconcilerId).toBe(RECONCILER_ID);
		const resolve = arjOf(rig).filter((r) => r.kind === "resolve");
		expect(resolve.length).toBe(1);
		expect(resolve[0].attemptId).toBe(attemptId);
		expect(resolve[0].terminalClass).toBe("closed_absent");

		const view = await rig.comp.journals.reservation.stateFor(logicalIdentity);
		expect(view.state).toBe("terminal_closed_absent");

		// Not retried: the same identity refuses a fresh attempt, and the reason is
		// the terminal closure — NOT a live fence, and NOT a silent permission.
		const retry = await attempt(rig, params);
		expect(retry.status.status).toBe("denied");
		expect(retry.status.basis).not.toContain("fence_active");
		expect(retry.status.basis).toContain("generation_closed");
		expect(ofKind(rig, "attempt_started").length).toBe(1);
		expect(existsSync(target)).toBe(false);

		// The recovery classifier now reads a clean terminal and writes nothing.
		const verdict = await classify(rig, logicalIdentity);
		expect(verdict.disposition).toBe("clean_terminal");
		expect(verdict.writes).toEqual([]);
	});

	it("(2) a genuinely PRESENT attempt is never retried and never re-labelled absent", async () => {
		const rig = makeRig("present");
		const target = join(rig.workspace, "present.txt");
		const params = {
			command: `printf 'payload-present' > '${target}'`,
			__verify: { path: target, content: "payload-present" },
		};
		const first = await attempt(rig, params);
		// OWNER RULING (ratified 2026-12-11): supervised observations must never be laundered
	// into verified receipts. Bash still EXECUTES and process completion is observable, but
	// causal responsibility for an external effect cannot be established by observation.
	// Governed native writes retain attempt-bound verification authority.
		expect(first.status.status).toBe("effect_unverified");
		expect(first.status.status).not.toBe("effect_verified");
		const attemptId = first.status.attemptId!;
		const logicalIdentity = first.status.logicalIdentity!;
		// A supervised observation never becomes a credited success.
		expect(ofKind(rig, "attempt_succeeded").some((r) => r.attemptId === attemptId)).toBe(false);
		const bytesBefore = readFileSync(eojPath(rig));
		// Nothing is closed: an uncredited effect leaves the identity pending resolution.
		const resolvesBefore = arjOf(rig).filter((r) => r.kind === "resolve");
		expect(resolvesBefore.map((r) => r.terminalClass)).toEqual([]);

		// A lawful finding for a present effect cannot be turned into a retry: the
		// §8.3 table has no such pair, and it is refused before any write.
		const retryPermitted = await rig.comp.reconciliation!.reconcile({
			logicalIdentity,
			attemptId,
			finding: "effect_confirmed_present",
			authorization: "retry_permitted",
			evidenceRefs: refsOf(first.status),
		});
		expect(retryPermitted.ok).toBe(false);

		// Nor may a closed-terminal attempt be reconciled as absent (I-11/AT-21).
		const asAbsent = await rig.comp.reconciliation!.reconcile({
			logicalIdentity,
			attemptId,
			finding: "effect_confirmed_absent",
			authorization: "resolve_absent",
			evidenceRefs: refsOf(first.status),
		});
		expect(asAbsent.ok).toBe(false);
		expect(ofKind(rig, "reconciled").length).toBe(0);
		// No reconciliation closure was added: the only resolve is still the lawful
		// `succeeded` one the layer wrote, never a re-labelled `closed_absent`.
		const resolvesAfter = arjOf(rig).filter((r) => r.kind === "resolve");
		expect(resolvesAfter.length).toBe(resolvesBefore.length);
		expect(resolvesAfter.map((r) => r.terminalClass)).toEqual([]);
		expect(readFileSync(eojPath(rig)).equals(bytesBefore)).toBe(true);
		expect((await rig.comp.journals.reservation.stateFor(logicalIdentity)).state).toBe("released_pending_resolve");

		// And the identity is closed: there is no second execution.
		const again = await attempt(rig, params);
		expect(again.status.status).toBe("denied");
		expect(ofKind(rig, "attempt_started").length).toBe(1);
		expect(ofKind(rig, "attempt_succeeded").length).toBe(0);
		expect(readFileSync(target, "utf8")).toBe("payload-present");
	});

	it("(3) an UNRESOLVED attempt (escalate_open) stays fenced", async () => {
		const rig = makeRig("unresolved");
		const { params } = absentParams(rig, "unresolved");
		const first = await attempt(rig, params);
		expect(first.status.status).toBe("effect_unverified");
		const attemptId = first.status.attemptId!;
		const logicalIdentity = first.status.logicalIdentity!;

		const result = await rig.comp.reconciliation!.reconcile({
			logicalIdentity,
			attemptId,
			finding: "outcome_unknown",
			authorization: "escalate_open",
			evidenceRefs: refsOf(first.status),
		});
		expect(result.ok).toBe(true);
		expect(result.terminalClass).toBeUndefined();
		expect(result.message).toContain("fence preserved");
		expect(arjOf(rig).filter((r) => r.kind === "resolve").length).toBe(0);

		// Still fenced, at the primitive state AND at the gate.
		const view = await rig.comp.journals.reservation.stateFor(logicalIdentity);
		expect(view.state).toBe("released_pending_resolve");
		expect(view.state.startsWith("terminal_")).toBe(false);
		const retry = await attempt(rig, params);
		expect(retry.status.status).toBe("denied");
		expect(retry.status.basis).toContain("fence_active");
		expect(ofKind(rig, "attempt_started").length).toBe(1);

		const verdict = await classify(rig, logicalIdentity);
		expect(verdict.disposition).toBe("uncertain_pending_reconciliation");
		expect(verdict.writes).toEqual([]);
	});

	it("(4) a fabricated or invalid attestation is rejected and nothing is written", async () => {
		const rig = makeRig("fabricated");
		const { params } = absentParams(rig, "fabricated");
		const first = await attempt(rig, params);
		const attemptId = first.status.attemptId!;
		const logicalIdentity = first.status.logicalIdentity!;
		const base = {
			logicalIdentity,
			attemptId,
			finding: "effect_confirmed_absent" as const,
			authorization: "resolve_absent" as const,
			evidenceRefs: refsOf(first.status),
			reconcilerId: RECONCILER_ID,
		};
		const bytesBefore = readFileSync(eojPath(rig));
		const arjBytesBefore = readFileSync(arjPath(rig));
		const reconciledBefore = ofKind(rig, "reconciled").length;

		// 1. no attestation at all
		expect((await rig.comp.journals.outcome.appendReconciled({ ...base, attestation: "" })).ok).toBe(false);
		// 2. fabricated JSON shape, no valid HMAC
		const fabricated = JSON.stringify({
			v: "maat.reconciliation-attestation.v1",
			reconcilerId: RECONCILER_ID,
			hmac: "a".repeat(64),
		});
		expect((await rig.comp.journals.outcome.appendReconciled({ ...base, attestation: fabricated })).ok).toBe(false);
		// 3. right shape, signed with a secret the reconciler does not hold
		const forged = reconciliationAttestationWire(base, reconciliationHmac("not-the-wired-secret", base));
		expect((await rig.comp.journals.outcome.appendReconciled({ ...base, attestation: forged })).ok).toBe(false);
		// 4. self-consistent signature, attacker-chosen reconciler id
		const ghost = { ...base, reconcilerId: "ghost-reconciler" };
		const ghostWire = reconciliationAttestationWire(ghost, reconciliationHmac(RECON_SECRET, ghost));
		expect((await rig.comp.journals.outcome.appendReconciled({ ...ghost, attestation: ghostWire })).ok).toBe(false);
		// 5. valid signature over a DIFFERENT authorization (substitution)
		const substitutedPayload = { ...base, authorization: "retry_permitted" as const };
		const substitutedWire = reconciliationAttestationWire(
			substitutedPayload,
			reconciliationHmac(RECON_SECRET, substitutedPayload),
		);
		expect((await rig.comp.journals.outcome.appendReconciled({ ...base, attestation: substitutedWire })).ok).toBe(
			false,
		);
		// 6. valid HMAC but bound to a DIFFERENT attempt id
		const otherAttemptPayload = { ...base, attemptId: "attempt:not-this-one:deadbeef" };
		const reboundWire = reconciliationAttestationWire(
			otherAttemptPayload,
			reconciliationHmac(RECON_SECRET, otherAttemptPayload),
		);
		expect((await rig.comp.journals.outcome.appendReconciled({ ...base, attestation: reboundWire })).ok).toBe(false);
		// 7. empty evidence set (D10: a finding must cite the chain)
		const validWire = reconciliationAttestationWire(base, reconciliationHmac(RECON_SECRET, base));
		expect(
			(await rig.comp.journals.outcome.appendReconciled({ ...base, attestation: validWire, evidenceRefs: [] })).ok,
		).toBe(false);

		// Nothing lawful happened: both journals are byte-identical, still fenced.
		expect(readFileSync(eojPath(rig)).equals(bytesBefore)).toBe(true);
		expect(readFileSync(arjPath(rig)).equals(arjBytesBefore)).toBe(true);
		expect(ofKind(rig, "reconciled").length).toBe(reconciledBefore);
		expect(arjOf(rig).filter((r) => r.kind === "resolve").length).toBe(0);
		expect((await rig.comp.journals.reservation.stateFor(logicalIdentity)).state).toBe("released_pending_resolve");
		const retry = await attempt(rig, params);
		expect(retry.status.basis).toContain("fence_active");
	});

	it("(5) NO code path clears a fence without an attestation — asserted by trying", async () => {
		const rig = makeRig("no-attestation");
		const { params } = absentParams(rig, "no-attestation");
		const first = await attempt(rig, params);
		const attemptId = first.status.attemptId!;
		const logicalIdentity = first.status.logicalIdentity!;
		// The identity is derived from the journal's own reserve record — never invented.
		const reserveRecord = arjOf(rig).find((r) => r.kind === "reserve" && r.logicalIdentity === logicalIdentity)!;
		const identity = {
			actorId: String(reserveRecord.actorId),
			operation: String(reserveRecord.operation),
			resource: String(reserveRecord.resource),
			argumentHash: String(reserveRecord.argumentHash),
		};
		expect(computeLogicalIdentity(identity)).toBe(logicalIdentity);
		const eojBytes = readFileSync(eojPath(rig));
		const arjBytes = readFileSync(arjPath(rig));

		// (a) The reservation's own resolve() is not a fence-clearing shortcut: with
		//     no attested projection it refuses every closure class.
		for (const terminalClass of ["closed_absent", "closed_present", "closed_partial", "blocked_terminal"] as const) {
			const denied = await rig.comp.journals.reservation.resolve({ logicalIdentity, attemptId, terminalClass });
			expect(denied.appended).toBe(false);
			expect(denied.reason).toBe("resolve_evidence_missing");
		}
		// (b) Nor can it be re-opened through reserve() on a still-open generation.
		const fence = await rig.comp.journals.reservation.reserve({
			logicalIdentity,
			identity,
			attemptId: "attempt:shortcut:0000",
		});
		expect(fence.appended).toBe(false);
		expect(fence.reason).toBe("fence_active");
		// (c) The reconciler itself refuses a mapping the §8.3 table does not allow.
		const illegal = await rig.comp.reconciliation!.reconcile({
			logicalIdentity,
			attemptId,
			finding: "effect_confirmed_absent",
			authorization: "resolve_present",
			evidenceRefs: [EVIDENCE_A, EVIDENCE_B],
		});
		expect(illegal.ok).toBe(false);
		expect(illegal.stage).toBe("mapping");

		// Nothing above wrote a byte.
		expect(readFileSync(eojPath(rig)).equals(eojBytes)).toBe(true);
		expect(readFileSync(arjPath(rig)).equals(arjBytes)).toBe(true);
		expect((await rig.comp.journals.reservation.stateFor(logicalIdentity)).state).toBe("released_pending_resolve");
	});

	it("(6) with NO trusted reconciler the composition has no reconciliation surface, and even a perfectly signed attestation is refused", async () => {
		const rig = makeRig("no-reconciler", { withReconciler: false });
		const { params, target } = absentParams(rig, "no-reconciler");
		const first = await attempt(rig, params);
		const attemptId = first.status.attemptId!;
		const logicalIdentity = first.status.logicalIdentity!;

		// Fail closed: the authority is simply absent.
		expect(rig.comp.reconciliation).toBeUndefined();
		// The recovery observer is still present (authority-only, never installed),
		// and it can only observe.
		expect(rig.comp.recovery).toBeDefined();

		const base = {
			logicalIdentity,
			attemptId,
			finding: "effect_confirmed_absent" as const,
			authorization: "resolve_absent" as const,
			evidenceRefs: refsOf(first.status),
			reconcilerId: RECONCILER_ID,
		};
		// A cryptographically perfect attestation over this exact attempt — still
		// refused, because no verifier is wired and no reconciler is allowlisted.
		const perfect = reconciliationAttestationWire(base, reconciliationHmac(RECON_SECRET, base));
		const denied = await rig.comp.journals.outcome.appendReconciled({ ...base, attestation: perfect });
		expect(denied.ok).toBe(false);
		expect(String((denied as { message?: string }).message ?? "")).toContain("no attestationVerifier wired");

		expect(ofKind(rig, "reconciled").length).toBe(0);
		expect(arjOf(rig).filter((r) => r.kind === "resolve").length).toBe(0);
		const retry = await attempt(rig, params);
		expect(retry.status.basis).toContain("fence_active");
		expect(existsSync(target)).toBe(false);
	});

	it("(7) the reconciliation authority and the recovery observer are never installed into a session", () => {
		const rig = makeRig("install");
		const installed: Array<Record<string, unknown>> = [];
		rig.comp.installInto({
			installGovernanceComposition: (cfg) => {
				installed.push(cfg as unknown as Record<string, unknown>);
			},
		});
		expect(installed.length).toBe(1);
		// Only service + actorId + signing credential cross the boundary.
		expect(new Set(Object.keys(installed[0]))).toEqual(new Set(["service", "actorId", "secret"]));
		expect(installed[0].secret).toBe(IDENTITY_SECRET);
		// The reconciler's secret and its authority are never part of the installed surface.
		expect(JSON.stringify(installed[0])).not.toContain(RECON_SECRET);
		expect(installed[0]).not.toHaveProperty("reconciliation");
		expect(installed[0]).not.toHaveProperty("recovery");
	});
});

describe("Stage 2D trusted reconciliation loader (fail closed)", () => {
	function writeConfig(dir: string, doc: unknown): string {
		const path = join(dir, "reconciler.json");
		writeFileSync(path, typeof doc === "string" ? doc : JSON.stringify(doc, null, 2), "utf8");
		return path;
	}

	function writeSecret(dir: string, bytes: Buffer | string): string {
		const path = join(dir, "reconciler-secret");
		writeFileSync(path, bytes);
		return path;
	}

	const goodSecret = "s".repeat(48);

	it("missing config => loaded:false, no reconciliation option, never throws", () => {
		const dir = tmpDir("cfg-missing");
		const loaded = loadTrustedReconciliation({ path: join(dir, "nope.json"), secretPath: join(dir, "nope") });
		expect(loaded.loaded).toBe(false);
		expect(loaded.reconciliation).toBeUndefined();
		expect(loaded.warnings.length).toBeGreaterThan(0);
	});

	it("malformed JSON / non-object / empty allowlist / id-not-allowlisted => refuse", () => {
		const dir = tmpDir("cfg-bad");
		const secretPath = writeSecret(dir, `${goodSecret}\n`);
		const cases: unknown[] = [
			"{not json",
			[],
			{ reconcilerId: RECONCILER_ID, allowlist: [] },
			{ reconcilerId: RECONCILER_ID, allowlist: [RECONCILER_ID, ""] },
			{ allowlist: [RECONCILER_ID] },
			{ reconcilerId: "outsider", allowlist: [RECONCILER_ID] },
		];
		for (const doc of cases) {
			const loaded = loadTrustedReconciliation({ path: writeConfig(dir, doc), secretPath });
			expect(loaded.loaded).toBe(false);
			expect(loaded.reconciliation).toBeUndefined();
		}
	});

	it("unusable secret (absent / short / non-printable / equals id) => refuse", () => {
		const dir = tmpDir("cfg-secret");
		const doc = { reconcilerId: RECONCILER_ID, allowlist: [RECONCILER_ID] };
		const configPath = writeConfig(dir, doc);
		const secrets: Array<Buffer | string> = [
			"short\n",
			Buffer.from([0x73, 0x73, 0x73, 0x00, 0x73, ...Array(40).fill(0x73), 0x0a]),
			`${RECONCILER_ID}\n`,
		];
		for (const bytes of secrets) {
			const loaded = loadTrustedReconciliation({ path: configPath, secretPath: writeSecret(dir, bytes) });
			expect(loaded.loaded).toBe(false);
		}
		expect(loadTrustedReconciliation({ path: configPath, secretPath: join(dir, "absent") }).loaded).toBe(false);
	});

	it("valid config + secret: byte-exact key with one trailing newline stripped", () => {
		const dir = tmpDir("cfg-good");
		const configPath = writeConfig(dir, {
			reconcilerId: RECONCILER_ID,
			allowlist: [RECONCILER_ID, "recon-other", RECONCILER_ID],
		});
		const secretPath = writeSecret(dir, Buffer.from(`${goodSecret}\n`, "ascii"));
		const loaded = loadTrustedReconciliation({ path: configPath, secretPath });
		expect(loaded.loaded).toBe(true);
		expect(loaded.reconciliation).toEqual({
			reconcilerId: RECONCILER_ID,
			allowlist: [RECONCILER_ID, "recon-other"],
			secret: goodSecret,
		});
		expect(loaded.reconciliation!.secret).not.toContain("\n");
	});

	it("env overrides are honoured and a failed load wires NO reconciliation into the composition", async () => {
		const dir = tmpDir("cfg-wire");
		const configPath = writeConfig(dir, { reconcilerId: RECONCILER_ID, allowlist: [RECONCILER_ID] });
		// Secret with an embedded NUL: refused, never silently re-encoded.
		const secretPath = writeSecret(dir, Buffer.from([0x73, 0x00, ...Array(48).fill(0x73)]));
		const loaded = loadTrustedReconciliation({
			env: { ...process.env, [RECONCILER_FILE_ENV]: configPath, [RECONCILER_SECRET_FILE_ENV]: secretPath },
		});
		expect(loaded.loaded).toBe(false);
		expect(loaded.reconciliation).toBeUndefined();

		// Exactly what the SDK does: pass the option only when it loaded.
		const rigDir = tmpDir("cfg-wire-rig");
		const stateRoot = join(rigDir, "state");
		const workspace = join(rigDir, "ws");
		mkdirSync(workspace, { recursive: true });
		const comp = createPilotComposition({
			actorId: ACTOR,
			identitySecret: IDENTITY_SECRET,
			stateRoot,
			workspace,
			containedRunner: shimRunner(rigDir),
			...(loaded.reconciliation ? { reconciliation: loaded.reconciliation } : {}),
		});
		expect(comp.reconciliation).toBeUndefined();
	});

	it("a loaded config does wire a working reconciler", async () => {
		const dir = tmpDir("cfg-wire-ok");
		const configPath = writeConfig(dir, { reconcilerId: RECONCILER_ID, allowlist: [RECONCILER_ID] });
		const secretPath = writeSecret(dir, `${RECON_SECRET}\n`);
		const loaded = loadTrustedReconciliation({ path: configPath, secretPath });
		expect(loaded.loaded).toBe(true);

		const rigDir = tmpDir("cfg-wire-ok-rig");
		const stateRoot = join(rigDir, "state");
		const workspace = join(rigDir, "ws");
		mkdirSync(workspace, { recursive: true });
		const comp = createPilotComposition({
			actorId: ACTOR,
			identitySecret: IDENTITY_SECRET,
			stateRoot,
			workspace,
			containedRunner: shimRunner(rigDir),
			reconciliation: loaded.reconciliation!,
		});
		expect(comp.reconciliation?.reconcilerId).toBe(RECONCILER_ID);
	});
});
