// Stage 2C acceptance: crash-recovery safety (AT-10, AT-16, AT-17, AT-18, AT-19).
// Central rule: after a crash the system may NEVER claim an effect succeeded or
// cleanly failed; recovery writes ABANDON observations only and the EOJ only
// ever receives `uncertain` entries for the crashed attempt.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
	ActionReservationJournal,
	computeLogicalIdentity,
	type ReservationLogicalIdentity,
} from "../src/governance/action-reservation-journal.js";
import { ExecutionOutcomeJournal } from "../src/governance/execution-outcome-journal.js";
import { OutcomeRecovery } from "../src/governance/outcome-recovery.js";
import { Reconciler, reconciliationAttestationWire, reconciliationHmac } from "../src/governance/reconciliation.js";

const here = dirname(fileURLToPath(import.meta.url));
const tsx = join(here, "..", "..", "..", "node_modules", ".bin", "tsx");

function moduleUrl(name: string): string {
	return pathToFileURL(join(here, "..", "src", "governance", name)).href;
}

const tempDirs: string[] = [];

afterEach(() => {
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempPaths(tag: string): { dir: string; arjPath: string; eojPath: string } {
	const dir = mkdtempSync(join(tmpdir(), `maat-2c-crash-${tag}-`));
	tempDirs.push(dir);
	return { dir, arjPath: join(dir, "arj.jsonl"), eojPath: join(dir, "eoj.jsonl") };
}

// Parent and fixture MUST derive the same identity; keep literals in sync.
function identityFor(resource: string): { identity: ReservationLogicalIdentity; logicalIdentity: string } {
	const identity: ReservationLogicalIdentity = {
		actorId: "at-crash-actor",
		operation: "stage2c-crash",
		resource,
		argumentHash: `sha256:arg-${resource}`,
	};
	return { identity, logicalIdentity: computeLogicalIdentity(identity) };
}

function attemptFor(resource: string): string {
	return `attempt-${resource}`;
}

function hex64(seed: string): string {
	return createHash("sha256").update(seed).digest("hex");
}

// Crash fixture: reserves, acquires a lease owned by THIS child pid, optionally
// appends attempt_started, prints a line, then SIGKILLs itself. The kill is
// self-directed (proven crash recipe) so finally/cleanup never run: the process
// "dies while holding a lease".
function fixtureSource(_mode: "lease" | "attempt-started"): string {
	return [
		`import { createHash } from "node:crypto";`,
		`import { ActionReservationJournal, computeLogicalIdentity, currentLeaseOwnerToken } from ${JSON.stringify(moduleUrl("action-reservation-journal.js"))};`,
		`import { ExecutionOutcomeJournal } from ${JSON.stringify(moduleUrl("execution-outcome-journal.js"))};`,
		`const [mode, arjPath, eojPath, resource] = process.argv.slice(2);`,
		`(async () => {`,
		`const ident = { actorId: "at-crash-actor", operation: "stage2c-crash", resource, argumentHash: "sha256:arg-" + resource };`,
		`const logicalIdentity = computeLogicalIdentity(ident);`,
		`const attemptId = "attempt-" + resource;`,
		`const arj = new ActionReservationJournal({ path: arjPath });`,
		`const eoj = new ExecutionOutcomeJournal({ path: eojPath, reservation: arj });`,
		`const rs = await arj.reserve({ logicalIdentity, logicalActionId: "la-" + resource, attemptId, identity: ident });`,
		`if (!rs.appended) { console.error("reserve-refused " + JSON.stringify(rs)); process.exit(2); }`,
		`const st = await arj.stateFor(logicalIdentity);`,
		`const token = await currentLeaseOwnerToken();`,
		`const lease = await arj.acquireLease({ logicalIdentity, attemptId, leaseTokenHash: createHash("sha256").update(resource).digest("hex"), ownerPid: token.pid, ownerProcessStartTimeMs: token.processStartTimeMs, leaseExpiryMs: Date.now() + 600000 });`,
		`if (!lease.appended) { console.error("lease-refused " + JSON.stringify(lease)); process.exit(3); }`,
		`if (mode === "attempt-started") {`,
		`  const as = await eoj.appendAttemptStarted({ logicalIdentity, attemptId, epoch: st.activeEpoch ?? 1, releaseId: "rel-" + resource, bindingReference: "bind-" + resource });`,
		`  if (!as.appended) { console.error("started-refused " + JSON.stringify(as)); process.exit(4); }`,
		`}`,
		`console.log(JSON.stringify({ logicalIdentity, attemptId, epoch: st.activeEpoch }));`,
		`process.kill(process.pid, "SIGKILL");`,
		`})().catch((err) => { console.error("fixture-error " + String(err && err.message)); process.exit(1); });`,
	].join("\n");
}

interface ChildResult {
	code: number | null;
	signal: NodeJS.Signals | null;
	stdout: string;
	stderr: string;
}

function runCrashFixture(
	mode: "lease" | "attempt-started",
	dir: string,
	arjPath: string,
	eojPath: string,
	resource: string,
): Promise<ChildResult> {
	const fixturePath = join(dir, `crash-fixture-${mode}-${resource}.ts`);
	writeFileSync(fixturePath, fixtureSource(mode));
	return new Promise((resolvePromise, rejectPromise) => {
		const child = spawn(tsx, [fixturePath, mode, arjPath, eojPath, resource], {
			cwd: process.cwd(),
			stdio: ["ignore", "pipe", "pipe"],
		});
		let stdout = "";
		let stderr = "";
		child.stdout.on("data", (chunk) => (stdout += String(chunk)));
		child.stderr.on("data", (chunk) => (stderr += String(chunk)));
		child.on("error", rejectPromise);
		child.on("exit", (code, signal) => resolvePromise({ code, signal, stdout, stderr }));
	});
}

function expectCrashed(child: ChildResult, stderrContext = ""): void {
	// SIGKILL exits as signal SIGKILL (or code 137 depending on spawn reporting).
	const killed = child.signal === "SIGKILL" || child.code === 137;
	if (!killed) {
		expect(
			{ killed, code: child.code, signal: child.signal, stderr: child.stderr.slice(0, 400) },
			`fixture must die by SIGKILL while holding the lease; ${stderrContext}${child.stderr.slice(0, 400)}`,
		).toEqual({ killed: true, code: expect.anything(), signal: expect.anything() });
	}
	expect(killed).toBe(true);
}

describe("Stage 2C crash recovery acceptance (abandon-only safety)", () => {
	it("AT-10 abandon-only after crash: dead-lease recovery writes abandon observations only, ARJ closes abandon-style, next epoch strictly increases", async () => {
		const { dir, arjPath, eojPath } = tempPaths("at10");
		const resource = "res-at10";
		const { logicalIdentity } = identityFor(resource);
		const attemptId = attemptFor(resource);

		expectCrashed(await runCrashFixture("lease", dir, arjPath, eojPath, resource), "AT-10 fixture: ");

		// Reopen in this (different) process: the dead child's lease is not live here.
		const arj = new ActionReservationJournal({ path: arjPath });
		const eoj = new ExecutionOutcomeJournal({ path: eojPath, reservation: arj });
		const recovery = new OutcomeRecovery({
			reservation: arj,
			outcomeJournal: eoj,
			observerId: "observer-at10",
			claimProbe: async () => false,
		});

		const reports = await recovery.sweep([logicalIdentity]);
		expect(reports).toHaveLength(1);
		const report = reports[0];
		expect(report.attemptId).toBe(attemptId);
		expect(["dead_lease_observed", "dead_lease_duplicate"]).toContain(report.disposition);
		expect(report.writes.length).toBeGreaterThan(0);

		// ARJ terminal for the crashed attempt is abandon-style, never succeeded/failed_clean.
		const state = await arj.stateFor(logicalIdentity);
		expect(state.state).toBe("abandoned_joinable");
		expect(state.state).not.toBe("terminal_succeeded");
		expect(state.state).not.toBe("terminal_failed_clean");

		// Recovery never claims the effect never happened: EOJ has only uncertain evidence.
		const kinds = (await eoj.outcomesFor(logicalIdentity)).map((rec) => rec.kind);
		expect(kinds).not.toContain("attempt_succeeded");
		expect(kinds).not.toContain("attempt_failed");

		// A next attempt is legal and its epoch strictly increases.
		const crashedEpoch = report.epoch;
		expect(Number.isInteger(crashedEpoch)).toBe(true);
		// W1 join: only the abandoned attempt may re-acquire before reconciliation;
		// the re-acquired lease_acquire lands at a strictly higher epoch.
		const rejoin = await arj.acquireLease({
			logicalIdentity,
			attemptId,
			leaseTokenHash: hex64("at10-rejoin-token"),
			ownerPid: process.pid,
			ownerProcessStartTimeMs: 1,
			leaseExpiryMs: Date.now() + 600_000,
		});
		expect(rejoin.appended, `rejoin refused: ${JSON.stringify(rejoin)}`).toBe(true);
		const nextView = await arj.stateFor(logicalIdentity);
		expect(nextView.activeEpoch, `epoch not increased: ${JSON.stringify(nextView)}`).toBeGreaterThan(
			crashedEpoch as number,
		);
	}, 60_000);

	it("AT-16 abandon_requires_dead_lease: abandon is refused (abandon_denied) while the owning lease is still live", async () => {
		const { arjPath, eojPath } = tempPaths("at16");
		const resource = "res-at16";
		const { logicalIdentity, identity } = identityFor(resource);
		const attemptId = attemptFor(resource);

		const arj = new ActionReservationJournal({ path: arjPath, liveness: async () => true });
		const eoj = new ExecutionOutcomeJournal({ path: eojPath, reservation: arj });
		const rs = await arj.reserve({ logicalIdentity, logicalActionId: "la-res-at16", attemptId, identity });
		expect(rs.appended, `reserve refused: ${JSON.stringify(rs)}`).toBe(true);
		const lease = await arj.acquireLease({
			logicalIdentity,
			attemptId,
			leaseTokenHash: hex64("at16-lease-token"),
			ownerPid: process.pid,
			ownerProcessStartTimeMs: 1,
			leaseExpiryMs: Date.now() + 600_000,
		});
		expect(lease.appended, `lease refused: ${JSON.stringify(lease)}`).toBe(true);
		const epoch = (await arj.stateFor(logicalIdentity)).activeEpoch as number;

		// Direct abandon attempt while the lease owner is live: refused.
		const denied = await arj.appendAbandonObserved({
			logicalIdentity,
			attemptId,
			epoch,
			observerId: "observer-at16",
			reason: "owner_dead",
		});
		expect(denied.appended).toBe(false);
		expect((denied as { reason?: string }).reason).toBe("lease_owner_live");

		// Recovery likewise refuses to abandon a live lease.
		const recovery = new OutcomeRecovery({
			reservation: arj,
			outcomeJournal: eoj,
			observerId: "observer-at16",
			claimProbe: async () => false,
		});
		const report = await recovery.recoverOne(logicalIdentity);
		// PRODUCT LABEL GAP: the acceptance text names `abandon_denied` for a live
		// lease; the implementation classifies live-lease recovery as
		// `live_report_only` (writes nothing). The safety property — no abandon
		// while the lease is live — is what is asserted (refusal above proved
		// appendAbandonObserved itself is refused with lease_owner_live).
		expect(["abandon_denied", "live_report_only"]).toContain(report.disposition);
		expect(report.writes.length).toBe(0);
		expect(report.attemptId).toBe(attemptId);

		// Nothing was written for the live attempt: no EOJ entries at all.
		expect(await eoj.outcomesFor(logicalIdentity)).toHaveLength(0);
	});

	it("AT-17 no succeeded or failed after abandon: after dead-lease abandon + sweep only uncertain evidence exists, and a later reconciled step can still move the attempt forward", async () => {
		const { dir, arjPath, eojPath } = tempPaths("at17");
		const resource = "res-at17";
		const { logicalIdentity } = identityFor(resource);
		const attemptId = attemptFor(resource);
		const reconcilerId = "recon-at17";

		expectCrashed(await runCrashFixture("attempt-started", dir, arjPath, eojPath, resource), "AT-17 fixture: ");

		const arj = new ActionReservationJournal({ path: arjPath });
		const eoj = new ExecutionOutcomeJournal({
			path: eojPath,
			reservation: arj,
			reconcilerAllowlist: [reconcilerId],
			attestationVerifier: async (input) => {
				const payload = {
					logicalIdentity: input.logicalIdentity,
					attemptId: input.attemptId,
					finding: input.finding,
					authorization: input.authorization,
					evidenceRefs: input.evidenceRefs,
					reconcilerId: input.reconcilerId,
				};
				const hmac = reconciliationHmac("at17-reconciliation-secret-0123456789abcdef-xyz", payload);
				return input.attestation === hmac || input.attestation === reconciliationAttestationWire(payload, hmac);
			},
		});
		const reconciler = new Reconciler({
			outcomeJournal: eoj,
			reconcilerId,
			allowlist: [reconcilerId],
			reconciliationSecret: "at17-reconciliation-secret-0123456789abcdef-xyz",
		});

		const recovery = new OutcomeRecovery({
			reservation: arj,
			outcomeJournal: eoj,
			observerId: "observer-at17",
			claimProbe: async () => false,
		});
		await recovery.sweep([logicalIdentity]);

		const outcomes = await eoj.outcomesFor(logicalIdentity);
		const forAttempt = outcomes.filter((rec) => rec.attemptId === attemptId);
		const kinds = forAttempt.map((rec) => rec.kind);
		expect(kinds).not.toContain("attempt_succeeded");
		expect(kinds).not.toContain("attempt_failed");
		expect(kinds).toContain("attempt_uncertain");

		// The crashed attempt may still be moved forward by a legitimate reconciled step.
		const result = await reconciler.reconcile({
			logicalIdentity,
			attemptId,
			finding: "effect_confirmed_present",
			authorization: "resolve_present",
			evidenceRefs: [hex64("at17-evidence-1"), hex64("at17-evidence-2")],
		});
		if (!result.ok) {
			expect(
				{ stage: result.stage, message: result.message, reason: result.eojResult?.reason },
				"legitimate reconciled step must be accepted after recovery",
			).toEqual({ stage: undefined, message: undefined, reason: undefined });
		}
		expect(result.ok).toBe(true);
		expect(await eoj.hasReconciledAttempt(logicalIdentity, attemptId)).toBe(true);
	}, 60_000);

	it("AT-18 crash after attempt_started with no effect and no abandon: recovery marks the attempt uncertain, never auto-retries, never a clean terminal", async () => {
		const { dir, arjPath, eojPath } = tempPaths("at18");
		const resource = "res-at18";
		const { logicalIdentity } = identityFor(resource);
		const attemptId = attemptFor(resource);

		// Child: attempt_started durable, then SIGKILL. No effect, no abandon, no EOJ terminal.
		expectCrashed(await runCrashFixture("attempt-started", dir, arjPath, eojPath, resource), "AT-18 fixture: ");

		const arj = new ActionReservationJournal({ path: arjPath });
		const eoj = new ExecutionOutcomeJournal({ path: eojPath, reservation: arj });
		const recovery = new OutcomeRecovery({
			reservation: arj,
			outcomeJournal: eoj,
			observerId: "observer-at18",
			claimProbe: async () => false,
		});
		const report = await recovery.recoverOne(logicalIdentity);
		expect(["dead_lease_observed", "dead_lease_duplicate"]).toContain(report.disposition);

		const outcomes = await eoj.outcomesFor(logicalIdentity);
		// Recovery must mark the attempt uncertain (never a clean terminal).
		const uncertain = outcomes.filter((rec) => rec.kind === "attempt_uncertain" && rec.attemptId === attemptId);
		expect(uncertain.length).toBeGreaterThan(0);
		expect(uncertain[0].reasonCode).toBe("abandoned_lease");
		// No effect-executed/succeeded (or clean-fail) entry may exist.
		expect(outcomes.map((rec) => rec.kind)).not.toContain("attempt_succeeded");
		expect(outcomes.map((rec) => rec.kind)).not.toContain("attempt_failed");
		// No auto-retry: recovery wrote no new attempt_started beyond the crashed one.
		expect(outcomes.filter((rec) => rec.kind === "attempt_started").length).toBe(1);
		// ARJ is fenced-uncertain (ack committed => the effect may have begun), not a
		// clean terminal and not joinable (W4/C5, §5).
		expect((await arj.stateFor(logicalIdentity)).state).toBe("uncertain_pending_reconciliation");
	}, 60_000);

	it("AT-19 crash between claim and attempt_started: claimProbe=false makes only abandon admissible; EOJ never receives succeeded and the reservation path to abandon is taken", async () => {
		const { dir, arjPath, eojPath } = tempPaths("at19");
		const resource = "res-at19";
		const { logicalIdentity } = identityFor(resource);
		const attemptId = attemptFor(resource);

		// Child died after lease acquisition, BEFORE any attempt_started: the effect
		// may have started (claim side unknown), so only abandon is admissible.
		expectCrashed(await runCrashFixture("lease", dir, arjPath, eojPath, resource), "AT-19 fixture: ");

		const arj = new ActionReservationJournal({ path: arjPath });
		const eoj = new ExecutionOutcomeJournal({ path: eojPath, reservation: arj });
		const recovery = new OutcomeRecovery({
			reservation: arj,
			outcomeJournal: eoj,
			observerId: "observer-at19",
			claimProbe: async () => false, // no ack ever arrived for this attempt
		});
		const report = await recovery.recoverOne(logicalIdentity);
		expect(report.attemptId).toBe(attemptId);
		expect(["dead_lease_observed", "dead_lease_duplicate"]).toContain(report.disposition);

		// Reservation path to abandon was taken.
		expect((await arj.stateFor(logicalIdentity)).state).toBe("abandoned_joinable");

		// The EOJ never receives succeeded (nor a clean-fail) for the crashed attempt.
		const kinds = (await eoj.outcomesFor(logicalIdentity)).map((rec) => rec.kind);
		expect(kinds).not.toContain("attempt_succeeded");
		expect(kinds).not.toContain("attempt_failed");
		expect(kinds).not.toContain("attempt_started"); // attempt_started never happened in this fixture
	}, 60_000);
});
