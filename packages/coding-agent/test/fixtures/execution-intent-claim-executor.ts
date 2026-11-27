// Stage 2B targeted acceptance: cross-process claim-AND-execute competitor.
//
// One instance per independent OS process. Every instance:
//   1. attempts the durable intent append for the same action identity;
//   2. passes a readiness barrier so claimers arrive nearly simultaneously;
//   3. calls journal.claimRelease() for the identical intent identity;
//   4. executes the actual handler ONLY when claimed === true — the handler is
//      a real durable side effect (append of one line to the effect file).
//
// The process prints one JSON line describing append + claim + handler
// execution, then exits 0 only when it claimed, 2 when it was denied.
//
// Usage: --journal PATH --action-id ID --effect-file PATH --gate-dir DIR
//        --participants N [--restart]

import { appendFileSync, readdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import {
	EXECUTION_INTENT_SCHEMA_VERSION,
	type ExecutionIntent,
	ExecutionIntentJournalError,
	FileExecutionIntentJournal,
	type ReleaseClaimResult,
} from "../../src/governance/execution-intent-journal.js";

function arg(name: string): string {
	const index = process.argv.indexOf("--" + name);
	if (index === -1 || index + 1 >= process.argv.length) throw new Error("missing --" + name);
	return process.argv[index + 1];
}

const journalPath = resolve(arg("journal"));
const actionId = arg("action-id");
const effectPath = resolve(arg("effect-file"));
const gateDir = resolve(arg("gate-dir"));
const participants = Number(arg("participants"));
const isRestart = process.argv.includes("--restart");

if (!Number.isInteger(participants) || participants < 1) throw new Error("participants must be a positive integer");

const intent: ExecutionIntent = {
	schemaVersion: EXECUTION_INTENT_SCHEMA_VERSION,
	actionId,
	intentId: actionId,
	correlationId: "corr-" + actionId,
	actorId: "actor-" + actionId,
	actorRing: "ring1" as const,
	operation: "targeted_exclusivity",
	resource: "/target/" + actionId,
	argumentHash: "sha256:argument-" + actionId,
	guardDecisionReference: "guard-" + actionId,
	policyVersion: "1",
	bindingReference: "binding-" + actionId,
	timestamp: new Date("2026-11-27T00:00:00.000Z").toISOString(),
};

const journal = new FileExecutionIntentJournal({ path: journalPath });

// 1. Durable authorization attempt (independent process does this itself).
let appendOutcome: { appended: boolean; duplicate: boolean; error?: string };
try {
	await journal.append(intent);
	appendOutcome = { appended: true, duplicate: false };
} catch (error) {
	appendOutcome = {
		appended: false,
		duplicate: error instanceof ExecutionIntentJournalError && error.condition === "duplicate_intent",
		error: error instanceof Error ? error.message : String(error),
	};
}

// 2. Readiness barrier: all expected claimers must signal before any claims.
writeFileSync(resolve(gateDir, "ready-" + process.pid), String(process.pid));
const deadline = Date.now() + 20_000;
while (readdirSync(gateDir).filter((name) => name.startsWith("ready-")).length < participants) {
	if (Date.now() > deadline) {
		process.stderr.write("gate timeout waiting for " + participants + " participants\n");
		process.exit(3);
	}
	Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2); // deterministic 2 ms nap
}

// 3. Durable release claim against the shared journal.
const claim: ReleaseClaimResult = await journal.claimRelease({
	intentId: intent.intentId,
	releaseId: "release-" + process.pid,
	actionId: intent.actionId,
	correlationId: intent.correlationId,
	actorId: intent.actorId,
	actorRing: intent.actorRing,
	operation: intent.operation,
	resource: intent.resource,
	argumentHash: intent.argumentHash,
	guardDecisionReference: intent.guardDecisionReference,
	policyVersion: intent.policyVersion,
	bindingReference: intent.bindingReference,
});

// 4. Actual handler ONLY on a granted durable claim. The handler performs the
// real authorized side effect: one appended line in the effect file.
let handlerExecuted = false;
if (claim.claimed) {
	appendFileSync(effectPath, "executed-by-pid-" + process.pid + "\n");
	handlerExecuted = true;
}

process.stdout.write(
	JSON.stringify({
		pid: process.pid,
		restartAttempt: isRestart,
		appendOutcome,
		claim,
		handlerExecuted,
	}) + "\n",
);

process.exit(claim.claimed ? 0 : 2);
