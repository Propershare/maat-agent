// Stage 2C acceptance — AT-03 cross-process reservation competitor.
//
// One instance per INDEPENDENT OS process. Every instance:
//   1. computes the same logical identity (actorId/operation/resource/argumentHash);
//   2. passes a readiness barrier so all competitors reserve nearly simultaneously;
//   3. calls arj.reserve() for the identical logical identity with a DISTINCT attemptId;
//   4. ONLY the process whose reserve was appended acquires a lease and performs the
//      real durable side effect (one appended line in the effect file).
//
// Prints one JSON line describing reserve + lease + handler, then exits 0 when it won
// the reservation, 2 when it was denied (competing ownership).
//
// Usage: --journal PATH --effect-file PATH --gate-dir DIR --participants N --action-id ID

import { appendFileSync, readdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import {
	ActionReservationJournal,
	computeLogicalIdentity,
	currentLeaseOwnerToken,
	type ReservationAppendResult,
	type ReservationLogicalIdentity,
} from "../../src/governance/action-reservation-journal.js";

function arg(name: string): string {
	const index = process.argv.indexOf("--" + name);
	if (index === -1 || index + 1 >= process.argv.length) throw new Error("missing --" + name);
	return process.argv[index + 1];
}

const journalPath = resolve(arg("journal"));
const effectPath = resolve(arg("effect-file"));
const gateDir = resolve(arg("gate-dir"));
const participants = Number(arg("participants"));
const actionId = arg("action-id");

if (!Number.isInteger(participants) || participants < 1) throw new Error("participants must be a positive integer");

const identity: ReservationLogicalIdentity = {
	actorId: "actor-" + actionId,
	operation: "targeted_reservation",
	resource: "/target/" + actionId,
	argumentHash: "sha256:argument-" + actionId,
};
const logicalIdentity = computeLogicalIdentity(identity);
const attemptId = "attempt-pid-" + process.pid;

const arj = new ActionReservationJournal({ path: journalPath });

// 1. Readiness barrier: every competitor must be present before any reserve().
writeFileSync(resolve(gateDir, "ready-" + process.pid), String(process.pid));
const deadline = Date.now() + 20_000;
while (readdirSync(gateDir).filter((name) => name.startsWith("ready-")).length < participants) {
	if (Date.now() > deadline) {
		process.stderr.write("gate timeout waiting for " + participants + " participants\n");
		process.exit(3);
	}
	Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2); // deterministic 2 ms nap
}

// 2. Competing reservation for the SAME logical identity, DISTINCT attemptId.
let reserve!: ReservationAppendResult;
try {
	reserve = await arj.reserve({ logicalIdentity, logicalActionId: actionId, attemptId, identity });
} catch (error) {
	process.stderr.write((error instanceof Error ? error.message : String(error)) + "\n");
	process.exit(4);
}

// 3. Only the reservation winner may take the lease and execute the real effect.
let leased = false;
let handlerExecuted = false;
if (reserve.appended) {
	const owner = await currentLeaseOwnerToken();
	const lease = await arj.acquireLease({
		logicalIdentity,
		attemptId,
		leaseTokenHash: "lease-token-" + process.pid,
		ownerPid: owner.pid,
		ownerProcessStartTimeMs: owner.processStartTimeMs,
		leaseExpiryMs: 60_000,
	});
	leased = lease.appended;
	if (leased) {
		appendFileSync(effectPath, "executed-by-pid-" + process.pid + "\n");
		handlerExecuted = true;
	}
}

process.stdout.write(
	JSON.stringify({
		pid: process.pid,
		logicalIdentity,
		reserved: reserve.appended,
		duplicate: reserve.duplicate,
		reason: reserve.reason,
		leased,
		handlerExecuted,
	}) + "\n",
);

process.exit(reserve.appended ? 0 : 2);
