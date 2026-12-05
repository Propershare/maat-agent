// Stage 2C acceptance — AT-04 live execution lease holder.
//
// A real, independent OS process that:
//   1. reserves the logical identity;
//   2. acquires a lease owned by THIS process (real pid + start token) so the
//      default liveness probe reports it LIVE;
//   3. signals readiness via a ready file and then STAYS ALIVE (holding the
//      lease) until the parent writes a stop file or the hold timeout elapses.
//
// While this process lives, the reservation must fence the identity: recovery
// is observational only, and no competing execution may be authorized — even
// after the advisory leaseExpiryMs has elapsed (expiry is never an unfence).
//
// Usage: --journal PATH --action-id ID --ready-file PATH --stop-file PATH
//        [--lease-expiry-ms N] [--hold-ms N]

import { existsSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import {
	ActionReservationJournal,
	computeLogicalIdentity,
	currentLeaseOwnerToken,
	type ReservationLogicalIdentity,
} from "../../src/governance/action-reservation-journal.js";

function arg(name: string): string {
	const index = process.argv.indexOf("--" + name);
	if (index === -1 || index + 1 >= process.argv.length) throw new Error("missing --" + name);
	return process.argv[index + 1];
}

const journalPath = resolve(arg("journal"));
const actionId = arg("action-id");
const readyFile = resolve(arg("ready-file"));
const stopFile = resolve(arg("stop-file"));
const leaseExpiryMs = process.argv.includes("--lease-expiry-ms") ? Number(arg("lease-expiry-ms")) : 60_000;
const holdMs = process.argv.includes("--hold-ms") ? Number(arg("hold-ms")) : 30_000;

const identity: ReservationLogicalIdentity = {
	actorId: "actor-" + actionId,
	operation: "targeted_execution",
	resource: "/target/" + actionId,
	argumentHash: "sha256:argument-" + actionId,
};
const logicalIdentity = computeLogicalIdentity(identity);
const attemptId = "holder-attempt-" + process.pid;

const arj = new ActionReservationJournal({ path: journalPath });

const reserve = await arj.reserve({ logicalIdentity, logicalActionId: actionId, attemptId, identity });
if (!reserve.appended) {
	process.stderr.write("holder failed to reserve: " + (reserve.reason ?? "unknown") + "\n");
	process.exit(2);
}

const owner = await currentLeaseOwnerToken();
const lease = await arj.acquireLease({
	logicalIdentity,
	attemptId,
	leaseTokenHash: "holder-lease-" + process.pid,
	ownerPid: owner.pid,
	ownerProcessStartTimeMs: owner.processStartTimeMs,
	leaseExpiryMs,
});
if (!lease.appended) {
	process.stderr.write("holder failed to acquire lease: " + (lease.reason ?? "unknown") + "\n");
	process.exit(3);
}

// Ready: the lease is live and owned by this running process.
writeFileSync(readyFile, JSON.stringify({ pid: process.pid, owner, logicalIdentity, attemptId }) + "\n");

// Hold the live lease. Exit ONLY on the stop file or the hold timeout.
const deadline = Date.now() + holdMs;
while (Date.now() < deadline) {
	if (existsSync(stopFile)) break;
	Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5); // deterministic 5 ms nap
}

process.stdout.write(JSON.stringify({ pid: process.pid, held: true, logicalIdentity, attemptId }) + "\n");
process.exit(0);
