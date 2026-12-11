#!/usr/bin/env node
/**
 * Child runner for native-runtime/stage2c-invariant-check.mjs (Stage 2B/2C
 * release-claim ordering invariants).
 *
 * Modes:
 *   run    — build the REAL pilot composition on the given state root and run
 *            exactly one governed bash action (random or fixed actionId/nonce).
 *   crash  — identical to `run`, but the process is SIGKILLed at the START of
 *            SideEffectBroker.execute, i.e. strictly AFTER the Stage 2C EOJ
 *            attempt_started ack and strictly BEFORE the Stage 2B release claim
 *            is committed. This is the exact crash window created by the
 *            "claim committed inside the Stage 2C operation" ordering.
 *   claim  — call FileExecutionIntentJournal.claimRelease(expectation) once and
 *            report the result (cross-process exactly-once probe).
 *
 * No live LLM, no network. Everything below is test scaffolding; the journals,
 * broker, layer and evidence log are the real accepted code from dist/.
 */
import { randomUUID } from "node:crypto";
import { appendFileSync } from "node:fs";
import { join, resolve } from "node:path";

const REPO = resolve(new URL("..", import.meta.url).pathname);
const DIST = join(REPO, "packages/coding-agent/dist");
const E = process.env;
const MODE = process.argv[2];

function emit(obj) {
	process.stdout.write(`${JSON.stringify(obj)}\n`);
}

const { computeActionHash, signBinding } = await import(join(DIST, "governance/security.js"));

if (MODE === "claim") {
	const { FileExecutionIntentJournal } = await import(join(DIST, "governance/execution-intent-journal.js"));
	const journal = new FileExecutionIntentJournal({ path: E.INTENT_PATH });
	let result;
	try {
		result = await journal.claimRelease(JSON.parse(E.EXPECT));
	} catch (error) {
		emit({ mode: MODE, pid: process.pid, threw: true, message: String(error?.message ?? error) });
		process.exit(0);
	}
	emit({
		mode: MODE,
		pid: process.pid,
		claimed: result.claimed,
		duplicate: result.duplicate,
		uncertain: result.uncertain,
		reason: result.reason,
	});
	process.exit(0);
}

// ---------------------------------------------------------------------------
// run / crash
// ---------------------------------------------------------------------------
const { createPilotComposition } = await import(join(DIST, "maat/pilot-composition.js"));

if (MODE === "crash") {
	const { SideEffectBroker } = await import(join(DIST, "governance/broker.js"));
	const original = SideEffectBroker.prototype.execute;
	// Kill at the first instruction of the broker release: after the attempt_started
	// ack, before claimRelease. Ungraceful (SIGKILL): no finally blocks, no lease
	// release, no claim, no handler.
	SideEffectBroker.prototype.execute = function patchedExecute() {
		process.kill(process.pid, "SIGKILL");
		return original.apply(this, arguments);
	};
}

const ACTOR = E.ACTOR;
const SECRET = E.SECRET;
// The stand-in contained runner uses this to decide its rw root.
process.env.MAAT_TEST_RWROOT = E.WS;

const pilot = createPilotComposition({
	actorId: ACTOR,
	identitySecret: SECRET,
	stateRoot: E.ROOT,
	workspace: E.WS,
	containedRunner: E.RUNNER,
	execTimeoutMs: 20_000,
	effectOwner: { uid: process.getuid(), name: E.USER },
	effectIntents: { bash: (params) => params?.expectedEffect },
});

const params = JSON.parse(E.PARAMS);
const fixed = E.FIXED ? JSON.parse(E.FIXED) : undefined;
const now = Date.now();
const unsigned = {
	actionId: fixed?.actionId ?? randomUUID(),
	correlationId: fixed?.correlationId ?? randomUUID(),
	nonce: fixed?.nonce ?? randomUUID(),
	issuedAt: now,
	expiresAt: now + 5000,
	argumentHash: computeActionHash("bash", "", params),
	actorId: ACTOR,
};
const security = { ...unsigned, signature: signBinding(unsigned, SECRET) };

let result;
try {
	result = await pilot.service.execute({
		actorId: ACTOR,
		toolName: "bash",
		resource: "",
		params,
		security,
	});
} catch (error) {
	emit({ mode: MODE, pid: process.pid, threw: true, message: String(error?.message ?? error) });
	process.exit(0);
}

const status = pilot.lastStatus;
emit({
	mode: MODE,
	pid: process.pid,
	threw: false,
	ok: result.ok,
	denied: result.denied,
	reason: result.reason,
	actionId: unsigned.actionId,
	status: status
		? {
				status: status.status,
				basis: status.basis,
				reason: status.reason,
				attemptId: status.attemptId,
				releaseId: status.releaseId,
				logicalIdentity: status.logicalIdentity,
				eoj: status.eoj,
			}
		: null,
});

// keep the process alive only as long as the work: exit explicitly so the
// harness never waits on a lingering lease-extend timer.
process.exit(0);
