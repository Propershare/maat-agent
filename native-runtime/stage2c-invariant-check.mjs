#!/usr/bin/env node
/**
 * Stage 2B/2C release-claim ORDERING invariant harness (deterministic, no live LLM).
 *
 * Target of the audit: the pilot composition commits the Stage 2B release claim
 * INSIDE the Stage 2C operation — after the EOJ `attempt_started` ack and before
 * the handler runs — and pins the claim line at that committed line
 * (src/maat/pilot-composition.ts:469-495, src/governance/broker.ts:143-154),
 * instead of committing the claim before `lease_acquire` as design §3.4 orders.
 *
 * Everything real: FileExecutionIntentJournal (Stage 2B intent + release claim),
 * SideEffectBroker, ActionReservationJournal, ExecutionOutcomeJournal,
 * Stage2CGovernedExecutionLayer, GitMaatEvidenceLog, GovernedActionService,
 * OutcomeRecovery, Reconciler — from `packages/coding-agent/dist`.
 * Stand-in: only the OS containment runner (same shape as the acceptance harness).
 *
 * Usage: node native-runtime/stage2c-invariant-check.mjs [--append <evidence.md>]
 */
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
	appendFileSync,
	chmodSync,
	existsSync,
	mkdirSync,
	readFileSync,
	statfsSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";

const REPO = resolve(new URL("..", import.meta.url).pathname);
const DIST = join(REPO, "packages/coding-agent/dist");
const CHILD = join(REPO, "native-runtime/stage2c-invariant-child.mjs");
const SCRATCH = process.env.MAAT_INV_ROOT || process.env.TMPDIR || "/home/suspect/.hermes/cache/scratch";

const { createPilotComposition } = await import(join(DIST, "maat/pilot-composition.js"));
const { GitMaatEvidenceLog } = await import(join(DIST, "governance/index.js"));
const {
	ActionReservationJournal,
	computeLogicalIdentity,
	currentLeaseOwnerToken,
} = await import(join(DIST, "governance/action-reservation-journal.js"));
const {
	ExecutionOutcomeJournal,
	EXECUTION_OUTCOME_GENESIS_HASH,
	EXECUTION_OUTCOME_SCHEMA_VERSION,
	eojRecordHash,
} = await import(join(DIST, "governance/execution-outcome-journal.js"));
const { FileExecutionIntentJournal } = await import(join(DIST, "governance/execution-intent-journal.js"));
const { Stage2CGovernedExecutionLayer } = await import(join(DIST, "governance/stage2c-execution.js"));
const { OutcomeRecovery } = await import(join(DIST, "governance/outcome-recovery.js"));
const { Reconciler } = await import(join(DIST, "governance/reconciliation.js"));
const { buildExecutionIntent, journalExecutionIntentHandoff } = await import(join(DIST, "governance/intent-handoff.js"));
const { computeActionHash, signBinding } = await import(join(DIST, "governance/security.js"));
const { sha256Text } = await import(join(DIST, "maat/pilot-effect-verification.js"));

const ACTOR = "pilot-native-runtime";
const SECRET = "stage2c-invariant-identity-secret-0123456789abcdef";
const RECONCILER_ID = "invariant-reconciler";
const RECONCILIATION_SECRET = "invariant-reconciliation-secret-0123456789abcdef";

const HEX = () => randomBytes(32).toString("hex");

// ---------------------------------------------------------------------------
// stand-in containment runner (identical policy shape to the acceptance harness)
// ---------------------------------------------------------------------------
const STANDIN = `#!/bin/bash
set -uo pipefail
RWROOT="\${MAAT_TEST_RWROOT:?rw root required}"
args=("\$@")
CWD="\$RWROOT"
if [ "\${args[0]:-}" = "--cwd" ]; then CWD="\${args[1]}"; args=("\${args[@]:2}"); fi
deny() { echo "maat-containment: write outside rw root denied: \$1" >&2; exit 13; }
check_path() {
  local target="\$1"
  case "\$target" in
    /*) ;;
    *) target="\$CWD/\$target" ;;
  esac
  local resolved
  resolved="\$(readlink -m "\$target")"
  case "\$resolved" in
    "\$RWROOT"|\$RWROOT/*) ;;
    *) deny "\$resolved" ;;
  esac
}
cmd="\${args[*]:-}"
tokens=( \$cmd )
need=0
for t in "\${tokens[@]}"; do
  t="\${t%\\"}"; t="\${t#\\"}"; t="\${t%\\'}"; t="\${t#\\'}"; t="\${t%;}"
  if [ "\$need" = 1 ]; then check_path "\$t"; need=0; continue; fi
  case "\$t" in
    ">"|">>"|touch|mkdir|tee|truncate) need=1 ;;
  esac
done
mkdir -p "\$CWD" 2>/dev/null || true
cd "\$CWD" || exit 14
exec "\${args[@]}"
`;

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------
const trimmed = (value, max = 240) => String(value ?? "").replace(/\|/g, "\\|").slice(0, max);

function mkBase() {
	const fsType = statfsSync(SCRATCH).type;
	const base = join(SCRATCH, `stage2c-inv-${process.pid}-${Date.now().toString(36)}`);
	mkdirSync(base, { recursive: true });
	writeFileSync(join(base, "maat-agent-run-standin.sh"), STANDIN);
	chmodSync(join(base, "maat-agent-run-standin.sh"), 0o755);
	return { base, fsType };
}

function paths(stateRoot) {
	return {
		eoj: join(stateRoot, "journals/stage2c-eoj.jsonl"),
		arj: join(stateRoot, "journals/stage2c-arj.jsonl"),
		evidence: join(stateRoot, "evidence/pilot-evidence.jsonl"),
		status: join(stateRoot, "evidence/pilot-execution-status.jsonl"),
		intent: join(stateRoot, "journals/pilot-intent.jsonl"),
		claims: join(stateRoot, "journals/pilot-intent.jsonl.release-claims"),
	};
}

function makePilot(base, tag, extra = {}) {
	const stateRoot = join(base, tag, "state");
	const workspace = join(base, tag, "workspace");
	mkdirSync(stateRoot, { recursive: true });
	mkdirSync(workspace, { recursive: true });
	const pilot = createPilotComposition({
		actorId: ACTOR,
		identitySecret: SECRET,
		stateRoot,
		workspace,
		containedRunner: join(base, "maat-agent-run-standin.sh"),
		execTimeoutMs: 20_000,
		effectOwner: { uid: process.getuid(), name: process.env.USER },
		effectIntents: { bash: (params) => params?.expectedEffect },
		...extra,
	});
	return { pilot, stateRoot, workspace };
}

function readJsonl(path) {
	if (!existsSync(path)) return [];
	const out = [];
	for (const line of readFileSync(path, "utf8").split("\n")) {
		if (!line.trim()) continue;
		try {
			out.push(JSON.parse(line));
		} catch {
			out.push({ __torn: line.slice(0, 60) });
		}
	}
	return out;
}

const eojRecords = (root) => readJsonl(paths(root).eoj);
const arjRecords = (root) => readJsonl(paths(root).arj);
const claimRecords = (root) => readJsonl(paths(root).claims);
const statusRecords = (root) => readJsonl(paths(root).status);
const kindsFor = (root, attemptId) => eojRecords(root).filter((r) => r.attemptId === attemptId).map((r) => r.kind);
const evidenceFor = (root, attemptId) =>
	readJsonl(paths(root).evidence).filter((r) => r.attemptId === attemptId);

function chainValid(path) {
	if (!existsSync(path)) return false;
	let prev = null;
	let prevSeq = 0;
	for (const line of readFileSync(path, "utf8").split("\n")) {
		if (!line.trim()) continue;
		let rec;
		try {
			rec = JSON.parse(line);
		} catch {
			return false;
		}
		if (prev === null) {
			if (!/^[a-f0-9]{64}$/.test(String(rec.previousHash))) return false;
		} else if (rec.previousHash !== prev) {
			return false;
		}
		if (!/^[a-f0-9]{64}$/.test(String(rec.hash))) return false;
		if (rec.sequence <= prevSeq) return false;
		prev = rec.hash;
		prevSeq = rec.sequence;
	}
	return prev !== null;
}

/** Evidence-log chain: genesis previousHash is the literal "GENESIS". */
function evidenceChainValid(path) {
	if (!existsSync(path)) return false;
	let prev = null;
	let prevSeq = 0;
	for (const line of readFileSync(path, "utf8").split("\n")) {
		if (!line.trim()) continue;
		let rec;
		try {
			rec = JSON.parse(line);
		} catch {
			return false;
		}
		if (rec.previousHash !== (prev === null ? "GENESIS" : prev)) return false;
		if (!/^[a-f0-9]{64}$/.test(String(rec.hash))) return false;
		if (rec.sequence !== prevSeq + 1) return false;
		prev = rec.hash;
		prevSeq = rec.sequence;
	}
	return prev !== null;
}

/** Count completed executions of the effect (marker lines in an out-of-band counter). */
function counterLines(workspace, name = "exec-count.txt") {
	const path = join(workspace, name);
	if (!existsSync(path)) return 0;
	return readFileSync(path, "utf8").split("\n").filter((l) => l.trim()).length;
}

/** Params whose declared consequence is stable while executions are counted out of band. */
function effectParams(workspace, tag, payload) {
	const target = join(workspace, `${tag}.txt`);
	const counter = join(workspace, "exec-count.txt");
	return {
		target,
		counter,
		params: {
			command: `printf '%s' '${payload}' > '${target}' && printf 'run\\n' >> '${counter}'`,
			expectedEffect: { path: target, content: payload },
		},
	};
}

async function runTool(pilot, workspace, params) {
	process.env.MAAT_TEST_RWROOT = workspace;
	const client = { service: pilot.service, actorId: ACTOR, secret: SECRET };
	const { createBrokerAgentTool } = await import(join(DIST, "maat/broker-tool.js"));
	const tool = createBrokerAgentTool({
		service: client.service,
		actorId: ACTOR,
		secret: SECRET,
		name: "bash",
		label: "bash",
		description: "contained shell",
		parameters: { type: "object", properties: {}, additionalProperties: true },
	});
	try {
		const r = await tool.execute(`call-${randomBytes(4).toString("hex")}`, params);
		return { threw: false, text: r?.content?.[0]?.text ?? "" };
	} catch (error) {
		return { threw: true, message: error instanceof Error ? error.message : String(error) };
	}
}

function runChild(mode, env, timeoutMs = 90_000) {
	return new Promise((resolvePromise) => {
		const child = spawn(process.execPath, [CHILD, mode], {
			env: { ...process.env, ...env },
			stdio: ["ignore", "pipe", "pipe"],
		});
		let out = "";
		let err = "";
		child.stdout.on("data", (d) => {
			out += d;
		});
		child.stderr.on("data", (d) => {
			err += d;
		});
		const timer = setTimeout(() => {
			try {
				child.kill("SIGKILL");
			} catch {
				/* already gone */
			}
		}, timeoutMs);
		child.on("close", (code, signal) => {
			clearTimeout(timer);
			const lines = out.trim().split("\n").filter(Boolean);
			let emitted;
			try {
				emitted = JSON.parse(lines.at(-1) ?? "");
			} catch {
				emitted = undefined;
			}
			resolvePromise({ code, signal, out, err, emitted });
		});
	});
}

class Case {
	constructor(id, title, invariant) {
		this.id = id;
		this.title = title;
		this.invariant = invariant;
		this.assertions = [];
		this.notes = [];
		this.evidence = [];
	}
	check(name, ok, detail) {
		this.assertions.push({ name, ok: Boolean(ok), detail });
		return ok;
	}
	note(name, detail) {
		this.notes.push({ name, detail });
	}
	fact(label, value) {
		this.evidence.push({ label, value: trimmed(typeof value === "string" ? value : JSON.stringify(value), 400) });
	}
	get pass() {
		return this.assertions.length > 0 && this.assertions.every((a) => a.ok);
	}
}

// ---------------------------------------------------------------------------
// cases
// ---------------------------------------------------------------------------
const { base, fsType } = mkBase();
const cases = [];
const childEnv = (stateRoot, workspace, params, extra = {}) => ({
	ROOT: stateRoot,
	WS: workspace,
	RUNNER: join(base, "maat-agent-run-standin.sh"),
	ACTOR,
	SECRET,
	PARAMS: JSON.stringify(params),
	...extra,
});

async function guard(fn) {
	try {
		await fn();
	} catch (error) {
		const c = new Case("ERR", "harness error", "-");
		c.check("case completed", false, error instanceof Error ? `${error.message}\n${error.stack?.split("\n")[1] ?? ""}` : String(error));
		cases.push(c);
	}
}

// ===========================================================================
// (1) CONCURRENT EXECUTION — same in-process + two OS processes
// ===========================================================================
await guard(async () => {
	const c = new Case(1, "two simultaneous attempts cannot both execute the same effect", "I-1/I-3 + 2B claim");
	const { pilot, stateRoot, workspace } = makePilot(base, "c1");
	const { target, params } = effectParams(workspace, "c1-effect", "single-execution");
	const [a, b] = await Promise.all([runTool(pilot, workspace, params), runTool(pilot, workspace, params)]);
	const winners = [a, b].filter((r) => !r.threw);
	const losers = [a, b].filter((r) => r.threw);
	const runs = counterLines(workspace);
	const eoj = eojRecords(stateRoot);
	const identity = eoj.find((r) => r.kind === "attempt_started")?.logicalIdentity;
	c.fact("in-process results", [a, b]);
	c.fact("execution counter lines", runs);
	c.fact("EOJ kinds", eoj.map((r) => `${r.kind}#${r.sequence}`));
	c.check("exactly one attempt certified", winners.length === 1, `${winners.length} winner(s)`);
	c.check("effect executed exactly once", runs === 1, `counter=${runs}`);
	c.check(
		"exactly one attempt_started ack for the logical identity",
		eoj.filter((r) => r.kind === "attempt_started" && r.logicalIdentity === identity).length === 1,
		`${eoj.filter((r) => r.kind === "attempt_started").length} ack(s)`,
	);
	c.check(
		"exactly one attempt_succeeded",
		eoj.filter((r) => r.kind === "attempt_succeeded").length === 1,
		eoj.filter((r) => r.kind === "attempt_succeeded").length,
	);
	c.check(
		"only one attemptId reached attempt_succeeded",
		new Set(eoj.filter((r) => r.kind === "attempt_succeeded").map((r) => r.attemptId)).size === 1,
		[...new Set(eoj.filter((r) => r.kind === "attempt_succeeded").map((r) => r.attemptId))].length,
	);
	c.check(
		"the losing attempt was refused before the effect",
		losers.length === 1 && /denied|fence|effect_unverified/.test(losers[0]?.message ?? ""),
		losers[0]?.message ?? "-",
	);
	c.check("effect content matches the declared consequence", readFileSync(target, "utf8") === "single-execution", target);
	cases.push(c);
});

await guard(async () => {
	const c = new Case("1b", "two OS processes, same effect: one executes, one is fenced", "I-3 fence + 2B claim");
	const { pilot, stateRoot, workspace } = makePilot(base, "c1b");
	const { params } = effectParams(workspace, "c1b-effect", "cross-process-once");
	void pilot;
	const env = childEnv(stateRoot, workspace, params);
	const [r1, r2] = await Promise.all([runChild("run", env), runChild("run", env)]);
	const statuses = [r1, r2].map((r) => r.emitted);
	const runs = counterLines(workspace);
	const eoj = eojRecords(stateRoot);
	c.fact("child results", statuses);
	c.fact("execution counter lines", runs);
	c.fact("EOJ kinds", eoj.map((r) => `${r.kind}#${r.sequence}`));
	c.check("both children finished with a status", statuses.every((s) => s && s.status), JSON.stringify(statuses.map((s) => s?.status?.status)));
	c.check(
		"exactly one child certified the effect",
		statuses.filter((s) => s?.status?.status === "effect_verified").length === 1,
		statuses.map((s) => s?.status?.status).join(","),
	);
	c.check("effect executed exactly once", runs === 1, `counter=${runs}`);
	c.check("EOJ records exactly one attempt_started", eoj.filter((r) => r.kind === "attempt_started").length === 1, eoj.filter((r) => r.kind === "attempt_started").length);
	c.check("EOJ records exactly one attempt_succeeded", eoj.filter((r) => r.kind === "attempt_succeeded").length === 1, eoj.filter((r) => r.kind === "attempt_succeeded").length);
	c.check("EOJ+ARJ chains valid", chainValid(paths(stateRoot).eoj) && chainValid(paths(stateRoot).arj), `${chainValid(paths(stateRoot).eoj)}/${chainValid(paths(stateRoot).arj)}`);
	cases.push(c);
});

// ===========================================================================
// (2) EXCLUSIVE RELEASE OWNERSHIP — claim consumed exactly once
// ===========================================================================
await guard(async () => {
	const c = new Case(2, "a release claim is consumed exactly once", "Stage 2B release claim");
	const { stateRoot } = makePilot(base, "c2");
	const intentPath = paths(stateRoot).intent;
	const journal = new FileExecutionIntentJournal({ path: intentPath });
	const actionId = "action-claim-once";
	const intent = buildExecutionIntent({
		actionId,
		correlationId: "corr-claim-once",
		actorId: ACTOR,
		actorRing: "outer-ring",
		operation: "bash",
		resource: "tool:bash",
		argumentHash: sha256Text("claim-once-args"),
		guardDecisionReference: "guard:claim-once",
		policyVersion: "1",
		bindingReference: "binding:claim-once",
	});
	const handoff = await journalExecutionIntentHandoff({ journal, releaseId: `release-${actionId}`, intent });
	const first = await journal.claimRelease(handoff.releaseClaim);
	const second = await journal.claimRelease(handoff.releaseClaim);
	const claims = claimRecords(stateRoot).filter((r) => r.intentId === actionId);
	c.fact("sequential claimRelease", { first: first.claimed, second: { claimed: second.claimed, duplicate: second.duplicate, reason: second.reason } });
	c.check("first claim succeeds", first.claimed === true, first.reason);
	c.check("second claim is refused as duplicate", second.claimed === false && second.duplicate === true, `${second.claimed}/${second.duplicate}`);
	c.check("exactly one durable claim line", claims.length === 1, `${claims.length} line(s)`);

	// concurrent: two OS processes race the same claim
	const actionId2 = "action-claim-race";
	const intent2 = buildExecutionIntent({
		actionId: actionId2,
		correlationId: "corr-claim-race",
		actorId: ACTOR,
		actorRing: "outer-ring",
		operation: "bash",
		resource: "tool:bash",
		argumentHash: sha256Text("claim-race-args"),
		guardDecisionReference: "guard:claim-race",
		policyVersion: "1",
		bindingReference: "binding:claim-race",
	});
	const handoff2 = await journalExecutionIntentHandoff({ journal, releaseId: `release-${actionId2}`, intent: intent2 });
	const env = { INTENT_PATH: intentPath, EXPECT: JSON.stringify(handoff2.releaseClaim) };
	const [r1, r2] = await Promise.all([runChild("claim", env), runChild("claim", env)]);
	const emitted = [r1.emitted, r2.emitted];
	c.fact("concurrent claimRelease (2 processes)", emitted);
	c.check(
		"exactly one process wins the concurrent claim",
		emitted.filter((e) => e?.claimed === true).length === 1,
		emitted.map((e) => `${e?.claimed}/${e?.duplicate}`).join(","),
	);
	c.check("the loser reports a duplicate refusal", emitted.filter((e) => e?.duplicate === true).length === 1, emitted.map((e) => e?.duplicate).join(","));
	c.check(
		"claim journal holds one line per intent",
		claimRecords(stateRoot).filter((r) => r.intentId === actionId2).length === 1,
		claimRecords(stateRoot).filter((r) => r.intentId === actionId2).length,
	);
	cases.push(c);
});

// ===========================================================================
// (3) DURABLE ACKNOWLEDGMENT (I-1/I-4)
// ===========================================================================
await guard(async () => {
	const c = new Case(3, "attempt_started ack is durable and lawful only under the live lease epoch", "I-1/I-4");
	const { pilot, stateRoot, workspace } = makePilot(base, "c3");
	const { params } = effectParams(workspace, "c3-effect", "durable-ack");
	await runTool(pilot, workspace, params);
	const eoj = eojRecords(stateRoot);
	const started = eoj.find((r) => r.kind === "attempt_started");
	const status = pilot.lastStatus;
	const journal = pilot.journals.outcome;
	const markerPresent = await journal.hasCommitMarker(started.sequence, started.hash);
	// Re-acking the same epoch AFTER the lease was released: the ack must be refused
	// (I-4 is evaluated before the idempotent-duplicate path).
	const reAckAfterRelease = await journal.appendAttemptStarted({
		logicalIdentity: started.logicalIdentity,
		attemptId: started.attemptId,
		epoch: started.epoch,
		releaseId: started.releaseId,
	});
	let live = 0;
	for (const rec of eoj) {
		if (rec.kind === "attempt_started") live += 1;
	}
	c.fact("attempt_started record", { attemptId: started.attemptId, epoch: started.epoch, sequence: started.sequence, hash: started.hash });
	c.fact("commit marker present", markerPresent);
	c.fact("re-ack after lease release", { appended: reAckAfterRelease.appended, duplicate: reAckAfterRelease.duplicate, reason: reAckAfterRelease.reason });
	c.check("ack line is durably committed (commit marker)", markerPresent === true, String(markerPresent));
	c.check("the ack is not duplicated on disk", live === 1, live);
	c.check("re-ack after lease release is refused", reAckAfterRelease.appended === false && reAckAfterRelease.reason === "no_live_lease", `${reAckAfterRelease.appended}/${reAckAfterRelease.reason}`);
	c.check("attempt_started is bound to the live lease epoch 1", started.epoch === 1 && status?.attemptId === started.attemptId, `epoch=${started.epoch}`);

	// --- lease-gate unit checks on independent real journals ---
	const root2 = join(base, "c3-gate", "state");
	mkdirSync(join(root2, "journals"), { recursive: true });
	const arj2 = new ActionReservationJournal({ path: join(root2, "journals/arj.jsonl") });
	const eoj2 = new ExecutionOutcomeJournal({ path: join(root2, "journals/eoj.jsonl"), reservation: arj2 });
	const token = await currentLeaseOwnerToken();
	const identityL = { actorId: ACTOR, operation: "tool.live", resource: "tool.live", argumentHash: HEX() };
	const liL = computeLogicalIdentity(identityL);
	await arj2.reserve({ logicalIdentity: liL, attemptId: "att-live", identity: identityL });
	const acquired = await arj2.acquireLease({
		logicalIdentity: liL,
		attemptId: "att-live",
		leaseTokenHash: HEX(),
		ownerPid: token.pid,
		ownerProcessStartTimeMs: token.processStartTimeMs,
		leaseExpiryMs: 60_000,
	});
	const liveAck = await eoj2.appendAttemptStarted({ logicalIdentity: liL, attemptId: "att-live", epoch: 1, releaseId: "release-live" });
	const liveDup = await eoj2.appendAttemptStarted({ logicalIdentity: liL, attemptId: "att-live", epoch: 1, releaseId: "release-live" });
	const liveMarker = liveAck.record ? await eoj2.hasCommitMarker(liveAck.record.sequence, liveAck.record.hash) : false;
	const forgedAck = await eoj2.appendAttemptStarted({ logicalIdentity: liL, attemptId: "att-live", epoch: 9, releaseId: "release-live" });

	const identityR = { actorId: ACTOR, operation: "tool.released", resource: "tool.released", argumentHash: HEX() };
	const liR = computeLogicalIdentity(identityR);
	await arj2.reserve({ logicalIdentity: liR, attemptId: "att-released", identity: identityR });
	const tokenHashR = HEX();
	await arj2.acquireLease({
		logicalIdentity: liR,
		attemptId: "att-released",
		leaseTokenHash: tokenHashR,
		ownerPid: token.pid,
		ownerProcessStartTimeMs: token.processStartTimeMs,
		leaseExpiryMs: 60_000,
	});
	await arj2.releaseLease({ logicalIdentity: liR, attemptId: "att-released", epoch: 1, leaseTokenHash: tokenHashR });
	const releasedAck = await eoj2.appendAttemptStarted({ logicalIdentity: liR, attemptId: "att-released", epoch: 1, releaseId: "release-released" });

	const identityN = { actorId: ACTOR, operation: "tool.nolease", resource: "tool.nolease", argumentHash: HEX() };
	const noLeaseAck = await eoj2.appendAttemptStarted({
		logicalIdentity: computeLogicalIdentity(identityN),
		attemptId: "att-nolease",
		epoch: 1,
		releaseId: "release-nolease",
	});
	c.fact("lease-gate probes", {
		liveLeaseEpoch1: { appended: liveAck.appended, committed: liveAck.committed, marker: liveMarker },
		liveLeaseDuplicate: { appended: liveDup.appended, duplicate: liveDup.duplicate, committed: liveDup.committed },
		forgedEpoch9: { appended: forgedAck.appended, reason: forgedAck.reason },
		releasedLease: { appended: releasedAck.appended, reason: releasedAck.reason },
		noReservation: { appended: noLeaseAck.appended, reason: noLeaseAck.reason },
		leaseAcquire: acquired.appended,
	});
	c.check("ack under the current live lease epoch is accepted", liveAck.appended === true && liveAck.committed === true, `${liveAck.appended}/${liveAck.committed}`);
	c.check(
		"re-acking a live-lease attempt is an idempotent duplicate whose commit marker is present",
		liveDup.appended === false && liveDup.duplicate === true && liveDup.committed === true,
		`${liveDup.appended}/${liveDup.duplicate}/${liveDup.committed}`,
	);
	c.check("forged epoch 9 ack refused", forgedAck.appended === false && forgedAck.reason === "no_live_lease", `${forgedAck.appended}/${forgedAck.reason}`);
	c.check("ack after lease_release refused", releasedAck.appended === false && releasedAck.reason === "no_live_lease", `${releasedAck.appended}/${releasedAck.reason}`);
	c.check("ack with no reservation/lease refused", noLeaseAck.appended === false && noLeaseAck.reason === "no_live_lease", `${noLeaseAck.appended}/${noLeaseAck.reason}`);

	// --- uncommitted duplicate ack must not authorize the effect (AT-26) ---
	const root3 = join(base, "c3-uncommitted", "state");
	mkdirSync(join(root3, "journals"), { recursive: true });
	mkdirSync(join(root3, "evidence"), { recursive: true });
	const arj3 = new ActionReservationJournal({ path: join(root3, "journals/arj.jsonl") });
	const eoj3 = new ExecutionOutcomeJournal({ path: join(root3, "journals/eoj.jsonl"), reservation: arj3 });
	const evidence3 = new GitMaatEvidenceLog(join(root3, "evidence/evidence.jsonl"));
	const layer3 = new Stage2CGovernedExecutionLayer({
		reservationJournal: arj3,
		outcomeJournal: eoj3,
		evidenceLog: evidence3,
		identitySecret: SECRET,
		leaseExpiryMs: 60_000,
	});
	const attemptId3 = "attempt:uncommitted-ack";
	const now = Date.now();
	const unsigned = {
		actionId: "action-uncommitted-ack",
		correlationId: "corr-uncommitted-ack",
		nonce: `nonce-${randomBytes(6).toString("hex")}`,
		issuedAt: now,
		expiresAt: now + 5000,
		argumentHash: sha256Text("uncommitted-ack"),
		actorId: ACTOR,
	};
	const binding3 = { ...unsigned, signature: signBinding(unsigned, SECRET) };
	const descriptor3 = {
		binding: binding3,
		effectClass: "impure",
		idempotent: false,
		operation: "tool.bash",
		resource: "tool:bash",
		releaseId: "release-uncommitted-ack",
		attemptId: attemptId3,
		evidence: { actorRing: "outer-ring", action: "tool.bash", resource: "tool:bash", toolName: "bash", policyVersion: "1" },
	};
	const identity3 = layer3.logicalIdentityFor(descriptor3);
	const li3 = computeLogicalIdentity(identity3);
	await arj3.reserve({ logicalIdentity: li3, attemptId: attemptId3, identity: identity3 });
	// Simulate the exact bytes a failed synchronization leaves behind: a complete,
	// chain-valid record with NO commit marker (never acknowledged durably).
	const seeded = {
		schemaVersion: EXECUTION_OUTCOME_SCHEMA_VERSION,
		sequence: 1,
		previousHash: EXECUTION_OUTCOME_GENESIS_HASH,
		kind: "attempt_started",
		logicalIdentity: li3,
		attemptId: attemptId3,
		epoch: 1,
		releaseId: "release-uncommitted-ack",
		bindingReference: JSON.stringify(binding3),
		createdAt: new Date().toISOString(),
	};
	const seededRecord = { ...seeded, hash: eojRecordHash(seeded) };
	appendFileSync(join(root3, "journals/eoj.jsonl"), `${JSON.stringify(seededRecord)}\n`);
	let handlerRan3 = false;
	const gateResult = await layer3.execute(descriptor3, () => {
		handlerRan3 = true;
		return "should-not-run";
	});
	c.fact("uncommitted-duplicate gate", { denied: gateResult.denied, reason: gateResult.reason, handlerRan: handlerRan3, eojRecords: readJsonl(join(root3, "journals/eoj.jsonl")).length });
	c.check("torn/unsynced ack bytes are not accepted as an acknowledgment", gateResult.denied === true && /duplicate_not_durably_committed|ack:/.test(String(gateResult.reason)), gateResult.reason);
	c.check("no handler runs under an uncommitted ack", handlerRan3 === false, String(handlerRan3));
	c.check("the uncommitted ack stays the only EOJ record", readJsonl(join(root3, "journals/eoj.jsonl")).length === 1, readJsonl(join(root3, "journals/eoj.jsonl")).length);
	cases.push(c);
});

// ===========================================================================
// (4) RESERVATION AND LEASE FENCING — stale/forged lease cannot write a terminal
// ===========================================================================
await guard(async () => {
	const c = new Case(4, "stale/forged writer cannot write a terminal outcome", "I-9 fence + claim pin");
	const { pilot, stateRoot, workspace } = makePilot(base, "c4");
	const { params } = effectParams(workspace, "c4-effect", "fencing");
	await runTool(pilot, workspace, params);
	const status = pilot.lastStatus;
	const journal = pilot.journals.outcome;
	const li = status.logicalIdentity;
	const fabricated = [HEX(), HEX()];
	const forgedSuccess = await journal.appendAttemptSucceeded({
		logicalIdentity: li,
		attemptId: "attempt:forged",
		evidenceRefs: fabricated,
		evidencePairHashes: fabricated,
		claimLineHash: HEX(),
	});
	const realPair = evidenceFor(stateRoot, status.attemptId).map((r) => r.hash);
	const nonHexPin = await journal.appendAttemptSucceeded({
		logicalIdentity: li,
		attemptId: status.attemptId,
		evidenceRefs: realPair.slice(0, 2),
		evidencePairHashes: realPair.slice(0, 2),
		claimLineHash: "not-a-hex-pin",
	});
	// A second attempt on the same resolved identity must be fenced (stale lease reuse).
	const second = await runTool(pilot, workspace, params);
	const eoj = eojRecords(stateRoot);
	c.fact("forged attempt_succeeded", { appended: forgedSuccess.appended, reason: forgedSuccess.reason, message: forgedSuccess.message });
	c.fact("non-hex claim pin", { appended: nonHexPin.appended, reason: nonHexPin.reason, message: nonHexPin.message });
	c.fact("second attempt on resolved identity", { threw: second.threw, message: second.message, status: pilot.lastStatus?.status, basis: pilot.lastStatus?.basis });
	c.fact("EOJ kinds", eoj.map((r) => `${r.kind}#${r.sequence}`));
	c.check("forged evidence pair cannot mint attempt_succeeded", forgedSuccess.appended === false && forgedSuccess.reason === "evidence_unverified", `${forgedSuccess.appended}/${forgedSuccess.reason}`);
	c.check("missing/!hex claim pin is refused", nonHexPin.appended === false && nonHexPin.reason === "evidence_missing", `${nonHexPin.appended}/${nonHexPin.reason}`);
	c.check("no attempt_succeeded for the forged attempt", eoj.filter((r) => r.attemptId === "attempt:forged").length === 0, eoj.filter((r) => r.attemptId === "attempt:forged").length);
	c.check("stale-lease retry is refused", second.threw === true, second.message);
	c.check("refusal writes no new EOJ record", eoj.filter((r) => r.kind === "attempt_started").length === 1 && eoj.filter((r) => r.kind === "attempt_succeeded").length === 1, eoj.length);
	c.check("effect executed exactly once", counterLines(workspace) === 1, counterLines(workspace));

	// informational: which EOJ appends are lease-gated at all
	const root2 = join(base, "c4-gate", "state");
	mkdirSync(join(root2, "journals"), { recursive: true });
	const arj2 = new ActionReservationJournal({ path: join(root2, "journals/arj.jsonl") });
	const eoj2 = new ExecutionOutcomeJournal({ path: join(root2, "journals/eoj.jsonl"), reservation: arj2 });
	const identityX = { actorId: ACTOR, operation: "tool.x", resource: "tool.x", argumentHash: HEX() };
	const liX = computeLogicalIdentity(identityX);
	const staleUncertain = await eoj2.appendAttemptUncertain({
		logicalIdentity: liX,
		attemptId: "att-never-leased",
		epoch: 999,
		reasonCode: "impure_exception",
		releaseId: "release-x",
	});
	const staleFailed = await eoj2.appendAttemptFailed({
		logicalIdentity: liX,
		attemptId: "att-never-leased-2",
		epoch: 999,
		effectClass: "pure",
	});
	c.fact("lease-gating of non-success kinds", {
		attempt_uncertain_with_forged_epoch: { appended: staleUncertain.appended, reason: staleUncertain.reason },
		attempt_failed_with_forged_epoch: { appended: staleFailed.appended, reason: staleFailed.reason },
	});
	c.note(
		"lease gating is applied to attempt_started only",
		`appendAttemptUncertain/appendAttemptFailed accept an attempt with no reservation and a forged epoch (appended=${staleUncertain.appended}/${staleFailed.appended}); they never certify success, but a writer with journal access can append falsified uncertainty.`,
	);
	cases.push(c);
});

// ===========================================================================
// (5) CRASH RECOVERY — torn tail + crash between ack and claim
// ===========================================================================
await guard(async () => {
	const c = new Case(5, "torn tail recovery is idempotent and does not lose committed records", "AT-01/AT-25 tail recovery");
	const { pilot, stateRoot, workspace } = makePilot(base, "c5-torn");
	const first = effectParams(workspace, "torn-1", "torn-payload");
	await runTool(pilot, workspace, first.params);
	const before = eojRecords(stateRoot);
	const sizeBefore = statSync(paths(stateRoot).eoj).size;
	const lastRecordBytes = Buffer.byteLength(`${JSON.stringify(before.at(-1))}\n`, "utf8");
	// partial write: a complete-looking line cut mid-record, no trailing newline
	appendFileSync(paths(stateRoot).eoj, '{"schemaVersion":"maat.execution-outcome.v1","sequence":99,"previousHash":"');
	const sizeTorn = statSync(paths(stateRoot).eoj).size;
	const verifiedTorn = await pilot.journals.outcome.verify();
	const second = effectParams(workspace, "torn-2", "torn-payload-2");
	const afterRun = await runTool(pilot, workspace, second.params);
	const after = eojRecords(stateRoot);
	const status = pilot.lastStatus;
	const sizeAfter = statSync(paths(stateRoot).eoj).size;
	// Byte end offset of the last VALIDATED record = the only lawful truncation target.
	const lastRecordEndOffset = sizeBefore;
	c.fact("verify() on the torn journal", { valid: verifiedTorn.valid, condition: verifiedTorn.condition, records: verifiedTorn.records, message: verifiedTorn.message });
	c.fact("sizes", { committedBytes: sizeBefore, withTornTail: sizeTorn, tornBytes: sizeTorn - sizeBefore, lastRecordBytes, lastRecordEndOffset, afterRecovery: sizeAfter });
	c.fact("records before/after recovery", { before: before.length, after: after.length, kindsBefore: before.map((r) => `${r.kind}#${r.sequence}`), kindsAfter: after.map((r) => `${r.kind}#${r.sequence}`) });
	c.fact("post-recovery run", { threw: afterRun.threw, message: afterRun.message, status: status?.status, basis: status?.basis });
	c.check("torn tail is detected before recovery", verifiedTorn.valid === false && verifiedTorn.condition === "incomplete_tail", `${verifiedTorn.valid}/${verifiedTorn.condition}`);
	c.check(
		"recovery keeps every committed record (truncates to the end offset of the last valid record, not to its own length)",
		after.length === before.length + 2,
		`${before.length} committed records -> ${after.length} on disk; truncation target = last record END OFFSET ${lastRecordEndOffset} (one record line is only ${lastRecordBytes} bytes)`,
	);
	c.check("chain stays contiguous and valid after recovery", chainValid(paths(stateRoot).eoj), String(chainValid(paths(stateRoot).eoj)));
	c.check("no torn/garbage line remains", after.every((r) => r.hash && r.schemaVersion), `${after.filter((r) => !r.hash).length} malformed`);
	c.check("the next append still works after recovery", status?.status === "effect_verified", `${status?.status}/${status?.basis}`);
	c.check("sequences are unique", new Set(after.map((r) => r.sequence)).size === after.length, after.map((r) => r.sequence).join(","));
	c.note(
		"defect D2 (EOJ tail recovery) — FIXED",
		"Pre-fix execution-outcome-journal.ts recoverIncompleteTailRecord truncated to the byte length of the LAST serialized record line (JSON.stringify(lastRecord) plus its newline) — the byte length of the LAST record alone — instead of the end offset of the last valid record in the file, so any torn tail on a journal with >= 2 records deleted every earlier record, left a chain whose first line had previousHash != genesis and sequence > 1, and made every later append fail journal_unverifiable. Post-fix snapshot() exposes recordEndOffsets[] (byte end offsets of each validated record) and recovery truncates to recordEndOffsets.at(-1). The assertions above are unchanged and now hold on the fixed product: every committed record survives, chain valid, next append admitted.",
	);
	cases.push(c);
});

await guard(async () => {
	const c = new Case("5c", "ARJ torn-tail recovery keeps every committed record (byte end-offset truncation)", "AT-01 tail recovery");
	const root = join(base, "c5c", "state");
	mkdirSync(join(root, "journals"), { recursive: true });
	// FIXTURE BUG (corrected 2026-12-06): this case used to create its journal at
	// journals/arj.jsonl while reading arjRecords(root) / chainValid(paths(root).arj)
	// = journals/stage2c-arj.jsonl. The reader therefore saw no file, so its record
	// counts and chain assertion were VACUOUS (0 records / false). Writer and reader
	// now share one path (paths(root).arj), so every assertion below is real.
	const arjPath = paths(root).arj;
	const arj = new ActionReservationJournal({ path: arjPath });
	const idA = { actorId: ACTOR, operation: "tool.a", resource: "tool.a", argumentHash: HEX() };
	const liA = computeLogicalIdentity(idA);
	await arj.reserve({ logicalIdentity: liA, attemptId: "att-a", identity: idA });
	const token = await currentLeaseOwnerToken();
	await arj.acquireLease({
		logicalIdentity: liA,
		attemptId: "att-a",
		leaseTokenHash: HEX(),
		ownerPid: token.pid,
		ownerProcessStartTimeMs: token.processStartTimeMs,
		leaseExpiryMs: 60_000,
	});
	const before = arjRecords(root);
	const lastBefore = before.at(-1);
	const sizeBefore = statSync(arjPath).size;
	const lastRecordBytes = Buffer.byteLength(`${JSON.stringify(lastBefore)}\n`, "utf8");
	const TORN = '{"schemaVersion":"maat.action-reservation.v1","sequence":77,"previousHash":"';
	appendFileSync(arjPath, TORN);
	const sizeTorn = statSync(arjPath).size;
	const torn = await arj.verify();
	const idB = { actorId: ACTOR, operation: "tool.b", resource: "tool.b", argumentHash: HEX() };
	let threw = false;
	let message = "";
	let appended;
	try {
		appended = await arj.reserve({ logicalIdentity: computeLogicalIdentity(idB), attemptId: "att-b", identity: idB });
	} catch (error) {
		threw = true;
		message = error instanceof Error ? error.message : String(error);
	}
	const now = arjRecords(root);
	const recoveredText = readFileSync(arjPath, "utf8");
	const sizeAfter = statSync(arjPath).size;
	const tailRecord = now.at(-1);
	const appendedLineBytes = Buffer.byteLength(`${JSON.stringify(tailRecord)}\n`, "utf8");
	c.fact("ARJ tail", {
		path: arjPath,
		recordsBefore: before.length,
		committedBytes: sizeBefore,
		lastRecordBytes,
		withTornTail: sizeTorn,
		tornBytes: sizeTorn - sizeBefore,
		verified: { valid: torn.valid, condition: torn.condition, records: torn.records },
		nextReserve: threw ? { threw: true, message } : { appended: appended?.appended, reason: appended?.reason },
		recordsAfter: now.length,
		sizeAfter,
		kindsAfter: now.map((r) => `${r.kind}#${r.sequence}`),
	});
	c.check("fixture is non-vacuous (>= 2 committed ARJ records on the real path)", before.length >= 2, `${before.length} records at ${arjPath}`);
	c.check("torn ARJ tail is detected", torn.valid === false && torn.condition === "incomplete_tail", `${torn.valid}/${torn.condition}`);
	c.check("verified count excludes the torn line", torn.records === before.length, `${torn.records} vs ${before.length}`);
	c.check("recovery admits the next append (no journal_unverifiable)", !threw && appended?.appended === true, `${threw ? `threw: ${message}` : `appended=${appended?.appended}/${appended?.reason ?? "-"}`}`);
	c.check("no committed record is lost (before -> before + 1)", now.length === before.length + 1, `${before.length} -> ${now.length}`);
	c.check("only the torn bytes are removed (size = committed end offset + one new record line)", sizeAfter === sizeBefore + appendedLineBytes && sizeAfter < sizeTorn + appendedLineBytes, `${sizeBefore} committed + ${sizeTorn - sizeBefore} torn -> ${sizeAfter} (expected ${sizeBefore} + ${appendedLineBytes} new bytes)`);
	c.check("torn fragment is gone from the file", !recoveredText.includes('"sequence":77'), `endsWithTorn=${recoveredText.endsWith(TORN)}`);
	c.check("ARJ chain valid after recovery", chainValid(arjPath), String(chainValid(arjPath)));
	c.check("next ARJ record links to the last committed hash", tailRecord?.previousHash === lastBefore?.hash, `${String(tailRecord?.previousHash).slice(0, 12)}… vs ${String(lastBefore?.hash).slice(0, 12)}…`);
	c.note("defect D3 (ARJ tail recovery) — FIXED", "action-reservation-journal.ts recoverIncompleteTailRecord carried the identical truncation arithmetic as the EOJ copy (truncate to the byte length of the last serialized record instead of the last validated record's end offset). Post-fix it shares the same snapshot() contract: recordEndOffsets[] accumulated during the scan, truncation target = recordEndOffsets.at(-1), unterminatedTailValid tail repaired with a newline instead of deletion.");
	cases.push(c);
});

await guard(async () => {
	const c = new Case(5, "crash between attempt_started and claim commit: recovery is idempotent, no double-apply", "deviation window");
	const { pilot, stateRoot, workspace } = makePilot(base, "c5-crash");
	void pilot;
	const { params, counter, target } = effectParams(workspace, "crash-effect", "crash-payload");
	// SIGKILL at the first instruction of SideEffectBroker.execute => after the ack,
	// before claimRelease. This is exactly the window the ordering deviation opens.
	const crashed = await runChild("crash", childEnv(stateRoot, workspace, params));
	const eojA = eojRecords(stateRoot);
	const claimA = claimRecords(stateRoot);
	const arjA = arjRecords(stateRoot);
	c.fact("crashed child", { code: crashed.code, signal: crashed.signal, stdout: crashed.out.trim().slice(0, 120), stderr: crashed.err.trim().slice(0, 200) });
	c.fact("state after crash", {
		eoj: eojA.map((r) => r.kind),
		arj: arjA.map((r) => r.kind),
		claimLines: claimA.length,
		effectPresent: existsSync(target),
		executions: counterLines(workspace),
	});
	c.check("child died without unwinding (SIGKILL)", crashed.signal === "SIGKILL", `${crashed.code}/${crashed.signal}`);
	c.check("a durable attempt_started ack exists", eojA.filter((r) => r.kind === "attempt_started").length === 1, eojA.map((r) => r.kind).join(","));
	c.check("no terminal record was written by the crash", !eojA.some((r) => ["attempt_succeeded", "attempt_failed", "attempt_uncertain"].includes(r.kind)), eojA.map((r) => r.kind).join(","));
	c.check("the Stage 2B release claim was NEVER committed (the deviation's window)", claimA.length === 0, `${claimA.length} claim line(s)`);
	c.check("no effect and no handler execution", !existsSync(target) && counterLines(workspace) === 0, `${existsSync(target)}/${counterLines(workspace)}`);
	const started = eojA.find((r) => r.kind === "attempt_started");
	c.fact("orphan ack", { attemptId: started?.attemptId, epoch: started?.epoch, releaseId: started?.releaseId, logicalIdentity: started?.logicalIdentity });

	// retry before recovery: fenced, no effect, no new ack
	const retry1 = await runChild("run", childEnv(stateRoot, workspace, params));
	const eojB = eojRecords(stateRoot);
	c.fact("retry before recovery", retry1.emitted?.status ?? retry1.out.trim().slice(0, 200));
	c.check("retry before recovery is refused", retry1.emitted?.status?.status === "denied", retry1.emitted?.status?.status);
	c.check("retry before recovery executes nothing", counterLines(workspace) === 0 && !existsSync(target), `${counterLines(workspace)}`);
	c.check("retry before recovery writes no new ack", eojB.filter((r) => r.kind === "attempt_started").length === 1, eojB.filter((r) => r.kind === "attempt_started").length);

	// recovery: observe the dead lease (I-5 pair) — idempotent
	const arj = new ActionReservationJournal({ path: paths(stateRoot).arj });
	const eoj = new ExecutionOutcomeJournal({ path: paths(stateRoot).eoj, reservation: arj });
	const recovery = new OutcomeRecovery({ reservation: arj, outcomeJournal: eoj, observerId: "invariant-recovery" });
	const li = started.logicalIdentity;
	const rep1 = await recovery.recoverOne(li);
	const eojC = eojRecords(stateRoot);
	const rep2 = await recovery.recoverOne(li);
	const eojD = eojRecords(stateRoot);
	c.fact("recovery sweep #1", { disposition: rep1.disposition, state: rep1.state, writes: rep1.writes, note: rep1.note });
	c.fact("recovery sweep #2", { disposition: rep2.disposition, writes: rep2.writes });
	c.fact("EOJ after recovery", eojC.map((r) => `${r.kind}#${r.sequence}`));
	c.check("recovery observes the abandoned lease", rep1.disposition === "dead_lease_observed", `${rep1.disposition}/${rep1.note ?? ""}`);
	c.check("recovery writes the I-5 pair (abandon_observed + attempt_uncertain)", eojC.some((r) => r.kind === "attempt_uncertain") && arjRecords(stateRoot).some((r) => r.kind === "abandon_observed"), eojC.map((r) => r.kind).join(","));
	c.check("recovery never asserts success", !eojC.some((r) => r.kind === "attempt_succeeded"), eojC.map((r) => r.kind).join(","));
	c.check("second sweep is idempotent (no new records)", eojD.length === eojC.length, `${eojC.length} -> ${eojD.length}`);
	c.check("chains remain valid after recovery", chainValid(paths(stateRoot).eoj) && chainValid(paths(stateRoot).arj), `${chainValid(paths(stateRoot).eoj)}/${chainValid(paths(stateRoot).arj)}`);

	// still no double apply after recovery
	const retry2 = await runChild("run", childEnv(stateRoot, workspace, params));
	c.fact("retry after recovery", retry2.emitted?.status ?? retry2.out.trim().slice(0, 200));
	c.check("retry after recovery is still refused", retry2.emitted?.status?.status === "denied", retry2.emitted?.status?.status);
	c.check("no double-apply after recovery", counterLines(workspace) === 0 && !existsSync(target), `${counterLines(workspace)}`);
	c.note(
		"cost of the deviation",
		`the crashed attempt consumed a durable ack but never consumed its Stage 2B release (claims=${claimA.length}); the acked attempt can no longer be re-joined (ARJ I-7/W4), so the logical identity stays fenced until a reconciler acts — an availability cost, not a double-execution window.`,
	);
	cases.push(c);
});

// ===========================================================================
// (6) UNCERTAIN OUTCOME RECONCILIATION (I-6) + reconciler closure
// ===========================================================================
await guard(async () => {
	const c = new Case(6, "impure failure co-appends attempt_uncertain (I-6) and reconciles correctly", "I-6 + I-11");
	const { pilot, stateRoot, workspace } = makePilot(base, "c6");
	// Make the Stage 2B claim journal unappendable: claimRelease fails *after* the ack,
	// which is the only pilot-level path that reaches the layer's impure-exception arm.
	mkdirSync(paths(stateRoot).claims, { recursive: true });
	const { params, target } = effectParams(workspace, "c6-effect", "c6-payload");
	const out = await runTool(pilot, workspace, params);
	const status = pilot.lastStatus;
	const eoj = eojRecords(stateRoot);
	const kinds = eoj.map((r) => r.kind);
	const failed = eoj.find((r) => r.kind === "attempt_failed");
	const uncertain = eoj.find((r) => r.kind === "attempt_uncertain");
	c.fact("pilot result", { threw: out.threw, message: out.message, status: status?.status, basis: status?.basis, reason: status?.reason });
	c.fact("EOJ kinds", eoj.map((r) => `${r.kind}#${r.sequence}`));
	c.fact("attempt_failed / attempt_uncertain", { effectClass: failed?.effectClass, reasonCode: uncertain?.reasonCode, sequences: [failed?.sequence, uncertain?.sequence] });
	c.fact("evidence outcomes", evidenceFor(stateRoot, status?.attemptId).map((r) => `${r.outcome}/${r.verification ?? ""}`));
	c.check("ack was written before the claim failed", kinds[0] === "attempt_started", kinds.join(","));
	c.check("impure failure co-appends attempt_uncertain", kinds.includes("attempt_failed") && kinds.includes("attempt_uncertain"), kinds.join(","));
	c.check("the uncertain record is adjacent to the failure", (failed?.sequence ?? -1) + 1 === uncertain?.sequence, `${failed?.sequence}/${uncertain?.sequence}`);
	c.check("failure is classified impure", failed?.effectClass === "impure" && uncertain?.reasonCode === "impure_exception", `${failed?.effectClass}/${uncertain?.reasonCode}`);
	c.check("nothing certifies success", !kinds.includes("attempt_succeeded"), kinds.join(","));
	c.check("handler never ran (no effect)", !existsSync(target), String(existsSync(target)));
	c.check("status is not success", status?.status === "denied", `${status?.status}/${status?.basis}`);
	c.check("chains valid", chainValid(paths(stateRoot).eoj) && chainValid(paths(stateRoot).arj), `${chainValid(paths(stateRoot).eoj)}`);

	// the pilot's own EOJ must refuse a reconciled append (no attestation actor wired)
	const refs = evidenceFor(stateRoot, status.attemptId).map((r) => r.hash);
	const refused = await pilot.journals.outcome.appendReconciled({
		logicalIdentity: status.logicalIdentity,
		attemptId: status.attemptId,
		finding: "effect_confirmed_absent",
		authorization: "resolve_absent",
		evidenceRefs: refs.slice(0, 2),
		reconcilerId: RECONCILER_ID,
		attestation: "forged-attestation",
	});
	c.fact("pilot EOJ reconciled append", { appended: refused.appended, reason: refused.reason, message: refused.message });
	c.check("pilot composition refuses reconciliation fail-closed", refused.appended === false && refused.reason === "attestation_missing", `${refused.appended}/${refused.reason}`);

	// the isolated reconciler actor (separate EOJ instance, own secret) may close it
	const arj = new ActionReservationJournal({ path: paths(stateRoot).arj });
	// Without a reconciled projection the ARJ refuses any terminal closure.
	const earlyResolve = await arj.resolve({
		logicalIdentity: status.logicalIdentity,
		attemptId: status.attemptId,
		terminalClass: "closed_absent",
	});
	const eojWired = new ExecutionOutcomeJournal({ path: paths(stateRoot).eoj, reservation: arj });
	const reconciler = new Reconciler({
		outcomeJournal: eojWired,
		reconcilerId: RECONCILER_ID,
		allowlist: [RECONCILER_ID],
		reconciliationSecret: RECONCILIATION_SECRET,
		forbiddenIdentitySecret: SECRET,
	});
	// re-create the journal WITH the attestation verifier (its fail-closed gate)
	const eojAttested = new ExecutionOutcomeJournal({
		path: paths(stateRoot).eoj,
		reservation: arj,
		attestationVerifier: reconciler.verify,
		reconcilerAllowlist: [RECONCILER_ID],
	});
	const reconciler2 = new Reconciler({
		outcomeJournal: eojAttested,
		reconcilerId: RECONCILER_ID,
		allowlist: [RECONCILER_ID],
		reconciliationSecret: RECONCILIATION_SECRET,
		forbiddenIdentitySecret: SECRET,
	});
	const closed = await reconciler2.reconcile({
		logicalIdentity: status.logicalIdentity,
		attemptId: status.attemptId,
		finding: "effect_confirmed_absent",
		authorization: "resolve_absent",
		evidenceRefs: refs.slice(0, 2),
	});
	const eojAfter = eojRecords(stateRoot);
	const reconciled = eojAfter.find((r) => r.kind === "reconciled");
	const closedResolve = await arj.resolve({
		logicalIdentity: status.logicalIdentity,
		attemptId: status.attemptId,
		terminalClass: "closed_absent",
	});
	const again = await reconciler2.reconcile({
		logicalIdentity: status.logicalIdentity,
		attemptId: status.attemptId,
		finding: "effect_confirmed_absent",
		authorization: "resolve_absent",
		evidenceRefs: refs.slice(0, 2),
	});
	const state = await arj.stateFor(status.logicalIdentity);
	c.fact("reconciler closure", { ok: closed.ok, stage: closed.stage ?? "write", message: closed.message, finding: reconciled?.finding, authorization: reconciled?.authorization, reconcilerId: reconciled?.reconcilerId });
	c.fact("ARJ closure", { earlyResolve: { appended: earlyResolve.appended, reason: earlyResolve.reason }, afterReconcile: { appended: closedResolve.appended, reason: closedResolve.reason } });
	c.fact("reservation state after reconciliation", { state: state.state, terminal: state.terminal, leaseLive: state.leaseLive });
	c.fact("second reconcile", again);
	c.check("reconciler closes the uncertain attempt", closed.ok === true && reconciled !== undefined, JSON.stringify(closed.message ?? "appended"));
	c.check("closure travels on the reconciled line only", reconciled?.finding === "effect_confirmed_absent" && reconciled?.authorization === "resolve_absent", `${reconciled?.finding}/${reconciled?.authorization}`);
	c.check("reconciliation never fabricates attempt_succeeded", !eojAfter.some((r) => r.kind === "attempt_succeeded"), eojAfter.map((r) => r.kind).join(","));
	c.check("ARJ refuses a terminal resolve before reconciliation", earlyResolve.appended === false, `${earlyResolve.appended}/${earlyResolve.reason}`);
	c.check("reservation is terminated by the reconciled closure plus a lawful resolve", closedResolve.appended === true && state.state === "terminal_closed_absent", `${closedResolve.appended}/${state.state}`);
	c.check("re-reconcile is refused", again.ok === false, JSON.stringify(again.message ?? ""));
	c.check("chains valid after reconciliation", chainValid(paths(stateRoot).eoj) && chainValid(paths(stateRoot).arj), `${chainValid(paths(stateRoot).eoj)}/${chainValid(paths(stateRoot).arj)}`);
	cases.push(c);
});

await guard(async () => {
	const c = new Case("6b", "layer-level impure exception closes as failed + uncertain", "I-6 (layer arm)");
	const root = join(base, "c6b", "state");
	mkdirSync(join(root, "journals"), { recursive: true });
	mkdirSync(join(root, "evidence"), { recursive: true });
	const arj = new ActionReservationJournal({ path: join(root, "journals/arj.jsonl") });
	const eoj = new ExecutionOutcomeJournal({ path: join(root, "journals/eoj.jsonl"), reservation: arj });
	const evidence = new GitMaatEvidenceLog(join(root, "evidence/evidence.jsonl"));
	const layer = new Stage2CGovernedExecutionLayer({
		reservationJournal: arj,
		outcomeJournal: eoj,
		evidenceLog: evidence,
		identitySecret: SECRET,
		leaseExpiryMs: 60_000,
	});
	const now = Date.now();
	const unsigned = {
		actionId: "action-throw",
		correlationId: "corr-throw",
		nonce: `nonce-${randomBytes(6).toString("hex")}`,
		issuedAt: now,
		expiresAt: now + 5000,
		argumentHash: sha256Text("throw"),
		actorId: ACTOR,
	};
	const binding = { ...unsigned, signature: signBinding(unsigned, SECRET) };
	const attemptId = "attempt:throw";
	const descriptor = {
		binding,
		effectClass: "impure",
		idempotent: false,
		operation: "tool.bash",
		resource: "tool:bash",
		releaseId: "release-throw",
		attemptId,
		evidence: { actorRing: "outer-ring", action: "tool.bash", resource: "tool:bash", toolName: "bash", policyVersion: "1" },
	};
	const result = await layer.execute(descriptor, () => {
		layer.pinClaim({ identity: layer.logicalIdentityFor(descriptor), attemptId, claimLineHash: HEX() });
		throw new Error("handler exploded");
	});
	const kinds = readJsonl(join(root, "journals/eoj.jsonl")).map((r) => `${r.kind}#${r.sequence}`);
	c.fact("layer impure throw", { reason: result.reason, denied: result.denied, ok: result.ok, kinds });
	c.check("result is uncertain, not success", result.ok === false && result.reason === "impure_exception_uncertain", `${result.ok}/${result.reason}`);
	c.check("EOJ records attempt_started, attempt_failed then attempt_uncertain", kinds.join(",") === "attempt_started#1,attempt_failed#2,attempt_uncertain#3", kinds.join(","));
	c.check("chains valid", chainValid(join(root, "journals/eoj.jsonl")) && chainValid(join(root, "journals/arj.jsonl")), "chain");
	cases.push(c);
});

// ===========================================================================
// (7) DUPLICATE EXECUTION PREVENTION — replay of the same action/releaseId
// ===========================================================================
await guard(async () => {
	const c = new Case(7, "replaying the same action/releaseId does not re-run the handler", "2B intent/claim + replay store");
	const { pilot, stateRoot, workspace } = makePilot(base, "c7");
	const { params, target } = effectParams(workspace, "c7-effect", "replay-payload");
	const actionId = "action-replay-fixed";
	const nonce = "nonce-replay-fixed";
	const fixed = { actionId, nonce, correlationId: "corr-replay-fixed" };
	const env = childEnv(stateRoot, workspace, params, { FIXED: JSON.stringify(fixed) });
	const first = await runChild("run", env);
	const second = await runChild("run", env); // identical signed binding: same actionId+nonce
	const runs = counterLines(workspace);
	const claims = claimRecords(stateRoot).filter((r) => r.intentId === actionId);
	c.fact("identical-binding replay", { first: first.emitted?.status, second: second.emitted });
	c.fact("claim lines for the intent", claims.length);
	c.fact("executions", runs);
	c.check("first run certified the effect", first.emitted?.status?.status === "effect_verified", first.emitted?.status?.status);
	c.check("replayed binding is refused", second.emitted?.ok === false, JSON.stringify(second.emitted?.reason ?? second.emitted?.status));
	c.check("handler executed exactly once", runs === 1, `counter=${runs}`);
	c.check("the release claim was consumed exactly once", claims.length === 1, `${claims.length}`);

	// same effect, new actionId (new release) => fenced by the reservation generation
	const third = await runTool(pilot, workspace, params);
	c.fact("same effect, new action identity", { threw: third.threw, message: third.message, status: pilot.lastStatus?.status });
	c.check("a fresh action identity for the same effect is fenced", third.threw === true && counterLines(workspace) === 1, `${third.message}/${counterLines(workspace)}`);
	c.check("effect still applied once", existsSync(target) && readFileSync(target, "utf8") === "replay-payload", target);
	cases.push(c);
});

// ===========================================================================
// (8) EXPORTED STATUS vs AUTHORITATIVE EOJ (per attemptId cross-check)
// ===========================================================================
function crossCheck(stateRoot) {
	const eoj = eojRecords(stateRoot);
	const statuses = statusRecords(stateRoot);
	const rows = [];
	for (const status of statuses) {
		if (!status.attemptId) {
			rows.push({ status: status.status, attemptId: undefined, match: true, detail: "no attempt (pre-execution denial)" });
			continue;
		}
		const authoritative = eoj.filter((r) => r.attemptId === status.attemptId);
		const expected = authoritative.map((r) => ({ kind: r.kind, hash: r.hash, sequence: r.sequence }));
		const actual = (status.eoj ?? []).map((r) => ({ kind: r.kind, hash: r.hash, sequence: r.sequence }));
		const match = JSON.stringify(expected) === JSON.stringify(actual);
		const successConsistent =
			status.status === "effect_verified"
				? authoritative.some((r) => r.kind === "attempt_succeeded")
				: !authoritative.some((r) => r.kind === "attempt_succeeded") || status.status === "denied";
		rows.push({
			status: status.status,
			basis: status.basis,
			attemptId: status.attemptId,
			match,
			expected: expected.map((r) => `${r.kind}#${r.sequence}`).join(","),
			actual: actual.map((r) => `${r.kind}#${r.sequence}`).join(","),
			successConsistent,
		});
	}
	return rows;
}

await guard(async () => {
	const c = new Case(8, "exported PilotExecutionStatus agrees with the EOJ for the same attemptId", "status export integrity");
	const { pilot, stateRoot, workspace } = makePilot(base, "c8");
	const { params, target } = effectParams(workspace, "c8-effect", "status-payload");
	await runTool(pilot, workspace, params);
	const rows = crossCheck(stateRoot);
	c.fact("single-run cross-check", rows);
	c.check("one status line was exported", rows.length === 1, rows.length);
	c.check("status.eoj equals the EOJ records for that attemptId", rows.every((r) => r.match), JSON.stringify(rows[0]?.expected ?? "") + " vs " + JSON.stringify(rows[0]?.actual ?? ""));

	// second run of the identical effect (fenced): the exported status must still
	// describe ONLY its own attempt.
	await runTool(pilot, workspace, params);
	const rows2 = crossCheck(stateRoot);
	const second = rows2.at(-1);
	c.fact("second (fenced) run cross-check", rows2);
	c.fact("effect on disk", { exists: existsSync(target), content: existsSync(target) ? readFileSync(target, "utf8") : undefined });
	c.check("second run is still reported as denied", second?.status === "denied", `${second?.status}/${second?.basis}`);
	c.check(
		"fenced run's status.eoj does not borrow another attempt's receipts",
		second?.match === true,
		`attempt=${second?.attemptId} expected=[${second?.expected}] exported=[${second?.actual}]`,
	);
	cases.push(c);
});

// ===========================================================================
// (9) HISTORICAL v1 RECEIPTS PRESERVED
// ===========================================================================
await guard(async () => {
	const c = new Case(9, "historical v1 receipts are preserved, never rewritten", "task constraint");
	const { pilot, stateRoot, workspace } = makePilot(base, "c9");
	const one = effectParams(workspace, "c9-1", "hist-1");
	await runTool(pilot, workspace, one.params);
	const beforeLines = readFileSync(paths(stateRoot).evidence, "utf8").split("\n").filter(Boolean);
	const two = effectParams(workspace, "c9-2", "hist-2");
	await runTool(pilot, workspace, two.params);
	const afterLines = readFileSync(paths(stateRoot).evidence, "utf8").split("\n").filter(Boolean);
	const prefixStable = beforeLines.every((line, i) => afterLines[i] === line);
	const v1Executed = afterLines
		.map((line) => JSON.parse(line))
		.filter((r) => r.outcome === "executed");
	const v2Executed = afterLines.map((line) => JSON.parse(line)).filter((r) => r.outcome === "executed" && r.attemptId);
	c.fact("evidence lines before/after", { before: beforeLines.length, after: afterLines.length });
	c.fact("v1 'executed' receipts", { count: v1Executed.length, withAttemptId: v2Executed.length, versions: [...new Set(afterLines.map((l) => JSON.parse(l).version))] });
	c.check("earlier evidence lines are byte-identical (no rewrite)", prefixStable === true, `${beforeLines.length} -> ${afterLines.length}`);
	c.check("legacy v1 'executed' receipts are still produced on success", v1Executed.length > 0, v1Executed.length);
	c.check("no v2 (Stage 2C) receipt ever claims 'executed'", v2Executed.length === 0, v2Executed.length);
	c.check("chain valid", evidenceChainValid(paths(stateRoot).evidence), String(evidenceChainValid(paths(stateRoot).evidence)));
	cases.push(c);
});

// ===========================================================================
// report
// ===========================================================================
const lines = [];
lines.push("");
lines.push(`### Release-claim ordering invariant run (${new Date().toISOString()})`);
lines.push("");
lines.push(
	`Harness: \`native-runtime/stage2c-invariant-check.mjs\` (+ child \`stage2c-invariant-child.mjs\`) against built \`dist/\`. Real FileExecutionIntentJournal/SideEffectBroker/ARJ/EOJ/Stage2C layer/GitMaatEvidenceLog/OutcomeRecovery/Reconciler; stand-in contained runner only.`,
);
lines.push(
	`Node: ${process.version} · user: ${process.env.USER} (uid ${process.getuid()}) · state root: \`${base}\` (fs f_type=0x${fsType.toString(16)})`,
);
lines.push("");

for (const c of cases) {
	lines.push(`#### ${c.invariant === "-" ? c.title : `${c.id} — ${c.title}: **${c.pass ? "PASS" : "FAIL"}**`}`);
	lines.push("");
	if (c.invariant !== "-") lines.push(`Invariant under test: *${c.invariant}*`);
	lines.push("");
	if (c.assertions.length) {
		lines.push("| assertion | result | observed |");
		lines.push("|---|---|---|");
		for (const a of c.assertions) lines.push(`| ${trimmed(a.name, 200)} | ${a.ok ? "PASS" : "FAIL"} | ${trimmed(a.detail, 220)} |`);
		lines.push("");
	}
	for (const e of c.evidence) lines.push(`- ${e.label}: \`${e.value}\``);
	for (const n of c.notes) lines.push(`- NOTE — ${n.name}: ${n.detail}`);
	if (c.evidence.length || c.notes.length) lines.push("");
}

const summary = cases.map((c) => `${c.id} ${c.pass ? "PASS" : "FAIL"} — ${c.title}`).join("\n");
const allPass = cases.every((c) => c.pass);
console.log(summary);
for (const c of cases.filter((x) => !x.pass)) {
	for (const a of c.assertions.filter((x) => !x.ok)) {
		console.log(`  [${c.id}] FAIL: ${a.name} :: ${trimmed(a.detail, 300)}`);
	}
}
console.log(`RESULT: ${allPass ? "ALL PASS" : "FAILURES PRESENT"} (${cases.filter((c) => c.pass).length}/${cases.length})`);
console.log(`state dirs under: ${base}`);

const appendIdx = process.argv.indexOf("--append");
if (appendIdx > 0) {
	const target = process.argv[appendIdx + 1];
	appendFileSync(target, lines.join("\n"));
	console.log(`appended evidence to ${target}`);
}
process.exit(allPass ? 0 : 1);
