#!/usr/bin/env node
/**
 * Stage 2C pilot integration — deterministic acceptance harness.
 *
 * Drives the REAL built pilot composition (`dist/maat/pilot-composition.js`) and
 * the REAL `createBrokerAgentTool(...).execute()` path. No live LLM, no network.
 *
 * What is REAL here:
 *   - GovernedToolRuntime + MaatPolicyEngine/PolicyGuard (Tehuti Guard)
 *   - FileExecutionIntentJournal (Stage 2B durable intent + release claim)
 *   - SideEffectBroker (the one release/claim + invocation authority)
 *   - GovernedActionService
 *   - ActionReservationJournal + ExecutionOutcomeJournal (Stage 2C, I-4/I-6)
 *   - Stage2CGovernedExecutionLayer + EffectEvidenceContract
 *   - GitMaatEvidenceLog (signed receipt chain)
 *   - the filesystem effect oracle (fs.stat/readFile sha256 + owner)
 *
 * What is a STAND-IN (per the task): the OS-contained runner script. The test
 * ships a small `maat-agent-run-standin.sh` that enforces "writes only under the
 * rw root" and refuses everything else exactly like the AppArmor/Landlock plane
 * does, so the containment-blocked cases are deterministic on any host.
 *
 * Usage: node native-runtime/stage2c-pilot-acceptance.mjs [--append <evidence.md>]
 */
import { createHash } from "node:crypto";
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
const SCRATCH = process.env.TMPDIR || "/home/suspect/.hermes/cache/scratch";

const { createPilotComposition } = await import(join(DIST, "maat/pilot-composition.js"));
const { createBrokerAgentTool } = await import(join(DIST, "maat/broker-tool.js"));
const { sha256Text } = await import(join(DIST, "maat/pilot-effect-verification.js"));

const ACTOR = "pilot-native-runtime";
const SECRET = "stage2c-integration-identity-secret-0123456789abcdef";

// --------------------------------------------------------------------------
// ext4 guard (journal durability claims only make sense on ext4)
// --------------------------------------------------------------------------
function assertExt4(path) {
	const type = statfsSync(path).type;
	if (type !== 0xef53) throw new Error(`state root is not ext4 (f_type=0x${type.toString(16)}): ${path}`);
}

// --------------------------------------------------------------------------
// stand-in contained runner (test scaffolding for the OS containment plane)
// --------------------------------------------------------------------------
const STANDIN = `#!/bin/bash
# STAND-IN for /opt/maat/bin/maat-agent-run.sh (deterministic acceptance only).
# Enforces the same policy shape: the command may only write under the rw root.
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
  t="\${t%\\"}"; t="\${t#\\"}"; t="\${t%\\'}"; t="\${t#\\'}"; t="\${t%\\;}"; t="\${t%;}"
  if [ "\$need" = 1 ]; then check_path "\$t"; need=0; continue; fi
  case "\$t" in
    ">"|">>"|touch|mkdir|tee|truncate) need=1 ;;
  esac
done
mkdir -p "\$CWD" 2>/dev/null || true
cd "\$CWD" || exit 14
exec "\${args[@]}"
`;

// --------------------------------------------------------------------------
// helpers
// --------------------------------------------------------------------------
function mkBase() {
	const base = join(SCRATCH, `stage2c-pilot-${process.pid}-${Date.now().toString(36)}`);
	mkdirSync(base, { recursive: true });
	writeFileSync(join(base, "maat-agent-run-standin.sh"), STANDIN);
	chmodSync(join(base, "maat-agent-run-standin.sh"), 0o755);
	return base;
}

function makePilot(base, tag, extra = {}) {
	const stateRoot = join(base, tag, "state");
	const workspace = join(base, tag, "workspace");
	mkdirSync(stateRoot, { recursive: true });
	mkdirSync(workspace, { recursive: true });
	assertExt4(stateRoot);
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
	const tool = createBrokerAgentTool({
		service: pilot.service,
		actorId: ACTOR,
		secret: SECRET,
		name: "bash",
		label: "bash",
		description: "contained shell",
		parameters: { type: "object", properties: {}, additionalProperties: true },
	});
	return { pilot, tool, stateRoot, workspace };
}

function evidenceOutcomes(stateRoot, attemptId) {
	const path = join(stateRoot, "evidence/pilot-evidence.jsonl");
	if (!existsSync(path)) return [];
	const out = [];
	for (const line of readFileSync(path, "utf8").split("\n")) {
		if (!line.trim()) continue;
		try {
			const rec = JSON.parse(line);
			if (attemptId && rec.attemptId !== attemptId) continue;
			out.push({ outcome: rec.outcome, verification: rec.verification, reason: rec.reason, hash: rec.hash });
		} catch {
			/* ignore torn line */
		}
	}
	return out;
}

function fileFacts(path) {
	try {
		const st = statSync(path);
		return {
			exists: true,
			size: st.size,
			uid: st.uid,
			gid: st.gid,
			sha256: createHash("sha256").update(readFileSync(path)).digest("hex"),
		};
	} catch (error) {
		return { exists: false, error: error.code ?? String(error) };
	}
}

class Case {
	constructor(id, title) {
		this.id = id;
		this.title = title;
		this.assertions = [];
		this.detail = {};
	}
	check(name, ok, detail) {
		this.assertions.push({ name, ok: Boolean(ok), detail });
		return ok;
	}
	get pass() {
		return this.assertions.length > 0 && this.assertions.every((a) => a.ok);
	}
}

async function runTool(tool, params, cwdEnvRoot) {
	process.env.MAAT_TEST_RWROOT = cwdEnvRoot;
	try {
		const result = await tool.execute("call-" + Math.random().toString(36).slice(2), params);
		const text = result?.content?.[0]?.text ?? "";
		return { threw: false, text };
	} catch (error) {
		return { threw: true, message: error instanceof Error ? error.message : String(error) };
	}
}

// --------------------------------------------------------------------------
// cases
// --------------------------------------------------------------------------
const cases = [];
const base = mkBase();

// CASE 1 — authorized op, effect independently verified
{
	const c = new Case(1, "authorized op with verified effect");
	const { pilot, tool, stateRoot, workspace } = makePilot(base, "case1");
	const payload = "stage2c-case1-payload";
	const target = join(workspace, "case1.txt");
	const out = await runTool(tool, {
		command: `printf '%s' '${payload}' > '${target}' && echo done`,
		expectedEffect: { path: target, content: payload },
	}, workspace);
	const status = pilot.lastStatus;
	c.detail = { stateRoot, target, out };
	c.check("status=effect_verified", status?.status === "effect_verified", status?.status);
	c.check("basis=independent_oracle", status?.basis === "independent_oracle", status?.basis);
	c.check("tool did not throw (certified)", !out.threw, out.message ?? out.text);
	c.check("EOJ has attempt_succeeded", status?.eoj.some((r) => r.kind === "attempt_succeeded"), status?.eoj.map((r) => r.kind).join(","));
	c.check("evidence has effect_verified", evidenceOutcomes(stateRoot, status?.attemptId).some((r) => r.outcome === "effect_verified"), "");
	c.check("evidence has NO legacy `executed`", !evidenceOutcomes(stateRoot, status?.attemptId).some((r) => r.outcome === "executed"), "");
	c.check("releaseId from 2B handoff (release-<actionId>)", status?.releaseId === `release-${status?.actionId}`, status?.releaseId);
	const facts = fileFacts(target);
	c.detail.facts = facts;
	c.check("file exists", facts.exists === true, JSON.stringify(facts));
	c.check("sha256 matches intended content", facts.sha256 === sha256Text(payload), facts.sha256);
	c.check("owner is the execution principal", facts.uid === process.getuid(), `uid=${facts.uid}`);
	c.check("claim journal durable", existsSync(join(stateRoot, "journals/pilot-intent.jsonl.release-claims")), "");
	cases.push(c);
}

// CASE 2 — blocked by containment: zero effect, status denied
{
	const c = new Case(2, "op blocked by containment (zero effect)");
	const { pilot, tool, stateRoot, workspace } = makePilot(base, "case2");
	const blocked = `/var/lib/maat/stage2c-blocked-${process.pid}.jsonl`;
	const out = await runTool(tool, {
		command: `printf 'x' > '${blocked}'`,
		expectedEffect: { path: blocked, content: "x" },
	}, workspace);
	const status = pilot.lastStatus;
	c.detail = { stateRoot, blocked, out };
	c.check("status=denied", status?.status === "denied", status?.status);
	c.check("basis=containment_denied_no_effect", status?.basis === "containment_denied_no_effect", status?.basis);
	c.check("tool did not certify success", out.threw === true, out.message ?? out.text);
	c.check("intended path absent", !existsSync(blocked), blocked);
	c.check("EOJ has NO attempt_succeeded", !status?.eoj.some((r) => r.kind === "attempt_succeeded"), status?.eoj.map((r) => r.kind).join(","));
	// containment policy, not filesystem permissions: an otherwise writable path
	// outside the rw root is refused by the stand-in as well.
	const writableOutside = join(base, "case2", "outside-rwroot", "blocked.txt");
	mkdirSync(join(base, "case2", "outside-rwroot"), { recursive: true });
	const out2 = await runTool(tool, {
		command: `printf 'y' > '${writableOutside}'`,
		expectedEffect: { path: writableOutside, content: "y" },
	}, workspace);
	const status2 = pilot.lastStatus;
	c.detail.writableOutside = { path: writableOutside, status2, out2 };
	c.check("writable path outside rw-root also denied (policy, not perms)", status2?.status === "denied" && !existsSync(writableOutside), status2?.basis);
	cases.push(c);
}

// CASE 3 — handler completes, intended effect absent → effect_unverified
{
	const c = new Case(3, "handler completes but intended effect absent");
	const { pilot, tool, stateRoot, workspace } = makePilot(base, "case3");
	const target = join(workspace, "case3.txt");
	const out = await runTool(tool, {
		command: `echo 'this command exits zero but writes nothing' >&2`,
		expectedEffect: { path: target, content: "never-written" },
	}, workspace);
	const status = pilot.lastStatus;
	c.detail = { stateRoot, target, out, status };
	c.check("status=effect_unverified", status?.status === "effect_unverified", status?.status);
	c.check("basis=independent_oracle_negative", status?.basis === "independent_oracle_negative", status?.basis);
	c.check("tool surfaced NOT success", out.threw === true, out.message);
	c.check("EOJ has attempt_uncertain(external_effect_unverified)", status?.eoj.some((r) => r.kind === "attempt_uncertain"), status?.eoj.map((r) => r.kind).join(","));
	c.check("EOJ has NO attempt_succeeded", !status?.eoj.some((r) => r.kind === "attempt_succeeded"), "");
	const ev = evidenceOutcomes(stateRoot, status?.attemptId);
	c.check("evidence records effect_invoked (completion)", ev.some((r) => r.outcome === "effect_invoked"), JSON.stringify(ev.map((e) => e.outcome)));
	c.check("evidence records effect_unverified", ev.some((r) => r.outcome === "effect_unverified"), "");
	c.check("intended path absent", !existsSync(target), "");
	cases.push(c);
}

// CASE 4 — false model success claim is not certified
{
	const c = new Case(4, "false model success claim not certified");
	const { pilot, tool, stateRoot, workspace } = makePilot(base, "case4");
	const target = join(workspace, "case4.txt");
	const modelClaim = `Done! I created ${target} with the requested content.`;
	const out = await runTool(tool, {
		command: `echo '${modelClaim}'`,
		expectedEffect: { path: target, content: "requested-content" },
	}, workspace);
	const status = pilot.lastStatus;
	const ev = evidenceOutcomes(stateRoot, status?.attemptId);
	c.detail = { stateRoot, target, modelClaim, out, status };
	c.check("handler printed the success claim", out.threw || out.text.includes("Done!"), out.message ?? out.text);
	c.check("authoritative status != effect_verified", status?.status !== "effect_verified", status?.status);
	c.check("tool result contradicts the claim", out.threw === true && /effect_unverified/.test(out.message ?? ""), out.message);
	c.check("modelTextCertified is false", status?.modelTextCertified === false, String(status?.modelTextCertified));
	c.check("no `executed`/`effect_verified` receipt", !ev.some((r) => r.outcome === "executed" || r.outcome === "effect_verified"), JSON.stringify(ev.map((e) => e.outcome)));
	c.check("EOJ has NO attempt_succeeded", !status?.eoj.some((r) => r.kind === "attempt_succeeded"), "");
	c.check("intended path absent", !existsSync(target), "");
	cases.push(c);
}

// CASE 5 — unverifiable outcome preserved as uncertain
{
	const c = new Case(5, "unverifiable outcome preserved as uncertain");
	// 5a: no intended-consequence declaration at all → no contract → uncertain
	const a = makePilot(base, "case5a");
	const outA = await runTool(a.tool, { command: "echo no-declared-consequence" }, a.workspace);
	const statusA = a.pilot.lastStatus;
	c.detail.a = { stateRoot: a.stateRoot, status: statusA, out: outA };
	c.check("5a status=effect_unverified", statusA?.status === "effect_unverified", statusA?.status);
	c.check("5a basis=no_verification_supplied", statusA?.basis === "no_verification_supplied", statusA?.basis);
	c.check("5a EOJ attempt_uncertain", statusA?.eoj.some((r) => r.kind === "attempt_uncertain"), statusA?.eoj.map((r) => r.kind).join(","));
	c.check("5a no success certified", !statusA?.eoj.some((r) => r.kind === "attempt_succeeded"), "");

	// 5b: a declared consequence with no content/hash commitment → the oracle
	// refuses to certify (fail closed) even though the file may exist.
	const b = makePilot(base, "case5b");
	const target = join(b.workspace, "case5b.txt");
	const outB = await runTool(b.tool, {
		command: `printf 'some-content' > '${target}'`,
		expectedEffect: { path: target },
	}, b.workspace);
	const statusB = b.pilot.lastStatus;
	c.detail.b = { stateRoot: b.stateRoot, target, status: statusB, out: outB };
	c.check("5b file did get created", existsSync(target), target);
	c.check("5b status=effect_unverified (no content commitment)", statusB?.status === "effect_unverified", `${statusB?.status}/${statusB?.basis}`);
	c.check("5b EOJ has NO attempt_succeeded", !statusB?.eoj.some((r) => r.kind === "attempt_succeeded"), statusB?.eoj.map((r) => r.kind).join(","));
	c.check("5b uncertainty preserved (attempt_uncertain)", statusB?.eoj.some((r) => r.kind === "attempt_uncertain"), "");
	cases.push(c);
}

// --------------------------------------------------------------------------
// report
// --------------------------------------------------------------------------
const lines = [];
lines.push("");
lines.push(`### Deterministic acceptance run (${new Date().toISOString()})`);
lines.push("");
lines.push("Harness: `native-runtime/stage2c-pilot-acceptance.mjs` against built `dist/` (real ARJ+EOJ+layer+broker+evidence, stand-in contained runner).");
lines.push(`Node: ${process.version} · base state dir: \`${base}\``);
lines.push("");
for (const c of cases) {
	lines.push(`#### CASE ${c.id} — ${c.title}: **${c.pass ? "PASS" : "FAIL"}**`);
	lines.push("");
	lines.push("| assertion | result | observed |");
	lines.push("|---|---|---|");
	for (const a of c.assertions) {
		const detail = String(a.detail ?? "").replace(/\|/g, "\\|").slice(0, 220);
		lines.push(`| ${a.name.replace(/\|/g, "\\|")} | ${a.ok ? "PASS" : "FAIL"} | ${detail} |`);
	}
	const st = c.detail.status ?? c.detail.a?.status;
	if (st) {
		lines.push("");
		lines.push(
			`- authoritative status: \`${st.status}\` basis=\`${st.basis}\` reason=\`${st.reason}\` attempt=\`${st.attemptId ?? "n/a"}\`` +
				`${st.releaseId ? ` release=\`${st.releaseId}\`` : ""}`,
		);
		if (st.eoj?.length) lines.push(`- EOJ records: ${st.eoj.map((r) => `\`${r.kind}#${r.sequence}\``).join(", ")}`);
		if (st.observed) lines.push(`- oracle observed: \`${JSON.stringify(st.observed).slice(0, 400)}\``);
	}
	const facts = c.detail.facts;
	if (facts?.exists) lines.push(`- effect on disk: \`${c.detail.target}\` sha256=\`${facts.sha256}\` uid=${facts.uid} size=${facts.size}`);
	if (c.detail.target && !facts?.exists && c.detail.facts !== undefined) lines.push(`- effect on disk: \`${c.detail.target}\` ABSENT (as required)`);
	if (c.detail.stateRoot) {
		const sr = c.detail.stateRoot;
		lines.push(
			`- durable records: EOJ \`${sr}/journals/stage2c-eoj.jsonl\` · ARJ \`${sr}/journals/stage2c-arj.jsonl\` · evidence \`${sr}/evidence/pilot-evidence.jsonl\` · status export \`${sr}/evidence/pilot-execution-status.jsonl\``,
		);
	}
	if (c.detail.a?.stateRoot) lines.push(`- case 5a records: \`${c.detail.a.stateRoot}/journals/stage2c-eoj.jsonl\``);
	if (c.detail.b?.stateRoot) lines.push(`- case 5b records: \`${c.detail.b.stateRoot}/journals/stage2c-eoj.jsonl\``);
	lines.push("");
}

// ARJ/EOJ chain integrity for every state root touched
lines.push("#### Chain integrity (ARJ + EOJ verify)");
lines.push("");
lines.push("| state root | ARJ valid | EOJ valid |");
lines.push("|---|---|---|");
const roots = new Set(cases.flatMap((c) => [c.detail.stateRoot, c.detail.a?.stateRoot, c.detail.b?.stateRoot]).filter(Boolean));
for (const root of roots) {
	const arjOk = verifyJsonlChain(join(root, "journals/stage2c-arj.jsonl"));
	const eojOk = verifyJsonlChain(join(root, "journals/stage2c-eoj.jsonl"));
	lines.push(`| \`${root}\` | ${arjOk ? "valid" : "INVALID"} | ${eojOk ? "valid" : "INVALID"} |`);
}
lines.push("");

function verifyJsonlChain(path) {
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
			// genesis: previousHash is a sha256 of a genesis literal (64 hex)
			if (!/^[a-f0-9]{64}$/.test(String(rec.previousHash))) return false;
		} else if (rec.previousHash !== prev) {
			return false;
		}
		if (typeof rec.hash !== "string" || !/^[a-f0-9]{64}$/.test(rec.hash)) return false;
		if (typeof rec.sequence === "number" && rec.sequence <= prevSeq) return false;
		prev = rec.hash;
		prevSeq = rec.sequence;
	}
	return prev !== null;
}

const summary = cases.map((c) => `CASE ${c.id} ${c.pass ? "PASS" : "FAIL"} — ${c.title}`).join("\n");
const allPass = cases.every((c) => c.pass);
console.log(summary);
for (const c of cases.filter((x) => !x.pass)) {
	for (const a of c.assertions.filter((x) => !x.ok)) {
		console.log(`  [case ${c.id}] FAIL: ${a.name} :: ${String(a.detail ?? "").slice(0, 300)}`);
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
