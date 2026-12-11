/**
 * REFUSAL-CAUSALITY ACCEPTANCE (candidate, not certified) — KNOWN-ISSUES KI-1.
 *
 * The defect this pins is causal, not textual. "The declared artifact now
 * matches the commitment" was accepted as proof that THIS attempt produced it,
 * so a governed write that REFUSED (and wrote nothing) was certified
 * `effect_verified` whenever the intended bytes were already on disk. The
 * refusal could arrive two ways — as a THROWN typed failure (the governed
 * write) or as a RETURNED failure value `{ok:false,...}` from the broker — and
 * both were read as completion.
 *
 * Six scenarios, each through the REAL composition root (`createPilotComposition`)
 * and its governed tool entry (`createBrokerAgentTool`), with a `exec "$@"`
 * contained-runner shim (no privileges, no network, no model):
 *
 *   S1 REFUSED WRITE, STALE MATCH   — explicit `write_file` transport WITHOUT a
 *      verification authority, with a pre-existing artifact that already holds
 *      the intended bytes => denied / `authorize_refused:authority_not_configured`,
 *      NO `effect_verified`, NO `attempt_succeeded` (no executed receipt).
 *   S2 RETURNED FAILURE, STALE MATCH — the handler command FAILS, so the broker
 *      returns `{ok:false,...}` as a VALUE, with the intended bytes pre-existing
 *      => uncertain (`effect_unverified`), never verified, no success record.
 *   S3 AUTHORIZED CREATION (observation) — a brand-new path is OBSERVED, and the
 *      observation carries the causal binding (pre-state captured for THIS
 *      attempt with `exists:false`). It is never credited: a bash effect is a
 *      supervised effect (owner-ratified observation-only contract).
 *   S4 DECLARED IDENTICAL OVERWRITE (observation) — the SAME bytes are rewritten
 *      after `sleep 0.05`, so only mtime/ctime advance: observed and bound, and
 *      still never verified — advancing stamps cannot attribute a write to an
 *      uninstrumented command.
 *   S5 BACK-DATED MTIME — the intended bytes hold but mtime is forced into the
 *      past (`touch -d`): uncertain / `independent_oracle_uncertain:effect_observation_only`.
 *   S6 CONCURRENT REPLAY — two identical concurrent calls: exactly one EXECUTION
 *      and exactly one fence; neither call verifies (nothing is credited).
 *
 * Run this SAME file on candidate `fix/refusal-causality-recert` (all six pass)
 * and on clean `1e580f74` (S1/S2/S5 must FAIL).
 */
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { writeFileParameters } from "../src/core/tools/write-file.js";
import { createBrokerAgentTool, GovernanceExecutionError } from "../src/maat/broker-tool.js";
import { createPilotComposition, type PilotComposition } from "../src/maat/pilot-composition.js";
import type { PilotEffectIntent } from "../src/maat/pilot-effect-verification.js";

const ACTOR = "maat-refusal-causality";
const SECRET = "refusal-causality-acceptance-secret-0123456789abcdef";
const UID = process.getuid?.() ?? 0;

const tempDirs: string[] = [];
afterAll(() => {
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface Outcome {
	threw: boolean;
	message?: string;
	/** Tool-layer status (`verified` | `denial` | `unverified` | `uncertainty` | `written`). */
	status?: string;
	governance?: Record<string, unknown>;
}

interface Rig {
	dir: string;
	stateRoot: string;
	workspace: string;
	comp: PilotComposition;
	bash: (params: Record<string, unknown>) => Promise<Outcome>;
	writeFile: (params: Record<string, unknown>) => Promise<Outcome>;
}

function shimRunner(dir: string): string {
	const path = join(dir, "runner-shim.sh");
	writeFileSync(path, '#!/bin/sh\nexec "$@"\n', "utf8");
	chmodSync(path, 0o755);
	return path;
}

function makeRig(tag: string, options: { writeFile?: boolean } = {}): Rig {
	const dir = mkdtempSync(join(tmpdir(), `maat-refusal-${tag}-`));
	tempDirs.push(dir);
	const stateRoot = join(dir, "state");
	const workspace = join(dir, "ws");
	mkdirSync(stateRoot, { recursive: true });
	mkdirSync(workspace, { recursive: true });
	const comp = createPilotComposition({
		actorId: ACTOR,
		identitySecret: SECRET,
		stateRoot,
		workspace,
		containedRunner: shimRunner(dir),
		execTimeoutMs: 20_000,
		effectOwner: { uid: UID },
		// TEST-ONLY trusted declaration (the same deterministic harness pattern the
		// accepted Stage 2C matrix uses). In production these come from a
		// root-owned file; the model can never declare its own effect.
		effectIntents: {
			bash: (params: unknown): PilotEffectIntent | undefined => (params as { __verify?: PilotEffectIntent })?.__verify,
		},
		effectIntentSource: "test:declared-effect-intents",
		// EXPLICIT write transport. S1 supplies it WITHOUT `authority`, which is
		// exactly the production fault: no trusted caller/agent pair to verify the
		// broker's signed authorization, so the governed write refuses.
		...(options.writeFile
			? {
					writeFile: {
						socketPath: join(dir, "no-broker.sock"),
						tokenFile: join(dir, "no-token"),
						clientPath: join(dir, "no-broker-client.py"),
						python: "python3",
						timeoutMs: 5_000,
						owner: { uid: UID },
					},
				}
			: {}),
	});
	const tool = (name: string) =>
		createBrokerAgentTool({
			service: comp.service,
			actorId: ACTOR,
			secret: SECRET,
			name,
			label: name,
			description: `${name} tool`,
			parameters: (name === "write_file"
				? writeFileParameters
				: ({ type: "object", properties: {}, additionalProperties: true } as never)) as never,
			resource: `tool:${name}`,
			...(name === "write_file" ? { writeFile: true } : {}),
		});
	const run = async (t: ReturnType<typeof createBrokerAgentTool>, params: unknown): Promise<Outcome> => {
		try {
			const result = (await t.execute(`call-${Math.random().toString(36).slice(2)}`, params)) as {
				content?: Array<{ text?: string }>;
				details?: { governance?: Record<string, unknown> };
			};
			const governance = result.details?.governance;
			return {
				threw: false,
				message: result.content?.map((part) => part.text ?? "").join("") ?? "",
				...(governance ? { governance } : {}),
				...(typeof governance?.status === "string" ? { status: governance.status as string } : {}),
			};
		} catch (error) {
			if (error instanceof GovernanceExecutionError) {
				return {
					threw: true,
					message: error.message,
					status: error.status,
					governance: error.governance as never,
				};
			}
			return { threw: true, message: error instanceof Error ? error.message : String(error) };
		}
	};
	const bashTool = tool("bash");
	const writeTool = tool("write_file");
	return {
		dir,
		stateRoot,
		workspace,
		comp,
		bash: (params) => run(bashTool, params),
		writeFile: (params) => run(writeTool, params),
	};
}

function lines(path: string): Array<Record<string, unknown>> {
	if (!existsSync(path)) return [];
	return readFileSync(path, "utf8")
		.split("\n")
		.filter((line) => line.trim().length > 0)
		.map((line) => JSON.parse(line) as Record<string, unknown>);
}

const eoj = (rig: Rig) => lines(join(rig.stateRoot, "journals/stage2c-eoj.jsonl"));
const statusLog = (rig: Rig) => lines(join(rig.stateRoot, "evidence/pilot-execution-status.jsonl"));
const kinds = (rig: Rig) => eoj(rig).map((record) => String(record.kind));

/** The oracle facts the composition exported for THIS attempt. */
interface ObservedFacts {
	preState?: { exists?: boolean; attemptId?: string; actionId?: string; mtimeNs?: string; capturedAtNs?: string };
	attemptId?: string;
	facts?: { exists?: boolean; sha256?: string; mtimeNs?: string; ctimeNs?: string };
	detail?: string;
}

describe("REFUSAL-CAUSALITY ACCEPTANCE — a refusal is never a verified effect", () => {
	it("S1 refused write (no authority) over a pre-existing matching artifact => denied, never verified", async () => {
		const rig = makeRig("s1", { writeFile: true });
		const target = join(rig.workspace, "stale.txt");
		const intended = "already-here";
		writeFileSync(target, intended, "utf8");
		const before = statSync(target, { bigint: true });

		const outcome = await rig.writeFile({ path: target, content: intended, overwrite: true });

		// The governed write refused at AUTHORIZE: no authority was configured.
		expect(outcome.threw).toBe(true);
		expect(outcome.status).toBe("denial");
		expect(String(outcome.governance?.basis)).toBe("authorize_refused:authority_not_configured");
		expect(outcome.message).toContain("authorize_refused:authority_not_configured");
		expect(outcome.message).not.toContain("executed once");

		// ZERO effect: the pre-existing artifact is byte- and stamp-identical.
		const after = statSync(target, { bigint: true });
		expect(readFileSync(target, "utf8")).toBe(intended);
		expect(after.mtimeNs).toBe(before.mtimeNs);
		expect(after.ino).toBe(before.ino);

		// The authoritative status is a DENIAL, not a verified effect.
		const status = rig.comp.lastStatus;
		expect(status?.status).toBe("denied");
		expect(status?.basis).toBe("authorize_refused:authority_not_configured");
		expect(status?.status).not.toBe("effect_verified");

		// No executed receipt: no success record, and the durable export carries
		// no effect_verified line for this action.
		expect(kinds(rig)).not.toContain("attempt_succeeded");
		expect(statusLog(rig).filter((line) => line.status === "effect_verified")).toEqual([]);
		expect(statusLog(rig).some((line) => line.actionId === status?.actionId && line.status === "denied")).toBe(true);
	});

	it("S2 returned {ok:false,...} failure value over a pre-existing matching artifact => uncertain, never verified", async () => {
		const rig = makeRig("s2");
		const target = join(rig.workspace, "stale-s2.txt");
		const intended = "stale-s2-payload";
		writeFileSync(target, intended, "utf8");
		const before = statSync(target, { bigint: true });

		// The handler RUNS and FAILS (non-zero exit): the broker reports the failure
		// as a returned value. Nothing is written to the (already matching) path.
		const outcome = await rig.bash({ command: "exit 9", __verify: { path: target, content: intended } });

		expect(outcome.threw).toBe(true);
		expect(["unverified", "uncertainty"]).toContain(outcome.status);

		const status = rig.comp.lastStatus;
		expect(status).toBeDefined();
		expect(status?.status).toBe("effect_unverified");
		expect(status?.status).not.toBe("effect_verified");
		expect(status?.basis).not.toBe("independent_oracle");
		// The failure is named by the handler/returned-failure path, not laundered
		// into an oracle success.
		expect(String(status?.basis).startsWith("handler_failed")).toBe(true);

		// The artifact did not change, and no success record exists.
		const after = statSync(target, { bigint: true });
		expect(after.mtimeNs).toBe(before.mtimeNs);
		expect(kinds(rig)).not.toContain("attempt_succeeded");
		expect(kinds(rig)).toContain("attempt_uncertain");
	});

	it("S3 authorized creation of a NEW path => observed, attempt-bound, and NEVER verified (observation-only)", async () => {
		const rig = makeRig("s3");
		const target = join(rig.workspace, "created-s3.txt");
		const outcome = await rig.bash({
			command: `printf 'fresh' > '${target}'`,
			__verify: { path: target, content: "fresh" },
		});

		// OWNER-RATIFIED RULING (observation-only contract): "Distinguish command
		// execution status from independently verified effects. Bash remains
		// operational. A successful command exit may establish process completion,
		// but cannot alone establish causal responsibility for an external effect.
		// Supervised observations must never be laundered into verified receipts."
		// The bash tool is a SUPERVISED producer: the runtime watched an
		// uninstrumented command, so the observed artifact is
		// `uncertain:effect_observation_only` — never `effect_verified`.
		expect(outcome.threw).toBe(true);
		expect(["unverified", "uncertainty"]).toContain(outcome.status);

		// EXECUTION STATUS IS STILL ASSERTED: the command ran, the declared bytes
		// are on disk, and the attempt is durably recorded as started.
		expect(existsSync(target)).toBe(true);
		expect(readFileSync(target, "utf8")).toBe("fresh");
		expect(kinds(rig)).toContain("attempt_started");
		expect(kinds(rig)).toContain("attempt_uncertain");

		const status = rig.comp.lastStatus;
		expect(status?.status).toBe("effect_unverified");
		expect(status?.status).not.toBe("effect_verified");
		expect(status?.basis).toBe("independent_oracle_uncertain:effect_observation_only");
		// "A refused operation never verifies" — and neither does a supervised one.
		expect(kinds(rig)).not.toContain("attempt_succeeded");
		expect(statusLog(rig).filter((line) => line.status === "effect_verified")).toEqual([]);

		// Causal binding still gets asserted: the baseline was captured for THIS
		// attempt, on a path that did not exist before it ran. The binding is what
		// the observation is attached to — it is not, and never was, credit.
		const observed = status?.observed as ObservedFacts | undefined;
		expect(observed?.preState?.attemptId).toBe(status?.attemptId);
		expect(observed?.preState?.actionId).toBe(status?.actionId);
		expect(observed?.preState?.exists).toBe(false);
		expect(observed?.facts?.exists).toBe(true);
		expect(observed?.facts?.sha256).toMatch(/^[a-f0-9]{64}$/);
	});

	it("S4 declared IDENTICAL overwrite with advancing mtime => observed and bound to ITS attempt, NEVER verified", async () => {
		const rig = makeRig("s4");
		const target = join(rig.workspace, "overwrite-s4.txt");
		const intended = "stable-bytes";
		writeFileSync(target, intended, "utf8");

		// The SAME bytes are rewritten after a short pause: content hash cannot
		// distinguish this from a stale artifact, so ONLY the advancing mtime/ctime
		// plus the captured baseline can describe what happened.
		const outcome = await rig.bash({
			command: `sleep 0.05; printf '${intended}' > '${target}'`,
			__verify: { path: target, content: intended },
		});

		// OWNER-RATIFIED RULING (observation-only): the advancing timestamps prove
		// the PATH changed; they cannot prove THIS supervised command changed it —
		// an uninstrumented writer is indistinguishable. So the consequence is
		// observed, described, and never credited.
		expect(outcome.threw).toBe(true);
		expect(["unverified", "uncertainty"]).toContain(outcome.status);
		expect(existsSync(target)).toBe(true);
		expect(readFileSync(target, "utf8")).toBe(intended);
		expect(kinds(rig)).toContain("attempt_started");
		expect(kinds(rig)).toContain("attempt_uncertain");

		const status = rig.comp.lastStatus;
		expect(status?.status).toBe("effect_unverified");
		expect(status?.basis).toBe("independent_oracle_uncertain:effect_observation_only");
		expect(kinds(rig)).not.toContain("attempt_succeeded");
		expect(statusLog(rig).filter((line) => line.status === "effect_verified")).toEqual([]);

		const observed = status?.observed as ObservedFacts | undefined;
		expect(observed?.preState?.exists).toBe(true);
		expect(observed?.preState?.attemptId).toBe(status?.attemptId);
		// The attempt really rewrote the artifact: the post timestamps follow the
		// capture. Asserted as an OBSERVATION (execution evidence), never as credit.
		expect(BigInt(String(observed?.facts?.mtimeNs)) > BigInt(String(observed?.preState?.mtimeNs))).toBe(true);
		expect(BigInt(String(observed?.facts?.mtimeNs)) >= BigInt(String(observed?.preState?.capturedAtNs))).toBe(true);
	});

	it("S5 back-dated mtime => uncertain (observation-only), never verified", async () => {
		const rig = makeRig("s5");
		const target = join(rig.workspace, "backdated-s5.txt");
		const intended = "causal-s5";
		writeFileSync(target, intended, "utf8");

		// The intended bytes hold, but the artifact is stamped in the past.
		const outcome = await rig.bash({
			command: `printf '${intended}' > '${target}'; touch -d '2001-01-01 00:00:00' '${target}'`,
			__verify: { path: target, content: intended },
		});

		// OWNER-RATIFIED RULING (observation-only): a supervised command's
		// observation may never be laundered into a verified receipt — so the
		// back-dated artifact is refused for the STRONGER reason, not a narrower
		// one. UNDER THE RATIFIED CONTRACT the causal code is
		// `effect_observation_only`: the timestamps conjunct is not consulted at
		// all on the supervised path (pilot-effect-verification.ts:822-840), which
		// is why `timestamps_precede_capture` — a code that only ever existed to
		// refuse a CREDITING path — is no longer the honest basis here.
		expect(outcome.threw).toBe(true);
		const status = rig.comp.lastStatus;
		expect(status).toBeDefined();
		expect(status?.status).toBe("effect_unverified");
		expect(status?.status).not.toBe("effect_verified");
		expect(String(status?.basis)).toBe("independent_oracle_uncertain:effect_observation_only");

		// Execution happened; a refusal to credit it changes nothing about that.
		expect(readFileSync(target, "utf8")).toBe(intended);
		expect(kinds(rig)).toContain("attempt_started");
		expect(kinds(rig)).not.toContain("attempt_succeeded");
		expect(kinds(rig)).toContain("attempt_uncertain");
		// Nothing was ever reported as a completed write.
		expect(statusLog(rig).filter((line) => line.status === "effect_verified")).toEqual([]);
		expect(outcome.message).not.toContain("executed once");
	});

	it("S6 two concurrent identical calls => exactly one EXECUTION, the other fenced, and nothing verified", async () => {
		const rig = makeRig("s6");
		const target = join(rig.workspace, "replay-s6.txt");
		const execLog = join(rig.workspace, "executions-s6.log");
		const params = {
			command: `printf 'once' > '${target}'; printf 'run\\n' >> '${execLog}'; sleep 0.05`,
			__verify: { path: target, content: "once" },
		};

		const outcomes = await Promise.all([rig.bash(params), rig.bash(params)]);
		const denied = outcomes.filter((outcome) => outcome.status === "denial");
		// The attempt that DID run reports an unresolved (never verified) effect —
		// OWNER-RATIFIED: a supervised observation is never laundered into a
		// verified receipt, so "exactly one credit" is replaced by "exactly one
		// EXECUTION, exactly one fence". The exactly-once property is unchanged and
		// is asserted on the effect itself, not on the credit.
		const ran = outcomes.filter((outcome) => outcome.status === "unverified" || outcome.status === "uncertainty");
		expect(ran.length, `outcomes=${JSON.stringify(outcomes.map((o) => o.status))}`).toBe(1);
		expect(denied.length, `outcomes=${JSON.stringify(outcomes.map((o) => o.status))}`).toBe(1);
		expect(outcomes.filter((outcome) => outcome.status === "verified" || outcome.status === "written")).toEqual([]);

		// The effect happened exactly once; only one attempt ever started; no
		// success record and no effect_verified line exists for either call.
		const executions = readFileSync(execLog, "utf8").trim().split("\n").filter(Boolean);
		expect(executions.length).toBe(1);
		expect(readFileSync(target, "utf8")).toBe("once");
		expect(kinds(rig).filter((kind) => kind === "attempt_started").length).toBe(1);
		expect(kinds(rig).filter((kind) => kind === "attempt_succeeded").length).toBe(0);
		expect(statusLog(rig).filter((line) => line.status === "effect_verified").length).toBe(0);
	});
});
