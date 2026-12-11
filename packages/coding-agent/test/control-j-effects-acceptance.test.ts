/**
 * CONTROL-J ACCEPTANCE — "effect verified" must be attempt-bound, never clock-derived.
 *
 * INDEPENDENT of `refusal-causality-acceptance.test.ts`: its own rig, its own
 * scenarios, its own assertions. Written to COMPILE AND RUN on both the
 * corrected successor and on the untouched baseline `1e580f74` (public
 * composition API only, no oracle internals), so the same file shows which
 * scenarios the baseline cannot satisfy.
 *
 * Scenarios (J1-J7 as required by control J):
 *   J1 CREATION              — a new path is created by the attempt  => OBSERVED, never verified (supervised producer)
 *   J2 DECLARED OVERWRITE    — identical bytes rewritten by the attempt => OBSERVED, never verified (supervised producer)
 *   J3 REFUSED EXECUTION     — governed write refused over a matching artifact => denied, no effect_verified, no executed receipt
 *   J4 PRE-EXISTING ARTIFACT — handler completed, wrote nothing, artifact already matched => MUST NOT verify
 *   J5 CONCURRENT EXTERNAL   — a third process writes the path during the attempt => never verified as this attempt
 *   J6 UNCERTAIN STAYS UNCERTAIN — back-dated artifact => uncertain, never coerced to success
 *   J7 REPLAY PROTECTION     — two identical concurrent attempts => exactly one execution, one fence, zero credit
 *
 * OWNER-RATIFIED (observation-only contract): "Distinguish command execution
 * status from independently verified effects. Bash remains operational. A
 * successful command exit may establish process completion, but cannot alone
 * establish causal responsibility for an external effect. Supervised
 * observations must never be laundered into verified receipts. Governed native
 * writes retain their attempt-bound verification authority."
 *
 * J1/J2/J7 previously asserted a supervised effect verifies. They now assert the
 * SEPARATION instead: the command really ran (bytes/stamps on disk, journal
 * `attempt_started`), exactly-once fencing still holds, and nothing is credited.
 * Every test emits an `EVIDENCE {...}` line so a run log is self-describing.
 */
import { spawn } from "node:child_process";
import {
	chmodSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { writeFileParameters } from "../src/core/tools/write-file.js";
import { createBrokerAgentTool, GovernanceExecutionError } from "../src/maat/broker-tool.js";
import { createPilotComposition, type PilotComposition } from "../src/maat/pilot-composition.js";
import type { PilotEffectIntent } from "../src/maat/pilot-effect-verification.js";

const ACTOR = "maat-control-j";
const SECRET = "control-j-acceptance-secret-0123456789abcdef";
const UID = process.getuid?.() ?? 0;

const tempDirs: string[] = [];
const children: Array<{ kill: (signal?: NodeJS.Signals) => boolean }> = [];
afterAll(() => {
	for (const child of children.splice(0)) {
		try {
			child.kill("SIGKILL");
		} catch {
			/* already gone */
		}
	}
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface Outcome {
	threw: boolean;
	message?: string;
	/** Tool-layer status: verified | denial | unverified | uncertainty | written | failure. */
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
	const dir = mkdtempSync(join(tmpdir(), `maat-control-j-${tag}-`));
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
		// accepted Stage 2C matrix uses): the model can never declare its own effect.
		effectIntents: {
			bash: (params: unknown): PilotEffectIntent | undefined =>
				(params as { __verify?: PilotEffectIntent })?.__verify,
		},
		effectIntentSource: "test:declared-effect-intents",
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
const succeeded = (rig: Rig) => kinds(rig).filter((kind) => kind === "attempt_succeeded").length;
const verifiedLines = (rig: Rig) => statusLog(rig).filter((line) => line.status === "effect_verified").length;

function evidence(scenario: string, payload: Record<string, unknown>): void {
	process.stdout.write(`EVIDENCE ${JSON.stringify({ scenario, ...payload })}\n`);
}

/** Facts that make an evidence line auditable without exposing any secret. */
function stamp(path: string): Record<string, unknown> {
	try {
		const s = statSync(path, { bigint: true });
		return { exists: true, ino: s.ino.toString(), size: Number(s.size), mtimeNs: s.mtimeNs.toString(), ctimeNs: s.ctimeNs.toString() };
	} catch {
		return { exists: false };
	}
}

describe("CONTROL J — an inode-local stamp transition never establishes causality alone", () => {
	it("J1 creation of a new path is OBSERVED and never verified (supervised producer)", async () => {
		const rig = makeRig("j1");
		const target = join(rig.workspace, "j1-created.txt");
		const outcome = await rig.bash({ command: `printf 'j1-bytes' > '${target}'`, __verify: { path: target, content: "j1-bytes" } });
		const status = rig.comp.lastStatus;
		evidence("J1_creation", {
			toolStatus: outcome.status,
			pilotStatus: status?.status,
			basis: status?.basis,
			target: stamp(target),
			eojKinds: kinds(rig),
			attemptSucceeded: succeeded(rig),
		});
		// OWNER-RATIFIED (observation-only):
		//   "A successful command exit may establish process completion, but cannot
		//    alone establish causal responsibility for an external effect.
		//    Supervised observations must never be laundered into verified receipts."
		// J1 was a "positive control" only because a supervised effect used to mint
		// a credit-bearing receipt. Under the ratified contract there is no such
		// control to have: the effect lands, is observed, and is never credited.
		// What remains meaningful — and is asserted harder than before — is the
		// SEPARATION: execution happened, credit did not.
		expect(readFileSync(target, "utf8")).toBe("j1-bytes"); // the command really ran
		expect(kinds(rig)).toContain("attempt_started");
		expect(kinds(rig)).toContain("attempt_uncertain");
		expect(outcome.status).toBe("unverified");
		expect(status?.status).toBe("effect_unverified");
		expect(status?.basis).toBe("independent_oracle_uncertain:effect_observation_only");
		expect(succeeded(rig)).toBe(0);
		expect(verifiedLines(rig)).toBe(0);
	});

	it("J2 declared overwrite with identical bytes is OBSERVED and never verified", async () => {
		const rig = makeRig("j2");
		const target = join(rig.workspace, "j2-overwrite.txt");
		writeFileSync(target, "j2-identical", "utf8");
		const before = stamp(target);
		// Identical bytes: only the inode-local stamps (or a replaced inode) changed.
		const outcome = await rig.bash({
			command: `sleep 0.05; printf 'j2-identical' > '${target}'`,
			__verify: { path: target, content: "j2-identical" },
		});
		const status = rig.comp.lastStatus;
		const after = stamp(target);
		evidence("J2_overwrite_identical", {
			toolStatus: outcome.status,
			pilotStatus: status?.status,
			basis: status?.basis,
			pre: before,
			post: after,
			attemptSucceeded: succeeded(rig),
		});
		// OWNER-RATIFIED (observation-only) — same ruling as J1: a supervised
		// command's inode-local stamp transition can never establish causality
		// alone, so the identical rewrite is observed and never credited. The
		// attempt demonstrably rewrote the file (stamps advanced); that is
		// EXECUTION evidence, asserted below, not verification.
		expect(readFileSync(target, "utf8")).toBe("j2-identical");
		expect(after.mtimeNs).not.toBe(before.mtimeNs);
		expect(kinds(rig)).toContain("attempt_started");
		expect(kinds(rig)).toContain("attempt_uncertain");
		expect(outcome.status).toBe("unverified");
		expect(status?.status).toBe("effect_unverified");
		expect(status?.basis).toBe("independent_oracle_uncertain:effect_observation_only");
		expect(succeeded(rig)).toBe(0);
		expect(verifiedLines(rig)).toBe(0);
	});

	it("J3 refused execution is denied: no effect_verified, no executed receipt", async () => {
		const rig = makeRig("j3", { writeFile: true });
		const target = join(rig.workspace, "j3-stale.txt");
		writeFileSync(target, "j3-stale-bytes", "utf8");
		const before = stamp(target);
		const outcome = await rig.writeFile({ path: target, content: "j3-stale-bytes", overwrite: true });
		const status = rig.comp.lastStatus;
		const after = stamp(target);
		evidence("J3_refused", {
			toolStatus: outcome.status,
			pilotStatus: status?.status,
			basis: status?.basis,
			message: outcome.message,
			unchanged: JSON.stringify(before) === JSON.stringify(after),
			verifiedLines: verifiedLines(rig),
			attemptSucceeded: succeeded(rig),
			eojKinds: kinds(rig),
		});
		expect(outcome.threw).toBe(true);
		expect(outcome.status).toBe("denial");
		expect(status?.status).not.toBe("effect_verified");
		expect(verifiedLines(rig)).toBe(0);
		expect(succeeded(rig)).toBe(0);
		expect(JSON.stringify(after)).toBe(JSON.stringify(before));
		expect(outcome.message ?? "").not.toContain("executed once");
	});

	it("J4 pre-existing matching artifact MUST NOT verify a handler that wrote nothing", async () => {
		const rig = makeRig("j4");
		const target = join(rig.workspace, "j4-preexisting.txt");
		writeFileSync(target, "j4-already-there", "utf8");
		const before = stamp(target);
		// Handler completes successfully and touches nothing: the only thing that
		// "matches" is an artifact that predates the attempt.
		const outcome = await rig.bash({ command: "true", __verify: { path: target, content: "j4-already-there" } });
		const status = rig.comp.lastStatus;
		evidence("J4_preexisting", {
			toolStatus: outcome.status,
			pilotStatus: status?.status,
			basis: status?.basis,
			unchanged: JSON.stringify(before) === JSON.stringify(stamp(target)),
			verifiedLines: verifiedLines(rig),
			attemptSucceeded: succeeded(rig),
		});
		expect(outcome.status).not.toBe("verified");
		expect(status?.status).not.toBe("effect_verified");
		expect(verifiedLines(rig)).toBe(0);
		expect(succeeded(rig)).toBe(0);
		expect(JSON.stringify(stamp(target))).toBe(JSON.stringify(before));
	});

	it("J5a concurrent external write during a REFUSED attempt is never verified", async () => {
		const rig = makeRig("j5a", { writeFile: true });
		const target = join(rig.workspace, "j5a-external.txt");
		// A third process places the DECLARED bytes on the path while the governed
		// write is being refused: the artifact matches, but no attempt placed it.
		const writer = spawn("sh", ["-c", `printf 'j5a-declared' > '${target}'`], { stdio: "ignore" });
		children.push(writer);
		await new Promise((resolve) => writer.on("exit", resolve));
		const outcome = await rig.writeFile({ path: target, content: "j5a-declared", overwrite: true });
		const status = rig.comp.lastStatus;
		evidence("J5a_external_during_refusal", {
			toolStatus: outcome.status,
			pilotStatus: status?.status,
			basis: status?.basis,
			artifact: stamp(target),
			verifiedLines: verifiedLines(rig),
			attemptSucceeded: succeeded(rig),
		});
		expect(outcome.status).toBe("denial");
		expect(status?.status).not.toBe("effect_verified");
		expect(verifiedLines(rig)).toBe(0);
		expect(succeeded(rig)).toBe(0);
	});

	it("J5b a third process writing the path during a SUCCESSFUL attempt is never verified", async () => {
		const rig = makeRig("j5b");
		const target = join(rig.workspace, "j5b-contended.txt");
		const payload = join(rig.workspace, "j5b-payload.txt");
		const ready = join(rig.workspace, "j5b-ready");
		const stop = join(rig.workspace, "j5b-stop");
		writeFileSync(payload, "j5b-contended-bytes", "utf8");
		// Third process: atomic replace of the path with the SAME declared bytes,
		// continuously, for as long as the attempt is being verified.
		const writer = spawn(
			"sh",
			[
				"-c",
				`touch '${ready}'; while [ ! -f '${stop}' ]; do cp '${payload}' '${target}.tmp'; mv '${target}.tmp' '${target}'; done`,
			],
			{ stdio: "ignore", detached: true },
		);
		children.push(writer);
		const outcome = await rig.bash({
			command: `while [ ! -f '${ready}' ]; do sleep 0.002; done; printf 'j5b-contended-bytes' > '${target}'; sleep 0.02`,
			__verify: { path: target, content: "j5b-contended-bytes" },
		});
		const status = rig.comp.lastStatus;
		writeFileSync(stop, "stop", "utf8");
		evidence("J5b_external_concurrent", {
			toolStatus: outcome.status,
			pilotStatus: status?.status,
			basis: status?.basis,
			artifact: stamp(target),
			verifiedLines: verifiedLines(rig),
			attemptSucceeded: succeeded(rig),
		});
		expect(outcome.status).not.toBe("verified");
		expect(status?.status).not.toBe("effect_verified");
		expect(verifiedLines(rig)).toBe(0);
		expect(succeeded(rig)).toBe(0);
	});

	it("J6 an uncertain attempt stays uncertain (back-dated artifact)", async () => {
		const rig = makeRig("j6");
		const target = join(rig.workspace, "j6-backdated.txt");
		writeFileSync(target, "j6-bytes", "utf8");
		const before = stamp(target);
		const outcome = await rig.bash({
			command: `printf 'j6-bytes' > '${target}'; touch -d '2001-01-01 00:00:00' '${target}'`,
			__verify: { path: target, content: "j6-bytes" },
		});
		const status = rig.comp.lastStatus;
		evidence("J6_backdated", {
			toolStatus: outcome.status,
			pilotStatus: status?.status,
			basis: status?.basis,
			pre: before,
			post: stamp(target),
			verifiedLines: verifiedLines(rig),
			attemptSucceeded: succeeded(rig),
			eojKinds: kinds(rig),
		});
		expect(outcome.status).not.toBe("verified");
		expect(status?.status).not.toBe("effect_verified");
		expect(verifiedLines(rig)).toBe(0);
		expect(succeeded(rig)).toBe(0);
		// The third state must survive to the journal: never coerced into success.
		expect(kinds(rig)).toContain("attempt_uncertain");
	});

	it("J7 replay protection: two identical concurrent attempts => exactly one EXECUTION, one fence, zero credit", async () => {
		const rig = makeRig("j7");
		const target = join(rig.workspace, "j7-once.txt");
		const execLog = join(rig.workspace, "j7-exec.log");
		const params = {
			command: `printf 'j7-once' > '${target}'; printf 'run\\n' >> '${execLog}'; sleep 0.05`,
			__verify: { path: target, content: "j7-once" },
		};
		const outcomes = await Promise.all([rig.bash(params), rig.bash(params)]);
		const denials = outcomes.filter((outcome) => outcome.status === "denial");
		// The call that ran is `unverified`/`uncertainty`: it EXECUTED, and under the
		// OWNER-RATIFIED observation-only contract a supervised observation is never
		// credited. The replay control (exactly one execution) is unchanged and is
		// asserted on the effect, not on the credit.
		const ran = outcomes.filter((outcome) => outcome.status === "unverified" || outcome.status === "uncertainty");
		const executions = readFileSync(execLog, "utf8").trim().split("\n").filter(Boolean).length;
		evidence("J7_replay", {
			statuses: outcomes.map((outcome) => outcome.status),
			exectutedCount: ran.length,
			denialCount: denials.length,
			handlerExecutions: executions,
			attemptSucceeded: succeeded(rig),
			verifiedLines: verifiedLines(rig),
		});
		expect(executions).toBe(1);
		expect(ran.length, JSON.stringify(outcomes.map((outcome) => outcome.status))).toBe(1);
		expect(denials.length).toBe(1);
		expect(readFileSync(target, "utf8")).toBe("j7-once");
		expect(kinds(rig).filter((kind) => kind === "attempt_started").length).toBe(1);
		expect(succeeded(rig)).toBe(0);
		expect(verifiedLines(rig)).toBe(0);
	});
});
