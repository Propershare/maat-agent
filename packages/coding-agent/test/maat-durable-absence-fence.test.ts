/**
 * DURABLE ABSENCE FENCE — SYSTEM-LEVEL ACCEPTANCE (candidate, not certified).
 *
 * The defect this pins was not a bad function: `durableAbsenceFence` existed and
 * worked, but nothing called it, and the durable line it reads named no attempt.
 * So the property is proven HERE, end to end, through the production entrypoint
 * and REAL processes, never by calling the fence directly:
 *
 *   (i)   authorized execution through `createBrokerAgentTool` (the same entry
 *         the governed session uses) — the declared consequence lands;
 *   (ii)  durable evidence is written on disk (`evidence/pilot-execution-status.jsonl`);
 *   (iii) the process is terminated — both cleanly and by SIGKILL mid-command;
 *   (iv)  a FRESH process starts over the same stateRoot (empty memory);
 *   (v)   an `effect_confirmed_absent` request is submitted to the real
 *         `composition.reconciliation.reconcile` handler;
 *   (vi)  the retry authorization decision is observed;
 *   (vii) the duplicate execution is attempted.
 *
 * The execution counter is an ON-DISK file the contained command itself appends
 * to — never a value the runtime reports about itself — and it is read by THIS
 * test process. The required measurement is handlerExecutions = 1.
 *
 * The positive control (e) proves the fence is not a blanket refusal: a
 * genuinely lost effect with clean, parseable durable evidence is still
 * reconciled and re-authorized, and the retry legitimately runs once.
 */
import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { createBrokerAgentTool } from "../src/maat/broker-tool.js";
import {
	createPilotComposition,
	durableAbsenceFenceTelemetry,
	type PilotComposition,
} from "../src/maat/pilot-composition.js";

const ACTOR = "pilot-durable-absence-fence";
const IDENTITY_SECRET = "durable-absence-fence-identity-secret-0123456789abcdef";
const RECON_SECRET = "durable-absence-fence-reconciliation-secret-abcdef0123456789";
const RECONCILER_ID = "recon-durable-absence-fence";
const UID = process.getuid?.() ?? 0;

const PILOT_MODULE = fileURLToPath(new URL("../src/maat/pilot-composition.ts", import.meta.url));
const BROKER_MODULE = fileURLToPath(new URL("../src/maat/broker-tool.ts", import.meta.url));

const tempDirs: string[] = [];
afterAll(() => {
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface Rig {
	dir: string;
	stateRoot: string;
	workspace: string;
	runner: string;
	counter: string;
	statusLog: string;
}

function makeRig(tag: string): Rig {
	const dir = mkdtempSync(join(tmpdir(), `maat-absence-fence-${tag}-`));
	tempDirs.push(dir);
	const stateRoot = join(dir, "state");
	const workspace = join(dir, "ws");
	mkdirSync(stateRoot, { recursive: true });
	mkdirSync(workspace, { recursive: true });
	const runner = join(dir, "runner-shim.sh");
	writeFileSync(runner, '#!/bin/sh\nexec "$@"\n', "utf8");
	chmodSync(runner, 0o755);
	return {
		dir,
		stateRoot,
		workspace,
		runner,
		counter: join(dir, "handler-executions.log"),
		statusLog: join(stateRoot, "evidence/pilot-execution-status.jsonl"),
	};
}

/** handlerExecutions, measured from the COMMAND's own on-disk counter. */
function handlerExecutions(rig: Rig): number {
	if (!existsSync(rig.counter)) return 0;
	return readFileSync(rig.counter, "utf8").split("\n").filter((line) => line.trim().length > 0).length;
}

function readJsonl(path: string): Array<Record<string, unknown>> {
	if (!existsSync(path)) return [];
	return readFileSync(path, "utf8")
		.split("\n")
		.filter((line) => line.trim().length > 0)
		.map((line) => JSON.parse(line) as Record<string, unknown>);
}

function compositionOptions(rig: Rig) {
	return {
		actorId: ACTOR,
		identitySecret: IDENTITY_SECRET,
		stateRoot: rig.stateRoot,
		workspace: rig.workspace,
		containedRunner: rig.runner,
		execTimeoutMs: 20_000,
		effectOwner: { uid: UID },
		effectIntentSource: "test:durable-absence-fence",
		reconciliation: { reconcilerId: RECONCILER_ID, allowlist: [RECONCILER_ID], secret: RECON_SECRET },
	};
}

/** In-process rig (used where no restart is being proven). */
function inProcessComposition(rig: Rig): PilotComposition {
	return createPilotComposition({
		...compositionOptions(rig),
		effectIntents: { bash: (params: unknown) => (params as { __verify?: never })?.__verify },
	});
}

async function runInProcess(
	comp: PilotComposition,
	params: Record<string, unknown>,
): Promise<{ threw: boolean; message?: string }> {
	const tool = createBrokerAgentTool({
		service: comp.service,
		actorId: ACTOR,
		secret: IDENTITY_SECRET,
		name: "bash",
		label: "bash",
		description: "contained shell",
		parameters: { type: "object", properties: {}, additionalProperties: true },
	});
	try {
		await tool.execute(`call-${Math.random().toString(36).slice(2)}`, params);
		return { threw: false };
	} catch (error) {
		return { threw: true, message: error instanceof Error ? error.message : String(error) };
	}
}

// ---------------------------------------------------------------- real processes

const WORKER_SRC = `
(async () => {
  const fs = await import("node:fs");
  const job = JSON.parse(fs.readFileSync(process.env.FENCE_JOB, "utf8"));
  const { createPilotComposition } = await import(process.env.FENCE_PILOT_MODULE);
  const { createBrokerAgentTool } = await import(process.env.FENCE_BROKER_MODULE);
  const comp = createPilotComposition({
    actorId: job.options.actorId,
    identitySecret: job.options.identitySecret,
    stateRoot: job.options.stateRoot,
    workspace: job.options.workspace,
    containedRunner: job.options.containedRunner,
    execTimeoutMs: job.options.execTimeoutMs,
    effectOwner: job.options.effectOwner,
    effectIntents: { bash: (params) => params && params.__verify },
    effectIntentSource: job.options.effectIntentSource,
    reconciliation: job.options.reconciliation,
  });
  const tool = createBrokerAgentTool({
    service: comp.service,
    actorId: job.options.actorId,
    secret: job.options.identitySecret,
    name: "bash",
    label: "bash",
    description: "contained shell",
    parameters: { type: "object", properties: {}, additionalProperties: true },
  });
  const run = async (params) => {
    try {
      await tool.execute("call-" + Math.random().toString(36).slice(2), params);
      return { threw: false };
    } catch (e) {
      return { threw: true, message: String((e && e.message) || e) };
    }
  };
  const statusOf = (s) =>
    s ? { status: s.status, basis: s.basis, attemptId: s.attemptId, logicalIdentity: s.logicalIdentity, reason: s.reason } : null;
  if (job.mode === "execute") {
    const out = await run(job.params);
    process.stdout.write(JSON.stringify({ mode: job.mode, out, status: statusOf(comp.lastStatus) }) + "\\n");
    return;
  }
  if (job.mode === "reconcile-and-retry") {
    let reconcile;
    try {
      reconcile = await comp.reconciliation.reconcile(job.reconcile);
    } catch (e) {
      reconcile = { threw: true, message: String((e && e.message) || e) };
    }
    let retry = null;
    let retryStatus = null;
    if (job.retry) {
      retry = await run(job.retry);
      retryStatus = statusOf(comp.lastStatus);
    }
    process.stdout.write(JSON.stringify({ mode: job.mode, reconcile, retry, retryStatus }) + "\\n");
    return;
  }
  throw new Error("unknown mode " + job.mode);
})().catch((e) => {
  process.stderr.write(String((e && e.stack) || e) + "\\n");
  process.exit(3);
});
`;

interface WorkerResult {
	exitCode: number | null;
	killed: boolean;
	stdout: string;
	stderr: string;
	json?: Record<string, unknown>;
}

/**
 * Run one REAL child process (its own interpreter, memory and module instance).
 *
 * `killWhen` is polled while the child runs: as soon as the on-disk execution
 * counter shows the command has run, the child is SIGKILLed mid-flow — the
 * crash/restart boundary the durable declaration has to survive.
 */
function runWorker(rig: Rig, job: Record<string, unknown>, killWhen?: () => boolean): Promise<WorkerResult> {
	const jobPath = join(rig.dir, `job-${Math.random().toString(16).slice(2)}.json`);
	writeFileSync(jobPath, JSON.stringify(job), "utf8");
	const workerPath = join(rig.dir, `worker-${Math.random().toString(16).slice(2)}.ts`);
	writeFileSync(workerPath, WORKER_SRC, "utf8");
	return new Promise<WorkerResult>((resolve, reject) => {
		const child = spawn(process.execPath, ["--import", "tsx", workerPath], {
			cwd: process.cwd(),
			env: {
				...process.env,
				FENCE_JOB: jobPath,
				FENCE_PILOT_MODULE: pathToFileURL(PILOT_MODULE).href,
				FENCE_BROKER_MODULE: pathToFileURL(BROKER_MODULE).href,
			},
			stdio: ["ignore", "pipe", "pipe"],
		});
		let stdout = "";
		let stderr = "";
		let killed = false;
		const poll = killWhen
			? setInterval(() => {
					if (killed) return;
					try {
						if (killWhen()) {
							killed = true;
							child.kill("SIGKILL");
						}
					} catch {
						/* polling is best-effort; the child's own exit resolves */
					}
				}, 20)
			: undefined;
		child.stdout.on("data", (chunk) => {
			stdout += String(chunk);
		});
		child.stderr.on("data", (chunk) => {
			stderr += String(chunk);
		});
		child.on("error", (error) => {
			if (poll) clearInterval(poll);
			reject(error);
		});
		child.on("exit", (exitCode) => {
			if (poll) clearInterval(poll);
			const lastLine = stdout.trim().split("\n").filter(Boolean).pop();
			let json: Record<string, unknown> | undefined;
			if (lastLine) {
				try {
					json = JSON.parse(lastLine) as Record<string, unknown>;
				} catch {
					json = undefined;
				}
			}
			resolve({ exitCode, killed, stdout, stderr, json });
		});
	});
}

/** The durable pre-execution authorization line for the latest attempt. */
function lastAuthorization(rig: Rig): Record<string, unknown> {
	const records = readJsonl(rig.statusLog).filter((record) => record.phase === "pre_execution_authorization");
	expect(records.length, "no durable pre-execution authorization was written").toBeGreaterThan(0);
	return records[records.length - 1] as Record<string, unknown>;
}

/** The logical identity of the generation, taken from the ARJ's own reserve record. */
function lastLogicalIdentity(rig: Rig): string {
	const reserves = readJsonl(join(rig.stateRoot, "journals/stage2c-arj.jsonl")).filter((record) => record.kind === "reserve");
	expect(reserves.length, "no durable reserve record exists").toBeGreaterThan(0);
	return String((reserves[reserves.length - 1] as Record<string, unknown>).logicalIdentity);
}

/** Evidence hashes bound to this attempt, taken from the EOJ. */
function evidenceRefsOf(rig: Rig, attemptId: string): string[] {
	const refs = readJsonl(join(rig.stateRoot, "journals/stage2c-eoj.jsonl"))
		.filter((record) => record.attemptId === attemptId)
		.map((record) => String(record.hash ?? ""))
		.filter((hash) => /^[0-9a-f]{64}$/.test(hash));
	return refs.length > 0 ? [...new Set(refs)] : ["a".repeat(64)];
}

/** The parameters the governed bash tool is asked to run (declaration + command). */
function landedParams(rig: Rig, tag: string) {
	const target = join(rig.workspace, `${tag}.txt`);
	const payload = `payload-${tag}`;
	return {
		params: {
			command: `printf '${payload}' > '${target}'; printf 'run\\n' >> '${rig.counter}'`,
			__verify: { path: target, content: payload },
		},
		target,
	};
}

describe("durable absence fence — system level, real processes and real restart", () => {
	it("(a) restart over the same stateRoot: the absence finding is refused and the retry cannot re-run the command (count stays 1)", async () => {
		const rig = makeRig("restart");
		const { params, target } = landedParams(rig, "restart");

		// (i)+(ii) authorized execution through the production entrypoint; the
		// declared consequence lands and the handler's own counter records it.
		const first = await runWorker(rig, { mode: "execute", options: compositionOptions(rig), params });
		expect(first.stderr).toBe("");
		expect(first.exitCode).toBe(0);
		expect(handlerExecutions(rig)).toBe(1);
		expect(existsSync(target)).toBe(true);
		const status = first.json?.status as Record<string, unknown>;
		// A supervised effect is observation-only: it legitimately ends uncertain.
		expect(status.status).toBe("effect_unverified");
		expect(String(status.basis)).toBe("independent_oracle_uncertain:effect_observation_only");

		const attemptId = String(status.attemptId);
		// The durable line NAMES the attempt and its declared consequence — no
		// MISSING placeholders, and it was written BEFORE execution was released.
		const authorization = lastAuthorization(rig);
		expect(authorization.attemptId).toBe(attemptId);
		expect(authorization.toolName).toBe("bash");
		const declared = authorization.declaredConsequence as Record<string, unknown>;
		expect(declared.path).toBe(target);
		expect(declared.sha256).toMatch(/^[0-9a-f]{64}$/);
		expect(declared.bytes).toBe(Buffer.byteLength(`payload-restart`, "utf8"));
		expect(declared.ownerUid).toBe(UID);

		const logicalIdentity = lastLogicalIdentity(rig);
		expect(status.logicalIdentity).toBe(logicalIdentity);

		// (iii)+(iv) the executor process has exited; a FRESH process with an
		// empty memory starts over the same state root, submits (v) the absence
		// request and attempts (vii) the duplicate execution.
		const second = await runWorker(rig, {
			mode: "reconcile-and-retry",
			options: compositionOptions(rig),
			reconcile: {
				logicalIdentity,
				attemptId,
				finding: "effect_confirmed_absent",
				authorization: "retry_permitted",
				evidenceRefs: evidenceRefsOf(rig, attemptId),
			},
			retry: params,
		});
		expect(second.stderr).toBe("");
		expect(second.exitCode).toBe(0);
		const reconcile = second.json?.reconcile as Record<string, unknown>;
		expect(reconcile.ok).toBe(false);
		expect(reconcile.stage).toBe("composition");
		expect(String(reconcile.message)).toContain("effect_observed_landed");

		// (vi)+(vii) the retry is refused and the command did NOT run again.
		const retryStatus = second.json?.retryStatus as Record<string, unknown>;
		expect(retryStatus.status).toBe("denied");
		expect(handlerExecutions(rig)).toBe(1);
		expect(readJsonl(join(rig.stateRoot, "journals/stage2c-eoj.jsonl")).filter((r) => r.kind === "reconciled")).toHaveLength(0);
	}, 120_000);

	it("(a-kill) SIGKILL mid-command after the effect landed: absence refused, count stays 1", async () => {
		const rig = makeRig("kill");
		const target = join(rig.workspace, "kill.txt");
		const payload = "payload-kill";
		// The command writes the declared consequence, records its own execution
		// and then BLOCKS, so the parent can kill the process after the effect
		// landed but before the attempt could ever be observed or resolved.
		const params = {
			command: `printf '${payload}' > '${target}'; printf 'run\\n' >> '${rig.counter}'; sleep 5`,
			__verify: { path: target, content: payload },
		};
		const first = await runWorker(
			rig,
			{ mode: "execute", options: compositionOptions(rig), params },
			() => handlerExecutions(rig) >= 1,
		);
		expect(first.killed).toBe(true);
		expect(handlerExecutions(rig)).toBe(1);
		expect(existsSync(target)).toBe(true);
		// The durable authorization line survived the kill and names the attempt.
		const authorization = lastAuthorization(rig);
		const attemptId = String(authorization.attemptId);
		expect(attemptId).toMatch(/^attempt:/);
		expect((authorization.declaredConsequence as Record<string, unknown>).path).toBe(target);
		const logicalIdentity = lastLogicalIdentity(rig);

		const second = await runWorker(rig, {
			mode: "reconcile-and-retry",
			options: compositionOptions(rig),
			reconcile: {
				logicalIdentity,
				attemptId,
				finding: "effect_confirmed_absent",
				authorization: "retry_permitted",
				evidenceRefs: evidenceRefsOf(rig, attemptId),
			},
			retry: params,
		});
		expect(second.stderr).toBe("");
		const reconcile = second.json?.reconcile as Record<string, unknown>;
		expect(reconcile.ok).toBe(false);
		// No durable post-execution observation exists for a killed attempt:
		// whether the effect landed is unknown => the fence refuses.
		expect(String(reconcile.message)).toContain("durable_observation_missing");
		const retryStatus = second.json?.retryStatus as Record<string, unknown>;
		expect(retryStatus.status).toBe("denied");
		expect(handlerExecutions(rig)).toBe(1);
	}, 120_000);

	it("(b) the declared artifact is DELETED after it landed: still refused (durable declaration governs, not current disk)", async () => {
		const rig = makeRig("deleted");
		const { params, target } = landedParams(rig, "deleted");
		const first = await runWorker(rig, { mode: "execute", options: compositionOptions(rig), params });
		expect(first.exitCode).toBe(0);
		expect(handlerExecutions(rig)).toBe(1);
		const attemptId = String((first.json?.status as Record<string, unknown>).attemptId);
		const logicalIdentity = String((first.json?.status as Record<string, unknown>).logicalIdentity);

		// The bytes that HAD landed are removed: the disk no longer contradicts
		// the absence finding. The durable observation still does.
		unlinkSync(target);
		expect(existsSync(target)).toBe(false);

		const second = await runWorker(rig, {
			mode: "reconcile-and-retry",
			options: compositionOptions(rig),
			reconcile: {
				logicalIdentity,
				attemptId,
				finding: "effect_confirmed_absent",
				authorization: "retry_permitted",
				evidenceRefs: evidenceRefsOf(rig, attemptId),
			},
			retry: params,
		});
		const reconcile = second.json?.reconcile as Record<string, unknown>;
		expect(reconcile.ok).toBe(false);
		expect(String(reconcile.message)).toContain("effect_observed_landed");
		expect((second.json?.retryStatus as Record<string, unknown>).status).toBe("denied");
		expect(handlerExecutions(rig)).toBe(1);
	}, 120_000);

	it("(c) unreadable / truncated / ambiguous / empty durable evidence fails closed", async () => {
		const cases: Array<{ name: string; mutate: (rig: Rig) => void; code: string }> = [
			{ name: "missing", mutate: (rig) => unlinkSync(rig.statusLog), code: "durable_evidence_unavailable" },
			{ name: "empty", mutate: (rig) => writeFileSync(rig.statusLog, "", "utf8"), code: "durable_authorization_missing" },
			{
				name: "truncated",
				mutate: (rig) => {
					const partial = '{"phase":"pre_exec';
					writeFileSync(rig.statusLog, `${readFileSync(rig.statusLog, "utf8")}${partial}`, "utf8");
				},
				code: "durable_evidence_ambiguous",
			},
			{ name: "not-a-record", mutate: (rig) => writeFileSync(rig.statusLog, "garbage\n", "utf8"), code: "durable_evidence_ambiguous" },
			{
				name: "ambiguous-declaration",
				mutate: (rig) => {
					// Two DISTINCT consequences declared for the SAME attempt.
					const records = readJsonl(rig.statusLog).filter((r) => r.phase === "pre_execution_authorization");
					const base = records[records.length - 1] as Record<string, unknown>;
					const clone = JSON.parse(JSON.stringify(base)) as Record<string, unknown>;
					(clone.declaredConsequence as Record<string, unknown>).path = join(rig.workspace, "somewhere-else.txt");
					writeFileSync(rig.statusLog, `${readFileSync(rig.statusLog, "utf8")}${JSON.stringify(clone)}\n`, "utf8");
				},
				code: "durable_declaration_ambiguous",
			},
		];
		for (const testCase of cases) {
			const rig = makeRig(`unreadable-${testCase.name}`);
			const comp = inProcessComposition(rig);
			// A landed effect whose finding claims absence — the hardest case.
			const { params } = landedParams(rig, `unreadable-${testCase.name}`);
			await runInProcess(comp, params);
			expect(handlerExecutions(rig)).toBe(1);
			const attemptId = String(comp.lastStatus?.attemptId);
			const logicalIdentity = String(comp.lastStatus?.logicalIdentity);
			testCase.mutate(rig);

			const result = await comp.reconciliation!.reconcile({
				logicalIdentity,
				attemptId,
				finding: "effect_confirmed_absent",
				authorization: "resolve_absent",
				evidenceRefs: evidenceRefsOf(rig, attemptId),
			});
			expect(result.ok, `${testCase.name}: an absence finding was accepted`).toBe(false);
			expect(result.stage).toBe("composition");
			expect(String(result.message), `${testCase.name}: refusal was not the fence`).toContain(testCase.code);
			// Nothing was closed and nothing re-ran.
			expect(readJsonl(join(rig.stateRoot, "journals/stage2c-eoj.jsonl")).filter((r) => r.kind === "reconciled")).toHaveLength(0);
			expect(handlerExecutions(rig)).toBe(1);
		}
	}, 120_000);

	it("(d) 12 concurrent absence resolutions: 0 accepted, no closure, no re-execution", async () => {
		const rig = makeRig("concurrent");
		const comp = inProcessComposition(rig);
		const { params } = landedParams(rig, "concurrent");
		await runInProcess(comp, params);
		expect(handlerExecutions(rig)).toBe(1);
		const attemptId = String(comp.lastStatus?.attemptId);
		const logicalIdentity = String(comp.lastStatus?.logicalIdentity);
		const refs = evidenceRefsOf(rig, attemptId);

		const results = await Promise.all(
			Array.from({ length: 12 }, () =>
				comp.reconciliation!.reconcile({
					logicalIdentity,
					attemptId,
					finding: "effect_confirmed_absent",
					authorization: "retry_permitted",
					evidenceRefs: refs,
				}),
			),
		);
		expect(results.filter((result) => result.ok)).toHaveLength(0);
		expect(readJsonl(join(rig.stateRoot, "journals/stage2c-eoj.jsonl")).filter((r) => r.kind === "reconciled")).toHaveLength(0);
		expect(handlerExecutions(rig)).toBe(1);

		// And the retry itself is still refused: the generation was never re-opened.
		const retry = await runInProcess(comp, params);
		expect(retry.threw).toBe(true);
		expect(handlerExecutions(rig)).toBe(1);
	}, 120_000);

	it("(e) positive control: a genuinely absent effect with clean durable evidence is accepted and re-authorized (legit retry runs once)", async () => {
		const rig = makeRig("legit-absent");
		const target = join(rig.workspace, "legit.txt");
		const gate = join(rig.workspace, "legit.gate");
		const params = {
			command: `[ -f '${gate}' ] && { printf 'payload-legit' > '${target}'; printf 'run\\n' >> '${rig.counter}'; } || true`,
			__verify: { path: target, content: "payload-legit" },
		};
		const comp = inProcessComposition(rig);
		await runInProcess(comp, params);
		expect(comp.lastStatus?.status).toBe("effect_unverified");
		expect(comp.lastStatus?.basis).toBe("independent_oracle_negative");
		expect(handlerExecutions(rig)).toBe(0);
		expect(existsSync(target)).toBe(false);
		const attemptId = String(comp.lastStatus?.attemptId);
		const logicalIdentity = String(comp.lastStatus?.logicalIdentity);

		// Durable evidence is clean and parseable; the declaration is recorded and
		// nothing landed => the absence finding is lawful.
		const authorized = await comp.reconciliation!.reconcile({
			logicalIdentity,
			attemptId,
			finding: "effect_confirmed_absent",
			authorization: "retry_permitted",
			evidenceRefs: evidenceRefsOf(rig, attemptId),
		});
		expect(authorized.ok, String(authorized.message)).toBe(true);
		expect(authorized.terminalClass).toBe("closed_absent_reauthorized");
		expect(authorized.resolution).toBe("appended");
		expect((await comp.journals.reservation.stateFor(logicalIdentity)).state).toBe("terminal_closed_absent");

		// The re-authorized generation runs — and runs ONCE.
		writeFileSync(gate, "open", "utf8");
		await runInProcess(comp, params);
		expect(handlerExecutions(rig)).toBe(1);
		expect(existsSync(target)).toBe(true);
	}, 120_000);

	it("(f) the fence is REACHABLE from the reconcile path (invoked, and its codes decide)", async () => {
		const rig = makeRig("reachable");
		const comp = inProcessComposition(rig);
		const { params } = landedParams(rig, "reachable");
		await runInProcess(comp, params);
		const attemptId = String(comp.lastStatus?.attemptId);
		const logicalIdentity = String(comp.lastStatus?.logicalIdentity);
		const before = { ...durableAbsenceFenceTelemetry };

		const refused = await comp.reconciliation!.reconcile({
			logicalIdentity,
			attemptId,
			finding: "effect_confirmed_absent",
			authorization: "resolve_absent",
			evidenceRefs: evidenceRefsOf(rig, attemptId),
		});
		expect(refused.ok).toBe(false);
		expect(durableAbsenceFenceTelemetry.consulted - before.consulted).toBe(1);
		expect(durableAbsenceFenceTelemetry.refused - before.refused).toBe(1);
		// The refusal is the fence's own verdict, not a message assembled elsewhere.
		expect(String(refused.message)).toMatch(/^(effect_observed_landed|effect_observed_present|durable_[a-z_]+):/);
	}, 60_000);
});
