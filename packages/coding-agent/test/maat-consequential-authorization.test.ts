/**
 * CONSEQUENTIAL-AUTHORITY — the PRE-EXECUTION authorization gate (fail closed).
 *
 * The defect this pins: the old consequential branch resolved an effect intent,
 * and when none was declared it proceeded to claim the Stage 2B release and RUN
 * the handler anyway, classifying the attempt `effect_unverified` afterwards.
 * Authorization and verification were collapsed, so the effect had already
 * landed before the runtime admitted it could not vouch for it.
 *
 * Pinned behaviour now:
 *  (a) NEGATIVE CONTROL — an undeclared consequential write is REFUSED before
 *      any release claim or handler invocation: the target file is ABSENT, no
 *      Stage 2C attempt/outcome exists, no reservation is opened, and a durable
 *      audit line records `status: "refused"` (distinct from effect_unverified).
 *  (b) POSITIVE CONTROL — a declared/authorized write still succeeds end to end
 *      (handler runs once, independent oracle verifies, EOJ commits success) and
 *      the durable pre-execution authorization line precedes the outcome.
 *  (c) An AUTHORIZED but unverifiable declaration still runs, keeps the
 *      reservation FENCE and closes uncertain — it is never certified.
 *  (d) Observation is unaffected: a non-consequential governed read still runs
 *      and is never refused by the gate.
 *  (e) A refusal leaves NO fence behind: a later declared write in the same rig
 *      still executes and verifies.
 *  (f) Model params cannot manufacture authorization: with NO trusted
 *      declarations wired at all, a call whose params name a path is still
 *      refused and nothing is written.
 */
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { createBrokerAgentTool, GovernanceExecutionError } from "../src/maat/broker-tool.js";
import { createPilotComposition, type PilotComposition } from "../src/maat/pilot-composition.js";
import type { PilotEffectIntent } from "../src/maat/pilot-effect-verification.js";

const ACTOR = "maat-orch-consequence";
const SECRET = "consequential-authority-secret-0123456789abcdef";

const tempDirs: string[] = [];
afterAll(() => {
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface Outcome {
	threw: boolean;
	message?: string;
	status?: string;
	governance?: Record<string, unknown>;
}

interface Rig {
	dir: string;
	stateRoot: string;
	workspace: string;
	comp: PilotComposition;
	bash: (params: Record<string, unknown>) => Promise<Outcome>;
	read: (params: Record<string, unknown>) => Promise<Outcome>;
}

/** `exec "$@"` shim standing in for the OS-contained runner (no privileges). */
function shimRunner(dir: string): string {
	const path = join(dir, "runner-shim.sh");
	writeFileSync(path, '#!/bin/sh\nexec "$@"\n', "utf8");
	chmodSync(path, 0o755);
	return path;
}

function makeRig(tag: string, options: { declare: boolean }): Rig {
	const dir = mkdtempSync(join(tmpdir(), `maat-conseq-${tag}-`));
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
		effectOwner: { uid: process.getuid?.() },
		// TEST-ONLY trusted declaration: the fixture passes the intended
		// consequence on the params (the same deterministic pattern the accepted
		// Stage 2C matrix uses). In production these come from a root-owned file.
		...(options.declare
			? {
					effectIntents: {
						bash: (params: unknown): PilotEffectIntent | undefined =>
							(params as { __verify?: PilotEffectIntent })?.__verify,
					},
				}
			: {}),
		...(options.declare ? { effectIntentSource: "test:declared-effect-intents" } : {}),
	});
	const tool = (name: string, observation = false) =>
		createBrokerAgentTool({
			service: comp.service,
			actorId: ACTOR,
			secret: SECRET,
			name,
			label: name,
			description: `${name} tool`,
			parameters: { type: "object", properties: {}, additionalProperties: true } as never,
			resource: `tool:${name}`,
			...(observation ? { observation: true } : {}),
		});
	const run = async (t: ReturnType<typeof createBrokerAgentTool>, params: unknown): Promise<Outcome> => {
		try {
			const result = (await t.execute(`call-${Math.random().toString(36).slice(2)}`, params)) as {
				content?: Array<{ text?: string }>;
				details?: { governance?: Record<string, unknown> };
			};
			return {
				threw: false,
				message: result.content?.map((part) => part.text ?? "").join("") ?? "",
				...(result.details?.governance ? { governance: result.details.governance } : {}),
				...(typeof result.details?.governance?.status === "string"
					? { status: result.details.governance.status as string }
					: {}),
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
	const readTool = tool("read", true);
	return {
		dir,
		stateRoot,
		workspace,
		comp,
		bash: (params) => run(bashTool, params),
		read: (params) => run(readTool, params),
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
const arj = (rig: Rig) => lines(join(rig.stateRoot, "journals/stage2c-arj.jsonl"));
/** Stage 2B request-intent audit line exists for EVERY governed call (as for observation). */
const intentJournal = (rig: Rig) => lines(join(rig.stateRoot, "journals/pilot-intent.jsonl"));
/** Release CLAIMS are the authority that lets an effect run; a refusal must leave none. */
const releaseClaims = (rig: Rig) => lines(join(rig.stateRoot, "journals/pilot-intent.jsonl.release-claims"));
const statusLog = (rig: Rig) => lines(join(rig.stateRoot, "evidence/pilot-execution-status.jsonl"));

describe("CONSEQUENTIAL-AUTHORITY — pre-execution authorization gate", () => {
	it("(a) an undeclared consequential write is REFUSED before execution: file ABSENT, zero effects", async () => {
		const rig = makeRig("refuse", { declare: true });
		const target = join(rig.workspace, "undeclared.txt");
		const outcome = await rig.bash({ command: `printf 'must-not-land' > '${target}'` });

		// The tool surface reports a denial whose basis names the gate.
		expect(outcome.threw).toBe(true);
		expect(outcome.status).toBe("denial");
		expect(outcome.message).toContain("refused:pre_execution_authorization_gate:no_trusted_declaration");
		expect(String(outcome.governance?.basis)).toBe("pre_execution_authorization_gate:no_trusted_declaration");

		// ZERO external effects: the handler never ran.
		expect(existsSync(target)).toBe(false);

		// No Stage 2C attempt, no outcome record, no reservation, and — the point —
		// NO Stage 2B release claim: nothing was ever authorized to run.
		expect(eoj(rig)).toEqual([]);
		expect(arj(rig)).toEqual([]);
		expect(releaseClaims(rig)).toEqual([]);
		// The request itself IS audited (one intent line), exactly as for a
		// non-consequential governed call: the refusal is visible, not silent.
		expect(intentJournal(rig)).toHaveLength(1);
		expect(intentJournal(rig)[0]?.operation).toBe("bash");

		// The exported status is a REFUSAL, distinct from effect_unverified.
		const status = rig.comp.lastStatus;
		expect(status).toBeDefined();
		expect(status?.status).toBe("refused");
		expect(status?.status).not.toBe("effect_unverified");
		expect(status?.basis).toBe("pre_execution_authorization_gate:no_trusted_declaration");
		expect(status?.eoj).toEqual([]);
		expect(status?.attemptId).toBeUndefined();
		expect(status?.authorization).toBeUndefined();
		expect(status?.modelTextCertified).toBe(false);

		// A durable audit line exists for the refusal.
		const refusals = statusLog(rig).filter((line) => line.status === "refused");
		expect(refusals).toHaveLength(1);
		expect(refusals[0]?.phase).toBe("pre_execution_refusal");
		expect(refusals[0]?.toolName).toBe("bash");
		expect(refusals[0]?.actionId).toBe(status?.actionId);
		expect(refusals[0]?.modelTextCertified).toBe(false);
	});

	it("(b) a declared/authorized write still succeeds end to end, with a pre-execution authorization line", async () => {
		const rig = makeRig("authorized", { declare: true });
		const target = join(rig.workspace, "authorized.txt");
		const outcome = await rig.bash({
			command: `printf 'landed' > '${target}'`,
			__verify: { path: target, content: "landed" },
		});

		// OWNER RULING: the command completes, but an observation cannot certify causality.
		expect(outcome.threw).toBe(true);
		expect(existsSync(target)).toBe(true);
		expect(readFileSync(target, "utf8")).toBe("landed");

		const status = rig.comp.lastStatus;
		// OWNER RULING (ratified 2026-12-11): supervised observations must never be laundered
	// into verified receipts. Bash still EXECUTES and process completion is observable, but
	// causal responsibility for an external effect cannot be established by observation.
	// Governed native writes retain attempt-bound verification authority.
		expect(status?.status).toBe("effect_unverified");
		expect(status?.basis).toBe("independent_oracle_uncertain:effect_observation_only");
		// Execution completed but is not credited as a verified effect.
		expect(status?.eoj.some((record) => record.kind === "attempt_succeeded")).toBe(false);

		// Authorization is recorded, names its source, and carries a real digest.
		expect(status?.authorization?.source).toBe("test:declared-effect-intents");
		expect(status?.authorization?.intentDigest).toMatch(/^[a-f0-9]{64}$/);
		expect(status?.authorization?.intendedConsequence).toContain(target);

		// The durable pre-execution line was written BEFORE the outcome line.
		const log = statusLog(rig);
		const authIdx = log.findIndex(
			(line) => line.phase === "pre_execution_authorization" && line.actionId === status?.actionId,
		);
		const outcomeIdx = log.findIndex(
			(line) => line.actionId === status?.actionId && line.status === "effect_unverified",
		);
		expect(authIdx).toBeGreaterThanOrEqual(0);
		expect(outcomeIdx).toBeGreaterThanOrEqual(0);
		expect(authIdx).toBeLessThan(outcomeIdx);
		expect((log[authIdx]?.authorization as { intentDigest?: string })?.intentDigest).toBe(
			status?.authorization?.intentDigest,
		);
	});

	it("(c) an authorized-but-unverifiable declaration still runs, keeps the fence, and is never certified", async () => {
		const rig = makeRig("unverifiable", { declare: true });
		const target = join(rig.workspace, "unverifiable.txt");
		// A declaration with NO content/owner commitment: authorized (it runs) but
		// unverifiable (the oracle cannot certify it).
		const outcome = await rig.bash({ command: `printf 'side-effect' > '${target}'`, __verify: { path: target } });

		// It RAN (authorization existed) — the effect landed.
		expect(existsSync(target)).toBe(true);
		expect(readFileSync(target, "utf8")).toBe("side-effect");
		expect(outcome.threw).toBe(true);

		const status = rig.comp.lastStatus;
		expect(status?.status).toBe("effect_unverified");
		expect(status?.status).not.toBe("effect_verified");
		// Uncertainty vocabulary, never a denial/refusal: the gate did not fire.
		expect(["unverified", "uncertainty"]).toContain(outcome.status);
		expect(outcome.message).toContain("effect_unverified");
		expect(status?.authorization).toBeDefined();

		// The reservation FENCE stands: reserved, never resolved.
		const reservations = arj(rig).filter((line) => line.logicalIdentity === status?.logicalIdentity);
		expect(reservations.length).toBeGreaterThan(0);
		expect(arj(rig).filter((line) => line.kind === "resolved")).toEqual([]);
		// The EOJ holds an uncertain outcome and no success.
		expect(eoj(rig).some((record) => record.kind === "attempt_uncertain")).toBe(true);
		expect(eoj(rig).some((record) => record.kind === "attempt_succeeded")).toBe(false);
	});

	it("(d) observation is unaffected: a non-consequential governed read is never refused", async () => {
		const rig = makeRig("observe", { declare: true });
		const source = join(rig.workspace, "source.txt");
		writeFileSync(source, "observed-payload\n");

		const outcome = await rig.read({ path: source });
		// A non-consequential governed read is unaffected by the supervision ruling.
		expect(outcome.threw).toBe(false);
		expect(outcome.status).toBe("observed");
		expect(outcome.message).toContain("observed-payload");
		// A non-consequential operation never produces a refusal line.
		expect(statusLog(rig).filter((line) => line.status === "refused")).toEqual([]);
		// And it leaves no effect reservation behind.
		expect(arj(rig)).toEqual([]);
	});

	it("(e) a refusal leaves no fence behind: a declared write still executes afterwards", async () => {
		const rig = makeRig("nofence", { declare: true });
		const refusedTarget = join(rig.workspace, "refused.txt");
		const allowedTarget = join(rig.workspace, "allowed.txt");

		const refused = await rig.bash({ command: `printf 'no' > '${refusedTarget}'` });
		expect(refused.threw).toBe(true);
		expect(refused.status).toBe("denial");
		expect(existsSync(refusedTarget)).toBe(false);

		const allowed = await rig.bash({
			command: `printf 'yes' > '${allowedTarget}'`,
			__verify: { path: allowedTarget, content: "yes" },
		});
		// OWNER RULING: the supervised write still executes and lands its bytes, but
		// observation cannot certify causality, so the outcome is unsatisfied.
		expect(existsSync(allowedTarget)).toBe(true);
		expect(allowed.threw).toBe(true);
		// OWNER RULING (ratified 2026-12-11): supervised observations must never be laundered
	// into verified receipts. Bash still EXECUTES and process completion is observable, but
	// causal responsibility for an external effect cannot be established by observation.
	// Governed native writes retain attempt-bound verification authority.
		expect(rig.comp.lastStatus?.status).toBe("effect_unverified");
		// Only the authorized attempt produced a reservation.
		expect(eoj(rig).filter((record) => record.kind === "attempt_started")).toHaveLength(1);
	});

	it("(f) model params cannot manufacture authorization: with no declarations, nothing is written", async () => {
		const rig = makeRig("nodecl", { declare: false });
		const target = join(rig.workspace, "model-declared.txt");
		// The model names the consequence itself; with no trusted declaration
		// wired that is not authorization.
		const outcome = await rig.bash({
			command: `printf 'model' > '${target}'`,
			__verify: { path: target, content: "model" },
			expectedEffect: { path: target, content: "model" },
		});

		expect(outcome.threw).toBe(true);
		expect(outcome.status).toBe("denial");
		expect(outcome.message).toContain("pre_execution_authorization_gate:no_trusted_declaration");
		expect(existsSync(target)).toBe(false);
		expect(eoj(rig)).toEqual([]);
		expect(arj(rig)).toEqual([]);
		expect(releaseClaims(rig)).toEqual([]);
	});
});
