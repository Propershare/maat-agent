/**
 * Pilot governance composition root (Assignment 3 + Stage 2C integration).
 *
 * Reuses the accepted components only — no new governance system:
 *   GitMaatEvidenceLog, GovernedToolRuntime + MaatPolicyEngine/PolicyGuard (Tehuti Guard),
 *   FileExecutionIntentJournal (durable intent + release store), SideEffectBroker,
 *   GovernedActionService, and the Stage 2C execution lifecycle
 *   (ActionReservationJournal + ExecutionOutcomeJournal + Stage2CGovernedExecutionLayer).
 *
 * Consequential tool operations execute through the OS-contained maat-agent plane
 * (maat-agent-run.sh), not a privileged direct handler. Authorized resources/parameters
 * are validated; anything not explicitly allowlisted fails closed ("operation not allowlisted").
 *
 * Stage 2C wiring (owner rulings):
 *   - ONE execution authority: the broker still claims the Stage 2B release and invokes
 *     the handler exactly once. The Stage 2C layer wraps that invocation; it never runs
 *     the handler itself and there is no second/parallel release path.
 *   - ONE release path: `releaseId` / claim come from the real GovernedActionService
 *     handoff (`request.releaseClaim`); nothing here invents a release identity. The
 *     committed claim line is pinned into the layer through the broker's post-claim
 *     hook (hash of the durable claim line, never a fabricated value).
 *   - Effect success is asserted ONLY by the ExecutionOutcomeJournal after an
 *     independent filesystem oracle observed the declared consequence. Handler
 *     return, exit code, stdout or model text are never success.
 *
 * State lives on protected ext4 under /var/lib/maat; the identity secret stays in the trusted
 * domain (maat-gov) and is never exposed to the untrusted execution plane.
 */
import { execFile } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, writeSync } from "node:fs";
import { isAbsolute as isAbsolutePath, resolve as resolvePath } from "node:path";
import { promisify } from "node:util";
import { ActionReservationJournal } from "../governance/action-reservation-journal.js";
import { type BrokerRequest, type BrokerResult, SideEffectBroker } from "../governance/broker.js";
import { ExecutionOutcomeJournal, type EojRecord } from "../governance/execution-outcome-journal.js";
import { FileExecutionIntentJournal } from "../governance/execution-intent-journal.js";
import {
	GitMaatEvidenceLog,
	GovernedToolRuntime,
	type MaatPolicyDocument,
	MaatPolicyEngine,
	PolicyGuard,
	type ToolHandler,
} from "../governance/index.js";
import { InMemoryReplayStore, type SecurityConfig } from "../governance/security.js";
import {
	type EffectEvidenceContract,
	type EffectVerificationOutcome,
	Stage2CGovernedExecutionLayer,
	type Stage2CExecuteDescriptor,
	type Stage2CExecuteResult,
} from "../governance/stage2c-execution.js";
import { type BrokerClient, GovernedActionService } from "./governed-actions.js";
import {
	describePilotConsequence,
	type PilotEffectIntent,
	verifyPilotEffect,
} from "./pilot-effect-verification.js";

const execFileAsync = promisify(execFile);

/** Operations with an external consequence. These are the only ones Stage 2C governs. */
const CONSEQUENTIAL_TOOLS = new Set(["bash"]);

/** Authoritative outcome of one pilot execution, exported independently of model text. */
export interface PilotExecutionStatus {
	actionId: string;
	correlationId: string;
	toolName: string;
	/** effect_verified = independent oracle established the declared consequence. */
	status: "effect_verified" | "effect_unverified" | "denied";
	/** Why the status holds (oracle basis, containment denial, pre-effect governance denial). */
	basis: string;
	/** Raw Stage 2C result reason (never a success claim by itself). */
	reason: string;
	attemptId?: string;
	logicalIdentity?: string;
	/** Stage 2B release identity taken from the governed handoff (never invented here). */
	releaseId?: string;
	intendedConsequence?: string;
	/** Facts the independent oracle actually observed on disk. */
	observed?: Record<string, unknown>;
	/** Durable ExecutionOutcomeJournal records written for this attempt. */
	eoj: Array<{ kind: string; hash: string; sequence: number }>;
	recordedAt: string;
	/** Always false: model/handler text never certifies an effect. */
	modelTextCertified: false;
}

export interface PilotCompositionOptions {
	actorId: string;
	identitySecret: string;
	/** Trusted state root (ext4, maat-gov owned). Default /var/lib/maat. */
	stateRoot?: string;
	/** Workspace the contained executor may touch. */
	workspace: string;
	/** OS-contained executor wrapper (default /opt/maat/bin/maat-agent-run.sh). */
	containedRunner?: string;
	maxTtlMs?: number;
	execTimeoutMs?: number;
	/** Stage 2C lease lifetime; defaults to max(execTimeoutMs * 2, 60s). */
	leaseExpiryMs?: number;
	/**
	 * Principal that must own an observed effect (e.g. `maat-agent` under real
	 * containment). Without it the oracle cannot establish ownership and every
	 * consequential attempt closes uncertain (fail closed).
	 */
	effectOwner?: { uid?: number; name?: string };
	/**
	 * Operation-specific intended-consequence declaration (trusted composition
	 * root). Absent for an operation => no effect contract => the attempt closes
	 * uncertain (`external_effect_unverified`), never success.
	 */
	effectIntents?: Record<string, (params: unknown) => PilotEffectIntent | undefined>;
}

export interface PilotComposition {
	service: GovernedActionService;
	actorId: string;
	identitySecret: string;
	evidence: GitMaatEvidenceLog;
	/** Accepted Stage 2C journals/layer (exposed for verification/evidence only). */
	journals: {
		reservation: ActionReservationJournal;
		outcome: ExecutionOutcomeJournal;
		layer: Stage2CGovernedExecutionLayer;
	};
	stateRoot: string;
	/** Last authoritative status asserted for an execution (undefined before any run). */
	lastStatus?: PilotExecutionStatus;
	statusFor(actionId: string): PilotExecutionStatus | undefined;
	installInto(session: { installGovernanceComposition: (cfg: { service: GovernedActionService; actorId: string; secret: string }, opts?: { authoritative?: boolean }) => void }): void;
}

interface Operation {
	run(params: unknown): Promise<unknown>;
}

const pilotPolicy: MaatPolicyDocument = {
	id: "maat-pilot-v1",
	name: "Ma'at Pilot Policy",
	version: "1",
	rules: [
		{ id: "allow-bash", when: { action: "tool.bash" }, then: "allow", reason: "authorized contained shell" },
		{ id: "allow-read", when: { action: "tool.read" }, then: "allow", reason: "authorized contained read" },
	],
};

function assertWithinWorkspace(workspace: string, target: string): string {
	const ws = workspace.replace(/\/+$/, "");
	if (!target.startsWith(ws + "/") && target !== ws) {
		throw new Error(`resource outside authorized workspace: ${target}`);
	}
	return target;
}

/** Durable single-line append (fsync) for the status export. Never throws. */
function appendStatusLine(path: string, line: string): void {
	try {
		mkdirSync(path.slice(0, path.lastIndexOf("/")), { recursive: true });
		const fd = openSync(path, "a");
		try {
			writeSync(fd, `${line}\n`);
			try {
				fsyncSync(fd);
			} catch {
				/* export durability is best-effort; authority lives in the EOJ */
			}
		} finally {
			closeSync(fd);
		}
	} catch {
		/* the export is best-effort; authority lives in the EOJ/evidence log */
	}
}

/** sha256 of the exact durable release-claim line the broker committed for this intent. */
function releaseClaimLineHash(claimJournalPath: string, intentId: string): string | undefined {
	let raw: string;
	try {
		raw = readFileSync(claimJournalPath, "utf8");
	} catch {
		return undefined;
	}
	const lines = raw.split("\n");
	for (let i = lines.length - 1; i >= 0; i -= 1) {
		const line = lines[i]?.trim();
		if (!line) continue;
		try {
			const parsed = JSON.parse(line) as { intentId?: string };
			if (parsed.intentId !== intentId) continue;
			return createHash("sha256").update(line, "utf8").digest("hex");
		} catch {
			continue;
		}
	}
	return undefined;
}

/** Does this handler failure text show the contained plane refusing the operation? */
function looksLikeContainmentDenial(text: string | undefined): boolean {
	if (!text) return false;
	return (
		text.includes("maat-containment") ||
		text.includes("Permission denied") ||
		text.includes("Read-only file system") ||
		text.includes("Operation not permitted")
	);
}

export function createPilotComposition(options: PilotCompositionOptions): PilotComposition {
	if (!options.actorId?.trim()) throw new Error("pilot actorId is required");
	if (!options.identitySecret?.trim()) throw new Error("identity secret is required (trusted domain only)");
	if (!options.workspace?.trim()) throw new Error("authorized workspace is required");

	const stateRoot = options.stateRoot ?? "/var/lib/maat";
	const runner = options.containedRunner ?? "/opt/maat/bin/maat-agent-run.sh";
	const maxTtlMs = options.maxTtlMs ?? 5000;
	const execTimeoutMs = options.execTimeoutMs ?? 60000;

	// The trusted state root must exist before any durable journal opens its lock
	// next to the journal file. Existing content is never modified.
	mkdirSync(`${stateRoot}/journals`, { recursive: true });
	mkdirSync(`${stateRoot}/evidence`, { recursive: true });

	const evidence = new GitMaatEvidenceLog(`${stateRoot}/evidence/pilot-evidence.jsonl`);
	const intentJournalPath = `${stateRoot}/journals/pilot-intent.jsonl`;
	const intentJournal = new FileExecutionIntentJournal({ path: intentJournalPath });
	const intentClaimJournalPath = `${intentJournalPath}.release-claims`;

	// ---------------------------------------------------------------- Stage 2C
	// Accepted journals on the protected state root. One shared reservation
	// journal + one shared outcome journal; the outcome journal is the ONLY place
	// an execution outcome is asserted.
	const reservation = new ActionReservationJournal({ path: `${stateRoot}/journals/stage2c-arj.jsonl` });
	const outcomeJournal = new ExecutionOutcomeJournal({
		path: `${stateRoot}/journals/stage2c-eoj.jsonl`,
		reservation,
		// I-9 fail-closed: a succeeded append needs >=2 evidence pair hashes that are
		// (a) present in the evidence chain and (b) bound to THIS attempt id, plus a
		// hex claim-line pin. Any other attempt's receipts never certify this one.
		evidenceVerifier: async ({ attemptId, evidencePairHashes, claimLineHash }) => {
			if (!/^[a-f0-9]{64}$/.test(claimLineHash)) return false;
			if (!evidencePairHashes || evidencePairHashes.length < 2) return false;
			const receipts = await evidence.all();
			const byHash = new Map(receipts.map((receipt) => [receipt.hash, receipt]));
			for (const hash of evidencePairHashes) {
				const receipt = byHash.get(hash);
				if (!receipt) return false;
				if (receipt.attemptId !== attemptId) return false;
			}
			return true;
		},
		// No reconciliation actor is wired into the pilot: reconciled appends stay
		// fail-closed here (reconciliation is a separate, isolated actor).
	});
	const layer = new Stage2CGovernedExecutionLayer({
		reservationJournal: reservation,
		outcomeJournal,
		evidenceLog: evidence,
		identitySecret: options.identitySecret,
		leaseExpiryMs: options.leaseExpiryMs ?? Math.max(execTimeoutMs * 2, 60_000),
	});
	const statuses = new Map<string, PilotExecutionStatus>();
	const statusLogPath = `${stateRoot}/evidence/pilot-execution-status.jsonl`;

	const contained = (argv: string[]): Promise<{ stdout: string; stderr: string }> =>
		// Real maat-agent-run.sh takes the command argv directly; it fixes the rw workspace
		// (/var/lib/maat/agents/test), drops to maat-agent, and applies AppArmor/Landlock/seccomp.
		execFileAsync(runner, argv, {
			timeout: execTimeoutMs,
			maxBuffer: 8 * 1024 * 1024,
		}) as unknown as Promise<{ stdout: string; stderr: string }>;

	const operations = new Map<string, Operation>([
		[
			"bash",
			{
				async run(params: unknown): Promise<unknown> {
					const p = params as { command?: string; cwd?: string };
					if (typeof p.command !== "string" || !p.command.trim()) throw new Error("command is required");
					if (p.cwd) assertWithinWorkspace(options.workspace, p.cwd);
					const cwdArgs = p.cwd ? ["--cwd", p.cwd] : [];
					try {
						const { stdout } = await contained([...cwdArgs, "/bin/sh", "-lc", p.command]);
						return { stdout };
					} catch (error) {
						// Preserve the contained plane's own diagnosis (stderr) for the audit
						// trail. This text is NEVER used to claim success — only to classify a
						// refusal that the independent oracle confirms had no effect.
						const stderr = (error as { stderr?: unknown }).stderr;
						const detail = typeof stderr === "string" && stderr.trim() ? stderr.trim() : "";
						throw new Error(`${error instanceof Error ? error.message : String(error)}${detail ? `\n${detail}` : ""}`);
					}
				},
			},
		],
		[
			"read",
			{
				async run(params: unknown): Promise<unknown> {
					const p = params as { path?: string };
					if (typeof p.path !== "string" || !p.path.trim()) throw new Error("path is required");
					// Observation only: resolve relative paths against the authorized
					// workspace (never the process cwd) so the model can read sources it
					// names relatively while the containment boundary still applies.
					const target = isAbsolutePath(p.path) ? p.path : resolvePath(options.workspace, p.path);
					assertWithinWorkspace(options.workspace, target);
					const { stdout } = await contained(["/bin/cat", target]);
					return { content: stdout };
				},
			},
		],
	]);

	const tools = new Map<string, ToolHandler>();
	for (const [name, op] of operations) tools.set(name, (params) => op.run(params));

	const policy = new MaatPolicyEngine([pilotPolicy]);
	policy.registerAgent(options.actorId, "outer-ring", "Pilot Native Runtime Agent");
	const guard = new PolicyGuard(policy);

	const security: SecurityConfig = {
		identitySecret: options.identitySecret,
		maxTtlMs,
		replayStore: new InMemoryReplayStore(),
	};

	const runtime = new GovernedToolRuntime({ policy, guard, evidence, tools, security, intentJournal });
	const broker = new SideEffectBroker({
		identitySecret: options.identitySecret,
		maxTtlMs,
		replayStore: new InMemoryReplayStore(),
		releaseStore: intentJournal,
	});

	/** Map a finished Stage 2C attempt onto the exported authoritative status. */
	const classify = async (
		stage: Stage2CExecuteResult,
		context: {
			request: BrokerRequest;
			handlerRan: boolean;
			releaseClaimed: boolean;
			brokerResult?: BrokerResult;
			oracle?: EffectVerificationOutcome;
			intendedConsequence?: string;
		},
	): Promise<PilotExecutionStatus> => {
		let eoj: Array<{ kind: string; hash: string; sequence: number }> = [];
		if (stage.logicalIdentity) {
			try {
				const records: EojRecord[] = await outcomeJournal.outcomesFor(stage.logicalIdentity);
				// D1 fix: the exported status MUST describe THIS attempt only. outcomesFor() is
				// identity-scoped, so without filtering a denied/fenced attempt could surface a
				// sibling attempt's attempt_succeeded. Bind strictly to stage.attemptId.
				const mine = records.filter(
					(record) => (record as { attemptId?: string }).attemptId === stage.attemptId,
				);
				eoj = mine.map((record) => ({ kind: record.kind, hash: record.hash, sequence: record.sequence }));
			} catch {
				/* the EOJ is authoritative; a read failure leaves the status unexplained, never successful */
			}
		}
		const kinds = new Set(eoj.map((record) => record.kind));
		const base = {
			actionId: context.request.actionId,
			correlationId: context.request.correlationId,
			toolName: context.request.toolName,
			reason: stage.reason,
			attemptId: stage.attemptId,
			logicalIdentity: stage.logicalIdentity,
			releaseId: context.request.releaseClaim.releaseId,
			intendedConsequence: context.intendedConsequence,
			observed: context.oracle?.observed,
			eoj,
			recordedAt: new Date().toISOString(),
			modelTextCertified: false as const,
		};
		// 1. Success exists ONLY as an EOJ attempt_succeeded record (the layer only
		//    writes it after the independent oracle verified the consequence).
		if (stage.ok && kinds.has("attempt_succeeded")) {
			return { ...base, status: "effect_verified", basis: "independent_oracle" };
		}
		// 2. No attempt_started => the pre-execution gate refused: a real denial
		//    (reservation fence, lease, or unconfirmed durable ack), zero effect.
		if (!kinds.has("attempt_started")) {
			return { ...base, status: "denied", basis: `stage2c_gate:${stage.reason}` };
		}
		// 3. The Stage 2B release was refused: no effect can have been invoked.
		if (!context.releaseClaimed) {
			return {
				...base,
				status: "denied",
				basis: `stage2b_release:${context.brokerResult?.reason ?? stage.reason}`,
			};
		}
		// 4. The handler never ran (release claimed, invocation failed before user
		//    code). No effect is possible; the contained plane or the broker refused.
		if (!context.handlerRan) {
			return { ...base, status: "denied", basis: `handler_not_invoked:${context.brokerResult?.reason ?? stage.reason}` };
		}
		// 5. The contained plane refused the operation AND the independent oracle
		//    positively observed the intended path does not exist: containment
		//    denied the effect. The durable EOJ record stays uncertain (no denial
		//    kind exists after an ack) — the status only names the confirmed denial.
		const absent = context.oracle?.observed?.exists === false;
		if (absent && looksLikeContainmentDenial(context.brokerResult?.reason)) {
			return { ...base, status: "denied", basis: "containment_denied_no_effect" };
		}
		// 6. Everything else: the intended consequence was NOT established. Preserve
		//    uncertainty; never certify success, never auto-retry.
		const basis = context.oracle
			? context.oracle.verified
				? "oracle_verified_but_outcome_not_committed"
				: "independent_oracle_negative"
			: "no_verification_supplied";
		return { ...base, status: "effect_unverified", basis };
	};

	const brokerClient: BrokerClient = {
		async execute(request: BrokerRequest): Promise<BrokerResult> {
			if (process.env.MAAT_DBG) {
				process.stderr.write(
					`[BROKER] toolName=${JSON.stringify(request.toolName)} known=${operations.has(request.toolName)} ops=${[...operations.keys()].join(",")}\n`,
				);
			}
			const op = operations.get(request.toolName);
			if (!op) return { ok: false, denied: true, executed: false, reason: "operation not allowlisted" };

			// Non-consequential operations (no external effect) keep the direct
			// broker path: policy + durable intent + release claim still apply, but
			// there is no consequence for Stage 2C to verify.
			if (!CONSEQUENTIAL_TOOLS.has(request.toolName)) {
				return await broker.execute(request, () => op.run(request.params));
			}

			const resource = request.resource?.trim() ? request.resource : `tool:${request.toolName}`;
			const intentFor = options.effectIntents?.[request.toolName];
			const effectIntent = intentFor?.(request.params);
			const ownerDefaults = { ownerUid: options.effectOwner?.uid, ownerName: options.effectOwner?.name };
			const contract: EffectEvidenceContract | undefined = effectIntent
				? {
						intendedConsequence: describePilotConsequence(effectIntent, ownerDefaults),
						verify: () => verifyPilotEffect(effectIntent, ownerDefaults),
					}
				: undefined;

			const attemptId = `attempt:${request.binding.actionId}:${randomBytes(6).toString("hex")}`;
			const descriptor: Stage2CExecuteDescriptor = {
				binding: request.binding,
				effectClass: "impure",
				idempotent: false,
				operation: `tool.${request.toolName}`,
				resource,
				// The ONLY release identity in play: the one the Stage 2B handoff
				// produced for this request. Never synthesised here.
				releaseId: request.releaseClaim.releaseId,
				attemptId,
				evidence: {
					actorRing: request.actorRing,
					action: `tool.${request.toolName}`,
					resource,
					toolName: request.toolName,
					policyVersion: pilotPolicy.version,
				},
				...(contract ? { effectVerification: contract } : {}),
			};
			const identity = layer.logicalIdentityFor(descriptor);

			let releaseClaimed = false;
			let handlerRan = false;
			let brokerResult: BrokerResult | undefined;
			let oracle: EffectVerificationOutcome | undefined;

			// ONE execution authority: inside the Stage 2C operation the broker
			// claims the Stage 2B release and invokes the handler exactly once. The
			// claim line is pinned the instant the claim is durable, before the
			// handler runs, so the layer's success gate has a real authority pin.
			const stage = await layer.execute(descriptor, async () => {
				const result = await broker.execute(
					request,
					() => {
						handlerRan = true;
						return op.run(request.params);
					},
					{
						onReleaseClaimed: async () => {
							const claimLineHash = releaseClaimLineHash(intentClaimJournalPath, request.releaseClaim.intentId);
							if (!claimLineHash) {
								throw new Error("stage2b_release_claim_line_unavailable");
							}
							layer.pinClaim({ identity, attemptId, claimLineHash });
							releaseClaimed = true;
						},
					},
				);
				brokerResult = result;
				if (!releaseClaimed) {
					// No durable release => the effect cannot lawfully run. Throw so the
					// layer records a failure/uncertain pair instead of claiming the
					// handler was invoked.
					throw new Error(`stage2b_release_denied: ${result.reason}`);
				}
				return result;
			});

			// Re-observe with the same contract to keep the facts the layer judged
			// (the layer records only verified:true/false; the export carries the facts).
			if (contract?.verify) {
				try {
					oracle = await contract.verify();
				} catch {
					oracle = undefined;
				}
			}

			const status = await classify(stage, {
				request,
				handlerRan,
				releaseClaimed,
				brokerResult,
				oracle,
				intendedConsequence: contract?.intendedConsequence,
			});
			statuses.set(request.actionId, status);
			appendStatusLine(statusLogPath, JSON.stringify(status));

			if (status.status === "effect_verified") {
				return {
					ok: true,
					denied: false,
					executed: true,
					reason: "executed once; effect independently verified",
					result: stage.result,
					executionStatus: status,
				};
			}
			// NOT success. The caller (GovernedActionService -> createBrokerAgentTool)
			// receives a non-ok result carrying the authoritative reason, so no v1
			// "executed" receipt is written and no model claim can be certified.
			return {
				ok: false,
				denied: status.status === "denied",
				executed: false,
				reason: `${status.status}:${status.basis}`,
				// Authoritative status travels with the result so the tool layer can
				// report a structured (never free-text) outcome to the model.
				executionStatus: status,
			};
		},
	};
	const service = new GovernedActionService(runtime, brokerClient, intentJournal, evidence);

	return {
		service,
		actorId: options.actorId,
		identitySecret: options.identitySecret,
		evidence,
		journals: { reservation, outcome: outcomeJournal, layer },
		stateRoot,
		statusFor(actionId: string) {
			return statuses.get(actionId);
		},
		get lastStatus() {
			let last: PilotExecutionStatus | undefined;
			for (const status of statuses.values()) {
				if (!last || status.recordedAt >= last.recordedAt) last = status;
			}
			return last;
		},
		installInto(session) {
			// Authoritative + locked: must be installed before the AgentSession exposes tools.
			session.installGovernanceComposition(
				{ service, actorId: options.actorId, secret: options.identitySecret },
				{ authoritative: true },
			);
		},
	};
}
