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
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, statSync, writeSync } from "node:fs";
import { isAbsolute as isAbsolutePath, join as joinPath, resolve as resolvePath } from "node:path";
import { promisify } from "node:util";
import { assertCollectParams, COLLECT_STATES } from "../core/tools/collect.js";
import { assertMemoryParams } from "../core/tools/memory.js";
import { assertObserveParams } from "../core/tools/observe.js";
import { assertWriteFileParams, executeGovernedWriteFile, GovernedWriteFileError } from "../core/tools/write-file.js";
import {
	ActionReservationJournal,
	AUTHORIZATION_TERMINAL_CLASS,
	type ReconciliationAuthorization,
	type ReconciliationFinding,
} from "../governance/action-reservation-journal.js";
import { type BrokerRequest, type BrokerResult, SideEffectBroker } from "../governance/broker.js";
import { classifyHandlerFailure, EffectFailureError, inspectHandlerResult } from "../governance/effect-failure.js";
import { FileExecutionIntentJournal } from "../governance/execution-intent-journal.js";
import { type EojRecord, ExecutionOutcomeJournal } from "../governance/execution-outcome-journal.js";
import { hasSecretMaterial, type SecretMaterial } from "../governance/identity-credential.js";
import {
	GitMaatEvidenceLog,
	GovernedToolRuntime,
	type MaatPolicyDocument,
	MaatPolicyEngine,
	type MaatPolicyRule,
	PolicyGuard,
	type ToolHandler,
} from "../governance/index.js";
import { OutcomeRecovery } from "../governance/outcome-recovery.js";
import { Reconciler } from "../governance/reconciliation.js";
import { InMemoryReplayStore, type SecurityConfig } from "../governance/security.js";
import {
	type EffectEvidenceContract,
	type EffectVerificationOutcome,
	type Stage2CExecuteDescriptor,
	type Stage2CExecuteResult,
	Stage2CGovernedExecutionLayer,
} from "../governance/stage2c-execution.js";
import { EffectReceiptStore, type ReceiptProducer } from "./attempt-receipts.js";
import {
	type DelegationCaller,
	type DelegationRecipient,
	type DelegationTransport,
	GovernedDelegationDispatcher,
} from "./delegation.js";
import { type BrokerClient, GovernedActionService } from "./governed-actions.js";
import {
	captureFilesystemPreState,
	describePilotConsequence,
	establishEffectReceipt,
	observeFilesystemEffect,
	type PilotEffectIntent,
	type PilotEffectPreState,
	sha256Text,
	verifyPilotEffect,
} from "./pilot-effect-verification.js";
import type { WriteAuthorizationAuthority } from "./write-authorization.js";

const execFileAsync = promisify(execFile);

/**
 * Operations with an external consequence. These are the only ones Stage 2C governs.
 *
 * `write_file` is consequential: it creates or replaces a file on disk. It is
 * governed by the same one execution authority as `bash` — a durable
 * pre-execution authorization, a Stage 2B release claim, a Stage 2C attempt and
 * an independent oracle — but its authorization is DERIVED FROM THE CALLER'S
 * ROOT-OWNED WORKSPACE POLICY (canonical path + content sha256 + byte count +
 * agent), not from an operator pre-approval of an individual content hash.
 */
const CONSEQUENTIAL_TOOLS = new Set(["bash", "write_file"]);

/**
 * Trusted authorization that released ONE consequential attempt.
 *
 * `intentDigest` is the sha256 of the normalized declaration the trusted
 * composition root resolved for these exact params, so the durable record
 * names the declaration rather than trusting a re-derivation later.
 */
export interface PilotAuthorization {
	/** Where the declaration came from (operator file path, or the composition root). */
	source: string;
	/** sha256 over the normalized declared intent (path/content/sha256/owner). */
	intentDigest: string;
	/** Human-readable intended consequence bound to the digest. */
	intendedConsequence: string;
	/**
	 * Explicit consequence binding for an authorization the COMPOSITION DERIVED
	 * itself (currently `write_file`): canonical destination + content sha256 +
	 * byte count + the owning agent whose scoped policy authorizes it. Recorded
	 * durably BEFORE release, so path+digest+bytes+agent are pinned ahead of the
	 * effect without any human pre-approval of the content. Absent for
	 * operator-declared (pre-approved) intents.
	 */
	binding?: PilotWriteBinding;
}

/** Derived (not pre-approved) consequence binding for one governed write. */
export interface PilotWriteBinding {
	/** Canonical destination handed to the broker. */
	path: string;
	/** sha256 of the exact UTF-8 content requested. */
	sha256: string;
	/** UTF-8 byte count of that content. */
	bytes: number;
	/** Agent (composition actorId) whose root-owned scoped policy authorizes it. */
	agent: string;
	/** Owning principal the artifact must carry, when the trusted side fixes it. */
	ownerUid?: number;
	ownerName?: string;
}

/**
 * Durable pre-execution line, appended BEFORE any Stage 2B release claim or
 * handler invocation. Its presence is the only proof that an effect was
 * authorized before it could run; its absence next to a consequential request
 * means nothing was released.
 */
export interface PilotPreExecutionAuthorization {
	actionId: string;
	correlationId: string;
	toolName: string;
	/**
	 * The Stage 2C attempt this authorization released — written durably BEFORE
	 * release so an absence finding can be answered from THIS line alone, in any
	 * later process, without relying on composition memory.
	 */
	attemptId?: string;
	/**
	 * The exact declared consequence (path + content commitment + owner), recorded
	 * durably BEFORE release. This is the durable DECLARATION SOURCE the absence
	 * fence consults: after a restart the composition holds no memory of what an
	 * attempt declared, and a consequence that landed must never be closed absent.
	 */
	declaredConsequence?: PilotDeclaredConsequence;
	phase: "pre_execution_authorization";
	status: "authorized";
	authorization: PilotAuthorization;
	recordedAt: string;
	modelTextCertified: false;
}

/** The declared consequence of one authorized attempt, in durable form. */
export interface PilotDeclaredConsequence {
	/** Absolute path whose post-state IS the intended consequence. */
	path: string;
	/** sha256 of the intended content (always derivable for a declared intent). */
	sha256?: string;
	/** UTF-8 byte count of that content, when the declaration fixed one. */
	bytes?: number;
	/** Required owning uid, when the declaration fixed one. */
	ownerUid?: number;
	/** Required owning account name, when the declaration fixed one. */
	ownerName?: string;
}

/** Authoritative outcome of one pilot execution, exported independently of model text. */
export interface PilotExecutionStatus {
	actionId: string;
	correlationId: string;
	toolName: string;
	/**
	 * effect_verified      = independent oracle established the declared consequence.
	 * effect_unverified    = authorized attempt; consequence not established.
	 * denied               = the governed path refused after the attempt began.
	 * refused              = PRE-EXECUTION refusal: no trusted declaration existed,
	 *                        so nothing was released and the handler never ran.
	 */
	status: "effect_verified" | "effect_unverified" | "denied" | "refused";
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
	/**
	 * Trusted authorization that released this effect, written as a durable
	 * status line BEFORE the handler ran. Absent = nothing was released (either a
	 * pre-execution refusal, or an operation with no external consequence).
	 */
	authorization?: PilotAuthorization;
	/** Phase marker for the pre-execution refusal line (`status: "refused"`). */
	phase?: "pre_execution_refusal";
	recordedAt: string;
	/** Always false: model/handler text never certifies an effect. */
	modelTextCertified: false;
}

export interface PilotCompositionOptions {
	actorId: string;
	/**
	 * Trusted signing credential. KEY MATERIAL: a Buffer read byte-exactly from
	 * the credential file (`readIdentityKeyFile`), never a decoded/trimmed text.
	 */
	identitySecret: SecretMaterial;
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
	 * containment). Without it the oracle cannot establish ownership, so an
	 * AUTHORIZED attempt still closes uncertain (fail closed) — it is never
	 * treated as verified.
	 */
	effectOwner?: { uid?: number; name?: string };
	/**
	 * Operation-specific intended-consequence declaration (trusted composition
	 * root).
	 *
	 * AUTHORIZATION GATE: a consequential operation whose params resolve to NO
	 * declaration here is NOT authorized, so it is refused BEFORE any release
	 * claim or handler invocation (`status: "refused"`, zero external effect).
	 * A declaration that exists but carries no content/owner commitment is
	 * still authorized: it runs and closes uncertain exactly as before.
	 */
	effectIntents?: Record<string, (params: unknown) => PilotEffectIntent | undefined>;
	/**
	 * Provenance of the declarations above (operator file path in production).
	 * Recorded verbatim in the durable pre-execution authorization line so an
	 * auditor can tell WHICH authority released an effect. Never model-reachable.
	 */
	effectIntentSource?: string;
	/**
	 * D10 reconciler authority (design §8.5, REV-1). Supplying it wires the
	 * accepted `Reconciler` into the SAME outcome journal (attestationVerifier +
	 * reconcilerAllowlist) so a reconciled append can close a fenced attempt
	 * through the existing P8 `resolve` path. Absent => reconciliation stays
	 * fail-closed exactly as before (no reconciler, no closure).
	 *
	 * The material lives ONLY in the trusted domain: it is never handed to the
	 * model, the contained plane, or any tool installed into a session.
	 */
	reconciliation?: {
		reconcilerId: string;
		/** Explicit membership allowlist (must contain reconcilerId). */
		allowlist: readonly string[];
		/** D5/D10: held only by the reconciler; may never equal identitySecret. */
		secret: SecretMaterial;
	};
	/**
	 * Governed delegation registry (trusted composition root). Supplying it
	 * registers the `delegate` operation and the `tool.delegate` policy allow
	 * rule. The caller identity and capabilities are the trusted runtime's; the
	 * model only ever proposes {agent, objective, deliverable}. Absent => no
	 * `delegate` operation exists and a delegate call fails closed as
	 * "operation not allowlisted".
	 */
	delegation?: {
		caller: DelegationCaller;
		recipients: readonly DelegationRecipient[];
		/** Delegation lifetime; defaults to 10 minutes. */
		ttlMs?: number;
		/**
		 * Delivery transport override. The governed path is the trusted broker
		 * (`delegate.deliver`); this exists so single-identity rigs and tests can
		 * inject a local inbox. It is never reachable from model text.
		 */
		deliveryTransport?: DelegationTransport;
	};
	/**
	 * Governed observation transport (`tool.observe` -> broker action
	 * `observe.exec`). Supplying it registers the `observe` operation and the
	 * `tool.observe` policy allow rule; absent, an observe call fails closed as
	 * "operation not allowlisted".
	 *
	 * The operation never runs anything itself: it hands the CLOSED structured
	 * request {op,path,pattern?,range?} to the trusted broker over its AF_UNIX
	 * socket via the root-owned broker client (execFile, no shell). The broker
	 * owns path authority (root-owned /etc/maat/observe.json) and returns framed
	 * untrusted source data plus a `kind: "observation"` record that can never
	 * certify an effect.
	 */
	observe?: {
		/** Trusted broker socket for THIS caller. */
		socketPath: string;
		/** File holding this caller's broker token (systemd LoadCredential `brokertoken`). */
		tokenFile: string;
		/** Root-owned broker client helper. */
		clientPath?: string;
		python?: string;
		timeoutMs?: number;
	};
	/**
	 * Governed memory transport (`tool.memory` -> broker actions
	 * `memory.write` / `memory.recall`). Supplying it registers the `memory`
	 * operation and the `tool.memory` policy allow rule; absent, a memory call
	 * fails closed as "operation not allowlisted".
	 *
	 * The model never holds a memory credential and never names an identity: the
	 * operation validates the CLOSED schema (fail closed) and hands
	 * {op: "write"|"recall", ...} to the trusted broker over its AF_UNIX socket.
	 * The broker reads ITS OWN memory credential (systemd LoadCredential) and
	 * writes under the identity that credential names, so a caller of another
	 * agent's broker can never produce that agent's records.
	 */
	memory?: {
		/** Trusted broker socket for THIS caller. */
		socketPath: string;
		/** File holding this caller's BROKER token (not the memory token). */
		tokenFile: string;
		/** Root-owned broker client helper. */
		clientPath?: string;
		python?: string;
		timeoutMs?: number;
	};
	/**
	 * Governed delegation-RESULT transport (`tool.collect` -> broker action
	 * `delegate.collect`). Supplying it registers the `collect` operation and the
	 * `tool.collect` policy allow rule; absent, a collect call fails closed as
	 * "operation not allowlisted".
	 *
	 * The model names ONLY the delegationId it was given. The broker decides from
	 * ITS ledger whether THIS caller dispatched that delegation, then reads the
	 * result from the recipient's own outbox. The returned record carries a
	 * distinct `state` (pending | completed | failed | uncertain) and
	 * `certifiesEffect: false`: collecting is an observation of the recipient's
	 * artifact, never an effect.
	 */
	collect?: {
		/** Trusted broker socket for THIS caller. */
		socketPath: string;
		/** File holding this caller's broker token (systemd LoadCredential `brokertoken`). */
		tokenFile: string;
		/** Root-owned broker client helper. */
		clientPath?: string;
		python?: string;
		timeoutMs?: number;
	};
	/**
	 * Governed file AUTHORSHIP transport (`tool.write_file` -> broker action
	 * `write_file`). Supplying it registers the `write_file` operation and the
	 * `tool.write_file` policy allow rule; absent, a write_file call fails closed
	 * as "operation not allowlisted".
	 *
	 * The operation writes NOTHING itself. It validates the CLOSED schema
	 * (`{path, content, overwrite?}` — no uid, mode, owner, agent, signature or
	 * command can be expressed), resolves the destination to a CANONICAL path
	 * strictly inside `workspace`, and hands `{op:"write", path, content,
	 * overwrite?}` to the trusted broker over its AF_UNIX socket through the
	 * root-owned client (execFile, no shell).
	 *
	 * AUTHORIZATION IS DERIVED, NOT PRE-APPROVED: the operator authorizes a
	 * PER-AGENT WORKSPACE (root-owned `/etc/maat/write-policy.json`), not an
	 * individual file's content hash. The composition therefore binds, BEFORE
	 * release, the canonical destination + content sha256 + byte count + agent
	 * id into the durable `pre_execution_authorization` line and verifies the
	 * artifact afterwards with the existing FS oracle. There is no human
	 * pre-approval of content anywhere in this path, and no model-supplied
	 * declaration either.
	 */
	writeFile?: {
		/** Trusted broker socket for THIS caller. */
		socketPath: string;
		/** File holding this caller's broker token (systemd LoadCredential `brokertoken`). */
		tokenFile: string;
		/** Root-owned broker client helper. */
		clientPath?: string;
		python?: string;
		timeoutMs?: number;
		/**
		 * Principal that must own the written artifact. Trusted: taken from this
		 * option or, when absent, from the OWNER OF THE BROKER TOKEN FILE (the
		 * identity the broker actually runs as). Never from model text. Absent and
		 * unresolvable => the oracle has no ownership commitment and the write
		 * closes uncertain (fail closed), never "verified".
		 */
		owner?: { uid?: number; name?: string };
		/**
		 * TRUSTED verification authority for the broker's signed authorization:
		 * this agent's broker caller id + agent id (the exact pair the root-owned
		 * write policy declares), the caller's EXISTING `{callerId}.identity`
		 * secret material the broker signs with (`$MAAT_AGENT_SECRETS_DIR`), and
		 * the state dir that holds the persisted single-use claim set and the
		 * observed execution generation. Never model-reachable. Absent => no
		 * authorization can be verified, so the governed write refuses.
		 */
		authority?: {
			/** Broker caller id this agent's token is registered as. */
			callerId: string;
			/** Agent id as the root-owned write policy declares it. */
			agentId: string;
			/** Secret file; defaults to `$MAAT_AGENT_SECRETS_DIR/<callerId>.identity`. */
			secretFile?: string;
			/** Claim/generation state; defaults to `<stateRoot>/write-authority`. */
			stateDir?: string;
		};
		/**
		 * Set when a trusted authority WAS derivable but failed its own
		 * consistency check (e.g. `MAAT_AGENT_UID` disagreeing with the actual
		 * process uid). It carries the exact refusal code so the operation can
		 * name the real fault instead of a generic "not configured".
		 */
		authorityError?: string;
	};
}

/** One authority-side reconciliation request (never reachable from model text). */
export interface PilotReconcileRequest {
	logicalIdentity: string;
	attemptId: string;
	finding: ReconciliationFinding;
	authorization: ReconciliationAuthorization;
	/** Receipt/pair hashes from the hardened evidence chain (distinct, non-empty). */
	evidenceRefs: string[];
}

export interface PilotReconcileResult {
	ok: boolean;
	stage: "composition" | "mapping" | "write" | "resolve";
	message?: string;
	/** Terminal class implied by the authorization (§8.5). */
	terminalClass?: string;
	/** The EOJ `reconciled` line this request produced. */
	eoj?: { sequence: number; hash: string };
	/** Reservation closure outcome after a successful reconciled append. */
	resolution?: "appended" | "duplicate" | "denied";
}

/**
 * The reconciler's authority surface. Deliberately NOT part of `installInto`:
 * a session/agent never receives it, so no model turn can reach closure.
 */
export interface PilotReconciliationAuthority {
	readonly reconcilerId: string;
	allowlisted(reconcilerId: string): boolean;
	reconcile(request: PilotReconcileRequest): Promise<PilotReconcileResult>;
}

export interface PilotComposition {
	service: GovernedActionService;
	actorId: string;
	/** The signing credential: BYTES for every identity secret. */
	identitySecret: SecretMaterial;
	evidence: GitMaatEvidenceLog;
	/** Accepted Stage 2C journals/layer (exposed for verification/evidence only). */
	journals: {
		reservation: ActionReservationJournal;
		outcome: ExecutionOutcomeJournal;
		layer: Stage2CGovernedExecutionLayer;
	};
	stateRoot: string;
	/** True only when a trusted delegation registry was supplied. */
	delegationEnabled: boolean;
	/** True only when a governed observation transport was resolved/supplied. */
	observeEnabled: boolean;
	/** True only when a governed memory transport was resolved/supplied. */
	memoryEnabled: boolean;
	/** True only when a governed delegation-result transport was resolved/supplied. */
	collectEnabled: boolean;
	/** True only when a governed write_file transport was resolved/supplied. */
	writeFileEnabled: boolean;
	/** Last authoritative status asserted for an execution (undefined before any run). */
	lastStatus?: PilotExecutionStatus;
	statusFor(actionId: string): PilotExecutionStatus | undefined;
	/**
	 * D10 reconciler authority, present only when `options.reconciliation` was
	 * supplied. Authority-only: it is never installed into a session.
	 */
	reconciliation?: PilotReconciliationAuthority;
	/**
	 * Stage 2C recovery observer (§7 / AT-16): observes fenced/unresolved
	 * generations and writes ONLY its lawful observations (`abandon_observed`,
	 * `attempt_uncertain{release_unacked_timeout}`). It never resolves, retries
	 * or re-authorizes — reconciliation (above) is the only closer.
	 *
	 * Authority-only: it is NOT part of `installInto`, so no model turn can run a
	 * sweep. Present unconditionally because the journals it needs always exist.
	 */
	recovery: OutcomeRecovery;
	installInto(session: {
		installGovernanceComposition: (
			cfg: { service: GovernedActionService; actorId: string; secret: SecretMaterial },
			opts?: { authoritative?: boolean },
		) => void;
	}): void;
}

interface Operation {
	/**
	 * Invoke the operation. `meta` carries the TRUSTED request identity for
	 * operations that need it (currently only `write_file`, which forwards the
	 * actionId so the broker's ledger can make one actionId exactly one write,
	 * and the Stage 2C attemptId so ONE attempt is ONE authorization). It is
	 * never derived from model text: the brokerClient supplies it from the
	 * signed request binding and the Stage 2C lifecycle.
	 */
	run(params: unknown, meta?: { actionId?: string; correlationId?: string; attemptId?: string }): Promise<unknown>;
}

const pilotPolicyRules: MaatPolicyRule[] = [
	// biome-ignore lint/suspicious/noThenProperty: `then` is the policy verdict field, not a thenable
	{ id: "allow-bash", when: { action: "tool.bash" }, then: "allow", reason: "authorized contained shell" },
	// biome-ignore lint/suspicious/noThenProperty: `then` is the policy verdict field, not a thenable
	{ id: "allow-read", when: { action: "tool.read" }, then: "allow", reason: "authorized contained read" },
];

/**
 * Policy for a composition; a `tool.delegate` / `tool.observe` allow rule exists
 * only when the corresponding operation is actually wired, so an unwired call
 * can never be allowed by a stale rule.
 */
function buildPilotPolicy(
	withDelegation: boolean,
	withObserve: boolean,
	withMemory: boolean,
	withCollect: boolean,
	withWriteFile: boolean,
): MaatPolicyDocument {
	const conditional: MaatPolicyRule[] = [];
	if (withDelegation) {
		conditional.push({
			id: "allow-delegate",
			when: { action: "tool.delegate" },
			// biome-ignore lint/suspicious/noThenProperty: `then` is the policy verdict field, not a thenable
			then: "allow",
			reason: "authorized governed delegation dispatch",
		});
	}
	if (withObserve) {
		conditional.push({
			id: "allow-observe",
			when: { action: "tool.observe" },
			// biome-ignore lint/suspicious/noThenProperty: `then` is the policy verdict field, not a thenable
			then: "allow",
			reason: "authorized read-only governed observation",
		});
	}
	if (withMemory) {
		conditional.push({
			id: "allow-memory",
			when: { action: "tool.memory" },
			// biome-ignore lint/suspicious/noThenProperty: `then` is the policy verdict field, not a thenable
			then: "allow",
			reason: "authorized governed memory consolidation under the broker's own identity",
		});
	}
	if (withCollect) {
		conditional.push({
			id: "allow-collect",
			when: { action: "tool.collect" },
			// biome-ignore lint/suspicious/noThenProperty: `then` is the policy verdict field, not a thenable
			then: "allow",
			reason: "authorized governed collection of a delegation this caller dispatched",
		});
	}
	if (withWriteFile) {
		conditional.push({
			id: "allow-write-file",
			when: { action: "tool.write_file" },
			// biome-ignore lint/suspicious/noThenProperty: `then` is the policy verdict field, not a thenable
			then: "allow",
			reason: "authorized governed file authorship under the caller's scoped workspace policy",
		});
	}
	return {
		id: "maat-pilot-v1",
		name: "Ma'at Pilot Policy",
		version: "1",
		rules: [...pilotPolicyRules, ...conditional],
	};
}

/**
 * Default observation transport — BROKER ONLY, resolved from the caller's
 * environment. Observation has no in-process implementation here: the request
 * is executed by the trusted broker, which owns path authority and records the
 * observation. Unconfigured => undefined => no `observe` operation exists
 * (fail closed: the model never gets an ungoverned read path).
 */
function resolveObserveTransport(): PilotCompositionOptions["observe"] {
	const socketPath = process.env.MAAT_BROKER_SOCKET?.trim();
	const credentials = process.env.CREDENTIALS_DIRECTORY?.trim();
	const tokenFile =
		process.env.MAAT_BROKER_TOKEN_FILE?.trim() || (credentials ? joinPath(credentials, "brokertoken") : "");
	if (!socketPath || !tokenFile || !existsSync(tokenFile)) return undefined;
	return {
		socketPath,
		tokenFile,
		...(process.env.MAAT_BROKER_CLIENT?.trim() ? { clientPath: process.env.MAAT_BROKER_CLIENT.trim() } : {}),
		...(process.env.MAAT_BROKER_PYTHON?.trim() ? { python: process.env.MAAT_BROKER_PYTHON.trim() } : {}),
	};
}

/**
 * Default memory transport — BROKER ONLY, and OPT-IN through the trusted unit
 * environment (`MAAT_MEMORY_GOVERNED=1`, set for the orchestrator agent only).
 *
 * There is no in-process memory implementation: the record is written by the
 * trusted broker with the broker's own credential. The switch is deliberately
 * NOT model-reachable and NOT implied by the presence of a broker socket: an
 * agent whose broker holds no memory credential must not advertise a tool that
 * could only ever be denied.
 */
function resolveMemoryTransport(): PilotCompositionOptions["memory"] {
	if (process.env.MAAT_MEMORY_GOVERNED?.trim() !== "1") return undefined;
	const base = resolveObserveTransport();
	if (!base) return undefined;
	return base;
}

/**
 * Default delegation-result transport — BROKER ONLY, and OPT-IN through the
 * trusted unit environment (`MAAT_COLLECT_GOVERNED=1`, set for the delegating
 * agent only).
 *
 * There is no in-process result-read path: the result is read by the trusted
 * broker, which checks ITS OWN delivery ledger for the caller that dispatched
 * that delegation and opens only the recipient's registered outbox. The switch
 * is deliberately NOT model-reachable and NOT implied by the presence of a
 * broker socket: an agent that never delegated must not advertise a tool that
 * could only ever be denied.
 */
function resolveCollectTransport(): PilotCompositionOptions["collect"] {
	if (process.env.MAAT_COLLECT_GOVERNED?.trim() !== "1") return undefined;
	const base = resolveObserveTransport();
	if (!base) return undefined;
	return base;
}

/**
 * Default write_file transport — BROKER ONLY, and OPT-IN through the trusted
 * unit environment (`MAAT_WRITE_GOVERNED=1`).
 *
 * There is no in-process write implementation anywhere in this runtime: the
 * artifact is created by the trusted broker under a root-owned per-agent
 * workspace policy. The switch is deliberately NOT model-reachable and NOT
 * implied by the presence of a broker socket: an agent whose broker holds no
 * `write_file` authority must not advertise a tool that could only ever be
 * denied. The ownership commitment also comes from the trusted side — an
 * explicit `owner`, else the owner of the broker token file, which is the uid
 * the broker actually writes as.
 */
function resolveWriteTransport(): PilotCompositionOptions["writeFile"] {
	if (process.env.MAAT_WRITE_GOVERNED?.trim() !== "1") return undefined;
	const base = resolveObserveTransport();
	if (!base) return undefined;
	// The ownership commitment comes from the TRUSTED side only: the uid that
	// owns the broker token file is the uid the broker actually writes as. If it
	// cannot be established, the transport is returned WITHOUT an owner — the
	// oracle then has no ownership commitment and the write closes uncertain
	// (fail closed), never "verified".
	const uid = statOwnerUid(base.tokenFile);
	const withOwner = uid === undefined ? base : { ...base, owner: { uid } };
	// The verification authority is derived from TRUSTED process identity that
	// systemd supplies (Environment=/LoadCredential), never from model text and
	// never from the broker response we are about to verify. Without it no
	// authorization can be verified, so the governed write refuses instead of
	// writing an artifact it cannot check.
	const callerId = process.env.MAAT_AGENT_ID?.trim();
	if (!callerId) {
		return { ...withOwner, authorityError: "authority_not_configured" };
	}
	const declaredUid = process.env.MAAT_AGENT_UID?.trim();
	if (declaredUid !== undefined && declaredUid !== "") {
		const expected = Number(declaredUid);
		if (!Number.isInteger(expected) || expected !== process.getuid?.()) {
			// A run whose declared identity does not match the uid it is actually
			// executing as is a substitution attempt, not a configuration gap.
			return { ...withOwner, authorityError: "authority_identity_mismatch" };
		}
	}
	const secretsDir = process.env.MAAT_AGENT_SECRETS_DIR?.trim();
	return {
		...withOwner,
		authority: {
			callerId,
			agentId: callerId,
			...(secretsDir ? { secretFile: `${secretsDir}/${callerId}.identity` } : {}),
		},
	};
}

/** Owner uid of a trusted file (the broker identity that will write the artifact). */
function statOwnerUid(path: string): number | undefined {
	try {
		const st = statSync(path);
		return Number.isInteger(st.uid) ? st.uid : undefined;
	} catch {
		return undefined;
	}
}

/**
 * TRUSTED verification authority for one governed write, or undefined.
 *
 * The caller/agent pair must be declared by the trusted transport (it is the
 * pair the root-owned write policy declares — the composition cannot derive it
 * from model text or from the broker response it is about to verify). The
 * secret file is the caller's EXISTING `{caller}.identity` material: the same
 * file the broker signs with, no new key store. The state dir holds the
 * persisted single-use claim set.
 *
 * Undefined => the operation refuses (`authorize_refused:authority_not_configured`)
 * rather than writing something it cannot verify.
 */
function resolveWriteAuthority(
	transport: NonNullable<PilotCompositionOptions["writeFile"]>,
	stateRoot: string,
): WriteAuthorizationAuthority | undefined {
	const configured = transport.authority;
	if (!configured?.callerId?.trim() || !configured?.agentId?.trim()) return undefined;
	return {
		callerId: configured.callerId,
		agentId: configured.agentId,
		...(configured.secretFile ? { secretFile: configured.secretFile } : {}),
		stateDir: configured.stateDir ?? joinPath(stateRoot, "write-authority"),
	};
}

function assertWithinWorkspace(workspace: string, target: string): string {
	const ws = workspace.replace(/\/+$/, "");
	if (!target.startsWith(`${ws}/`) && target !== ws) {
		throw new Error(`resource outside authorized workspace: ${target}`);
	}
	return target;
}

/**
 * Canonical destination for a `write_file` request, or undefined (refuse).
 *
 * The composition resolves the SAME canonical path the broker will use, so the
 * pre-execution authorization names a single concrete destination rather than
 * two spellings of it. It refuses, before anything is released: an empty path,
 * control characters, any explicit `..` segment, and any result outside the
 * authorized workspace (a symlink escape cannot be expressed here because this
 * is a lexical resolution; the broker additionally resolves with realpath and
 * walks the chain with O_NOFOLLOW).
 */
function canonicalWritePath(workspace: string, raw: unknown): string | undefined {
	if (typeof raw !== "string" || !raw.trim()) return undefined;
	if (raw.length > 4096) return undefined;
	if (/[\u0000\n\r]/.test(raw)) return undefined;
	if (raw.split("/").some((segment) => segment === "..")) return undefined;
	const ws = workspace.replace(/\/+$/, "");
	const candidate = isAbsolutePath(raw) ? resolvePath(raw) : resolvePath(joinPath(ws, raw));
	if (candidate === ws || !candidate.startsWith(`${ws}/`)) return undefined;
	return candidate;
}

/**
 * DERIVE the authorization for one governed file write.
 *
 * This is the trusted composition root, not the model: it turns the model's
 * `{path, content, overwrite?}` proposal into the exact consequence the ledger
 * will bind and the oracle will later check — canonical path + content sha256 +
 * byte count (via the content commitment) + the agent's owning principal. There
 * is no human pre-approval of content: the operator authorizes the WORKSPACE
 * (root-owned write policy), and this derivation binds the specific artifact
 * before release so a later substitution cannot be confirmed by a stale check.
 *
 * Returns undefined (=> pre-execution refusal, zero effect) for anything the
 * closed schema or the workspace scope cannot express.
 */
function deriveWriteFileIntent(
	options: PilotCompositionOptions,
	transport: NonNullable<PilotCompositionOptions["writeFile"]>,
	params: unknown,
): PilotEffectIntent | undefined {
	if (!params || typeof params !== "object" || Array.isArray(params)) return undefined;
	const p = params as { path?: unknown; content?: unknown; overwrite?: unknown };
	if (typeof p.content !== "string") return undefined;
	if (p.overwrite !== undefined && typeof p.overwrite !== "boolean") return undefined;
	const canonical = canonicalWritePath(options.workspace, p.path);
	if (!canonical) return undefined;
	const owner = transport.owner;
	return {
		path: canonical,
		content: p.content,
		sha256: sha256Text(p.content),
		...(owner?.uid !== undefined ? { ownerUid: owner.uid } : {}),
		...(owner?.name ? { ownerName: owner.name } : {}),
	};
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

/**
 * DURABLE ABSENCE FENCE — the only thing standing between an uncertainty and a
 * second execution of an effect that already landed.
 *
 * Under the observation-only correction a supervised effect is never credited,
 * so its attempt legitimately ends `uncertain`. A trusted reconciler may then
 * attest `effect_confirmed_absent` and ask to close the identity as absent —
 * which re-opens it for a fresh attempt. If the effect DID land, that closure is
 * a double execution manufactured by the uncertainty itself.
 *
 * The first version of this fence compared the finding against composition
 * MEMORY (`declaredConsequences`, a `Map` built while the attempt ran). That is
 * a fail-open across a process lifetime: a second composition over the same
 * state root has an empty map, so it could not tell that the attempt had
 * declared a consequence at all, and it accepted the absence finding for an
 * attempt whose declared bytes were provably on disk.
 *
 * So the fence consults ONLY durable evidence, in this order:
 *   1. the durable pre-execution authorization record
 *      (`<stateRoot>/evidence/pilot-execution-status.jsonl`), which names the
 *      attempt, its declaration and the exact declared consequence, written
 *      BEFORE any release claim or handler invocation;
 *   2. the durable post-execution observation for the same attempt, which
 *      records what the independent oracle actually saw;
 *   3. the disk NOW, re-observed against the DURABLE declaration (never memory).
 *
 * Verdict:
 *   - the record cannot be read → REFUSE (cannot prove the effect did not land)
 *   - the record is unparseable / self-contradictory → REFUSE (ambiguity)
 *   - the record names no authorization for this attempt → REFUSE (the
 *     declaration history for it cannot be established: line lost, rotated,
 *     truncated or never written — an empty log proves nothing either)
 *   - an authorization is recorded but names no resolvable consequence → REFUSE
 *   - more than one distinct consequence is declared for the attempt → REFUSE
 *   - an authorization is recorded but no post-execution observation exists →
 *     REFUSE (whether it landed is unknown)
 *   - any durable observation recorded the declared consequence as landed →
 *     REFUSE (`effect_observed_landed`), even if the file was deleted since
 *   - the declared consequence holds on disk NOW → REFUSE
 *     (`effect_observed_present`)
 *   - only then: the absence finding is consistent with the durable record.
 * A genuinely absent attempt whose durable record is readable, complete and
 * negative is still closable — the fence refuses false absence, not absence.
 */
export interface PilotDurableAbsenceFenceOptions {
	/** Durable status/authorization log for this state root. */
	statusLogPath: string;
	/** The attempt the finding names. */
	attemptId: string;
	/** Owner defaults the oracle needs to establish the declared consequence. */
	ownerDefaults?: { ownerUid?: number; ownerName?: string };
	/** Declaration this process still remembers (same-process corroboration only). */
	inProcessDeclaration?: PilotEffectIntent;
}

export type PilotDurableAbsenceVerdict = { ok: true; basis: string } | { ok: false; code: string; detail: string };

function asPlainRecord(value: unknown): Record<string, unknown> | undefined {
	return value !== null && typeof value === "object" && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: undefined;
}

/** Recover the declared consequence from one durable record (new field, or the write binding). */
function declaredConsequenceOf(record: Record<string, unknown>): PilotDeclaredConsequence | undefined {
	const direct = asPlainRecord(record.declaredConsequence);
	if (direct && typeof direct.path === "string" && direct.path.trim()) {
		return {
			path: direct.path,
			...(typeof direct.sha256 === "string" ? { sha256: direct.sha256 } : {}),
			...(typeof direct.bytes === "number" ? { bytes: direct.bytes } : {}),
			...(typeof direct.ownerUid === "number" ? { ownerUid: direct.ownerUid } : {}),
			...(typeof direct.ownerName === "string" ? { ownerName: direct.ownerName } : {}),
		};
	}
	// Records written before `declaredConsequence` existed still carry the derived
	// write binding (path + sha256 + bytes + agent), which pins the consequence.
	const authorization = asPlainRecord(record.authorization);
	const binding = authorization ? asPlainRecord(authorization.binding) : undefined;
	if (binding && typeof binding.path === "string" && binding.path.trim()) {
		return {
			path: binding.path,
			...(typeof binding.sha256 === "string" ? { sha256: binding.sha256 } : {}),
			...(typeof binding.bytes === "number" ? { bytes: binding.bytes } : {}),
			...(typeof binding.ownerUid === "number" ? { ownerUid: binding.ownerUid } : {}),
			...(typeof binding.ownerName === "string" ? { ownerName: binding.ownerName } : {}),
		};
	}
	return undefined;
}

/** Did this durable observation record the declared consequence as LANDED? */
function observationShowsLanded(record: Record<string, unknown>, declared: PilotDeclaredConsequence): boolean {
	if (record.status === "effect_verified") return true;
	const observed = asPlainRecord(record.observed);
	if (!observed || observed.exists !== true) return false;
	const observedPath = typeof observed.path === "string" ? observed.path : undefined;
	if (observedPath !== undefined && observedPath !== declared.path) return false;
	const facts = asPlainRecord(observed.facts);
	const actual = facts && typeof facts.sha256 === "string" ? facts.sha256 : undefined;
	const intended = typeof observed.intendedSha256 === "string" ? observed.intendedSha256 : declared.sha256;
	// With no content commitment on either side, presence at the declared path is
	// the only signal there is — fail closed and treat it as landed.
	if (intended === undefined || actual === undefined) return true;
	return actual === intended;
}

/**
 * Does the durable status log carry ANY record naming this attempt?
 *
 * Used ONLY to decide whether the fence must be consulted: an attempt this
 * composition durably authorized is always named here (the pre-execution line
 * is written before release), so a `false` answer means "no durable evidence
 * this attempt ever existed" and the outcome journal's own `not_uncertain`
 * check refuses the request. An unreadable or ambiguous log answers `true` so
 * the fence itself refuses (fail closed) rather than being skipped.
 */
function durableStatusNamesAttempt(statusLogPath: string, attemptId: string): boolean {
	let raw: string;
	try {
		raw = readFileSync(statusLogPath, "utf8");
	} catch {
		return true;
	}
	for (const line of raw.split("\n")) {
		const trimmed = line.trim();
		if (!trimmed) continue;
		let parsed: unknown;
		try {
			parsed = JSON.parse(trimmed);
		} catch {
			return true;
		}
		const record = asPlainRecord(parsed);
		if (!record) return true;
		if (record.attemptId === attemptId) return true;
	}
	return false;
}

/**
 * Fence telemetry (process-local, informational ONLY — no decision depends on
 * it). `consulted` lets a test assert that reconciliation actually REACHED the
 * durable fence, so the fence can never silently become dead code again.
 */
export const durableAbsenceFenceTelemetry = { consulted: 0, refused: 0, accepted: 0 };

export function durableAbsenceFence(options: PilotDurableAbsenceFenceOptions): PilotDurableAbsenceVerdict {
	durableAbsenceFenceTelemetry.consulted += 1;
	const verdict = evaluateDurableAbsenceFence(options);
	if (verdict.ok) durableAbsenceFenceTelemetry.accepted += 1;
	else durableAbsenceFenceTelemetry.refused += 1;
	return verdict;
}

function evaluateDurableAbsenceFence(options: PilotDurableAbsenceFenceOptions): PilotDurableAbsenceVerdict {
	const { statusLogPath, attemptId, ownerDefaults = {} } = options;
	const refuse = (code: string, detail: string): PilotDurableAbsenceVerdict => ({ ok: false, code, detail });

	let raw: string;
	try {
		raw = readFileSync(statusLogPath, "utf8");
	} catch (error) {
		const code = (error as NodeJS.ErrnoException).code;
		return refuse(
			"durable_evidence_unavailable",
			`the durable pre-execution record could not be read (${code ?? "error"}): whether this attempt declared a consequence cannot be established, so an absence finding is refused`,
		);
	}

	const records: Record<string, unknown>[] = [];
	for (const line of raw.split("\n")) {
		const trimmed = line.trim();
		if (!trimmed) continue;
		let parsed: unknown;
		try {
			parsed = JSON.parse(trimmed);
		} catch {
			return refuse(
				"durable_evidence_ambiguous",
				"the durable pre-execution record carries a line that cannot be parsed: the declaration history is ambiguous, so an absence finding is refused",
			);
		}
		const record = asPlainRecord(parsed);
		if (!record) {
			return refuse(
				"durable_evidence_ambiguous",
				"the durable pre-execution record carries a line that is not a record: the declaration history is ambiguous, so an absence finding is refused",
			);
		}
		records.push(record);
	}

	// Lines written by this correction name the attempt directly. Records from an
	// older state root do not, so an attempt's OWN post-execution record (which
	// names both ids) is used to bind its authorization line by action id.
	const mine = records.filter((record) => record.attemptId === attemptId);
	const legacyActionIds = new Set(
		mine
			.filter((record) => record.phase === undefined && typeof record.actionId === "string")
			.map((record) => record.actionId as string),
	);
	const authorizations = records.filter(
		(record) =>
			record.phase === "pre_execution_authorization" &&
			(record.attemptId === attemptId ||
				(record.attemptId === undefined &&
					typeof record.actionId === "string" &&
					legacyActionIds.has(record.actionId))),
	);
	if (authorizations.length === 0) {
		// Nothing durable says this attempt declared a consequence — and an
		// ABSENCE of a declaration is not a declaration of absence. A line that
		// was lost, rotated, truncated or never written produces exactly this
		// view, so the fence cannot tell "declared nothing" from "declaration
		// gone": it fails closed. (An attempt that never existed is refused by
		// the outcome journal's own `not_uncertain` check, which runs first.)
		return refuse(
			"durable_authorization_missing",
			"no durable pre-execution authorization names this attempt: the declaration history for it cannot be established (line absent, lost, rotated or truncated), so an absence finding is refused",
		);
	}

	const declarations: PilotDeclaredConsequence[] = [];
	for (const record of authorizations) {
		const declared = declaredConsequenceOf(record);
		if (!declared) {
			return refuse(
				"durable_declaration_unresolvable",
				"a durable pre-execution authorization exists for this attempt but names no resolvable consequence: the declaration is ambiguous, so an absence finding is refused",
			);
		}
		declarations.push(declared);
	}
	const distinct = new Map(
		declarations.map((declared) => [`${declared.path}\u0000${declared.sha256 ?? ""}`, declared]),
	);
	if (distinct.size > 1) {
		return refuse(
			"durable_declaration_ambiguous",
			"the durable record declares more than one distinct consequence for this attempt: an absence finding cannot be checked against it and is refused",
		);
	}
	const declared = [...distinct.values()][0] as PilotDeclaredConsequence;

	const observations = mine.filter((record) => record.phase === undefined && typeof record.status === "string");
	if (observations.length === 0) {
		return refuse(
			"durable_observation_missing",
			"an authorization for this attempt is durably recorded but no durable post-execution observation exists: whether the effect landed cannot be established, so an absence finding is refused",
		);
	}
	for (const record of observations) {
		if (observationShowsLanded(record, declared)) {
			return refuse(
				"effect_observed_landed",
				`the durable record shows the declared consequence ${declared.path} landed for this attempt: an absence finding contradicts it and the identity is not closed as absent`,
			);
		}
	}

	// Re-observe the consequence NOW, against the DURABLE declaration. Disk state
	// alone never establishes causation, but a declared consequence that holds now
	// contradicts an absence finding outright.
	const durableIntent: PilotEffectIntent = {
		path: declared.path,
		...(declared.sha256 !== undefined ? { sha256: declared.sha256 } : {}),
		...(declared.ownerUid !== undefined ? { ownerUid: declared.ownerUid } : {}),
		...(declared.ownerName !== undefined ? { ownerName: declared.ownerName } : {}),
	};
	if (observeFilesystemEffect(durableIntent, ownerDefaults).verified) {
		return refuse(
			"effect_observed_present",
			"the declared consequence holds on disk, so an absence finding is contradicted and the identity is not closed as absent",
		);
	}
	if (options.inProcessDeclaration && observeFilesystemEffect(options.inProcessDeclaration, ownerDefaults).verified) {
		return refuse(
			"effect_observed_present",
			"the declared consequence holds on disk, so an absence finding is contradicted and the identity is not closed as absent",
		);
	}
	return {
		ok: true,
		basis: `durable declaration ${declared.path} is recorded and every durable observation shows it did not land`,
	};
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
		} catch {}
	}
	return undefined;
}

/**
 * sha256 over the NORMALIZED declaration, so the durable authorization record
 * names an exact intent rather than a human description of one. JSON of an
 * array of primitives is stable across runs (no key-ordering hazard).
 */
function intentDigestOf(intent: PilotEffectIntent): string {
	return sha256Text(
		JSON.stringify([
			intent.path,
			intent.content ?? null,
			intent.sha256 ?? null,
			intent.ownerUid ?? null,
			intent.ownerName ?? null,
		]),
	);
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
	if (!hasSecretMaterial(options.identitySecret)) throw new Error("identity secret is required (trusted domain only)");
	if (!options.workspace?.trim()) throw new Error("authorized workspace is required");

	const stateRoot = options.stateRoot ?? "/var/lib/maat";
	const runner = options.containedRunner ?? "/opt/maat/bin/maat-agent-run.sh";
	const maxTtlMs = options.maxTtlMs ?? 5000;
	const execTimeoutMs = options.execTimeoutMs ?? 60000;

	// The trusted state root must exist before any durable journal opens its lock
	// next to the journal file. Existing content is never modified.
	mkdirSync(`${stateRoot}/journals`, { recursive: true });
	mkdirSync(`${stateRoot}/evidence`, { recursive: true });

	const observeTransport = options.observe ?? resolveObserveTransport();
	const memoryTransport = options.memory ?? resolveMemoryTransport();
	const collectTransport = options.collect ?? resolveCollectTransport();
	const writeTransport = options.writeFile ?? resolveWriteTransport();
	const pilotPolicy = buildPilotPolicy(
		Boolean(options.delegation),
		Boolean(observeTransport),
		Boolean(memoryTransport),
		Boolean(collectTransport),
		Boolean(writeTransport),
	);
	// Consequential-operation authorization. `bash` declarations come from the
	// trusted operator file; the `write_file` authorization is DERIVED here from
	// the caller's root-owned workspace policy, so it is built by this trusted
	// composition root rather than pre-approved per content hash (no human in the
	// loop) and never supplied by the model.
	const effectiveEffectIntents: Record<string, (params: unknown) => PilotEffectIntent | undefined> = {
		...(options.effectIntents ?? {}),
		...(writeTransport
			? { write_file: (params: unknown) => deriveWriteFileIntent(options, writeTransport, params) }
			: {}),
	};

	const evidence = new GitMaatEvidenceLog(`${stateRoot}/evidence/pilot-evidence.jsonl`);
	const intentJournalPath = `${stateRoot}/journals/pilot-intent.jsonl`;
	const intentJournal = new FileExecutionIntentJournal({ path: intentJournalPath });
	const intentClaimJournalPath = `${intentJournalPath}.release-claims`;

	// ---------------------------------------------------------------- Stage 2C
	// Accepted journals on the protected state root. One shared reservation
	// journal + one shared outcome journal; the outcome journal is the ONLY place
	// an execution outcome is asserted.
	const reservation = new ActionReservationJournal({ path: `${stateRoot}/journals/stage2c-arj.jsonl` });
	// D10 reconciler (optional). Declared before the EOJ because the EOJ's
	// attestationVerifier IS the reconciler's verify(); the reconciler in turn
	// holds the same EOJ. The indirection is deliberate: composition is the only
	// place both exist, and neither exposes the other to a caller.
	let reconciler: Reconciler | undefined;
	// What each attempt DECLARED it would do. Kept so the composition can compare
	// a reconciliation finding against direct observation: a supervised effect is
	// never credited, so "closed as absent" would otherwise be reachable for an
	// attempt whose declared bytes are demonstrably on disk — and closing a
	// present effect as absent re-opens the identity for a second execution.
	const declaredConsequences = new Map<string, PilotEffectIntent>();
	const effectOwnerDefaults = { ownerUid: options.effectOwner?.uid, ownerName: options.effectOwner?.name };
	// Durable export of every phase for this state root. The pre-execution
	// authorization line is the DECLARATION SOURCE the absence fence reads, so the
	// path is resolved once here, above its first use.
	const statusLogPath = `${stateRoot}/evidence/pilot-execution-status.jsonl`;
	const reconciliationOptions = options.reconciliation;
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
		// D10: `reconciled` is refused unless a trusted attestationVerifier is wired
		// AND the reconciler id is allowlisted. Both come from the trusted
		// composition root; nothing here is reachable from model text.
		...(reconciliationOptions
			? {
					attestationVerifier: async (input) => {
						if (!reconciler) return false;
						return reconciler.verify(input);
					},
					reconcilerAllowlist: [...reconciliationOptions.allowlist],
				}
			: {}),
	});
	let reconciliation: PilotReconciliationAuthority | undefined;
	if (reconciliationOptions) {
		const trusted = new Reconciler({
			outcomeJournal,
			reconcilerId: reconciliationOptions.reconcilerId,
			allowlist: reconciliationOptions.allowlist,
			reconciliationSecret: reconciliationOptions.secret,
			// AT-07: the reconciler must hold no identity secret.
			forbiddenIdentitySecret: options.identitySecret,
		});
		reconciler = trusted;
		// The authority surface is TWO steps, always in this order:
		//   1. the reconciler makes its ONE lawful write — the EOJ `reconciled`
		//      line, which projects the matching outcome_ref index line into the
		//      ARJ (appendOutcome -> projectToReservation);
		//   2. only then does the reservation close, with the terminal class the
		//      §8.5 table derives from the SAME authorization.
		// No reconciler write => no resolve. A resolve with no projection is
		// refused by the ARJ itself (I-2/I-11), so the ordering is enforced twice.
		// D10 single-authority serialization. The composition IS the one D10
		// reconciler, so its requests are ordered HERE rather than raced into the
		// outcome journal: `appendOutcome` de-duplicates from a snapshot read
		// BEFORE its own file lock, so two concurrent requests can both observe
		// "not yet reconciled" and BOTH append a `reconciled` line (then both
		// resolve). Chaining the requests through one promise makes every request
		// after the first observe its predecessor's committed write and be refused
		// honestly (already_reconciled): one authority, one winner, no duplicates.
		let reconcileChain: Promise<unknown> = Promise.resolve();
		const serializeReconcile = <T>(fn: () => Promise<T>): Promise<T> => {
			const run = reconcileChain.then(fn, fn);
			// The queue must never stay rejected: a failed request is reported to
			// its own caller only, and later requests still run.
			reconcileChain = run.then(
				() => undefined,
				() => undefined,
			);
			return run;
		};
		const performReconcile = async (request: PilotReconcileRequest): Promise<PilotReconcileResult> => {
			if (!trusted.isAllowlisted(reconciliationOptions.reconcilerId)) {
				return { ok: false, stage: "composition", message: "reconciler_id_not_allowlisted" };
			}
			// ABSENCE IS DECIDED FROM DURABLE EVIDENCE — NEVER FROM MEMORY.
			//
			// Under the observation-only correction a supervised effect is never
			// credited, so its attempt legitimately ends `uncertain` instead of
			// `succeeded`. That makes `effect_confirmed_absent -> resolve_absent`
			// reachable for an attempt whose declared bytes ARE on disk (a trusted
			// reconciler can attest absence; nothing in the journal layer can see
			// the file). Closing such an identity as absent would permit a retry of
			// an effect that already landed — a double execution created by the
			// very uncertainty the correction introduced.
			//
			// The first version of this guard read an in-process Map, which is
			// EMPTY in a process that restarted: the fence was correct as a
			// function and absent as a system. Every absence decision now consults
			// the durable declaration source (`durableAbsenceFence`) and fails
			// closed whenever that source cannot prove absence. The in-memory map
			// remains only as a same-process fast path AFTER the durable check.
			if (request.finding === "effect_confirmed_absent") {
				// The fence is consulted whenever the request could actually close
				// something (an uncertain attempt) OR whenever durable evidence
				// proves this composition released this attempt (it is named in the
				// pre-execution log). Only an attempt that is BOTH unknown to the
				// outcome journal AND absent from the durable log skips the fence —
				// and the journal then refuses it (`not_uncertain`), so no absence
				// decision is ever reached without durable evidence.
				let prior: EojRecord[] = [];
				try {
					prior = await outcomeJournal.outcomesFor(request.logicalIdentity);
				} catch {
					return {
						ok: false,
						stage: "composition",
						message:
							"durable_evidence_unavailable: this attempt's durable outcomes could not be read, so an absence finding cannot be checked and is refused",
					};
				}
				const minePrior = prior.filter(
					(record) => (record as { attemptId?: string }).attemptId === request.attemptId,
				);
				const reconcilable =
					minePrior.some((record) => record.kind === "attempt_uncertain") &&
					!minePrior.some((record) => record.kind === "attempt_succeeded" || record.kind === "reconciled");
				if (reconcilable || durableStatusNamesAttempt(statusLogPath, request.attemptId)) {
					const verdict = durableAbsenceFence({
						statusLogPath,
						attemptId: request.attemptId,
						ownerDefaults: effectOwnerDefaults,
						...(declaredConsequences.get(request.attemptId)
							? { inProcessDeclaration: declaredConsequences.get(request.attemptId) }
							: {}),
					});
					if (!verdict.ok) {
						return { ok: false, stage: "composition", message: `${verdict.code}: ${verdict.detail}` };
					}
				}
				// FAST PATH ONLY (never authority): a consequence this SAME process
				// remembers and can still observe contradicts the finding outright.
				const declared = declaredConsequences.get(request.attemptId);
				if (declared && observeFilesystemEffect(declared, effectOwnerDefaults).verified) {
					return {
						ok: false,
						stage: "composition",
						message:
							"effect_observed_present: the declared consequence holds on disk, so an absence finding is contradicted and the identity is not closed as absent",
					};
				}
			}
			const terminalClass = AUTHORIZATION_TERMINAL_CLASS[request.authorization];
			const written = await trusted.reconcile({
				logicalIdentity: request.logicalIdentity,
				attemptId: request.attemptId,
				finding: request.finding,
				authorization: request.authorization,
				evidenceRefs: [...request.evidenceRefs],
			});
			if (!written.ok) {
				return { ok: false, stage: written.stage, message: written.message };
			}
			const record = written.eojResult.record;
			const eoj = record ? { sequence: record.sequence, hash: record.hash } : undefined;
			if (!terminalClass) {
				// escalate_open: lawfully reconciled, deliberately NOT closed. The
				// fence stands; only a human authority can re-reconcile.
				return {
					ok: true,
					stage: "resolve",
					message: "escalate_open: no terminal class, fence preserved",
					eoj,
				};
			}
			const resolved = await reservation.resolve({
				logicalIdentity: request.logicalIdentity,
				attemptId: request.attemptId,
				terminalClass,
			});
			if (resolved.appended) {
				return { ok: true, stage: "resolve", terminalClass, eoj, resolution: "appended" };
			}
			if (resolved.duplicate) {
				return { ok: true, stage: "resolve", terminalClass, eoj, resolution: "duplicate" };
			}
			return {
				ok: false,
				stage: "resolve",
				terminalClass,
				eoj,
				resolution: "denied",
				message: `${resolved.reason ?? "resolve_denied"}: ${resolved.message ?? ""}`.trim(),
			};
		};
		reconciliation = {
			reconcilerId: reconciliationOptions.reconcilerId,
			allowlisted(reconcilerId: string): boolean {
				return trusted.isAllowlisted(reconcilerId);
			},
			reconcile(request: PilotReconcileRequest): Promise<PilotReconcileResult> {
				// Serialized: exactly one reconciliation is in flight at a time.
				return serializeReconcile(() => performReconcile(request));
			},
		};
	}
	// Stage 2C recovery observer (§7). Instantiated HERE because the composition is
	// the only place both journals exist; it observes only and its writes are the
	// I-5 observation pair — never a resolve, never a retry (I-8/I-11). Authority-only.
	const recovery = new OutcomeRecovery({
		reservation,
		outcomeJournal,
		observerId: `outcome-recovery:${options.actorId}`,
	});
	const layer = new Stage2CGovernedExecutionLayer({
		reservationJournal: reservation,
		outcomeJournal,
		evidenceLog: evidence,
		identitySecret: options.identitySecret,
		leaseExpiryMs: options.leaseExpiryMs ?? Math.max(execTimeoutMs * 2, 60_000),
	});
	const statuses = new Map<string, PilotExecutionStatus>();
	// Durable, single-use, authenticated execution receipts. Causality is
	// established by consuming a receipt minted by the component that performed
	// the effect — never by racing the filesystem clock (see attempt-receipts.ts).
	const attemptReceiptStore = new EffectReceiptStore({
		dir: `${stateRoot}/effect-receipts`,
		secret: options.identitySecret,
	});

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
						throw new Error(
							`${error instanceof Error ? error.message : String(error)}${detail ? `\n${detail}` : ""}`,
						);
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

	// Governed delegation: the `delegate` operation is registered ONLY when a
	// trusted registry is supplied. Its handler validates the model proposal and
	// lets the dispatcher generate identity/authority/correlation/signature and
	// perform the independently verified inbox write. The model never reaches
	// any of those fields.
	if (options.delegation) {
		const dispatcher = new GovernedDelegationDispatcher({
			caller: options.delegation.caller,
			recipients: options.delegation.recipients,
			identitySecret: options.identitySecret,
			...(options.delegation.ttlMs ? { ttlMs: options.delegation.ttlMs } : {}),
			// Default is BROKER delivery (delegate.deliver into the recipient's 0700
			// inbox). The delegate process never writes another agent's cell itself.
			...(options.delegation.deliveryTransport ? { transport: options.delegation.deliveryTransport } : {}),
		});
		operations.set("delegate", {
			async run(params: unknown): Promise<unknown> {
				const record = dispatcher.dispatch({ proposal: params });
				return { delegation: record };
			},
		});
	}

	// Governed observation (`tool.observe`): registered ONLY when a trusted broker
	// observation transport is available. The operation observes NOTHING by
	// itself — it validates the closed schema (fail closed) and hands the
	// structured request to the trusted broker over its AF_UNIX socket through the
	// root-owned client (execFile, NO shell). Path authority, symlink refusal and
	// the observation ledger live in the broker; the returned text is untrusted
	// source data and the record is `kind: "observation"`, `certifiesEffect: false`.
	if (observeTransport) {
		const client = observeTransport.clientPath ?? "/usr/local/lib/maat/bin/broker-client.py";
		const python = observeTransport.python ?? "python3";
		const timeout = observeTransport.timeoutMs ?? 30_000;
		operations.set("observe", {
			async run(params: unknown): Promise<unknown> {
				// Anything outside the closed schema is refused here as well as in the
				// broker: a shell string, extra field or substitution cannot be expressed.
				assertObserveParams(params);
				const request: Record<string, unknown> = { op: params.op, path: params.path };
				if (params.pattern !== undefined) request.pattern = params.pattern;
				if (params.range !== undefined) request.range = [...params.range];
				let stdout: string;
				try {
					const out = (await execFileAsync(
						python,
						[
							client,
							"--sock",
							observeTransport.socketPath,
							"--token-file",
							observeTransport.tokenFile,
							"--action",
							"observe.exec",
							"--payload",
							JSON.stringify(request),
						],
						{ encoding: "utf8", timeout, maxBuffer: 4 * 1024 * 1024 },
					)) as unknown as { stdout: string };
					stdout = out.stdout;
				} catch (error) {
					// The broker/client did not complete: an infrastructure failure, never
					// a completed observation and never an effect.
					throw new Error(
						`observe_failed: broker transport error: ${error instanceof Error ? error.message : String(error)}`,
					);
				}
				let response: {
					ok?: boolean;
					error?: string;
					detail?: string;
					result?: { observation?: Record<string, unknown> };
				};
				try {
					response = JSON.parse(stdout.trim().split("\n").pop() ?? "{}");
				} catch {
					throw new Error("observe_failed: broker returned unparseable output");
				}
				if (response.ok !== true) {
					// A refusal is a DENIAL (nothing was observed), not a failed effect.
					throw new Error(
						`observe_denied: ${response.error ?? "unknown"}${response.detail ? ` (${response.detail})` : ""}`,
					);
				}
				const observation = response.result?.observation;
				// The broker must return a real observation record that certifies no
				// effect. Anything else is refused: an observation is never an effect.
				if (!observation || observation.kind !== "observation" || observation.certifiesEffect !== false) {
					throw new Error("observe_denied: broker returned no observation record (certifiesEffect must be false)");
				}
				return { observation };
			},
		});
	}

	// Governed memory (`tool.memory`): registered ONLY when a trusted broker
	// transport is available AND the operator opted this agent in
	// (MAAT_MEMORY_GOVERNED=1). The operation writes nothing itself — it
	// validates the CLOSED schema and asks the trusted broker to perform
	// `memory.write` / `memory.recall` with the broker's OWN memory credential.
	// The model supplies no identity, no id and no origin, and a memory write is
	// never an effect (the broker's record is `certifiesEffect: false`).
	if (memoryTransport) {
		const client = memoryTransport.clientPath ?? "/usr/local/lib/maat/bin/broker-client.py";
		const python = memoryTransport.python ?? "python3";
		const timeout = memoryTransport.timeoutMs ?? 30_000;
		operations.set("memory", {
			async run(params: unknown): Promise<unknown> {
				// Refuse anything outside the closed schema here as well as in the
				// broker: an id, actor, origin or signature cannot be expressed.
				assertMemoryParams(params);
				const request: Record<string, unknown> = { op: params.op };
				if (params.op === "write") {
					request.kind = params.kind;
					request.content = params.content;
					if (params.entities !== undefined) request.entities = [...params.entities];
					if (params.keywords !== undefined) request.keywords = [...params.keywords];
				} else {
					if (params.kind !== undefined) request.kind = params.kind;
					if (params.query !== undefined) request.query = params.query;
					if (params.limit !== undefined) request.limit = params.limit;
				}
				const action = params.op === "write" ? "memory.write" : "memory.recall";
				let stdout: string;
				try {
					const out = (await execFileAsync(
						python,
						[
							client,
							"--sock",
							memoryTransport.socketPath,
							"--token-file",
							memoryTransport.tokenFile,
							"--action",
							action,
							"--payload",
							JSON.stringify(request),
						],
						{ encoding: "utf8", timeout, maxBuffer: 4 * 1024 * 1024 },
					)) as unknown as { stdout: string };
					stdout = out.stdout;
				} catch (error) {
					// The broker/client did not complete: an infrastructure failure, never
					// a completed write and never an effect.
					throw new Error(
						`memory_failed: broker transport error: ${error instanceof Error ? error.message : String(error)}`,
					);
				}
				let response: {
					ok?: boolean;
					error?: string;
					detail?: string;
					result?: { memory?: Record<string, unknown> };
				};
				try {
					response = JSON.parse(stdout.trim().split("\n").pop() ?? "{}");
				} catch {
					throw new Error("memory_failed: broker returned unparseable output");
				}
				if (response.ok !== true) {
					// A refusal is a DENIAL (nothing was written / nothing was read).
					throw new Error(
						`memory_denied: ${response.error ?? "unknown"}${response.detail ? ` (${response.detail})` : ""}`,
					);
				}
				const memory = response.result?.memory;
				const expected = params.op === "write" ? "memory_write" : "memory_recall";
				// The broker must return a real record that certifies NO effect. A memory
				// write is never an effect, so `certifiesEffect` must be exactly false.
				if (!memory || memory.kind !== expected || memory.certifiesEffect !== false) {
					throw new Error(`memory_denied: broker returned no ${expected} record (certifiesEffect must be false)`);
				}
				return { memory };
			},
		});
	}

	// Governed delegation-result collection (`tool.collect`): registered ONLY when
	// a trusted broker transport is available AND the operator opted this agent in
	// (MAAT_COLLECT_GOVERNED=1). The operation reads NOTHING itself — it validates
	// the CLOSED schema (a single canonical lowercase uuid) and hands the BARE id
	// to the trusted broker as `delegate.collect`. Ownership (did THIS caller
	// dispatch that delegation?), recipient resolution and the outbox path all
	// live in the broker's own ledger/registry; the record is `kind:
	// "delegate_collect"` with `certifiesEffect: false` and a distinct `state`
	// (pending | completed | failed | uncertain), so "no answer yet" can never be
	// read as success.
	if (collectTransport) {
		const client = collectTransport.clientPath ?? "/usr/local/lib/maat/bin/broker-client.py";
		const python = collectTransport.python ?? "python3";
		const timeout = collectTransport.timeoutMs ?? 30_000;
		operations.set("collect", {
			async run(params: unknown): Promise<unknown> {
				// Anything but `{delegationId: <canonical lowercase uuid>}` is refused
				// here as well as in the broker: a path, actor, token or extra field
				// cannot be expressed.
				assertCollectParams(params);
				let stdout: string;
				try {
					const out = (await execFileAsync(
						python,
						[
							client,
							"--sock",
							collectTransport.socketPath,
							"--token-file",
							collectTransport.tokenFile,
							"--action",
							"delegate.collect",
							// BARE uuid: the client sends the payload text verbatim, and the
							// broker accepts only a uuid there — no JSON object, no path.
							"--payload",
							params.delegationId,
						],
						{ encoding: "utf8", timeout, maxBuffer: 4 * 1024 * 1024 },
					)) as unknown as { stdout: string };
					stdout = out.stdout;
				} catch (error) {
					// The broker/client did not complete: an infrastructure failure, never
					// a completed collection and never an effect.
					throw new Error(
						`collect_failed: broker transport error: ${error instanceof Error ? error.message : String(error)}`,
					);
				}
				let response: {
					ok?: boolean;
					error?: string;
					detail?: string;
					result?: { collect?: Record<string, unknown> };
				};
				try {
					response = JSON.parse(stdout.trim().split("\n").pop() ?? "{}");
				} catch {
					throw new Error("collect_failed: broker returned unparseable output");
				}
				if (response.ok !== true) {
					// A refusal is a DENIAL (nothing was collected): the caller does not own
					// that delegation, the recipient is unknown, or the id is malformed.
					throw new Error(
						`collect_denied: ${response.error ?? "unknown"}${response.detail ? ` (${response.detail})` : ""}`,
					);
				}
				const collect = response.result?.collect;
				const state = collect?.state;
				// The broker must return a real collection record with a known state and
				// must certify NO effect. Anything else is refused: a collected artifact
				// is never an effect.
				if (
					!collect ||
					collect.kind !== "delegate_collect" ||
					collect.certifiesEffect !== false ||
					typeof state !== "string" ||
					!(COLLECT_STATES as readonly string[]).includes(state)
				) {
					throw new Error(
						"collect_denied: broker returned no delegate_collect record (known state and certifiesEffect false required)",
					);
				}
				return { collect };
			},
		});
	}

	// Governed file authorship (`tool.write_file`) — OPTION B: the broker
	// AUTHORIZES, the agent plane WRITES.
	//
	// Registered ONLY when a trusted broker write transport is available AND the
	// operator opted this agent in (MAAT_WRITE_GOVERNED=1, or an explicit
	// writeFile transport). The operation performs the ENTIRE consequence in ONE
	// governed attempt, in this order:
	//
	//   1. `write_authorize` -> the broker mints a SINGLE-USE, HMAC-signed
	//      authorization bound to agent id + uid, canonical destination, the
	//      destination signature seen at authorization time, content sha256 +
	//      byte count, overwrite semantics, mode, policy version/sha256, the
	//      execution generation, the attemptId and a short expiry. The broker
	//      performs NO write and holds no capability it did not already have.
	//   2. `verifyWriteAuthorization` -> this process proves the authorization
	//      is for THIS caller, THIS agent and THIS uid (SO_PEERCRED / getuid),
	//      covers THESE exact bytes, is unexpired, belongs to a current
	//      generation, and claims it single-use (atomic persisted claim).
	//   3. `performAuthorizedWrite` -> this process writes under its OWN uid: a
	//      dirfd chain walk from `/` with O_DIRECTORY|O_NOFOLLOW, a temp file in
	//      the SAME directory, exact bytes, fsync, re-hash against the authorized
	//      digest, destination signature re-check, atomic link-no-replace when
	//      creating or a rename of the exact authorized object when replacing,
	//      then fsync(dir).
	//   4. `reobserveWrittenArtifact` -> a FRESH walk and O_NOFOLLOW open re-read
	//      sha256/bytes/mode/uid/nlink. The settlement facts come from HERE,
	//      never from the writer's claim.
	//   5. `write_settle` -> burn the authorization exactly once with those
	//      OBSERVED facts. The broker records `certifiesEffect: false` and
	//      `verifiedBy: null`: it observed no disk, so settling verifies nothing.
	//
	// Every failure is thrown with its stage, so `classify` can name it: an
	// authorization refusal is a DENIAL (nothing was written), while a local
	// write failure or a settlement/artifact mismatch is UNCERTAINTY — never a
	// completed write and never a success claim.
	if (writeTransport) {
		const client = writeTransport.clientPath ?? "/usr/local/lib/maat/bin/broker-client.py";
		const python = writeTransport.python ?? "python3";
		const timeout = writeTransport.timeoutMs ?? 60_000;
		const authority = resolveWriteAuthority(writeTransport, stateRoot);
		// A derived-but-inconsistent authority names its own fault; a missing one
		// is simply not configured. Both refuse BEFORE any broker call.
		const authorityFailure = writeTransport.authorityError ?? (authority ? undefined : "authority_not_configured");
		// ONE broker call: the raw response line, never `JSON.parse`d here — the
		// authorization carries a nanosecond `mtimeNs` that a double cannot hold.
		const callBroker = async (action: string, payload: Record<string, unknown>): Promise<string> => {
			const out = (await execFileAsync(
				python,
				[
					client,
					"--sock",
					writeTransport.socketPath,
					"--token-file",
					writeTransport.tokenFile,
					"--action",
					action,
					"--payload",
					JSON.stringify(payload),
				],
				{ encoding: "utf8", timeout, maxBuffer: 8 * 1024 * 1024 },
			)) as unknown as { stdout: string };
			return out.stdout;
		};
		operations.set("write_file", {
			async run(params, meta): Promise<unknown> {
				// Anything outside the closed schema is refused here as well as in
				// the broker: no uid, mode, owner, agent, signature or command can
				// be expressed.
				assertWriteFileParams(params);
				// The composition resolves the same canonical path the broker will
				// use, so the durable pre-execution authorization names ONE concrete
				// destination rather than two spellings of it.
				const canonical = canonicalWritePath(options.workspace, params.path);
				if (!canonical) {
					throw new GovernedWriteFileError(
						"authorize",
						"path_not_authorized",
						"destination is not a writable path inside the authorized workspace",
					);
				}
				if (!authority) {
					// No trusted caller/agent identity => the authorization could
					// not be verified, so nothing is even requested.
					throw new GovernedWriteFileError(
						"authorize",
						authorityFailure ?? "authority_not_configured",
						authorityFailure === "authority_identity_mismatch"
							? "the declared agent identity does not match the uid this process is running as"
							: "the write transport declares no caller/agent authority",
					);
				}
				const attemptId = meta?.attemptId;
				if (!attemptId) {
					throw new GovernedWriteFileError(
						"authorize",
						"attempt_id_unavailable",
						"no trusted Stage 2C attempt id was bound to this write",
					);
				}
				const write = await executeGovernedWriteFile(
					{ ...params, path: canonical },
					{
						broker: { call: (action, payload) => callBroker(action, payload) },
						authority,
						attemptId,
						...(meta?.actionId ? { actionId: meta.actionId } : {}),
						...(meta?.correlationId ? { correlationId: meta.correlationId } : {}),
					},
				);
				return { write };
			},
		});
	}

	// Every registered operation (bash/read and, when enabled, delegate) must be
	// present in the tool handler map — otherwise GovernedToolRuntime treats the
	// call as "operation not allowlisted".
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
			/** The handler's own failure, captured before the broker stringified it. */
			handlerError?: unknown;
			releaseClaimed: boolean;
			brokerResult?: BrokerResult;
			oracle?: EffectVerificationOutcome;
			intendedConsequence?: string;
			authorization?: PilotAuthorization;
		},
	): Promise<PilotExecutionStatus> => {
		let eoj: Array<{ kind: string; hash: string; sequence: number }> = [];
		if (stage.logicalIdentity) {
			try {
				const records: EojRecord[] = await outcomeJournal.outcomesFor(stage.logicalIdentity);
				// D1 fix: the exported status MUST describe THIS attempt only. outcomesFor() is
				// identity-scoped, so without filtering a denied/fenced attempt could surface a
				// sibling attempt's attempt_succeeded. Bind strictly to stage.attemptId.
				const mine = records.filter((record) => (record as { attemptId?: string }).attemptId === stage.attemptId);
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
			...(context.authorization ? { authorization: context.authorization } : {}),
			observed: context.oracle?.observed,
			eoj,
			recordedAt: new Date().toISOString(),
			modelTextCertified: false as const,
		};
		// A handler FAILURE, captured before the broker reduced it to text, or a
		// broker result that is ITSELF a failure value (`ok:false`) is never
		// completion. It is classified ONCE here and answered BEFORE any success
		// check, so a refusal can never be read as an executed effect.
		const failure =
			context.handlerError !== undefined
				? classifyHandlerFailure(context.handlerError)
				: context.brokerResult?.ok === false
					? (inspectHandlerResult(context.brokerResult) ??
						new EffectFailureError("failed", context.brokerResult.reason ?? "handler reported failure"))
					: undefined;
		// 1. No attempt_started => the pre-execution gate refused: a real denial
		//    (reservation fence, lease, or unconfirmed durable ack), zero effect.
		if (!kinds.has("attempt_started")) {
			return { ...base, status: "denied", basis: `stage2c_gate:${stage.reason}` };
		}
		// 2. The Stage 2B release was refused: no effect can have been invoked.
		if (!context.releaseClaimed) {
			return {
				...base,
				status: "denied",
				basis: `stage2b_release:${context.brokerResult?.reason ?? stage.reason}`,
			};
		}
		// 3. The handler never ran (release claimed, invocation failed before user
		//    code). No effect is possible; the contained plane or the broker refused.
		if (!context.handlerRan) {
			return {
				...base,
				status: "denied",
				basis: `handler_not_invoked:${context.brokerResult?.reason ?? stage.reason}`,
			};
		}
		// 4. The handler RAN and failed. Failure BEATS success: a governed write
		//    names its own stage, and that stage — never the failure text — decides
		//    the honest answer:
		//       authorize         -> nothing was placed: a DENIAL, zero effect.
		//       local_write       -> bytes may be on disk but unproven: uncertainty.
		//       settlement        -> the single use was not burned: uncertainty.
		//       artifact          -> the artifact did not re-observe: uncertainty.
		//    Anything else is honest uncertainty: never a completed write, never a
		//    success claim (and in particular never inferred from a stale artifact).
		if (failure) {
			if (failure.stage === "authorize") {
				return { ...base, status: "denied", basis: `authorize_refused:${failure.code ?? "authorize_refused"}` };
			}
			if (failure.stage === "local_write") {
				return {
					...base,
					status: "effect_unverified",
					basis: `local_write_failed:${failure.code ?? "local_write_failed"}`,
				};
			}
			if (failure.stage === "settlement") {
				return { ...base, status: "effect_unverified", basis: "settlement_mismatch" };
			}
			if (failure.stage === "artifact") {
				return { ...base, status: "effect_unverified", basis: "artifact_mismatch" };
			}
			// The contained plane refused the operation AND the independent oracle
			// positively observed the intended path does not exist: containment
			// denied the effect. The durable EOJ record stays uncertain (no denial
			// kind exists after an ack) — the status only names the confirmed denial.
			const absent = context.oracle?.observed?.exists === false;
			if (absent && looksLikeContainmentDenial(context.brokerResult?.reason)) {
				return { ...base, status: "denied", basis: "containment_denied_no_effect" };
			}
			if (failure.kind === "denied" || failure.kind === "refused") {
				return { ...base, status: "denied", basis: `handler_refused:${failure.code ?? failure.kind}` };
			}
			return { ...base, status: "effect_unverified", basis: `handler_failed:${failure.code ?? "impure_exception"}` };
		}
		// 5. Success exists ONLY as an EOJ attempt_succeeded record (the layer only
		//    writes it after the independent oracle verified the consequence).
		if (stage.ok && kinds.has("attempt_succeeded")) {
			return { ...base, status: "effect_verified", basis: "independent_oracle" };
		}
		// 6. The contained plane refused the operation AND the independent oracle
		//    positively observed the intended path does not exist: containment
		//    denied the effect. The durable EOJ record stays uncertain (no denial
		//    kind exists after an ack) — the status only names the confirmed denial.
		const absent = context.oracle?.observed?.exists === false;
		if (absent && looksLikeContainmentDenial(context.brokerResult?.reason)) {
			return { ...base, status: "denied", basis: "containment_denied_no_effect" };
		}
		// 7. Everything else: the intended consequence was NOT established. Preserve
		//    uncertainty; never certify success, never auto-retry. An UNCERTAIN oracle
		//    verdict keeps its causal code (e.g. `timestamps_precede_capture`,
		//    `unbound_observation`) so the fence names WHY it could not be attributed.
		const basis = context.oracle
			? context.oracle.verified
				? "oracle_verified_but_outcome_not_committed"
				: context.oracle.outcome === "uncertain"
					? `independent_oracle_uncertain:${context.oracle.code ?? "unclassified"}`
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
				return await broker.execute(request, () =>
					op.run(request.params, { actionId: request.actionId, correlationId: request.correlationId }),
				);
			}

			const resource = request.resource?.trim() ? request.resource : `tool:${request.toolName}`;
			const intentFor = effectiveEffectIntents[request.toolName];
			const effectIntent = intentFor?.(request.params);
			const ownerDefaults = { ownerUid: options.effectOwner?.uid, ownerName: options.effectOwner?.name };

			// ---------------------------------------------------------------
			// PRE-EXECUTION AUTHORIZATION GATE (fail closed).
			//
			// A consequential operation is RELEASED only when the trusted
			// composition root declares its intended consequence for these exact
			// params. That declaration IS the authorization; verifying the effect
			// afterwards is a separate, later question.
			//
			// Without a declaration the request must be refused HERE: no Stage 2B
			// release claim, no Stage 2C attempt, no handler invocation. The old
			// behaviour (claim, run, then classify `effect_unverified`) was a
			// fail-open: authorization and verification were collapsed, so an
			// undeclared effect landed first and was merely called uncertain.
			// ---------------------------------------------------------------
			if (!effectIntent) {
				const refusal: PilotExecutionStatus = {
					actionId: request.actionId,
					correlationId: request.correlationId,
					toolName: request.toolName,
					status: "refused",
					basis: "pre_execution_authorization_gate:no_trusted_declaration",
					reason: "refused:pre_execution_authorization_gate:no_trusted_declaration",
					eoj: [],
					phase: "pre_execution_refusal",
					recordedAt: new Date().toISOString(),
					modelTextCertified: false,
				};
				statuses.set(request.actionId, refusal);
				// Durable audit line for a refusal that produced NO external effect.
				appendStatusLine(statusLogPath, JSON.stringify(refusal));
				return {
					ok: false,
					denied: true,
					executed: false,
					reason: refusal.reason,
					executionStatus: refusal,
				};
			}

			const intendedConsequence = describePilotConsequence(effectIntent, ownerDefaults);
			const authorization: PilotAuthorization = {
				source:
					request.toolName === "write_file"
						? "composition:derived_write_scope"
						: options.effectIntentSource?.trim() || "composition:trusted_effect_intents",
				intentDigest: intentDigestOf(effectIntent),
				// DERIVED (not pre-approved) binding: path + digest + bytes + agent,
				// durable before any release claim or handler invocation.
				...(request.toolName === "write_file"
					? {
							binding: {
								path: effectIntent.path,
								sha256: effectIntent.sha256 ?? sha256Text(effectIntent.content ?? ""),
								bytes: Buffer.byteLength(effectIntent.content ?? "", "utf8"),
								agent: options.actorId,
								...(effectIntent.ownerUid !== undefined ? { ownerUid: effectIntent.ownerUid } : {}),
								...(effectIntent.ownerName ? { ownerName: effectIntent.ownerName } : {}),
							} satisfies PilotWriteBinding,
						}
					: {}),
				intendedConsequence,
			};
			// The Stage 2C attempt identity is minted HERE — before the durable
			// line is written and before any release claim or handler invocation —
			// so the line can NAME the attempt and the consequence it declares.
			// A crash or restart after this point cannot erase the declaration:
			// the absence fence answers from this line alone, in any later
			// process, without composition memory (which is empty after restart).
			const attemptId = `attempt:${request.binding.actionId}:${randomBytes(6).toString("hex")}`;
			// The DECLARED CONSEQUENCE in durable form: path + content commitment
			// (sha256, and the byte count the declaration fixed) + required owner.
			// Nothing here is a placeholder: `path` is mandatory for an intent, and
			// sha256 is always derivable from a declared content commitment.
			const declaredConsequence: PilotDeclaredConsequence = {
				path: effectIntent.path,
				...(effectIntent.sha256 !== undefined || effectIntent.content !== undefined
					? { sha256: effectIntent.sha256 ?? sha256Text(effectIntent.content ?? "") }
					: {}),
				...(effectIntent.content !== undefined ? { bytes: Buffer.byteLength(effectIntent.content, "utf8") } : {}),
				// The owner the declaration expects, resolved the SAME way the oracle
				// resolves it (declared intent first, then the trusted owner default)
				// so the durable line is self-describing rather than leaving the
				// fence to guess from process options in a later process.
				...((effectIntent.ownerUid ?? options.effectOwner?.uid) !== undefined
					? { ownerUid: effectIntent.ownerUid ?? options.effectOwner?.uid }
					: {}),
				...((effectIntent.ownerName ?? options.effectOwner?.name)
					? { ownerName: effectIntent.ownerName ?? options.effectOwner?.name }
					: {}),
			};
			// Durable proof that authorization EXISTED BEFORE the effect could run,
			// carrying everything the fence needs to reconstruct the declaration.
			const authorizationLine: PilotPreExecutionAuthorization = {
				actionId: request.actionId,
				correlationId: request.correlationId,
				toolName: request.toolName,
				attemptId,
				declaredConsequence,
				phase: "pre_execution_authorization",
				status: "authorized",
				authorization,
				recordedAt: new Date().toISOString(),
				modelTextCertified: false,
			};
			appendStatusLine(statusLogPath, JSON.stringify(authorizationLine));
			// CAUSAL BASELINE: captured BEFORE the attempt is released and bound to
			// THIS attempt/action, so verification can only ever credit a change this
			// attempt made. A path that already matched and did not change is a
			// `preexisting_artifact` (unverified), never a verified effect. Read-only:
			// nothing here creates, repairs, or touches the target.
			const preState: PilotEffectPreState = captureFilesystemPreState(effectIntent, {
				attemptId,
				actionId: request.actionId,
			});
			const receiptOperation = `tool.${request.toolName}`;
			const receiptArgumentDigest = request.binding.argumentHash;
			// WHO PERFORMED THE EFFECT. Only a governed write is performed by the
			// runtime; every other consequential tool is an uninstrumented command the
			// runtime merely supervises. That distinction — not a filesystem heuristic
			// — decides whether the effect can ever be credited.
			const receiptProducer: ReceiptProducer =
				request.toolName === "write_file" ? "governed_write" : "supervised_effect";
			// Remember what THIS attempt declared, so a later reconciliation can be
			// checked against the disk instead of trusted blind (see performReconcile).
			declaredConsequences.set(attemptId, effectIntent);
			// The verify closure is MEMOIZED for this request: the Stage 2C layer calls
			// it once (the success gate) and the composition calls it again to export
			// the observed facts. The receipt is single-use, so both calls must observe
			// ONE consumption — a genuine replay (a fresh attempt reusing this id)
			// creates a new closure and hits the durable marker instead.
			let oracleMemo: EffectVerificationOutcome | undefined;
			let oracleComputed = false;
			const verifyOnce = (): EffectVerificationOutcome => {
				if (oracleComputed) {
					return oracleMemo as EffectVerificationOutcome;
				}
				oracleComputed = true;
				try {
					oracleMemo = verifyPilotEffect(effectIntent, ownerDefaults, {
						preState,
						attemptId,
						actionId: request.actionId,
						receiptStore: attemptReceiptStore,
						operation: receiptOperation,
						argumentDigest: receiptArgumentDigest,
						producer: receiptProducer,
					});
				} catch {
					oracleMemo = {
						verified: false,
						outcome: "uncertain",
						code: "oracle_error",
						detail: "the effect oracle threw; the effect cannot be credited",
					};
				}
				return oracleMemo;
			};
			const contract: EffectEvidenceContract = {
				intendedConsequence,
				// The verify closure carries the SAME attempt binding (and the baseline)
				// the layer will judge, so the exported facts and the layer's verdict
				// describe one attempt — never a sibling's pre-state.
				verify: verifyOnce,
			};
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
				effectVerification: contract,
			};
			const identity = layer.logicalIdentityFor(descriptor);

			let releaseClaimed = false;
			let handlerRan = false;
			let handlerError: unknown;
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
						// The TRUSTED attempt identity travels with the handler: the
						// attemptId the Stage 2C layer minted for THIS attempt. The
						// governed write binds it into the authorization request, so the
						// broker's ledger and the local write can never describe two
						// different attempts.
						return op
							.run(request.params, {
								actionId: request.actionId,
								correlationId: request.correlationId,
								attemptId,
							})
							.catch((error: unknown) => {
								// Capture BEFORE the broker reduces the failure to text: the
								// STAGE a governed write reports is what decides denial vs
								// uncertainty, and it must not be re-derived from a string.
								handlerError = error;
								throw error;
							});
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
				// A non-ok broker result is a FAILURE VALUE, never completion. Convert
				// it into a TYPED failure (keeping the governed write's stage/code when
				// the handler's own error was captured) so the layer can never read it
				// as `effect_invoked` and commit `attempt_succeeded` on a stale artifact.
				if (!result.ok) {
					throw handlerError !== undefined
						? classifyHandlerFailure(handlerError)
						: (inspectHandlerResult(result) ??
								new EffectFailureError(
									result.denied === true ? "denied" : "failed",
									result.reason ?? "broker reported failure",
								));
				}
				// ESTABLISHING EVIDENCE (attempt-bound receipt). Only reached when the
				// handler COMPLETED (a refusal threw above), and minted only when the
				// declared consequence is independently observed (a handler asserting
				// success mints nothing) AND the runtime itself performed the write.
				// A supervised command's effect has no establishing evidence the
				// runtime owns, so no receipt is requested for it at all.
				if (receiptProducer === "governed_write") {
					establishEffectReceipt(attemptReceiptStore, {
						intent: effectIntent,
						defaults: ownerDefaults,
						preState,
						attemptId,
						actionId: request.actionId,
						executorId: options.actorId,
						operation: receiptOperation,
						argumentDigest: receiptArgumentDigest,
						executionOutcome:
							(result.result as { status?: unknown } | undefined)?.status === "written"
								? "written"
								: "completed",
						producer: receiptProducer,
					});
				}
				return result;
			});

			// Re-observe with the same contract to keep the facts the layer judged
			// (the layer records only verified:true/false; the export carries the facts).
			try {
				oracle = contract.verify ? await contract.verify() : undefined;
			} catch {
				oracle = undefined;
			}

			const status = await classify(stage, {
				request,
				handlerRan,
				// The handler's OWN failure, captured before the broker reduced it
				// to text: the stage a governed write reports is what decides
				// denial vs uncertainty, and it must not be re-derived from a
				// string. Absent => the handler did not throw (or threw nothing
				// inspectable).
				...(handlerError !== undefined ? { handlerError } : {}),
				releaseClaimed,
				brokerResult,
				oracle,
				intendedConsequence,
				authorization,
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
					receipt: stage.evidencePair?.at(-1),
				};
			}
			// NOT success. The caller (GovernedActionService -> createBrokerAgentTool)
			// receives a non-ok result carrying the authoritative reason and the
			// Stage 2C completion receipt, so no v1 "executed" receipt is written and
			// no model claim can be certified.
			return {
				ok: false,
				denied: status.status === "denied",
				executed: false,
				reason: `${status.status}:${status.basis}`,
				// Authoritative status travels with the result so the tool layer can
				// report a structured (never free-text) outcome to the model.
				executionStatus: status,
				receipt: stage.evidencePair?.at(-1),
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
		delegationEnabled: Boolean(options.delegation),
		observeEnabled: Boolean(observeTransport),
		memoryEnabled: Boolean(memoryTransport),
		collectEnabled: Boolean(collectTransport),
		writeFileEnabled: Boolean(writeTransport),
		// Authority-only: present ONLY when a trusted reconciler was supplied, and
		// never reachable through installInto() (see PilotReconciliationAuthority).
		...(reconciliation ? { reconciliation } : {}),
		recovery,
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
