// biome-ignore-all lint/suspicious/noThenProperty: the Ma'at policy schema defines the rule outcome as "then".
import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { mkdir } from "node:fs/promises";
import { dirname } from "node:path";
import type { BrokerExecutionStatus, BrokerRequest, BrokerResult } from "./broker.js";
import { checkConfigurationAuthority } from "./configuration-authority.js";
import { hasSecretMaterial, type SecretMaterial } from "./identity-credential.js";
import {
	buildExecutionIntent,
	type ExecutionIntentJournalAppend,
	type IntentHandoffResult,
	journalExecutionIntentHandoff,
} from "./intent-handoff.js";
import { type FileLockDomain, nodeJournalIO, withFileLock, writeAll } from "./journal-lock.js";
import {
	type ActionBinding,
	computeActionHash,
	type SecurityConfig,
	signBinding,
	validateActionSecurity,
} from "./security.js";

export type AgentRing = "inner-ring" | "middle-ring" | "outer-ring";

export interface AgentIdentity {
	agentId: string;
	ring: AgentRing;
	displayName?: string;
}

export interface MaatPolicyRule {
	id: string;
	when: Record<string, string | string[]>;
	then: "allow" | "deny" | "escalate" | "require_approval" | "log";
	reason?: string;
}

export interface MaatPolicyDocument {
	id: string;
	name: string;
	version: string;
	description?: string;
	inherits?: string[];
	rules: MaatPolicyRule[];
}

export interface MaatPolicyDecision {
	allowed: boolean;
	reason: string;
	policyId?: string;
	escalate?: boolean;
	requiresApproval?: boolean;
	action: string;
	resource: string;
	agentId: string;
	ring: AgentRing;
}

export type GuardWireDecision = "allow" | "deny" | "review" | "quarantine" | "escalate";

export interface GuardRequest {
	actor: AgentIdentity;
	action: string;
	resource: string;
	params: unknown;
	actionId?: string;
	correlationId?: string;
	argumentHash?: string;
	policyVersion?: string;
	metadata?: Record<string, unknown>;
}

export interface GuardVerdict {
	decision: GuardWireDecision;
	reason: string;
	policyId?: string;
	policyVersion?: string;
	correlationId?: string;
	explanationId?: string;
	matchedRules?: string[];
	severity?: string;
	blockingActions?: string[];
	evidence?: Record<string, unknown>;
}

/**
 * The five-state effect vocabulary a governed completion receipt may carry.
 * `effect_invoked` means the handler returned; it is NOT external success.
 * `effect_verified` requires an independent observation of the consequence.
 */
export type EffectOutcome =
	| "effect_invoked"
	| "effect_verified"
	| "effect_unverified"
	| "effect_uncertain"
	| "denied"
	| "failed";

/**
 * Map an authoritative broker/Stage 2C execution status onto the receipt's
 * effect vocabulary. Missing evidence is never promoted: a handler return is
 * `effect_invoked`, an established failure is `failed`, and an unknown external
 * outcome stays unverified/uncertain.
 */
export function receiptEffectOutcome(executionStatus?: BrokerExecutionStatus, isError = false): EffectOutcome {
	switch (executionStatus?.status) {
		case "effect_verified":
		case "verified":
		case "written":
			return "effect_verified";
		case "effect_unverified":
		case "unverified":
			return "effect_unverified";
		case "effect_uncertain":
		case "uncertainty":
			return "effect_uncertain";
		case "effect_invoked":
			return "effect_invoked";
		case "denied":
		case "denial":
		case "refused":
			return "denied";
		case "failed":
		case "failure":
			return "failed";
		default:
			return isError ? "failed" : "effect_invoked";
	}
}

/**
 * A completion receipt permits external/operation success only when it proves
 * the effect, or when it describes a non-consequential handler completion.
 * A receipt bound to an intended consequence that is not `effect_verified`
 * never certifies success.
 */
export function receiptCertifiesSuccess(receipt?: EvidenceReceipt): boolean {
	if (!receipt) return true;
	if (receipt.outcome === "effect_verified") return receipt.externalSuccess !== false;
	return receipt.outcome === "effect_invoked" && receipt.intendedConsequence === undefined;
}

export interface EvidenceInput {
	actorId: string;
	actorRing: AgentRing;
	action: string;
	resource: string;
	toolName: string;
	decision: "allow" | "deny";
	/**
	 * Execution evidence outcomes (GE-12 remediation). The legacy values
	 * (authorized/denied/executed/failed) are retained for old receipts, but a
	 * governed execution MUST NOT claim `executed` on handler return alone:
	 *   - authorized        : pre-effect policy authorization (unchanged)
	 *   - effect_invoked    : handler returned/completed (NOT external success)
	 *   - effect_verified   : an INDEPENDENT oracle observed the intended consequence
	 *   - effect_unverified : handler completed but the external effect was NOT verified
	 *   - effect_uncertain  : the effect MAY have happened but causation was not
	 *                         established for THIS attempt (pre-existing artifact,
	 *                         unbound observation, timestamps that do not follow the
	 *                         attempt). An explicit third state — never success.
	 *   - denied/failed/executed : legacy (old receipts keep verifying)
	 */
	outcome:
		| "authorized"
		| "denied"
		| "executed"
		| "failed"
		| "effect_invoked"
		| "effect_verified"
		| "effect_unverified"
		| "effect_uncertain";
	reason: string;
	/**
	 * Verification basis for an effect receipt (GE-12 remediation): how the
	 * runtime established (or failed to establish) the external effect.
	 * e.g. "independent_oracle" | "in_process_declared" | "no_verification_supplied".
	 */
	verification?: string;
	/** The intended consequence this receipt is bound to (effect-specific contract). */
	intendedConsequence?: string;
	/**
	 * Whether the handler returned/committed a result. `handlerCompleted` is a
	 * statement about the handler only; it is NOT external success.
	 */
	handlerCompleted?: boolean;
	/**
	 * True only when this receipt carries independently verified external
	 * success (`outcome: "effect_verified"`). Never set from model text.
	 */
	externalSuccess?: boolean;
	/** Always false: model prose can never certify an external effect. */
	modelTextCertified?: boolean;
	actionId?: string;
	correlationId?: string;
	policyVersion?: string;
	argumentHash?: string;
	guardExplanationId?: string;
	nonce?: string;
	expiresAt?: number;
	/**
	 * Stage 2C additive binding fields. When ANY of these is present the
	 * receipt is stamped `maat-gitmaat-receipt:v2` and MUST carry attemptId +
	 * bindingHash (evidence-log hardening): the pair verifier can then bind a
	 * governed execution receipt to an exactly-matching attempt identity
	 * without ever revealing the HMAC secret (design §6.1). v1 receipts are
	 * untouched — old lines keep verifying exactly as before.
	 */
	attemptId?: string;
	epoch?: number;
	bindingHash?: string;
	logicalIdentity?: string;
	evidenceRef?: string;
}

export interface EvidenceReceipt extends EvidenceInput {
	version: "maat-gitmaat-receipt:v1" | "maat-gitmaat-receipt:v2";
	sequence: number;
	timestamp: string;
	previousHash: string;
	hash: string;
}

export interface GovernedToolRequest {
	actorId: string;
	toolName: string;
	params: unknown;
	resource?: string;
	actionId?: string;
	correlationId?: string;
	argumentHash?: string;
	policyVersion?: string;
	sessionId?: string;
	security?: ActionBinding;
}

export type ToolHandler = (params: unknown) => Promise<unknown>;

export const MAAT_DEFAULT_POLICY: MaatPolicyDocument = {
	id: "maat-default-v1",
	name: "MAAT Default Policy",
	version: "1",
	description: "The constitutional default. Fail-closed. Three-Ring.",
	rules: [
		{
			id: "default-deny-unknown",
			when: { ring: "inner-ring", action: "execute" },
			then: "deny",
			reason: "Inner-ring agents cannot execute",
		},
		{
			id: "default-deny-delete-constitutional",
			when: { action: "memory.delete", resource: "constitutional*" },
			then: "deny",
			reason: "Constitutional memories cannot be deleted",
		},
		{
			id: "default-escalate-unknown-tool",
			when: { ring: "inner-ring", action: "tool.*" },
			then: "escalate",
			reason: "Inner-ring tool use requires approval",
		},
		{
			id: "default-log-all-memory-writes",
			when: { action: "memory.write" },
			then: "log",
			reason: "All memory writes are auditable",
		},
		{
			id: "default-outer-allow",
			when: { ring: "outer-ring" },
			then: "allow",
			reason: "Outer-ring has full authority",
		},
	],
};

const RING_ACTIONS: Record<AgentRing, readonly string[]> = {
	"outer-ring": ["read", "write", "execute", "propose", "memory.write", "memory.read", "tool.*", "task.*"],
	"middle-ring": ["read", "propose", "memory.read", "memory.write"],
	"inner-ring": ["read", "memory.read"],
};

export class MaatPolicyEngine {
	private readonly policies: MaatPolicyDocument[] = [];
	private readonly identities = new Map<string, AgentIdentity>();

	constructor(policies: MaatPolicyDocument[] = []) {
		for (const policy of policies) this.loadPolicy(policy);
	}

	loadPolicy(policy: MaatPolicyDocument): void {
		this.policies.push(policy);
	}

	registerAgent(agentId: string, ring: AgentRing, displayName?: string): AgentIdentity {
		const identity: AgentIdentity = { agentId, ring, displayName };
		this.identities.set(agentId, identity);
		return identity;
	}

	getIdentity(agentId: string): AgentIdentity {
		return this.identities.get(agentId) ?? { agentId, ring: "inner-ring" };
	}

	evaluate(agentId: string, action: string, resource = ""): MaatPolicyDecision {
		const ring = this.getIdentity(agentId).ring;
		for (const policy of this.policies) {
			for (const rule of policy.rules) {
				if (!this.matches(rule, { agent_id: agentId, action, resource, ring })) continue;
				const reason = rule.reason ?? `Rule ${rule.id} matched`;
				if (rule.then === "allow") {
					return { allowed: true, reason, policyId: policy.id, action, resource, agentId, ring };
				}
				if (rule.then === "deny") {
					return { allowed: false, reason, policyId: policy.id, action, resource, agentId, ring };
				}
				if (rule.then === "require_approval") {
					return {
						allowed: false,
						reason,
						policyId: policy.id,
						requiresApproval: true,
						action,
						resource,
						agentId,
						ring,
					};
				}
				if (rule.then === "escalate") {
					return {
						allowed: false,
						reason: `Escalation required: ${reason}`,
						policyId: policy.id,
						escalate: true,
						action,
						resource,
						agentId,
						ring,
					};
				}
			}
		}

		const allowedActions = RING_ACTIONS[ring];
		const allowed = allowedActions.some((candidate) =>
			candidate.endsWith("*") ? action.startsWith(candidate.slice(0, -1)) : action === candidate,
		);
		return {
			allowed,
			reason: `${ring} ${allowed ? "can" : "cannot"} perform ${action} (default rule)`,
			action,
			resource,
			agentId,
			ring,
		};
	}

	private matches(rule: MaatPolicyRule, context: Record<string, string>): boolean {
		for (const [key, expected] of Object.entries(rule.when)) {
			const actual = context[key] ?? "";
			const values = Array.isArray(expected) ? expected : [expected];
			const matched = values.some((candidate) =>
				candidate.endsWith("*") ? actual.startsWith(candidate.slice(0, -1)) : actual === candidate,
			);
			if (!matched) return false;
		}
		return true;
	}
}

export interface TehutiGuard {
	decide(request: GuardRequest): Promise<GuardVerdict>;
}

/**
 * Local deterministic Tehuti Guard adapter.
 *
 * This is the local pre-check layer from the Guard contract. It is not
 * Sentinel and does not claim to make high-impact external decisions.
 */
export class PolicyGuard implements TehutiGuard {
	constructor(private readonly policy: MaatPolicyEngine) {}

	async decide(request: GuardRequest): Promise<GuardVerdict> {
		const decision = this.policy.evaluate(request.actor.agentId, request.action, request.resource);
		if (decision.allowed) {
			return { decision: "allow", reason: decision.reason, policyId: decision.policyId };
		}
		if (decision.requiresApproval) {
			return { decision: "review", reason: decision.reason, policyId: decision.policyId };
		}
		if (decision.escalate) {
			return { decision: "escalate", reason: decision.reason, policyId: decision.policyId };
		}
		return { decision: "deny", reason: decision.reason, policyId: decision.policyId };
	}
}

export interface EvidenceVerification {
	valid: boolean;
	records: number;
	brokenAt?: number;
}

const GENESIS_HASH = "GENESIS";
const EVIDENCE_VERSION = "maat-gitmaat-receipt:v1" as const;
const EVIDENCE_VERSION_2C = "maat-gitmaat-receipt:v2" as const;

/** True when the input carries Stage 2C additive binding fields. */
function has2cBindingFields(input: EvidenceInput): boolean {
	return (
		input.attemptId !== undefined ||
		input.epoch !== undefined ||
		input.bindingHash !== undefined ||
		input.logicalIdentity !== undefined ||
		input.evidenceRef !== undefined
	);
}

function hashPayload(payload: Omit<EvidenceReceipt, "hash">): string {
	return createHash("sha256").update(JSON.stringify(payload)).digest("hex");
}

function constantTimeHexEqual(a: string, b: string): boolean {
	if (!/^[0-9a-f]+$/i.test(a) || !/^[0-9a-f]+$/i.test(b) || a.length !== b.length) return false;
	return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

/**
 * Derive the exact binding hash a governed execution receipt MUST carry
 * (binding-halves rule: actionId, correlationId, argumentHash, signature).
 * The composition root (F) holds the identity secret; the verifier comparing
 * the derived value against a receipt NEVER sees the secret (design §6.1).
 */
export function deriveEvidenceBindingHash(identitySecret: SecretMaterial, binding: ActionBinding): string {
	return createHmac("sha256", identitySecret)
		.update([binding.actionId, binding.correlationId, binding.argumentHash, binding.signature ?? ""].join("\n"))
		.digest("hex");
}

export interface EvidencePairExpectation {
	correlationId: string;
	attemptId: string;
	epoch?: number;
	/** Derived from the identity secret by the CALLER; the secret is not stored here. */
	bindingHash: string;
}

export interface EvidencePairResult {
	ok: boolean;
	mismatches: string[];
}

/**
 * EXACT pair verifier (AT-19): a v2 governed-execution receipt matches the
 * attempt identity it claims — correlationId, attemptId, epoch, and binding
 * hash compared in constant time. Any mismatch names the field, never the
 * secret. v1 receipts cannot satisfy a pair check (no binding fields).
 */
export function verifyEvidencePair(receipt: EvidenceReceipt, expected: EvidencePairExpectation): EvidencePairResult {
	const mismatches: string[] = [];
	if (receipt.version !== EVIDENCE_VERSION_2C) mismatches.push("version:not-v2");
	if (receipt.correlationId !== expected.correlationId) mismatches.push("correlationId");
	if (receipt.attemptId !== expected.attemptId) mismatches.push("attemptId");
	if (expected.epoch !== undefined && receipt.epoch !== expected.epoch) mismatches.push("epoch");
	if (!receipt.bindingHash || !constantTimeHexEqual(receipt.bindingHash, expected.bindingHash))
		mismatches.push("bindingHash");
	return { ok: mismatches.length === 0, mismatches };
}

export interface EvidenceLogStats {
	valid: boolean;
	records: number;
	brokenAt?: number;
	quarantinedLines: number;
	lastQuarantine?: { path: string; reason: string };
	quarantineBlocked: boolean;
	quarantineAcknowledgedAt?: string;
}

/**
 * Hardened evidence log (Stage 2C item E): journal-domain lock around every
 * load/append, chain-head re-read under that lock (no stale in-memory head),
 * durable single-line append with fsync, torn-tail quarantine (a crash-
 * truncated LAST line is moved to <path>.quarantined-<ts>; a malformed or
 * out-of-sequence line MID-file is tampering: escalate, never rewrite),
 * additive v2 binding fields, and the exact pair verifier above.
 */
export class GitMaatEvidenceLog {
	private records: EvidenceReceipt[] = [];
	private quarantinedLines = 0;
	private lastQuarantine?: { path: string; reason: string };
	private quarantineCounter = 0;
	private quarantineBlocked = false;
	private quarantineAcknowledgedAt?: string;

	constructor(private readonly path: string) {}

	/** Durable single-line append: open "a", write, fsync, close, dir fsync (ARJ discipline). */
	private async appendLineDurable(line: string): Promise<void> {
		const handle = await nodeJournalIO.open(this.path, "a");
		try {
			await writeAll(handle, Buffer.from(`${line}\n`, "utf8"));
			await handle.sync();
		} finally {
			await handle.close();
		}
		await nodeJournalIO.syncDirectory(dirname(this.path));
	}

	/** Durable whole-file rewrite for quarantine only: unlink + wx-create + fsync + dir fsync. */
	private async rewriteDurable(path: string, content: string): Promise<void> {
		try {
			await nodeJournalIO.unlink(path);
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
		}
		const handle = await nodeJournalIO.open(path, "wx");
		try {
			if (content.length > 0) await writeAll(handle, Buffer.from(content, "utf8"));
			await handle.sync();
		} finally {
			await handle.close();
		}
		await nodeJournalIO.syncDirectory(dirname(path));
	}

	/** Journal-domain lock over the evidence file (same lock discipline as ARJ/EOJ). */
	private domain(): FileLockDomain {
		return {
			io: nodeJournalIO,
			path: this.path,
			now: () => new Date(),
			lockTimeoutMs: 5_000,
			lockRetryMs: 10,
		};
	}

	async append(input: EvidenceInput): Promise<EvidenceReceipt> {
		return withFileLock(this.domain(), async () => {
			await this.reloadUnderLock();
			if (this.quarantineBlocked && !this.quarantineAcknowledgedAt) {
				// CL-11/D12: broken evidence is never silently healed. Appends stay
				// refused until an owner/reconciler acknowledges the quarantine.
				throw new Error(
					`evidence log quarantined (torn tail at ${this.lastQuarantine?.path ?? "unknown"}); appends refused until acknowledged`,
				);
			}
			const previous = this.records.at(-1);
			const version = has2cBindingFields(input) ? EVIDENCE_VERSION_2C : EVIDENCE_VERSION;
			if (version === EVIDENCE_VERSION_2C && (!input.attemptId || !input.bindingHash)) {
				throw new Error("evidence log tampering: a v2 receipt requires attemptId and bindingHash together");
			}
			const payload: Omit<EvidenceReceipt, "hash"> = {
				version,
				sequence: (previous?.sequence ?? 0) + 1,
				timestamp: new Date().toISOString(),
				...input,
				previousHash: previous?.hash ?? GENESIS_HASH,
			};
			const receipt: EvidenceReceipt = { ...payload, hash: hashPayload(payload) };
			await mkdir(dirname(this.path), { recursive: true });
			// Durable single-line append: open+write+fsync+close, then re-verify the chain.
			await this.appendLineDurable(JSON.stringify(receipt));
			this.records.push(receipt);
			const checked = this.verifyChain(this.records);
			if (!checked.valid) {
				throw new Error(
					`evidence log tampering: chain invalid immediately after append at record ${checked.brokenAt}`,
				);
			}
			return receipt;
		});
	}

	/** CL-11/D12 operator action: acknowledge a quarantine and reopen appends. */
	async acknowledgeQuarantine(input: { actorId: string; note: string }): Promise<EvidenceLogStats> {
		if (!input.actorId || !input.note) {
			throw new Error("evidence quarantine acknowledgment requires actorId and note");
		}
		return withFileLock(this.domain(), async () => {
			await this.reloadUnderLock();
			if (!this.quarantineBlocked) return this.statsLocked();
			this.quarantineAcknowledgedAt = new Date().toISOString();
			this.quarantineBlocked = false;
			return this.statsLocked();
		});
	}

	private statsLocked(): EvidenceLogStats {
		const checked = this.verifyChain(this.records);
		return {
			valid: checked.valid,
			records: this.records.length,
			brokenAt: checked.brokenAt,
			quarantinedLines: this.quarantinedLines,
			lastQuarantine: this.lastQuarantine,
			quarantineBlocked: this.quarantineBlocked,
			quarantineAcknowledgedAt: this.quarantineAcknowledgedAt,
		};
	}

	async verify(): Promise<EvidenceVerification> {
		return withFileLock(this.domain(), async () => {
			await this.reloadUnderLock();
			const checked = this.verifyChain(this.records);
			return { valid: checked.valid, records: this.records.length, brokenAt: checked.brokenAt };
		});
	}

	async stats(): Promise<EvidenceLogStats> {
		return withFileLock(this.domain(), async () => {
			await this.reloadUnderLock();
			const checked = this.verifyChain(this.records);
			return {
				valid: checked.valid,
				records: this.records.length,
				brokenAt: checked.brokenAt,
				quarantinedLines: this.quarantinedLines,
				lastQuarantine: this.lastQuarantine,
				quarantineBlocked: this.quarantineBlocked,
				quarantineAcknowledgedAt: this.quarantineAcknowledgedAt,
			};
		});
	}

	async all(): Promise<EvidenceReceipt[]> {
		return withFileLock(this.domain(), async () => {
			await this.reloadUnderLock();
			return [...this.records];
		});
	}

	private verifyChain(records: readonly EvidenceReceipt[]): { valid: boolean; brokenAt?: number } {
		let previousHash = GENESIS_HASH;
		for (const [index, record] of records.entries()) {
			if (record.sequence !== index + 1) return { valid: false, brokenAt: index + 1 };
			const { hash, ...payload } = record;
			if (payload.previousHash !== previousHash || hashPayload(payload) !== hash) {
				return { valid: false, brokenAt: index + 1 };
			}
			previousHash = hash;
		}
		return { valid: true };
	}

	/**
	 * Load under the journal lock with chain-head validation:
	 *  - mid-file malformed JSON or out-of-sequence line => TAMPERING: throw,
	 *    the file is left exactly as found (rewrite is never a cover-up);
	 *  - malformed/truncated FINAL line => torn tail from a crash: move the
	 *    bytes to <path>.quarantined-<ts> and rewrite the valid head durably;
	 *  - broken hash chain => invalid: recorded, never silently repaired.
	 */
	private async reloadUnderLock(): Promise<void> {
		let content: string;
		try {
			content = await nodeJournalIO.readFile(this.path);
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code === "ENOENT") {
				this.records = [];
				return;
			}
			throw error;
		}
		const rawLines = content.split("\n").filter((line) => line.trim().length > 0);
		const records: EvidenceReceipt[] = [];
		for (let index = 0; index < rawLines.length; index += 1) {
			const isLast = index === rawLines.length - 1;
			let parsed: EvidenceReceipt;
			try {
				parsed = JSON.parse(rawLines[index]) as EvidenceReceipt;
			} catch {
				if (isLast) {
					await this.quarantineTail(rawLines, index, "torn_tail:malformed_final_line");
					return this.reloadUnderLock();
				}
				throw new Error(
					`evidence log tampering: malformed line at ${index + 1}; escalate (middle content is never rewritten)`,
				);
			}
			if (parsed.sequence !== index + 1) {
				if (isLast) {
					await this.quarantineTail(rawLines, index, `torn_tail:out_of_sequence_final_line(${parsed.sequence})`);
					return this.reloadUnderLock();
				}
				throw new Error(`evidence log tampering: out-of-sequence record at ${index + 1}; escalate`);
			}
			records.push(parsed);
		}
		const checked = this.verifyChain(records);
		if (!checked.valid) {
			// A hash-chain break at the LAST record may be a torn re-write of the tail;
			// anywhere earlier is tampering and is reported, never repaired.
			this.records = records;
			return;
		}
		this.records = records;
	}

	private async quarantineTail(rawLines: readonly string[], badIndex: number, reason: string): Promise<void> {
		// Design 9.4: quarantine remainder to <path>.corrupt-<n>; appends stay refused
		// until an owner/reconciler acknowledges (CL-11). Counter is re-derived from disk.
		for (let n = this.quarantineCounter + 1; ; n += 1) {
			try {
				await nodeJournalIO.stat(`${this.path}.corrupt-${n}`);
			} catch {
				this.quarantineCounter = n;
				break;
			}
		}
		const quarantinePath = `${this.path}.corrupt-${this.quarantineCounter}`;
		const kept = rawLines.slice(0, badIndex);
		const quarantineHandle = await nodeJournalIO.open(quarantinePath, "wx");
		try {
			await writeAll(quarantineHandle, Buffer.from(`${rawLines.slice(badIndex).join("\n")}\n`, "utf8"));
			await quarantineHandle.sync();
		} finally {
			await quarantineHandle.close();
		}
		await nodeJournalIO.syncDirectory(dirname(quarantinePath));
		await this.rewriteDurable(this.path, kept.length > 0 ? `${kept.join("\n")}\n` : "");
		this.quarantinedLines += rawLines.length - badIndex;
		this.lastQuarantine = { path: quarantinePath, reason };
		this.quarantineBlocked = true;
		this.quarantineAcknowledgedAt = undefined;
	}
}

export interface GovernedToolResult {
	ok: boolean;
	denied: boolean;
	reason: string;
	policy: MaatPolicyDecision;
	guard: GuardVerdict;
	receipt: EvidenceReceipt;
	result?: unknown;
	error?: string;
	/** Authoritative composition-root status; can only weaken a success claim. */
	executionStatus?: BrokerExecutionStatus;
}

export interface AuthorizedAction {
	request: GovernedToolRequest;
	allowed: boolean;
	reason: string;
	policy: MaatPolicyDecision;
	guard: GuardVerdict;
	receipt?: EvidenceReceipt;
}

export interface BrokerExecution {
	execute(request: BrokerRequest, operation: () => Promise<unknown> | unknown): Promise<BrokerResult>;
}

function computeBindingHash(identitySecret: SecretMaterial, binding: ActionBinding): string {
	return createHmac("sha256", identitySecret)
		.update([binding.actionId, binding.correlationId, binding.argumentHash, binding.signature ?? ""].join("\n"))
		.digest("hex");
}

export class GovernedToolRuntime {
	constructor(
		private readonly options: {
			policy: MaatPolicyEngine;
			guard: TehutiGuard;
			evidence: GitMaatEvidenceLog;
			tools: Map<string, ToolHandler>;
			security?: SecurityConfig;
			broker?: BrokerExecution;
			/**
			 * Stage 2B durable execution intent journal. Required: every
			 * governed side effect must append a durable execution intent
			 * before the broker will release it, and the release claim rides
			 * the broker request. No GovernedToolRuntime exists without it.
			 */
			intentJournal: ExecutionIntentJournalAppend;
		},
	) {
		if (!options.intentJournal || typeof options.intentJournal.append !== "function") {
			throw new Error("GovernedToolRuntime requires a durable execution intent journal");
		}
	}

	async authorize(request: GovernedToolRequest): Promise<AuthorizedAction> {
		const actor = this.options.policy.getIdentity(request.actorId);
		const action = `tool.${request.toolName}`;
		const resource = request.resource ?? "";
		const binding = request.security;
		const configAuthority = checkConfigurationAuthority(request.toolName, request.params);
		if (configAuthority.protected) {
			const deniedPolicy = this.options.policy.evaluate(request.actorId, action, resource);
			const reason = `Governance configuration protected: ${configAuthority.reason ?? "mutation denied"}`;
			const deniedGuard: GuardVerdict = { decision: "deny", reason };
			const receipt = await this.options.evidence.append({
				actorId: actor.agentId,
				actorRing: actor.ring,
				action,
				resource: configAuthority.resource ?? resource,
				toolName: request.toolName,
				decision: "deny",
				outcome: "denied",
				reason,
				actionId: binding?.actionId ?? request.actionId,
				correlationId: binding?.correlationId ?? request.correlationId,
				argumentHash: binding?.argumentHash ?? request.argumentHash,
				nonce: binding?.nonce,
				expiresAt: binding?.expiresAt,
			});
			return { request, allowed: false, reason, policy: deniedPolicy, guard: deniedGuard, receipt };
		}
		if (binding) {
			const validation = validateActionSecurity(request, binding, actor.ring, this.options.security);
			if (!validation.ok) {
				const deniedPolicy = this.options.policy.evaluate(request.actorId, action, resource);
				const deniedGuard: GuardVerdict = { decision: "deny", reason: validation.reason };
				const receipt = await this.options.evidence.append({
					actorId: actor.agentId,
					actorRing: actor.ring,
					action,
					resource,
					toolName: request.toolName,
					decision: "deny",
					outcome: "denied",
					reason: validation.reason,
					actionId: binding.actionId,
					correlationId: binding.correlationId,
					argumentHash: binding.argumentHash,
					nonce: binding.nonce,
					expiresAt: binding.expiresAt,
				});
				return {
					request,
					allowed: false,
					reason: validation.reason,
					policy: deniedPolicy,
					guard: deniedGuard,
					receipt,
				};
			}
		}
		const actionId = binding?.actionId ?? request.actionId ?? randomUUID();
		const correlationId = binding?.correlationId ?? request.correlationId ?? randomUUID();
		const argumentHash = binding?.argumentHash ?? request.argumentHash;
		const policy = this.options.policy.evaluate(request.actorId, action, resource);
		let guard: GuardVerdict;
		try {
			guard = await this.options.guard.decide({
				actor,
				action,
				resource,
				params: request.params,
				actionId,
				correlationId,
				argumentHash,
				policyVersion: request.policyVersion,
				metadata: {
					sessionId: request.sessionId,
					nonce: binding?.nonce,
					expiresAt: binding?.expiresAt,
					delegation: binding?.delegation,
				},
			});
		} catch (error) {
			guard = {
				decision: "deny",
				reason: `Governance guard unavailable: ${error instanceof Error ? error.message : String(error)}`,
			};
		}
		const allowed = policy.allowed && guard.decision === "allow";
		if (allowed) {
			return { request, allowed: true, reason: guard.reason, policy, guard };
		}
		const receipt = await this.options.evidence.append({
			actorId: actor.agentId,
			actorRing: actor.ring,
			action,
			resource,
			toolName: request.toolName,
			decision: "deny",
			outcome: "denied",
			reason: guard.reason,
			actionId,
			correlationId,
			policyVersion: guard.policyVersion ?? request.policyVersion,
			argumentHash,
			guardExplanationId: guard.explanationId,
			nonce: binding?.nonce,
			expiresAt: binding?.expiresAt,
		});
		return { request, allowed: false, reason: guard.reason, policy, guard, receipt };
	}

	async complete(
		authorized: AuthorizedAction,
		_result: unknown,
		isError = false,
		executionStatus?: BrokerExecutionStatus,
	): Promise<EvidenceReceipt> {
		const actor = this.options.policy.getIdentity(authorized.request.actorId);
		const outcome: EffectOutcome = isError ? "failed" : receiptEffectOutcome(executionStatus, isError);
		const handlerCompleted = !isError && outcome !== "denied" && outcome !== "failed";
		return this.options.evidence.append({
			actorId: actor.agentId,
			actorRing: actor.ring,
			action: `tool.${authorized.request.toolName}`,
			resource: authorized.request.resource ?? "",
			toolName: authorized.request.toolName,
			decision: "allow",
			outcome,
			reason:
				executionStatus?.reason ??
				(isError ? "handler_failed:no_verification_supplied" : "handler_completed_unverified"),
			verification: executionStatus?.basis ?? (isError ? "handler_failed" : "no_verification_supplied"),
			handlerCompleted,
			externalSuccess: outcome === "effect_verified",
			modelTextCertified: false,
			actionId: authorized.request.security?.actionId ?? authorized.request.actionId,
			correlationId: authorized.request.security?.correlationId ?? authorized.request.correlationId,
			policyVersion: authorized.guard.policyVersion ?? authorized.request.policyVersion,
			argumentHash: authorized.request.security?.argumentHash ?? authorized.request.argumentHash,
			guardExplanationId: authorized.guard.explanationId,
			nonce: authorized.request.security?.nonce,
			expiresAt: authorized.request.security?.expiresAt,
		});
	}

	async execute(request: GovernedToolRequest): Promise<GovernedToolResult> {
		const authorized = await this.authorize(request);
		if (!authorized.allowed) {
			return {
				ok: false,
				denied: true,
				reason: authorized.reason,
				policy: authorized.policy,
				guard: authorized.guard,
				receipt: authorized.receipt as EvidenceReceipt,
			};
		}
		const handler = this.options.tools.get(request.toolName);
		if (!handler) {
			return await this.deniedResult(authorized, request, "No governed tool implementation registered");
		}
		if (!this.options.broker || typeof this.options.broker.execute !== "function") {
			return await this.deniedResult(authorized, request, "Security broker is required");
		}
		const security = this.options.security;
		if (!security || !hasSecretMaterial(security.identitySecret)) {
			return await this.deniedResult(authorized, request, "identity binding secret is not configured");
		}
		const binding = request.security ?? this.createBinding(request);
		if (!binding) {
			return await this.deniedResult(authorized, request, "Security binding is required");
		}
		const boundRequest: GovernedToolRequest = {
			...request,
			security: binding,
			actionId: binding.actionId,
			correlationId: binding.correlationId,
			argumentHash: binding.argumentHash,
		};
		const actor = this.options.policy.getIdentity(request.actorId);
		// Stage 2B: journal the durable execution intent FIRST, then carry the
		// matching release-claim expectation on the broker request. A journal
		// failure (duplicate or unverifiable intent) denies before any effect.
		let handoff: IntentHandoffResult;
		try {
			handoff = await journalExecutionIntentHandoff({
				journal: this.options.intentJournal,
				releaseId: `release-${binding.actionId}`,
				intent: buildExecutionIntent({
					actionId: binding.actionId,
					correlationId: binding.correlationId,
					actorId: request.actorId,
					actorRing: actor.ring,
					operation: request.toolName,
					resource: request.resource ?? `tool:${request.toolName}`,
					argumentHash: binding.argumentHash,
					guardDecisionReference: authorized.guard.explanationId ?? `guard:${binding.actionId}`,
					policyVersion: authorized.guard.policyVersion ?? request.policyVersion ?? "unversioned",
					bindingReference: `binding:${computeBindingHash(security.identitySecret, binding)}`,
				}),
			});
		} catch (error) {
			const reason = `Execution intent journal unavailable: ${error instanceof Error ? error.message : String(error)}`;
			return await this.deniedResult(authorized, boundRequest, reason, binding);
		}
		const brokerRequest: BrokerRequest = {
			actorId: request.actorId,
			actorRing: actor.ring,
			toolName: request.toolName,
			resource: request.resource,
			params: request.params,
			actionId: binding.actionId,
			correlationId: binding.correlationId,
			binding,
			guardDecision: authorized.guard.decision,
			releaseClaim: handoff.releaseClaim,
		};
		let brokerResult: BrokerResult;
		try {
			brokerResult = await this.options.broker.execute(brokerRequest, () => handler(boundRequest.params));
		} catch (error) {
			const reason = `Security broker unavailable: ${error instanceof Error ? error.message : String(error)}`;
			return await this.deniedResult(authorized, boundRequest, reason, binding);
		}
		if (!brokerResult.ok) {
			return await this.deniedResult(
				authorized,
				boundRequest,
				brokerResult.reason,
				binding,
				brokerResult.executionStatus,
			);
		}
		if (brokerResult.executionStatus && receiptEffectOutcome(brokerResult.executionStatus) !== "effect_verified") {
			return await this.unverifiedResult(
				authorized,
				boundRequest,
				brokerResult.reason,
				brokerResult.executionStatus,
			);
		}
		const authoritativeReceipt = brokerResult.receipt;
		if (!brokerResult.executionStatus && authoritativeReceipt && !receiptCertifiesSuccess(authoritativeReceipt)) {
			return {
				ok: false,
				denied: authoritativeReceipt.outcome === "denied" || authoritativeReceipt.outcome === "failed",
				reason: authoritativeReceipt.reason || brokerResult.reason,
				policy: authorized.policy,
				guard: authorized.guard,
				receipt: authoritativeReceipt,
			};
		}
		const receipt =
			authoritativeReceipt ??
			(await this.complete(
				{ ...authorized, request: boundRequest },
				brokerResult.result,
				false,
				brokerResult.executionStatus,
			));
		return {
			ok: true,
			denied: false,
			reason: brokerResult.reason,
			policy: authorized.policy,
			guard: authorized.guard,
			receipt,
			result: brokerResult.result,
			...(brokerResult.executionStatus ? { executionStatus: brokerResult.executionStatus } : {}),
		};
	}

	private createBinding(request: GovernedToolRequest): ActionBinding | undefined {
		const security = this.options.security;
		if (!security || !hasSecretMaterial(security.identitySecret)) return undefined;
		const ttl = Math.min(5_000, security.maxTtlMs);
		if (ttl <= 0) return undefined;
		const now = Date.now();
		const unsigned = {
			actionId: request.actionId ?? randomUUID(),
			correlationId: request.correlationId ?? randomUUID(),
			nonce: randomUUID(),
			issuedAt: now,
			expiresAt: now + ttl,
			argumentHash: computeActionHash(request.toolName, request.resource ?? "", request.params),
			actorId: request.actorId,
		};
		return { ...unsigned, signature: signBinding(unsigned, security.identitySecret) };
	}

	private async deniedResult(
		authorized: AuthorizedAction,
		request: GovernedToolRequest,
		reason: string,
		binding?: ActionBinding,
		executionStatus?: BrokerExecutionStatus,
	): Promise<GovernedToolResult> {
		const actor = this.options.policy.getIdentity(request.actorId);
		const outcome: EffectOutcome = executionStatus ? receiptEffectOutcome(executionStatus) : "denied";
		const receipt = await this.options.evidence.append({
			actorId: actor.agentId,
			actorRing: actor.ring,
			action: `tool.${request.toolName}`,
			resource: request.resource ?? "",
			toolName: request.toolName,
			decision: executionStatus ? "allow" : "deny",
			outcome,
			reason,
			verification: executionStatus?.basis ?? "broker_denied",
			handlerCompleted:
				outcome === "effect_unverified" || outcome === "effect_uncertain" || outcome === "effect_invoked",
			externalSuccess: false,
			modelTextCertified: false,
			actionId: binding?.actionId ?? request.actionId,
			correlationId: binding?.correlationId ?? request.correlationId,
			argumentHash: binding?.argumentHash ?? request.argumentHash,
			nonce: binding?.nonce,
			expiresAt: binding?.expiresAt,
		});
		return {
			ok: false,
			denied: outcome === "denied" || outcome === "failed",
			reason,
			policy: authorized.policy,
			guard: authorized.guard,
			receipt,
			...(executionStatus ? { executionStatus } : {}),
		};
	}

	private async unverifiedResult(
		authorized: AuthorizedAction,
		request: GovernedToolRequest,
		reason: string,
		executionStatus: BrokerExecutionStatus,
	): Promise<GovernedToolResult> {
		const receipt = await this.complete({ ...authorized, request }, undefined, false, executionStatus);
		return {
			ok: false,
			denied: false,
			reason: executionStatus.reason || reason,
			policy: authorized.policy,
			guard: authorized.guard,
			receipt,
			executionStatus,
		};
	}
}

export interface GovernanceHooks {
	beforeToolCall(input: {
		toolCall: { id: string; name: string };
		args: unknown;
	}): Promise<{ block: true; reason: string } | undefined>;
	afterToolCall(input: { toolCall: { id: string; name: string }; result: unknown; isError: boolean }): Promise<void>;
}

export function createGovernanceHooks(runtime: GovernedToolRuntime, actorId: string): GovernanceHooks {
	const pending = new Map<string, AuthorizedAction>();
	return {
		async beforeToolCall({ toolCall, args }) {
			const authorized = await runtime.authorize({
				actorId,
				toolName: toolCall.name,
				params: args,
			});
			if (!authorized.allowed) {
				return { block: true, reason: authorized.reason };
			}
			pending.set(toolCall.id, authorized);
		},
		async afterToolCall({ toolCall, result, isError }) {
			const authorized = pending.get(toolCall.id);
			if (!authorized) return;
			await runtime.complete(authorized, result, isError);
			pending.delete(toolCall.id);
		},
	};
}
