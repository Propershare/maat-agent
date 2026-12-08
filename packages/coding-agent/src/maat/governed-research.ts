import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { type BrokerRequest, type BrokerResult, SideEffectBroker } from "../governance/broker.js";
import { FileExecutionIntentJournal } from "../governance/execution-intent-journal.js";
import { hasSecretMaterial } from "../governance/identity-credential.js";
import {
	type EvidenceReceipt,
	GitMaatEvidenceLog,
	GovernedToolRuntime,
	type MaatPolicyDocument,
	MaatPolicyEngine,
	PolicyGuard,
	type TehutiGuard,
	type ToolHandler,
} from "../governance/index.js";
import {
	type ActionBinding,
	computeActionHash,
	InMemoryReplayStore,
	type SecurityConfig,
	signBinding,
} from "../governance/security.js";
import { type BrokerClient, GovernedActionService } from "./governed-actions.js";

export interface GovernedReadResult<T> {
	result: T;
	actionId: string;
	correlationId: string;
	receipt: EvidenceReceipt;
}

export interface GovernedResearchOptions {
	actorId: string;
	evidencePath: string;
	intentJournalPath: string;
	guard: TehutiGuard;
	security: SecurityConfig;
}

export class GovernedResearchError extends Error {}

export function createKa2ResearchGuard(actorId: string): TehutiGuard {
	const policy = new MaatPolicyEngine([researchPolicy]);
	policy.registerAgent(actorId, "outer-ring", "Ka2 Master Researcher");
	return new PolicyGuard(policy);
}

const researchPolicy: MaatPolicyDocument = {
	id: "ka2-research-v1",
	name: "Ka2 Research Policy",
	version: "1",
	rules: [
		{
			id: "allow-method-load",
			when: { action: "tool.research.method.load" },
			// biome-ignore lint/suspicious/noThenProperty: Ma'at policy DSL requires a then decision field.
			then: "allow",
			reason: "authorized methodology load",
		},
		{
			id: "allow-source-read",
			when: { action: "tool.research.source.read" },
			// biome-ignore lint/suspicious/noThenProperty: Ma'at policy DSL requires a then decision field.
			then: "allow",
			reason: "authorized research source read",
		},
	],
};

export class GovernedResearchGateway {
	private readonly actorId: string;
	private readonly evidence: GitMaatEvidenceLog;
	private readonly security: SecurityConfig;
	private readonly service: GovernedActionService;
	private readonly operations: Map<string, { run(params: unknown): Promise<unknown> }>;

	constructor(options: GovernedResearchOptions) {
		if (!options.actorId?.trim()) throw new Error("explicit actor identity is required");
		if (!options.evidencePath?.trim()) throw new Error("explicit evidence storage path is required");
		if (!options.intentJournalPath?.trim())
			throw new Error("explicit execution intent journal path is required for governed side effects");
		if (!options.guard) throw new Error("explicit guard adapter is required");
		if (!hasSecretMaterial(options.security?.identitySecret)) throw new Error("explicit signing secret is required");
		if (!options.security?.replayStore) throw new Error("explicit replay store is required");
		if (!(options.security.maxTtlMs > 0)) throw new Error("explicit authorization TTL is required");
		this.actorId = options.actorId;
		this.evidence = new GitMaatEvidenceLog(options.evidencePath);
		// One durable journal serves runtime append, broker release claim, and
		// verification: Stage 2B handoff has exactly one source of truth.
		const intentJournal = new FileExecutionIntentJournal({ path: options.intentJournalPath });
		const policy = new MaatPolicyEngine([researchPolicy]);
		policy.registerAgent(this.actorId, "outer-ring", "Ka2 Master Researcher");
		const guard = options.guard;
		this.security = options.security;
		this.operations = new Map<string, { run(params: unknown): Promise<unknown> }>([
			[
				"research.method.load",
				{
					async run(params: unknown): Promise<unknown> {
						const record = params as { path?: string };
						if (!record.path) throw new Error("methodology path is required");
						return await readFile(record.path);
					},
				},
			],
			[
				"research.source.read",
				{
					async run(params: unknown): Promise<unknown> {
						const record = params as { path?: string };
						if (!record.path) throw new Error("source path is required");
						return await readFile(record.path, "utf8");
					},
				},
			],
		]);
		const tools = new Map<string, ToolHandler>();
		for (const [name, operation] of this.operations) tools.set(name, (params) => operation.run(params));
		const runtime = new GovernedToolRuntime({
			policy,
			guard,
			evidence: this.evidence,
			tools,
			security: options.security,
			intentJournal,
		});
		const broker = new SideEffectBroker({
			identitySecret: options.security.identitySecret,
			maxTtlMs: options.security.maxTtlMs,
			// The broker must NOT share the runtime's replay store: GovernedActionService
			// validates the same signed binding at runtime.authorize and again at
			// broker.execute, so a shared store consumes the nonce twice and denies the
			// first legitimate action as "replay detected". Each layer keeps its own
			// single-use replay defence; cross-layer single-use is enforced durably by
			// the Stage 2B execution-intent claim, which releaseStore consumes exactly once.
			replayStore: new InMemoryReplayStore(),
			releaseStore: intentJournal,
		});
		const brokerClient: BrokerClient = {
			execute: async (request: BrokerRequest): Promise<BrokerResult> => {
				const operation = this.operations.get(request.toolName);
				if (!operation) {
					return { ok: false, denied: true, executed: false, reason: "operation not allowlisted" };
				}
				return await broker.execute(request, () => operation.run(request.params));
			},
		};
		this.service = new GovernedActionService(runtime, brokerClient, intentJournal, this.evidence);
	}

	async loadMethodology(methodId: string, path: string): Promise<GovernedReadResult<Buffer>> {
		return await this.execute<Buffer>("research.method.load", "method:" + methodId, { methodId, path });
	}

	async readDocument(path: string): Promise<GovernedReadResult<string>> {
		return await this.execute<string>("research.source.read", path, { path });
	}

	buildBinding(toolName: string, resource: string, params: unknown): ActionBinding {
		const now = Date.now();
		const unsigned = {
			actionId: randomUUID(),
			correlationId: randomUUID(),
			nonce: randomUUID(),
			issuedAt: now,
			expiresAt: now + 5_000,
			argumentHash: computeActionHash(toolName, resource, params),
			actorId: this.actorId,
		};
		return { ...unsigned, signature: signBinding(unsigned, this.security.identitySecret) };
	}

	async executeWithBinding<T>(
		toolName: string,
		resource: string,
		params: unknown,
		binding: ActionBinding,
	): Promise<GovernedReadResult<T>> {
		const outcome = await this.service.execute({
			actorId: this.actorId,
			toolName,
			resource,
			params,
			security: binding,
		});
		if (!outcome.ok || !outcome.receipt) {
			throw new GovernedResearchError(outcome.reason);
		}
		return {
			result: outcome.result as T,
			actionId: binding.actionId,
			correlationId: binding.correlationId,
			receipt: outcome.receipt,
		};
	}

	private async execute<T>(toolName: string, resource: string, params: unknown): Promise<GovernedReadResult<T>> {
		return await this.executeWithBinding<T>(
			toolName,
			resource,
			params,
			this.buildBinding(toolName, resource, params),
		);
	}

	async verifyEvidence(): Promise<{ valid: boolean; records: number; brokenAt?: number }> {
		return await this.evidence.verify();
	}

	async evidenceRecords(): Promise<readonly EvidenceReceipt[]> {
		return await this.evidence.all();
	}
}
