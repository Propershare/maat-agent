/**
 * Governance gate seam for the AgentSession tool dispatcher (Assignment 2).
 *
 * Model-agnostic: the dispatcher consults a GovernanceGate before executing any
 * *consequential* tool. The gate is injected onto AgentSession.governanceGate; when
 * absent, behavior is unchanged (dev), but an authoritative profile MUST inject a
 * fail-closed gate so no consequential tool can execute ungoverned.
 *
 * The real gate is backed by GovernedActionService -> Tehuti Guard -> execution-intent
 * journal -> SideEffectBroker -> contained exec -> effect verification -> evidence.
 * This module defines only the boundary contract + a deterministic fail-closed gate so
 * enforcement can be verified without any model or running broker.
 */

export interface GovernedToolRequest {
	toolName: string;
	toolCallId: string;
	args: Record<string, unknown>;
}

export interface GovernanceDecision {
	allow: boolean;
	reason?: string;
	/** Durable evidence id from the governed execution path, when allowed. */
	evidenceId?: string;
}

export interface GovernanceGate {
	/** Whether a tool has external/consequential effects and must be governed. */
	isConsequential(toolName: string): boolean;
	/** Authorize (and, in the real gate, execute) a consequential tool call. */
	authorize(req: GovernedToolRequest): Promise<GovernanceDecision>;
}

/** Default set of tool names treated as consequential (effects outside the sandbox workspace). */
export const DEFAULT_CONSEQUENTIAL_TOOLS: ReadonlySet<string> = new Set([
	"bash",
	"shell",
	"exec",
	"run",
	"run_command",
	"write",
	"edit",
	"apply_patch",
	"delete",
	"remove",
	"move",
	"mv",
	"rm",
	"chmod",
	"chown",
	"install",
	"network",
	"fetch",
	"http",
]);

/** Gate used by the authoritative profile: denies every consequential call. */
export function createFailClosedGate(reason = "governance unavailable"): GovernanceGate {
	return {
		isConsequential: (name: string) => DEFAULT_CONSEQUENTIAL_TOOLS.has(name),
		authorize: async () => ({ allow: false, reason }),
	};
}

/**
 * Build a gate from an authorize function + optional consequential predicate.
 * Used by tests and by the broker-backed gate bootstrap.
 */
export function createGovernanceGate(params: {
	isConsequential?: (toolName: string) => boolean;
	authorize: (req: GovernedToolRequest) => Promise<GovernanceDecision>;
}): GovernanceGate {
	const predicate = params.isConsequential ?? ((name: string) => DEFAULT_CONSEQUENTIAL_TOOLS.has(name));
	return {
		isConsequential: predicate,
		authorize: params.authorize,
	};
}
