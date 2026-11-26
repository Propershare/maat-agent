import type { AgentTool } from "@earendil-works/pi-agent-core";
import { type BrokerAgentToolOptions, createBrokerAgentTool } from "./broker-tool.js";

/**
 * Compatibility wrapper for the mandatory broker path.
 *
 * The previous GovernedToolRuntime wrapper could execute a registered handler
 * after Guard authorization without broker acceptance. Stage 1 closes that
 * path: this wrapper is now an alias for createBrokerAgentTool and requires a
 * GovernedActionService with a broker client.
 */
export type GovernedAgentToolOptions = BrokerAgentToolOptions;

export function createGovernedAgentTool(options: GovernedAgentToolOptions): AgentTool {
	if (!options.service) {
		throw new Error("A GovernedActionService with a broker is required");
	}
	return createBrokerAgentTool(options);
}
