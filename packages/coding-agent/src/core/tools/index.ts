export {
	type BashOperations,
	type BashSpawnContext,
	type BashSpawnHook,
	type BashToolDetails,
	type BashToolInput,
	type BashToolOptions,
	createBashTool,
	createBashToolDefinition,
	createLocalBashOperations,
} from "./bash.js";
export {
	createEditTool,
	createEditToolDefinition,
	type EditOperations,
	type EditToolDetails,
	type EditToolInput,
	type EditToolOptions,
} from "./edit.js";
export { withFileMutationQueue } from "./file-mutation-queue.js";
export {
	createIpythonTool,
	createIpythonToolDefinition,
	IpythonKernelProvisioner,
	type IpythonToolDetails,
	type IpythonToolInput,
	type IpythonToolOptions,
} from "./ipython.js";
export {
	createReadTool,
	createReadToolDefinition,
	type ReadToolDetails,
	type ReadToolInput,
	type ReadToolOptions,
} from "./read.js";
export {
	DEFAULT_MAX_BYTES,
	DEFAULT_MAX_LINES,
	formatSize,
	type TruncationOptions,
	type TruncationResult,
	truncateHead,
	truncateLine,
	truncateTail,
} from "./truncate.js";

import type { AgentTool } from "@earendil-works/pi-agent-core";
import { createDelegateToolDefinition } from "../../maat/delegate-tool.js";
import type { ToolDefinition } from "../extensions/types.js";
import { type BashToolOptions, createBashToolDefinition } from "./bash.js";
import { createIpythonToolDefinition, type IpythonToolOptions } from "./ipython.js";
import { createReadToolDefinition, type ReadToolOptions } from "./read.js";

export type Tool = AgentTool<any>;
export type ToolDef = ToolDefinition<any, any>;
export type ToolName = "ipython" | "bash" | "read" | "delegate";

export interface ToolsOptions {
	ipython?: IpythonToolOptions;
	bash?: BashToolOptions;
	/**
	 * Include the governed observation tool. Only set this for sessions whose
	 * tool execution is routed through the mandatory broker: an unwrapped `read`
	 * would be an ungoverned privileged file read.
	 */
	read?: ReadToolOptions | false;
	/**
	 * Include the governed delegation tool. Only set this for sessions whose
	 * tool execution is routed through the mandatory broker: the tool carries no
	 * dispatcher itself, so an unwrapped `delegate` fails closed and can never
	 * acquire authority outside `tool.delegate`.
	 */
	delegate?: boolean;
}

export function createAllToolDefinitions(cwd: string, options?: ToolsOptions): Record<string, ToolDef> {
	const definitions: Record<string, ToolDef> = {
		ipython: createIpythonToolDefinition(cwd, options?.ipython),
		bash: createBashToolDefinition(cwd, options?.bash),
	};
	if (options?.read !== undefined && options.read !== false) {
		definitions.read = createReadToolDefinition(cwd, options.read);
	}
	if (options?.delegate === true) {
		definitions.delegate = createDelegateToolDefinition();
	}
	return definitions;
}
