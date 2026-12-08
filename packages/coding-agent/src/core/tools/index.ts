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
	assertCollectParams,
	COLLECT_STATES,
	COLLECT_TOOL_NAME,
	COLLECT_UUID_PATTERN,
	type CollectRecord,
	CollectRequiresGovernanceError,
	type CollectState,
	type CollectToolDetails,
	type CollectToolInput,
	collectParameters,
	createCollectAgentTool,
	createCollectToolDefinition,
	isCollectTool,
} from "./collect.js";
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
	assertMemoryParams,
	createMemoryToolDefinition,
	isMemoryTool,
	MEMORY_KINDS,
	MEMORY_RECALL_KINDS,
	MEMORY_TOOL_NAME,
	type MemoryToolInput,
} from "./memory.js";
export {
	assertObserveParams,
	createObserveToolDefinition,
	isObserveTool,
	OBSERVE_OPERATIONS,
	OBSERVE_TOOL_NAME,
	type ObserveToolDetails,
	type ObserveToolInput,
} from "./observe.js";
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
export {
	assertWriteFileParams,
	createWriteFileToolDefinition,
	isWriteFileTool,
	WRITE_FILE_MAX_BYTES,
	WRITE_FILE_TOOL_NAME,
	WriteFileRequiresGovernanceError,
	type WriteFileToolDetails,
	type WriteFileToolInput,
	writeFileParameters,
} from "./write-file.js";

import type { AgentTool } from "@earendil-works/pi-agent-core";
import { createDelegateToolDefinition } from "../../maat/delegate-tool.js";
import type { ToolDefinition } from "../extensions/types.js";
import { type BashToolOptions, createBashToolDefinition } from "./bash.js";
import { createCollectToolDefinition } from "./collect.js";
import { createIpythonToolDefinition, type IpythonToolOptions } from "./ipython.js";
import { createMemoryToolDefinition } from "./memory.js";
import { createObserveToolDefinition } from "./observe.js";
import { createReadToolDefinition, type ReadToolOptions } from "./read.js";
import { createWriteFileToolDefinition } from "./write-file.js";

export type Tool = AgentTool<any>;
export type ToolDef = ToolDefinition<any, any>;
export type ToolName = "ipython" | "bash" | "read" | "delegate" | "observe" | "memory" | "collect" | "write_file";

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
	 * Include the structured read-only observation tool (`list|search|number|
	 * count|stat`). Only set this when the composition can serve `tool.observe`
	 * through the trusted broker; the bare definition fails closed.
	 */
	observe?: boolean;
	/**
	 * Include the governed delegation tool. Only set this for sessions whose
	 * tool execution is routed through the mandatory broker: the tool carries no
	 * dispatcher itself, so an unwrapped `delegate` fails closed and can never
	 * acquire authority outside `tool.delegate`.
	 */
	delegate?: boolean;
	/**
	 * Include the governed memory tool (`op=write|recall`). Only set this for
	 * sessions whose tool execution is routed through the mandatory broker: the
	 * definition carries no memory credential and no direct handler (it fails
	 * closed), so memory exists ONLY as the broker action `memory.write` /
	 * `memory.recall` under the broker's own identity.
	 */
	memory?: boolean;
	/**
	 * Include the governed delegation-RESULT collection tool (`{delegationId}`).
	 * Only set this for sessions whose tool execution is routed through the
	 * mandatory broker: the definition carries no ledger and no path authority
	 * (it fails closed), so a result is collected ONLY as the broker action
	 * `delegate.collect`, where the broker checks that the caller dispatched
	 * that delegation.
	 */
	collect?: boolean;
	/**
	 * Include the governed file-authorship tool (`write_file`) — the bounded
	 * alternative to shell redirection for model-authored content. Only set this
	 * for sessions whose tool execution is routed through the mandatory broker:
	 * the definition carries no path authority and no direct handler (it fails
	 * closed), so a file is written ONLY as the broker action `write_file` under
	 * a root-owned per-agent workspace policy.
	 */
	writeFile?: boolean;
}

export function createAllToolDefinitions(cwd: string, options?: ToolsOptions): Record<string, ToolDef> {
	const definitions: Record<string, ToolDef> = {
		ipython: createIpythonToolDefinition(cwd, options?.ipython),
		bash: createBashToolDefinition(cwd, options?.bash),
	};
	if (options?.read !== undefined && options.read !== false) {
		definitions.read = createReadToolDefinition(cwd, options.read);
	}
	if (options?.observe === true) {
		definitions.observe = createObserveToolDefinition();
	}
	if (options?.delegate === true) {
		definitions.delegate = createDelegateToolDefinition();
	}
	if (options?.memory === true) {
		definitions.memory = createMemoryToolDefinition();
	}
	if (options?.collect === true) {
		definitions.collect = createCollectToolDefinition();
	}
	if (options?.writeFile === true) {
		definitions.write_file = createWriteFileToolDefinition();
	}
	return definitions;
}
