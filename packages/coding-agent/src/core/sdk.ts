import { join } from "node:path";
import { Agent, type AgentMessage, type ThinkingLevel } from "@earendil-works/pi-agent-core";
import { clampThinkingLevel, type Message, type Model, streamSimple, supportsFastMode } from "@earendil-works/pi-ai";
import { getAgentDir } from "../config.js";
import { readIdentityKeyFile } from "../governance/identity-credential.js";
import { AgentSession } from "./agent-session.js";
import type { AgentSessionCreationOptions } from "./agent-session-services.js";
import { formatNoModelsAvailableMessage } from "./auth-guidance.js";
import { AuthStorage } from "./auth-storage.js";
import type { AgentAutonomousConfig } from "./autonomous.js";
import { DEFAULT_THINKING_LEVEL } from "./defaults.js";
import type { ExtensionRunner, LoadExtensionsResult, SessionStartEvent, ToolDefinition } from "./extensions/index.js";
import { McpManager } from "./mcp/mcp-manager.js";
import { convertToLlm } from "./messages.js";
import { ModelRegistry } from "./model-registry.js";
import { findInitialModel } from "./model-resolver.js";
import type { ResourceLoader } from "./resource-loader.js";
import { DefaultResourceLoader } from "./resource-loader.js";
import { getDefaultSessionDir, SessionManager } from "./session-manager.js";
import { SettingsManager } from "./settings-manager.js";
import { time } from "./timings.js";
import { createBashTool, createEditTool, createIpythonTool, withFileMutationQueue } from "./tools/index.js";

export interface CreateAgentSessionOptions extends AgentSessionCreationOptions {
	/** Working directory for project-local discovery. Default: process.cwd() */
	cwd?: string;
	/** Global config directory. Default: ~/.pi/agent */
	agentDir?: string;

	/** Auth storage for credentials. Default: AuthStorage.create(agentDir/auth.json) */
	authStorage?: AuthStorage;
	/** Model registry. Default: ModelRegistry.create(authStorage, agentDir/models.json) */
	modelRegistry?: ModelRegistry;

	/** Model to use. Default: from settings, else first available */
	model?: Model<any>;
	/** Thinking level. Default: from settings, else 'medium' (clamped to model capabilities) */
	thinkingLevel?: ThinkingLevel;
	/** Models available for cycling (Ctrl+P in interactive mode) */
	scopedModels?: Array<{ model: Model<any>; thinkingLevel?: ThinkingLevel }>;

	/**
	 * Optional default tool suppression mode when no explicit allowlist is provided.
	 *
	 * - "all": start with no tools enabled
	 * - "builtin": disable the default built-in tool (ipython)
	 *   but keep extension/custom tools enabled
	 */
	noTools?: "all" | "builtin";
	/**
	 * Optional allowlist of tool names.
	 *
	 * When omitted, pi enables the default built-in tool (ipython)
	 * and leaves extension/custom tools enabled unless `noTools` changes that default.
	 * When provided, only the listed tool names are enabled.
	 */
	tools?: string[];
	/** Custom tools to register (in addition to built-in tools). */
	customTools?: ToolDefinition[];

	/** Resource loader. When omitted, DefaultResourceLoader is used. */
	resourceLoader?: ResourceLoader;

	/** MCP integration manager. When omitted, MCP host handlers are not wired. */
	mcpManager?: McpManager;

	/** Session manager. Default: SessionManager.create(cwd) */
	sessionManager?: SessionManager;

	/** Settings manager. Default: SettingsManager.create(cwd, agentDir) */
	settingsManager?: SettingsManager;
	/** Session start event metadata for extension runtime startup. */
	sessionStartEvent?: SessionStartEvent;
	/** Host-side autonomous continuation policy. */
	autonomous?: AgentAutonomousConfig;
}

/** Result from createAgentSession */
export interface CreateAgentSessionResult {
	/** The created session */
	session: AgentSession;
	/** Extensions result (for UI context setup in interactive mode) */
	extensionsResult: LoadExtensionsResult;
	/** Warning if session was restored with a different model than saved */
	modelFallbackMessage?: string;
}

export type { AgentSessionRuntimeConfig } from "./agent-session-config.js";
export * from "./agent-session-runtime.js";
export type { AgentSessionCreationOptions } from "./agent-session-services.js";
export type {
	ExtensionAPI,
	ExtensionCommandContext,
	ExtensionContext,
	ExtensionFactory,
	SlashCommandInfo,
	SlashCommandSource,
	ToolDefinition,
} from "./extensions/index.js";
export type { PromptTemplate } from "./prompt-templates.js";
export type { CreateRlmSubagentRuntimeOptions, RlmSubagentRuntime, SubagentRuntimeHost } from "./rlm-runtime.js";
export type { Skill } from "./skills.js";
export type { Tool } from "./tools/index.js";

export { createBashTool, createEditTool, createIpythonTool, withFileMutationQueue };

function getDefaultAgentDir(): string {
	return getAgentDir();
}

/**
 * Create an AgentSession with the specified options.
 *
 * @example
 * ```typescript
 * // Minimal - uses defaults
 * const { session } = await createAgentSession();
 *
 * // With explicit model
 * import { getModel } from '@earendil-works/pi-ai';
 * const { session } = await createAgentSession({
 *   model: getModel('anthropic', 'claude-opus-4-5'),
 *   thinkingLevel: 'high',
 * });
 *
 * // Continue previous session
 * const { session, modelFallbackMessage } = await createAgentSession({
 *   continueSession: true,
 * });
 *
 * // Full control
 * const loader = new DefaultResourceLoader({
 *   cwd: process.cwd(),
 *   agentDir: getAgentDir(),
 *   settingsManager: SettingsManager.create(),
 * });
 * await loader.reload();
 * const { session } = await createAgentSession({
 *   model: myModel,
 *   tools: ["ipython"],
 *   resourceLoader: loader,
 *   sessionManager: SessionManager.inMemory(),
 * });
 * ```
 */
export async function createAgentSession(options: CreateAgentSessionOptions = {}): Promise<CreateAgentSessionResult> {
	const cwd = options.cwd ?? options.sessionManager?.getCwd() ?? process.cwd();
	const agentDir = options.agentDir ?? getDefaultAgentDir();
	let resourceLoader = options.resourceLoader;

	const authPath = options.agentDir ? join(agentDir, "auth.json") : undefined;
	const modelsPath = options.agentDir ? join(agentDir, "models.json") : undefined;
	const authStorage = options.authStorage ?? AuthStorage.create(authPath);
	const modelRegistry = options.modelRegistry ?? ModelRegistry.create(authStorage, modelsPath);

	const settingsManager = options.settingsManager ?? SettingsManager.create(cwd, agentDir);
	const sessionManager = options.sessionManager ?? SessionManager.create(cwd, getDefaultSessionDir(cwd, agentDir));

	// Ensure MCP providers are registered and built-in MCP skills are gated by
	// auth even on the bare SDK path (not just the CLI's createAgentSessionServices).
	const mcpManager =
		options.mcpManager ??
		new McpManager({ authStorage, getUserServers: () => settingsManager.getGlobalMcpServers() });
	modelRegistry.setOnOAuthProvidersReset(() => mcpManager.registerUserProviders());

	if (!resourceLoader) {
		resourceLoader = new DefaultResourceLoader({
			cwd,
			agentDir,
			settingsManager,
			extraBuiltinSkillOverrides: () => mcpManager.getDisabledBuiltinSkillOverrides(),
		});
		await resourceLoader.reload();
		time("resourceLoader.reload");
	}

	const existingSession = sessionManager.buildSessionContext();
	const hasExistingSession = existingSession.messages.length > 0;
	const hasThinkingEntry = sessionManager.getBranch().some((entry) => entry.type === "thinking_level_change");
	const hasServiceTierEntry = sessionManager.getBranch().some((entry) => entry.type === "service_tier_change");

	let model = options.model;
	let modelFallbackMessage: string | undefined;

	if (!model && hasExistingSession && existingSession.model) {
		const restoredModel = modelRegistry.find(existingSession.model.provider, existingSession.model.modelId);
		if (restoredModel && modelRegistry.hasConfiguredAuth(restoredModel)) {
			model = restoredModel;
		}
		if (!model) {
			modelFallbackMessage = `Could not restore model ${existingSession.model.provider}/${existingSession.model.modelId}`;
		}
	}

	if (!model) {
		const result = await findInitialModel({
			scopedModels: [],
			isContinuing: hasExistingSession,
			defaultProvider: settingsManager.getDefaultProvider(),
			defaultModelId: settingsManager.getDefaultModel(),
			defaultThinkingLevel: settingsManager.getDefaultThinkingLevel(),
			modelRegistry,
		});
		model = result.model;
		if (!model) {
			modelFallbackMessage = formatNoModelsAvailableMessage();
		} else if (modelFallbackMessage) {
			modelFallbackMessage += `. Using ${model.provider}/${model.id}`;
		}
	}

	let thinkingLevel = options.thinkingLevel;

	if (thinkingLevel === undefined && hasExistingSession) {
		thinkingLevel = hasThinkingEntry
			? (existingSession.thinkingLevel as ThinkingLevel)
			: (settingsManager.getDefaultThinkingLevel() ?? DEFAULT_THINKING_LEVEL);
	}

	if (thinkingLevel === undefined) {
		thinkingLevel = settingsManager.getDefaultThinkingLevel() ?? DEFAULT_THINKING_LEVEL;
	}

	if (!model) {
		thinkingLevel = "off";
	} else {
		thinkingLevel = clampThinkingLevel(model, thinkingLevel) as ThinkingLevel;
	}

	const serviceTierPreference =
		options.serviceTier ??
		(hasServiceTierEntry ? existingSession.serviceTier : settingsManager.getDefaultServiceTier());
	const serviceTier =
		serviceTierPreference === "priority" && (!model || !supportsFastMode(model)) ? "default" : serviceTierPreference;

	// Mutable so the authoritative governance path can add `delegate` when — and
	// only when — a trusted delegation registry is configured.
	let allowedToolNames = options.allowedToolNames ?? options.tools ?? (options.noTools === "all" ? [] : undefined);
	const includeGoals = options.includeGoals ?? (options.tools !== undefined || options.noTools !== "all");
	let initialActiveToolNames: string[] =
		options.initialActiveToolNames ?? (options.tools ? [...options.tools] : options.noTools ? [] : ["ipython"]);

	let agent: Agent;

	const convertToLlmWithBlockImages = (messages: AgentMessage[]): Message[] => {
		const converted = convertToLlm(messages);
		if (!settingsManager.getBlockImages()) {
			return converted;
		}
		return converted.map((msg) => {
			if (msg.role === "user" || msg.role === "toolResult") {
				const content = msg.content;
				if (Array.isArray(content)) {
					const hasImages = content.some((c) => c.type === "image");
					if (hasImages) {
						const filteredContent = content
							.map((c) =>
								c.type === "image" ? { type: "text" as const, text: "Image reading is disabled." } : c,
							)
							.filter(
								(c, i, arr) =>
									!(
										c.type === "text" &&
										c.text === "Image reading is disabled." &&
										i > 0 &&
										arr[i - 1].type === "text" &&
										(arr[i - 1] as { type: "text"; text: string }).text === "Image reading is disabled."
									),
							);
						return { ...msg, content: filteredContent };
					}
				}
			}
			return msg;
		});
	};

	const extensionRunnerRef: { current?: ExtensionRunner } = {};

	agent = new Agent({
		initialState: {
			systemPrompt: "",
			model,
			thinkingLevel,
			serviceTier,
			tools: [],
		},
		convertToLlm: convertToLlmWithBlockImages,
		streamFn: async (model, context, options) => {
			const auth = await modelRegistry.getApiKeyAndHeaders(model);
			if (!auth.ok) {
				throw new Error(auth.error);
			}
			const providerRetrySettings = settingsManager.getProviderRetrySettings();
			return streamSimple(model, context, {
				...options,
				apiKey: auth.apiKey,
				timeoutMs: options?.timeoutMs ?? providerRetrySettings.timeoutMs,
				maxRetries: options?.maxRetries ?? providerRetrySettings.maxRetries,
				maxRetryDelayMs: options?.maxRetryDelayMs ?? providerRetrySettings.maxRetryDelayMs,
				headers: auth.headers || options?.headers ? { ...auth.headers, ...options?.headers } : undefined,
			});
		},
		onPayload: async (payload, _model) => {
			const runner = extensionRunnerRef.current;
			if (!runner?.hasHandlers("before_provider_request")) {
				return payload;
			}
			return runner.emitBeforeProviderRequest(payload);
		},
		onResponse: async (response, _model) => {
			const runner = extensionRunnerRef.current;
			if (!runner?.hasHandlers("after_provider_response")) {
				return;
			}
			await runner.emit({
				type: "after_provider_response",
				status: response.status,
				headers: response.headers,
			});
		},
		sessionId: sessionManager.getSessionId(),
		transformContext: async (messages) => {
			const runner = extensionRunnerRef.current;
			if (!runner) return messages;
			return runner.emitContext(messages);
		},
		steeringMode: settingsManager.getSteeringMode(),
		followUpMode: settingsManager.getFollowUpMode(),
		transport: settingsManager.getTransport(),
		thinkingBudgets: settingsManager.getThinkingBudgets(),
		maxRetryDelayMs: settingsManager.getProviderRetrySettings().maxRetryDelayMs,
	});

	if (hasExistingSession) {
		agent.state.messages = existingSession.messages;
		if (!hasThinkingEntry) {
			sessionManager.appendThinkingLevelChange(thinkingLevel);
		}
	} else {
		if (model) {
			sessionManager.appendModelChange(model.provider, model.id);
		}
		sessionManager.appendThinkingLevelChange(thinkingLevel);
	}
	if (!hasServiceTierEntry) {
		sessionManager.appendServiceTierChange(serviceTierPreference);
	}

	const { existsSync, appendFileSync } = await import("node:fs");
	const { join: joinPath } = await import("node:path");
	const govStateRoot = process.env.MAAT_STATE_ROOT ?? "/var/lib/maat";
	// Constitutional authority: the requirement marker lives in a gov-owned protected path that
	// the evaluated agent cannot create/remove/modify — NOT the agent-writable dir, NOT env.
	const authoritativeRequired = existsSync("/etc/maat/governance-required");
	let governanceComposition:
		| {
				service: import("../maat/governed-actions.js").GovernedActionService;
				actorId: string;
				/** The signing credential: BYTES for every identity secret. */
				secret: import("../governance/identity-credential.js").SecretMaterial;
				authoritative?: boolean;
				delegation?: boolean;
				observe?: boolean;
				memory?: boolean;
				collect?: boolean;
				/** True only when the trusted composition serves governed `tool.write_file`. */
				writeFile?: boolean;
		  }
		| undefined;
	let governanceInitError: string | undefined;
	if (process.env.MAAT_PILOT_GOVERNANCE === "1" || authoritativeRequired) {
		try {
			const { createPilotComposition } = await import("../maat/pilot-composition.js");
			const { loadTrustedEffectIntents } = await import("../maat/effect-intents.js");
			const secretPath = process.env.MAAT_PILOT_SECRET_FILE ?? joinPath(govStateRoot, "secrets/pilot-secret");
			// Load signing credential from protected trusted-domain storage — never via env/model/logs.
			// KEY MATERIAL IS BYTES. Reading it as text (`readFileSync(path, "utf8").trim()`)
			// substituted U+FFFD for a non-UTF-8 byte and deleted whitespace bytes that
			// belong to the key, so the agent plane signed with bytes the broker does not
			// have. `readIdentityKeyFile` reads bytes, applies the ONE key-material rule
			// (broker.py `identity_key_material`) and validates the versioned on-disk
			// encoding; a mis-encoded credential is refused with a precise code instead
			// of being quietly decoded.
			const identitySecret = readIdentityKeyFile(secretPath);
			if (identitySecret.length === 0) throw new Error(`identity secret empty at ${secretPath}`);
			// TRUST BOUNDARY: intended-consequence declarations come ONLY from a protected
			// operator-owned file (default /etc/maat/effect-intents.json, override
			// MAAT_EFFECT_INTENTS_FILE for tests) and the owner commitment from the contained
			// principal `maat-agent`. Nothing the model emits — text, tool params, env, session
			// state — can declare an effect. Absent/unreadable/malformed file => NO intents =>
			// every consequential attempt is REFUSED before any release claim or handler
			// invocation (zero external effect, `status: "refused"`), never run-then-hope.
			// See src/maat/effect-intents.ts for the operator provisioning (root-owned file)
			// and rollback (`sudo rm /etc/maat/effect-intents.json`).
			const trustedEffects = loadTrustedEffectIntents();
			const { loadTrustedDelegation } = await import("../maat/delegation-config.js");
			const trustedDelegation = loadTrustedDelegation();
			// D10 reconciliation authority. Same trust boundary as the two loaders above:
			// root-owned operator config + root-owned 0600 secret. Absent/unreadable/
			// untrusted => NO reconciliation option, so the EOJ keeps refusing
			// `reconciled` ("no attestationVerifier wired") and no fence can be cleared.
			// The RECONCILER itself is never exposed to the session: only the composition
			// holds it (`pilot.reconciliation`, authority-only).
			const { loadTrustedReconciliation } = await import("../maat/reconciliation-config.js");
			const trustedReconciliation = loadTrustedReconciliation();
			if (!trustedReconciliation.loaded) {
				// Fail closed, and say so: an operator who provisioned the file expects a
				// diagnosable reason. Warnings never carry secret material.
				for (const warning of trustedReconciliation.warnings) {
					process.emitWarning(`[maat-reconciliation] ${warning}`);
				}
			}
			const pilot = createPilotComposition({
				actorId: process.env.MAAT_PILOT_ACTOR ?? "pilot-agent",
				identitySecret,
				stateRoot: govStateRoot,
				workspace: process.env.MAAT_PILOT_WORKSPACE ?? cwd,
				containedRunner: process.env.MAAT_CONTAINED_RUNNER,
				effectOwner: trustedEffects.effectOwner,
				...(trustedEffects.loaded ? { effectIntents: trustedEffects.effectIntents } : {}),
				// Provenance recorded in the durable pre-execution authorization line so
				// an auditor can name WHICH authority released an effect.
				...(trustedEffects.source ? { effectIntentSource: trustedEffects.source } : {}),
				...(trustedDelegation.loaded && trustedDelegation.caller
					? { delegation: { caller: trustedDelegation.caller, recipients: trustedDelegation.recipients } }
					: {}),
				// D10: WITHOUT this line the composition builds NO Reconciler, so the
				// outcome journal has no `attestationVerifier` and `appendReconciled`
				// stays refused ("no attestationVerifier wired") — a fence could never
				// be lawfully closed on the deployed path, no matter what the operator
				// provisioned. Only a validated (loaded) config is passed; absent or
				// untrusted config keeps the fail-closed absence above.
				...(trustedReconciliation.loaded && trustedReconciliation.reconciliation
					? { reconciliation: trustedReconciliation.reconciliation }
					: {}),
			});
			governanceComposition = {
				service: pilot.service,
				actorId: pilot.actorId,
				secret: pilot.identitySecret,
				authoritative: true,
				delegation: pilot.delegationEnabled,
				// The governed observation tool exists ONLY when the trusted
				// composition registered the broker observation transport (it
				// resolves the root-owned observe config, not model input).
				observe: pilot.observeEnabled,
				// Governed memory exists ONLY when the trusted composition
				// registered the broker memory transport for this agent.
				memory: pilot.memoryEnabled,
				// Governed delegation-result collection exists ONLY when the trusted
				// composition resolved the broker collect transport (MAAT_COLLECT_GOVERNED).
				collect: pilot.collectEnabled,
				// Governed write_file exists ONLY when the trusted composition
				// served the broker write transport (MAAT_WRITE_GOVERNED).
				writeFile: pilot.writeFileEnabled,
			};
			// Pilot exposes only the implemented governed execution + observation tools
			// (bash, read). IPython stays in source but is not advertised to the
			// authoritative pilot. `read` enters the same broker path, so the model can
			// observe sources without bash stdout being withheld. `delegate` is added
			// ONLY when a trusted delegation registry configured the operation;
			// `observe` ONLY when the governed observation transport was registered.
			initialActiveToolNames = [
				"bash",
				"read",
				...(pilot.delegationEnabled ? ["delegate"] : []),
				...(pilot.observeEnabled ? ["observe"] : []),
				...(pilot.memoryEnabled ? ["memory"] : []),
				...(pilot.collectEnabled ? ["collect"] : []),
				...(pilot.writeFileEnabled ? ["write_file"] : []),
			];
			if (pilot.observeEnabled) {
				const allowed = new Set(allowedToolNames ?? initialActiveToolNames);
				allowed.add("observe");
				allowedToolNames = [...allowed];
			}
			if (pilot.memoryEnabled) {
				const allowed = new Set(allowedToolNames ?? initialActiveToolNames);
				allowed.add("memory");
				allowedToolNames = [...allowed];
			}
			if (pilot.delegationEnabled) {
				const allowed = new Set(allowedToolNames ?? initialActiveToolNames);
				allowed.add("delegate");
				allowedToolNames = [...allowed];
			}
			if (pilot.collectEnabled) {
				const allowed = new Set(allowedToolNames ?? initialActiveToolNames);
				allowed.add("collect");
				allowedToolNames = [...allowed];
			}
			if (pilot.writeFileEnabled) {
				const allowed = new Set(allowedToolNames ?? initialActiveToolNames);
				allowed.add("write_file");
				allowedToolNames = [...allowed];
			}
		} catch (error) {
			governanceInitError = error instanceof Error ? error.message : String(error);
		}
	}
	if (authoritativeRequired && !governanceComposition) {
		// Fail closed: record the initialization failure. AgentSession is told authoritative =>
		// it exposes ZERO tools (no ungoverned capability). Never silently run ungoverned.
		try {
			appendFileSync(
				joinPath(govStateRoot, "evidence", "governance-init-failure.jsonl"),
				`${JSON.stringify({ at: new Date().toISOString(), reason: governanceInitError ?? "governance required but not initialized" })}\n`,
			);
		} catch {
			/* best-effort record */
		}
	}
	const authoritativeGovernance = authoritativeRequired;

	const session = new AgentSession({
		agent,
		sessionManager,
		settingsManager,
		serviceTierPreference,
		cwd,
		// Only the explicit dir — the default may not match injected custom storage.
		agentDir: options.agentDir,
		scopedModels: options.scopedModels,
		resourceLoader,
		customTools: options.customTools,
		modelRegistry,
		mcpManager,
		governanceComposition,
		authoritativeGovernance,
		initialActiveToolNames,
		allowedToolNames,
		includeGoals,
		includeCompactSkill: options.includeCompactSkill,
		rlmHeartbeatController: options.rlmHeartbeatController,
		agentMessageController: options.agentMessageController,
		agentObserveController: options.agentObserveController,
		extensionRunnerRef,
		rlmDepth: options.rlmDepth,
		rlmMaxDepth: options.rlmMaxDepth,
		rlmSessionDir: options.rlmSessionDir,
		rlmParentNodeId: options.rlmParentNodeId,
		rlmParentAgent: options.rlmParentAgent,
		subagentRuntimeHost: options.subagentRuntimeHost,
		sessionStartEvent: options.sessionStartEvent,
		prewarmIpythonKernel: options.prewarmIpythonKernel,
		autonomous: options.autonomous,
		serializedRefine: options.serializedRefine,
		initialGoal: options.initialGoal,
	});
	const extensionsResult = resourceLoader.getExtensions();

	return {
		session,
		extensionsResult,
		modelFallbackMessage,
	};
}
