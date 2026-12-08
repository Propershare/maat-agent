import type { AgentTool } from "@earendil-works/pi-agent-core";
import { type Static, Type } from "typebox";
import type { ToolDefinition } from "../extensions/types.js";

/**
 * The `memory` tool — governed consolidation into Ma'at Memory.
 *
 * The model states WHAT it concluded (`kind` + `content`, plus optional
 * `entities`/`keywords`), never WHO it is and never an identifier. The schema
 * forbids additional properties, so an `id`, `actor`, `agent`, `signature`,
 * `content_origin` or any other identity/trust field cannot be expressed. The
 * trusted broker (action `memory.write` / `memory.recall`) validates the same
 * closed schema and performs the authenticated write with ITS OWN memory
 * credential, which the model never sees.
 *
 * In an authoritative session this definition is a schema/description carrier
 * only: `createBrokerAgentTool` replaces the handler and routes the call
 * through the pilot composition as `tool.memory`. The handler below is the
 * ungoverned fallback and fails closed.
 *
 * A memory write is NEVER an effect: it cannot produce `effect_verified` and
 * never certifies an external consequence. It records that the runtime
 * persisted a record (the broker's ledger carries the returned memory id and
 * the content sha256).
 */

export const MEMORY_TOOL_NAME = "memory";

export const MEMORY_KINDS = ["task", "decision", "learning"] as const;
export const MEMORY_RECALL_KINDS = ["all", "task", "decision", "learning"] as const;

const MAX_TEXT = 8192;
const MAX_TAGS = 20;

export const memoryParameters = Type.Object(
	{
		op: Type.Union(
			[
				Type.Literal("write", { description: "Persist one consolidated record." }),
				Type.Literal("recall", { description: "Read back your own records." }),
			],
			{ description: "Memory operation." },
		),
		kind: Type.Optional(
			Type.Union(
				[
					Type.Literal("task", { description: "A unit of work and its state." }),
					Type.Literal("decision", { description: "A choice you made, with its context and rationale." }),
					Type.Literal("learning", { description: "A durable insight you gained." }),
				],
				{ description: "Record kind for op=write; recall filter for op=recall (default all)." },
			),
		),
		content: Type.Optional(
			Type.Object(
				{
					// task
					title: Type.Optional(Type.String({ minLength: 1, maxLength: MAX_TEXT })),
					description: Type.Optional(Type.String({ maxLength: MAX_TEXT })),
					status: Type.Optional(Type.String({ maxLength: 32 })),
					priority: Type.Optional(Type.String({ maxLength: 32 })),
					// decision
					context: Type.Optional(Type.String({ maxLength: MAX_TEXT })),
					decision_made: Type.Optional(Type.String({ maxLength: MAX_TEXT })),
					rationale: Type.Optional(Type.String({ maxLength: MAX_TEXT })),
					options_considered: Type.Optional(Type.Array(Type.String({ maxLength: MAX_TEXT }))),
					// learning
					topic: Type.Optional(Type.String({ maxLength: MAX_TEXT })),
					insight: Type.Optional(Type.String({ maxLength: MAX_TEXT })),
					source: Type.Optional(Type.String({ maxLength: MAX_TEXT })),
					confidence: Type.Optional(Type.Number({ minimum: 0, maximum: 1 })),
				},
				{
					additionalProperties: false,
					description:
						"Kind-specific fields. task: title (required), description/status/priority. decision: context, decision_made, rationale (all required), options_considered. learning: topic, insight, source (all required), confidence.",
				},
			),
		),
		entities: Type.Optional(
			Type.Array(Type.String({ minLength: 1, maxLength: 200 }), {
				maxItems: MAX_TAGS,
				description: "Optional named entities this record is about (recorded in the governed ledger entry).",
			}),
		),
		keywords: Type.Optional(
			Type.Array(Type.String({ minLength: 1, maxLength: 200 }), {
				maxItems: MAX_TAGS,
				description: "Optional retrieval keywords (recorded in the governed ledger entry).",
			}),
		),
		query: Type.Optional(
			Type.String({
				maxLength: 400,
				description: "op=recall: case-insensitive substring filter over your own records.",
			}),
		),
		limit: Type.Optional(
			Type.Integer({ minimum: 1, maximum: 50, description: "op=recall: maximum rows to return (default 10)." }),
		),
	},
	{ additionalProperties: false },
);

export type MemoryToolInput = Static<typeof memoryParameters>;

export class MemoryRequiresGovernanceError extends Error {
	readonly denied = true;
	constructor() {
		super(
			"memory is only available through the authoritative governance composition (tool.memory); no direct memory path exists",
		);
		this.name = "MemoryRequiresGovernanceError";
	}
}

const CONTENT_FIELDS: Record<string, readonly string[]> = {
	task: ["title", "description", "status", "priority"],
	decision: ["context", "decision_made", "rationale", "options_considered"],
	learning: ["topic", "insight", "source", "confidence"],
};

const CONTENT_REQUIRED: Record<string, readonly string[]> = {
	task: ["title"],
	decision: ["context", "decision_made", "rationale"],
	learning: ["topic", "insight", "source"],
};

/**
 * Validate a `memory` call against the closed schema.
 *
 * Called by the pilot operation (so an ungoverned caller cannot smuggle extra
 * fields into the broker request) and by the tests. The broker repeats every
 * check: the TS layer is convenience, the broker is the authority.
 */
export function assertMemoryParams(params: unknown): asserts params is MemoryToolInput {
	const p = params as Record<string, unknown> | null;
	if (!p || typeof p !== "object" || Array.isArray(p)) throw new Error("memory_failed: params must be an object");
	const allowed = new Set(["op", "kind", "content", "entities", "keywords", "query", "limit"]);
	for (const key of Object.keys(p)) {
		if (!allowed.has(key)) throw new Error(`memory_failed: unexpected field ${key}`);
	}
	if (p.op === "write") {
		if (p.kind !== "task" && p.kind !== "decision" && p.kind !== "learning") {
			throw new Error("memory_failed: write requires kind=task|decision|learning");
		}
		if (p.query !== undefined || p.limit !== undefined)
			throw new Error("memory_failed: write does not accept query/limit");
		const content = p.content;
		if (!content || typeof content !== "object" || Array.isArray(content)) {
			throw new Error("memory_failed: write requires content");
		}
		const fields = CONTENT_FIELDS[p.kind];
		for (const key of Object.keys(content)) {
			if (!fields.includes(key)) throw new Error(`memory_failed: content.${key} is not a ${p.kind} field`);
		}
		for (const key of CONTENT_REQUIRED[p.kind]) {
			const value = (content as Record<string, unknown>)[key];
			if (typeof value !== "string" || !value.trim()) {
				throw new Error(`memory_failed: content.${key} is required for ${p.kind}`);
			}
		}
		return;
	}
	if (p.op === "recall") {
		if (p.content !== undefined) throw new Error("memory_failed: recall does not accept content");
		if (p.entities !== undefined || p.keywords !== undefined) {
			throw new Error("memory_failed: recall does not accept entities/keywords");
		}
		if (p.kind !== undefined && !(MEMORY_RECALL_KINDS as readonly string[]).includes(p.kind as string)) {
			throw new Error("memory_failed: recall kind must be all|task|decision|learning");
		}
		if (
			p.limit !== undefined &&
			(typeof p.limit !== "number" || !Number.isInteger(p.limit) || p.limit < 1 || p.limit > 50)
		) {
			throw new Error("memory_failed: limit must be an integer in [1,50]");
		}
		return;
	}
	throw new Error("memory_failed: op must be write|recall");
}

/** True when a tool name is the governed memory tool. */
export function isMemoryTool(name: string): boolean {
	return name === MEMORY_TOOL_NAME;
}

export function createMemoryToolDefinition(): ToolDefinition<typeof memoryParameters> {
	const definition: ToolDefinition<typeof memoryParameters> = {
		name: MEMORY_TOOL_NAME,
		label: "memory",
		description:
			"Consolidate what you concluded into durable memory, and read it back. op=write with kind=task|decision|learning and kind-specific content (task: title; decision: context, decision_made, rationale; learning: topic, insight, source) persists one record under YOUR identity, which the runtime supplies — never invent ids, actor names, signatures or origins, and never claim a memory write verifies an external effect. op=recall returns only your own records.",
		promptSnippet: "Consolidate decisions/learnings/tasks into durable memory and recall them",
		promptGuidelines: [
			"Write a decision when you chose between options; a learning when you gained a durable insight; a task for a unit of work you own.",
			"Content must be specific and self-contained: the record is what a future session will read.",
			"Recall before writing when you may already have a related record.",
			"A memory write records that the runtime persisted text. It is not an effect and never verifies one.",
		],
		parameters: memoryParameters,
		async execute(_toolCallId: string, _params: MemoryToolInput) {
			// No ungoverned memory path. In the authoritative session the broker
			// wraps this tool and never invokes this handler.
			throw new MemoryRequiresGovernanceError();
		},
	};
	return definition;
}

/** Build the AgentTool form (used only where the broker wrapping is bypassed). */
export function createMemoryAgentTool(): AgentTool {
	const definition = createMemoryToolDefinition();
	return {
		name: definition.name,
		label: definition.label,
		description: definition.description,
		parameters: definition.parameters,
		async execute(toolCallId: string, params: unknown) {
			return await definition.execute(
				toolCallId,
				params as MemoryToolInput,
				undefined,
				undefined,
				undefined as never,
			);
		},
	} satisfies AgentTool;
}
