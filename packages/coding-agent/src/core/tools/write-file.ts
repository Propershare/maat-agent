import type { AgentTool } from "@earendil-works/pi-agent-core";
import { type Static, Type } from "typebox";
import type { ToolDefinition } from "../extensions/types.js";

/**
 * The `write_file` tool — governed AUTHORSHIP of one file, as a primitive.
 *
 * The model supplies exactly three fields: where (a path), what (the content)
 * and whether replacing existing content was intended (`overwrite`). Everything
 * else — the canonical destination, the agent identity, the authority, the
 * byte ceiling, the storage quota, the file mode/owner, the idempotency
 * identity, the durable intent binding and the independent re-read of the
 * artifact — is derived and enforced by the trusted side.
 *
 * There is no shell string, no redirect, no heredoc, no subprocess and no
 * generic filesystem API here: the write is performed inside the trusted
 * broker's process, relative to a dirfd opened component-by-component with
 * `O_DIRECTORY|O_NOFOLLOW`, so a substituted path component cannot redirect it.
 * Path authority comes from a ROOT-OWNED per-agent write policy
 * (`/etc/maat/write-policy.json`, schema `maat-write-policy/1`), never from the
 * model, the caller's environment or the caller's cwd.
 *
 * In an authoritative session this definition is a schema/description carrier
 * only: `createBrokerAgentTool` replaces the handler and routes the call through
 * the pilot composition as `tool.write_file`, which binds canonical path +
 * content sha256 + byte count + agent id into a durable pre-execution
 * authorization record and then releases the broker action `write_file`.
 *
 * The handler below is the ungoverned fallback and fails closed.
 *
 * WHAT A SUCCESSFUL WRITE MEANS: the bytes were placed, fsync'd and re-read at
 * the authorized path — nothing more. It is reported as `written`, never as
 * `verified`, and it never claims that the authored content is correct, useful
 * or safe to execute.
 */

export const WRITE_FILE_TOOL_NAME = "write_file";

/** Hard ceiling mirroring the broker's `WRITE_HARD_MAX_BYTES`. */
export const WRITE_FILE_MAX_BYTES = 1024 * 1024;

export const writeFileParameters = Type.Object(
	{
		path: Type.String({
			minLength: 1,
			maxLength: 4096,
			description: "Destination file: an absolute path under your own workspace root, or a path relative to it.",
		}),
		content: Type.String({
			maxLength: WRITE_FILE_MAX_BYTES,
			description: "Exact UTF-8 content to write. The whole file is replaced atomically.",
		}),
		overwrite: Type.Optional(
			Type.Boolean({
				description:
					"Set true ONLY to replace content that already exists at that path. Defaults to false; the policy may also forbid overwriting entirely.",
			}),
		),
	},
	{ additionalProperties: false },
);

export type WriteFileToolInput = Static<typeof writeFileParameters>;

export interface WriteFileToolDetails {
	/**
	 * Authoritative write record returned by the broker. It certifies that the
	 * artifact was placed and independently re-read; it certifies NOTHING about
	 * the correctness of the authored content.
	 */
	written?: {
		writeId: string;
		status: string;
		canonicalPath: string;
		contentSha256: string;
		bytes: number;
		created: boolean;
		overwrite: boolean;
		certifiesEffect: false;
		contentCorrectnessCertified: false;
	};
}

export class WriteFileRequiresGovernanceError extends Error {
	readonly denied = true;
	constructor() {
		super(
			"write_file is only available through the authoritative governance composition (tool.write_file -> broker action write_file); no direct write path exists",
		);
		this.name = "WriteFileRequiresGovernanceError";
	}
}

export function createWriteFileToolDefinition(): ToolDefinition<typeof writeFileParameters, WriteFileToolDetails> {
	const definition: ToolDefinition<typeof writeFileParameters, WriteFileToolDetails> = {
		name: WRITE_FILE_TOOL_NAME,
		label: "write_file",
		description:
			"Write ONE file inside your own workspace. Supply path, content and (only when you intend to replace an existing file) overwrite=true. There is no shell, no redirect and no subprocess: the trusted broker resolves the destination under a root-owned per-agent workspace policy, refuses parent traversal, symlinks, hardlinks, protected paths, oversized content and quota exhaustion, writes a temp file, fsyncs it, re-validates the destination, renames it into place atomically and re-reads the artifact. Success means the bytes were placed and verified at that path — it does NOT mean the content is correct or that the software works.",
		promptSnippet: "Write one file (path + content) inside your workspace",
		promptGuidelines: [
			"Use write_file instead of shell redirection: bash output is withheld without a declared effect intent, and write_file is the governed way to author content.",
			"Pass the full content you want the file to hold; the whole file is replaced atomically.",
			"Set overwrite=true only when you deliberately replace an existing file; without it an existing destination is refused.",
			"Keep files inside your own workspace: another agent's workspace, secrets, journals, evidence, /etc/maat and runtime code are always refused.",
			"A successful write proves the bytes landed, not that the content is right: test or observe the artifact before claiming the work is done.",
		],
		parameters: writeFileParameters,
		async execute(_toolCallId: string, _params: WriteFileToolInput) {
			// No ungoverned write path. In the authoritative session the broker
			// wraps this tool and never invokes this handler.
			throw new WriteFileRequiresGovernanceError();
		},
	};
	return definition;
}

/** True when a tool name is the governed write_file tool. */
export function isWriteFileTool(name: string): boolean {
	return name === WRITE_FILE_TOOL_NAME;
}

/** Shared shape guard used by both the session and the composition. */
export function assertWriteFileParams(params: unknown): asserts params is WriteFileToolInput {
	if (!params || typeof params !== "object" || Array.isArray(params)) {
		throw new Error("write_file params must be an object");
	}
	const allowed = new Set(["path", "content", "overwrite"]);
	for (const key of Object.keys(params as Record<string, unknown>)) {
		if (!allowed.has(key)) throw new Error(`write_file params reject unknown key: ${key}`);
	}
	const p = params as Record<string, unknown>;
	if (typeof p.path !== "string" || !p.path.trim()) throw new Error("write_file path is required");
	if (p.path.length > 4096) throw new Error("write_file path is too long");
	if (/[\u0000\n\r]/.test(p.path)) throw new Error("write_file path must not contain control characters");
	if (typeof p.content !== "string") throw new Error("write_file content must be a string");
	if (Buffer.byteLength(p.content, "utf8") > WRITE_FILE_MAX_BYTES) {
		throw new Error(`write_file content exceeds ${WRITE_FILE_MAX_BYTES} bytes`);
	}
	if (p.overwrite !== undefined && typeof p.overwrite !== "boolean") {
		throw new Error("write_file overwrite must be a boolean when present");
	}
}

export type { AgentTool };
