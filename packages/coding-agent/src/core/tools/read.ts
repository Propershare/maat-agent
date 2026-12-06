import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import type { AgentTool } from "@earendil-works/pi-agent-core";
import { type Static, Type } from "typebox";
import type { ToolDefinition } from "../extensions/types.js";
import { DEFAULT_MAX_BYTES, DEFAULT_MAX_LINES, truncateHead } from "./truncate.js";

const readSchema = Type.Object({
	path: Type.String({
		description: "Path of the file to read (absolute, or relative to the working directory)",
	}),
});

export type ReadToolInput = Static<typeof readSchema>;

export interface ReadToolDetails {
	/** Absolute path actually opened. */
	path: string;
	/** Bytes read from the file. */
	bytes: number;
	/** True when the returned text is shorter than the file. */
	truncated: boolean;
}

export interface ReadToolOptions {
	/** Hard cap on bytes read from a single file. Default 1MB. */
	maxReadBytes?: number;
}

/**
 * Governed observation tool.
 *
 * The coding agent builds no ungoverned file-reading surface: this definition
 * exists so the model has an *observable* read capability, and in the
 * authoritative pilot it is always wrapped by `createBrokerAgentTool`, i.e. the
 * `read` operation of the pilot composition runs `cat` inside the OS-contained
 * plane under policy + durable intent + release claim. The handler below is the
 * fallback only for a session that is not governed (never the pilot), and it is
 * read-only: it opens, reads a bounded window and returns text. Reading is an
 * observation and never asserts an external effect.
 */
export function createReadToolDefinition(
	cwd: string,
	options?: ReadToolOptions,
): ToolDefinition<typeof readSchema, ReadToolDetails> {
	const maxReadBytes = options?.maxReadBytes ?? 1024 * 1024;
	const definition: ToolDefinition<typeof readSchema, ReadToolDetails> = {
		name: "read",
		label: "read",
		description: `Read a UTF-8 text file and return its contents. Output is truncated to the first ${DEFAULT_MAX_LINES} lines or ${DEFAULT_MAX_BYTES / 1024}KB (whichever is hit first). Use this to observe files, logs and sources without executing anything.`,
		promptSnippet: "Read file contents (observation only)",
		promptGuidelines: ["Use read to inspect a file instead of cat/head/tail through bash."],
		parameters: readSchema,
		async execute(_toolCallId, { path }: ReadToolInput) {
			if (typeof path !== "string" || !path.trim()) throw new Error("path is required");
			const resolved = isAbsolute(path) ? path : resolve(cwd, path);
			let fd: number;
			try {
				fd = openSync(resolved, "r");
			} catch (error) {
				const code = (error as NodeJS.ErrnoException).code ?? "error";
				throw new Error(`cannot read ${resolved}: ${code}`);
			}
			let buffer: Buffer;
			let bytes = 0;
			try {
				const stats = fstatSync(fd);
				if (!stats.isFile()) throw new Error(`not a regular file: ${resolved}`);
				const length = Math.min(stats.size, maxReadBytes);
				buffer = Buffer.allocUnsafe(length);
				if (length > 0) bytes = readSync(fd, buffer, 0, length, 0);
			} finally {
				closeSync(fd);
			}
			const text = buffer.subarray(0, bytes).toString("utf8");
			const truncation = truncateHead(text);
			return {
				content: [{ type: "text" as const, text: truncation.content }],
				details: {
					path: resolved,
					bytes,
					truncated: truncation.truncated || bytes >= maxReadBytes,
				},
			};
		},
	};
	return definition;
}

/** Standalone AgentTool form (same bounded read). */
export function createReadTool(cwd: string, options?: ReadToolOptions): AgentTool<typeof readSchema, ReadToolDetails> {
	const definition = createReadToolDefinition(cwd, options);
	return {
		name: definition.name,
		label: definition.label,
		description: definition.description,
		parameters: definition.parameters,
		execute: (toolCallId, params, signal, onUpdate) =>
			definition.execute(toolCallId, params, signal, onUpdate, undefined as never),
	};
}
