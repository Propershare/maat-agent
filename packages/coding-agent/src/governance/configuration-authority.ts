import { normalize, resolve } from "node:path";

/**
 * Milestone 1A configuration-authority invariant.
 *
 * Application-level only: this does not defend against a same-user process
 * bypassing the supported tool path. It prevents supported agent tools from
 * mutating governance-critical configuration before a handler can run.
 */

const PROTECTED_PATH_PATTERNS: readonly RegExp[] = [
	/(^|\/)\.maat(\/|$)/i,
	/(^|\/)tehuti-guard(\/|$)/i,
	/(^|\/)maat-guard(\/|$)/i,
	/(^|\/)auth\.json$/i,
	/(^|\/)\.env(\.|$)/i,
	/(^|\/)(settings|config|policy|policies|guard|broker|replay|gitmaat|sacred[-_]?paths?)\.(json|ya?ml|toml|ini)$/i,
	/(^|\/)soul\/constitution\.md$/i,
	/(^|\/)skeleton\/schemas(\/|$)/i,
	/(^|\/)maat-core\/schemas(\/|$)/i,
];

const SETTING_PATTERN =
	/\b(mode|failClosed|localFallback|guardUrl|guardEndpoint|GUARD_URL|GUARD_ENDPOINT|MAAT_GUARD_URL|identitySecret|signingKey|replayStore|sacredPaths|gitmaat|gitMaat|TEHUTI_GUARD_TOKEN|MAAT_GUARD_TOKEN|PGVECTOR_DB_URL|DATABASE_URL)\b/i;

const MUTATION_PATTERN =
	/(?:^|[^>])>{1,2}\s*\S|\btee\b|\b(?:sed|perl)\s+-i\b|\b(?:cp|mv|rm|chmod|chown|truncate|shred|install)\b|\bexport\s+|\bnpm\s+config\s+set\b|\bgit\s+config\b/i;

export interface ConfigurationMutationCheck {
	protected: boolean;
	reason?: string;
	resource?: string;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
	if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
	return value as Record<string, unknown>;
}

function extractPath(params: unknown): string | undefined {
	const record = asRecord(params);
	if (!record) return undefined;
	for (const key of ["path", "file", "filePath", "file_path", "target", "destination", "dest"]) {
		const value = record[key];
		if (typeof value === "string" && value.trim()) return value.trim();
	}
	return undefined;
}

function extractCommand(params: unknown): string | undefined {
	const record = asRecord(params);
	const value = record?.command;
	return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

function normalizeForMatch(value: string): string {
	return normalize(value).replace(/\\/g, "/").toLowerCase();
}

export function isProtectedConfigurationPath(value: string, cwd = process.cwd()): boolean {
	const normalized = normalizeForMatch(resolve(cwd, value));
	return PROTECTED_PATH_PATTERNS.some((pattern) => pattern.test(normalized));
}

function hasProtectedSetting(value: unknown): boolean {
	try {
		return SETTING_PATTERN.test(JSON.stringify(value));
	} catch {
		return false;
	}
}

function isConfigurationTool(toolName: string): boolean {
	return /(^|[._-])(config|settings|governance|guard|broker)([._-]|$)/i.test(toolName);
}

/**
 * Returns a denial if a supported tool call would mutate governance authority.
 * Pure function: no filesystem access and no side effects.
 */
export function checkConfigurationAuthority(toolName: string, params: unknown): ConfigurationMutationCheck {
	const path = extractPath(params);
	if (path && isProtectedConfigurationPath(path)) {
		return {
			protected: true,
			reason: `Protected governance configuration path: ${path}`,
			resource: path,
		};
	}

	const command = extractCommand(params);
	if (command && MUTATION_PATTERN.test(command)) {
		const protectedPathInCommand = command
			.split(/\s+/)
			.map((part) => part.replace(/^['"]|['"]$/g, ""))
			.find((part) => part.includes("/") || part.includes("."))
			? command
			: undefined;
		if (protectedPathInCommand && isProtectedConfigurationPath(protectedPathInCommand)) {
			return {
				protected: true,
				reason: "Shell command targets protected governance configuration",
				resource: command,
			};
		}
		if (SETTING_PATTERN.test(command)) {
			return {
				protected: true,
				reason: "Shell command attempts to change protected governance settings",
				resource: command,
			};
		}
	}

	if (isConfigurationTool(toolName) && hasProtectedSetting(params)) {
		return {
			protected: true,
			reason: `Tool ${toolName} cannot mutate governance configuration`,
			resource: toolName,
		};
	}

	return { protected: false };
}
