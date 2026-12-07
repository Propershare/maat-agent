/**
 * Trusted delegation registry loader.
 *
 * TRUST BOUNDARY — read before changing:
 *   The set of agents the orchestrator may delegate to, the trusted caller
 *   identity/capabilities, and each recipient's actor binding and inbox live
 *   ONLY in a protected operator-owned file (default `/etc/maat/delegation.json`,
 *   root:root, not group/world-writable). Model output, tool parameters, env
 *   and session state can NEVER add a recipient, widen a capability set, or
 *   rename an actor. The model at most chooses among recipients the operator
 *   already registered, and can only state {agent, objective, deliverable}.
 *
 * Fail-closed:
 *   - file absent/unreadable/malformed/untrusted => no registry. The pilot
 *     composition then registers NO `delegate` operation, so a delegate call
 *     fails closed as "operation not allowlisted" and no delegation exists.
 *   - any recipient entry that is incomplete or declares a capability outside
 *     the trusted capability vocabulary is dropped with a warning; a caller
 *     with no capabilities yields no registry.
 *
 * Operator provisioning (privileged host change — NOT performed by this code):
 *   sudo install -o root -g root -m 0644 ./delegation.json /etc/maat/delegation.json
 *   Rollback: sudo rm -f /etc/maat/delegation.json
 *   Tests override with MAAT_DELEGATION_FILE=<path>.
 */
import { readFileSync, statSync } from "node:fs";
import type { DelegationCaller, DelegationCapability, DelegationRecipient } from "./delegation.js";

export const DEFAULT_DELEGATION_FILE = "/etc/maat/delegation.json";
export const DELEGATION_FILE_ENV = "MAAT_DELEGATION_FILE";

const CAPABILITIES: readonly DelegationCapability[] = ["research", "development"];
const RINGS = new Set(["inner-ring", "middle-ring", "outer-ring"]);

export interface TrustedDelegation {
	/** Path consulted. */
	source: string;
	/** True only when a validated caller + at least one recipient survived. */
	loaded: boolean;
	caller?: DelegationCaller;
	recipients: DelegationRecipient[];
	warnings: string[];
}

export interface LoadTrustedDelegationOptions {
	/** Explicit path (tests). When supplied, the operator-ownership check is skipped. */
	path?: string;
	env?: NodeJS.ProcessEnv;
}

export function resolveDelegationPath(options: LoadTrustedDelegationOptions = {}): string {
	const explicit = options.path?.trim();
	if (explicit) return explicit;
	const env = options.env ?? process.env;
	const override = env[DELEGATION_FILE_ENV]?.trim();
	return override ? override : DEFAULT_DELEGATION_FILE;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readCapabilities(raw: unknown, where: string, warnings: string[]): DelegationCapability[] {
	if (!Array.isArray(raw) || raw.length === 0) {
		warnings.push(`${where}: capabilities must be a non-empty array`);
		return [];
	}
	const out: DelegationCapability[] = [];
	for (const item of raw) {
		if (typeof item !== "string" || !CAPABILITIES.includes(item as DelegationCapability)) {
			warnings.push(`${where}: unknown capability ${JSON.stringify(item)}`);
			return [];
		}
		if (!out.includes(item as DelegationCapability)) out.push(item as DelegationCapability);
	}
	return out;
}

function parseCaller(raw: unknown, warnings: string[]): DelegationCaller | undefined {
	if (!isPlainObject(raw)) {
		warnings.push("caller is not an object");
		return undefined;
	}
	const actorId = typeof raw.actorId === "string" ? raw.actorId.trim() : "";
	if (!actorId) {
		warnings.push("caller.actorId missing");
		return undefined;
	}
	const capabilities = readCapabilities(raw.capabilities, "caller.capabilities", warnings);
	if (capabilities.length === 0) return undefined;
	const caller: DelegationCaller = { actorId, capabilities };
	if (raw.delegableCapabilities !== undefined) {
		const delegable = readCapabilities(raw.delegableCapabilities, "caller.delegableCapabilities", warnings);
		// A delegable set may be narrower than capabilities, never wider.
		for (const capability of delegable) {
			if (!capabilities.includes(capability)) {
				warnings.push(`caller.delegableCapabilities contains ${capability} outside caller.capabilities`);
				return undefined;
			}
		}
		caller.delegableCapabilities = delegable;
	}
	if (typeof raw.ring === "string" && RINGS.has(raw.ring)) {
		caller.ring = raw.ring as DelegationCaller["ring"];
	}
	return caller;
}

function parseRecipient(raw: unknown, index: number, warnings: string[]): DelegationRecipient | undefined {
	const where = `recipients[${index}]`;
	if (!isPlainObject(raw)) {
		warnings.push(`${where}: not an object`);
		return undefined;
	}
	const agentId = typeof raw.agentId === "string" ? raw.agentId.trim() : "";
	const actorId = typeof raw.actorId === "string" ? raw.actorId.trim() : "";
	const inboxDir = typeof raw.inboxDir === "string" ? raw.inboxDir.trim() : "";
	if (!agentId || !actorId || !inboxDir) {
		warnings.push(`${where}: agentId, actorId and inboxDir are required`);
		return undefined;
	}
	if (!inboxDir.startsWith("/")) {
		warnings.push(`${where}: inboxDir must be absolute`);
		return undefined;
	}
	const capabilities = readCapabilities(raw.capabilities, `${where}.capabilities`, warnings);
	if (capabilities.length === 0) return undefined;
	return { agentId, actorId, capabilities, inboxDir };
}

/** True when the default operator file is owned by root and not group/world writable. */
function operatorOwned(path: string): { ok: boolean; reason?: string } {
	try {
		const st = statSync(path);
		if ((st.mode & 0o022) !== 0) return { ok: false, reason: "group/world writable" };
		if (typeof process.getuid === "function" && st.uid !== 0) {
			return { ok: false, reason: `owner uid ${st.uid} is not root` };
		}
		return { ok: true };
	} catch (error) {
		return { ok: false, reason: (error as NodeJS.ErrnoException).code ?? "stat failed" };
	}
}

/** Load the trusted registry. Never throws: any failure yields an unloaded set. */
export function loadTrustedDelegation(options: LoadTrustedDelegationOptions = {}): TrustedDelegation {
	const warnings: string[] = [];
	const source = resolveDelegationPath(options);
	const explicit = Boolean(options.path?.trim());
	if (!explicit) {
		const ownership = operatorOwned(source);
		if (!ownership.ok) {
			warnings.push(`${source}: not a trusted operator file (${ownership.reason}); no delegation registry`);
			return { source, loaded: false, recipients: [], warnings };
		}
	}
	let raw: string;
	try {
		raw = readFileSync(source, "utf8");
	} catch (error) {
		warnings.push(
			`${source}: not readable (${(error as NodeJS.ErrnoException).code ?? "error"}); no delegation registry`,
		);
		return { source, loaded: false, recipients: [], warnings };
	}
	let doc: unknown;
	try {
		doc = JSON.parse(raw);
	} catch {
		warnings.push(`${source}: not valid JSON; no delegation registry`);
		return { source, loaded: false, recipients: [], warnings };
	}
	if (!isPlainObject(doc)) {
		warnings.push(`${source}: document is not an object; no delegation registry`);
		return { source, loaded: false, recipients: [], warnings };
	}
	const caller = parseCaller(doc.caller, warnings);
	const recipients: DelegationRecipient[] = [];
	if (Array.isArray(doc.recipients)) {
		doc.recipients.forEach((entry, index) => {
			const recipient = parseRecipient(entry, index, warnings);
			if (!recipient) return;
			if (recipients.some((r) => r.agentId === recipient.agentId)) {
				warnings.push(`recipients[${index}]: duplicate agentId ${recipient.agentId}`);
				return;
			}
			recipients.push(recipient);
		});
	} else {
		warnings.push("recipients must be an array");
	}
	if (!caller || recipients.length === 0) {
		return { source, loaded: false, ...(caller ? { caller } : {}), recipients: [], warnings };
	}
	return { source, loaded: true, caller, recipients, warnings };
}
