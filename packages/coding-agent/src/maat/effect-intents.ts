/**
 * Trusted operation→effect-intent map (Task 5 / Step C).
 *
 * TRUST BOUNDARY — read this before changing anything here:
 *   Intended-consequence declarations are loaded ONLY from a protected,
 *   operator-owned file (default `/etc/maat/effect-intents.json`, mode 0644,
 *   root:root, never writable by the contained execution principal). Model
 *   output, tool parameters, session state and untrusted env can NEVER supply
 *   an intended consequence. The model at most *selects* among declarations the
 *   operator already authorized (exact, pre-declared parameter match); it can
 *   never invent a path, a content hash or an owner commitment, so it can never
 *   make the filesystem oracle certify something it did not actually do.
 *
 * Fail-closed behaviour:
 *   - File absent, unreadable, malformed, or with no usable entries for an
 *     operation => NO intents are supplied for it. The pilot composition then
 *     has no trusted declaration, and every consequential attempt for that
 *     operation is REFUSED BEFORE the handler runs (`status: "refused"`, zero
 *     external effect) — never "run first, call it uncertain afterwards".
 *   - A relative path, a non-string path, or an unusable entry is skipped with a
 *     warning; it is never "repaired" into something verifiable.
 *
 * Operator provisioning (privileged host change — NOT performed by this code):
 *   sudo install -o root -g root -m 0644 ./effect-intents.json /etc/maat/effect-intents.json
 *   Rollback: sudo rm -f /etc/maat/effect-intents.json   (consequential effects
 *   are then REFUSED before execution — the safe state).
 *   Tests override the location with MAAT_EFFECT_INTENTS_FILE=<path>.
 */
import { readFileSync } from "node:fs";

import type { PilotEffectIntent } from "./pilot-effect-verification.js";

/** Default protected operator file. Root-owned; the contained principal cannot write it. */
export const DEFAULT_EFFECT_INTENTS_FILE = "/etc/maat/effect-intents.json";

/** Env override intended for tests only (a production override must be operator-owned too). */
export const EFFECT_INTENTS_FILE_ENV = "MAAT_EFFECT_INTENTS_FILE";

/** Trusted default owner: the contained principal that performs owned effects. */
export const DEFAULT_EFFECT_OWNER_NAME = "maat-agent";

export interface TrustedEffectOwner {
	uid?: number;
	name?: string;
}

/** Intent factory in the shape the pilot composition consumes. */
export type EffectIntentResolver = (params: unknown) => PilotEffectIntent | undefined;

export interface TrustedEffectIntentSet {
	/** Path that was consulted (null only when the caller disabled loading). */
	source: string | null;
	/** True only when the file was read AND at least one operation declaration survived validation. */
	loaded: boolean;
	/** Trusted owner commitment. Defaults to the contained principal `maat-agent`. */
	effectOwner: TrustedEffectOwner;
	/** Empty when nothing trustworthy was loaded — the safe (uncertain) default. */
	effectIntents: Record<string, EffectIntentResolver>;
	/** Human-readable notes about anything skipped. Never contains secrets. */
	warnings: string[];
}

export interface LoadTrustedEffectIntentsOptions {
	/** Explicit path (tests). Defaults to MAAT_EFFECT_INTENTS_FILE, then the operator default. */
	path?: string;
	/** Environment to read the override from (tests inject their own). */
	env?: NodeJS.ProcessEnv;
}

/** Resolve the file to consult: explicit → env override → operator default. */
export function resolveEffectIntentsPath(options: LoadTrustedEffectIntentsOptions = {}): string {
	const explicit = options.path?.trim();
	if (explicit) return explicit;
	const env = options.env ?? process.env;
	const override = env[EFFECT_INTENTS_FILE_ENV]?.trim();
	return override ? override : DEFAULT_EFFECT_INTENTS_FILE;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Structural equality over the declared `when` keys (order-insensitive). */
function matchesWhen(when: Record<string, unknown>, params: unknown): boolean {
	if (!isPlainObject(params)) return false;
	for (const [key, expected] of Object.entries(when)) {
		const actual = (params as Record<string, unknown>)[key];
		if (JSON.stringify(actual) !== JSON.stringify(expected)) return false;
	}
	return true;
}

/** Validate one declared intent. Returns undefined for anything not trustworthy. */
function parseIntent(raw: unknown, where: string, warnings: string[]): PilotEffectIntent | undefined {
	if (!isPlainObject(raw)) {
		warnings.push(`${where}: intent is not an object`);
		return undefined;
	}
	const path = raw.path;
	if (typeof path !== "string" || !path.trim()) {
		warnings.push(`${where}: intent.path missing`);
		return undefined;
	}
	if (!path.startsWith("/")) {
		// A relative path cannot be trusted: it would resolve against the
		// evaluator's cwd, not the operator's declared location.
		warnings.push(`${where}: intent.path must be absolute (got ${JSON.stringify(path)})`);
		return undefined;
	}
	const intent: PilotEffectIntent = { path };
	if (typeof raw.content === "string") intent.content = raw.content;
	if (typeof raw.sha256 === "string" && raw.sha256.trim()) {
		const sha = raw.sha256.trim().toLowerCase();
		if (!/^[a-f0-9]{64}$/.test(sha)) {
			warnings.push(`${where}: intent.sha256 is not 64 lowercase hex`);
			return undefined;
		}
		intent.sha256 = sha;
	}
	if (Number.isInteger(raw.ownerUid)) intent.ownerUid = raw.ownerUid as number;
	if (typeof raw.ownerName === "string" && raw.ownerName.trim()) intent.ownerName = raw.ownerName.trim();
	if (!intent.sha256 && intent.content === undefined) {
		// Keep it: the oracle fails closed without a content commitment, which is
		// the correct outcome. The warning makes the misconfiguration visible.
		warnings.push(`${where}: no content/sha256 commitment — oracle will refuse to certify`);
	}
	return intent;
}

interface ParsedEntry {
	when?: Record<string, unknown>;
	intent: PilotEffectIntent;
}

function parseOwner(raw: unknown, fallback: TrustedEffectOwner, warnings: string[]): TrustedEffectOwner {
	if (raw === undefined) return fallback;
	if (!isPlainObject(raw)) {
		warnings.push("effectOwner is not an object; using trusted default");
		return fallback;
	}
	const owner: TrustedEffectOwner = {};
	if (Number.isInteger(raw.uid)) owner.uid = raw.uid as number;
	if (typeof raw.name === "string" && raw.name.trim()) owner.name = raw.name.trim();
	if (owner.uid === undefined && owner.name === undefined) {
		warnings.push("effectOwner has neither uid nor name; using trusted default");
		return fallback;
	}
	return owner;
}

/**
 * Load the trusted map. NEVER throws: any failure yields an empty intent set so
 * the caller keeps the fail-closed (pre-execution refusal) behaviour.
 */
export function loadTrustedEffectIntents(options: LoadTrustedEffectIntentsOptions = {}): TrustedEffectIntentSet {
	const warnings: string[] = [];
	const trustedOwner: TrustedEffectOwner = { name: DEFAULT_EFFECT_OWNER_NAME };
	const source = resolveEffectIntentsPath(options);

	let raw: string;
	try {
		raw = readFileSync(source, "utf8");
	} catch (error) {
		// Absent / unreadable: no intents. This is the intended production state
		// until an operator provisions the file.
		warnings.push(
			`${source}: not readable (${(error as NodeJS.ErrnoException).code ?? "error"}); no effect intents — consequential attempts are refused before execution`,
		);
		return { source, loaded: false, effectOwner: trustedOwner, effectIntents: {}, warnings };
	}

	let doc: unknown;
	try {
		doc = JSON.parse(raw);
	} catch {
		warnings.push(`${source}: not valid JSON; no effect intents`);
		return { source, loaded: false, effectOwner: trustedOwner, effectIntents: {}, warnings };
	}
	if (!isPlainObject(doc)) {
		warnings.push(`${source}: document is not a JSON object; no effect intents`);
		return { source, loaded: false, effectOwner: trustedOwner, effectIntents: {}, warnings };
	}

	const effectOwner = parseOwner(doc.effectOwner, trustedOwner, warnings);
	const operationsRaw = isPlainObject(doc.operations) ? doc.operations : undefined;
	if (!operationsRaw) {
		warnings.push(`${source}: no "operations" object; no effect intents`);
		return { source, loaded: false, effectOwner, effectIntents: {}, warnings };
	}

	const effectIntents: Record<string, EffectIntentResolver> = {};
	for (const [operation, entriesRaw] of Object.entries(operationsRaw)) {
		const list = Array.isArray(entriesRaw) ? entriesRaw : [entriesRaw];
		const entries: ParsedEntry[] = [];
		list.forEach((entryRaw, index) => {
			const where = `${source}:operations.${operation}[${index}]`;
			if (!isPlainObject(entryRaw)) {
				warnings.push(`${where}: entry is not an object`);
				return;
			}
			const intent = parseIntent(entryRaw.intent, `${where}.intent`, warnings);
			if (!intent) return;
			const when = entryRaw.when;
			if (when !== undefined && !isPlainObject(when)) {
				warnings.push(`${where}: "when" is not an object`);
				return;
			}
			entries.push({ ...(when ? { when: when as Record<string, unknown> } : {}), intent });
		});
		if (entries.length === 0) continue;
		// Selection only: the model may pick a declaration the operator already
		// authorized by matching its own params exactly; it can never widen the set.
		effectIntents[operation] = (params: unknown): PilotEffectIntent | undefined => {
			for (const entry of entries) {
				if (!entry.when) return entry.intent;
				if (matchesWhen(entry.when, params)) return entry.intent;
			}
			return undefined;
		};
	}

	const loaded = Object.keys(effectIntents).length > 0;
	if (!loaded) warnings.push(`${source}: no usable operation entries; no effect intents`);
	return { source, loaded, effectOwner, effectIntents, warnings };
}
