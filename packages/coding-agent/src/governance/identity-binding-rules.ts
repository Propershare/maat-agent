/**
 * identity-binding-rules — HOW a Stage 2C receipt's `bindingHash` is reproduced.
 *
 * THE MESSAGE IS FIXED; THE KEY IS HISTORICAL. Every governed-execution receipt
 * carries `bindingHash = HMAC-SHA256(key, [actionId, correlationId, argumentHash,
 * signature ?? ""].join("\n"))` (`deriveEvidenceBindingHash`, governance/index.ts).
 * The message has never changed. The KEY has: it is whatever bytes the producing
 * build made of the agent's `{caller}.identity` file, and that rule has changed
 * twice in this system's life:
 *
 *   1. `legacy_lossy_utf8_trim` — the deployed build read the credential with
 *      `readFileSync(path, "utf8").trim()`, so 32 bytes of raw key material became
 *      a 56-byte re-encoded string carrying U+FFFD for every invalid byte. Receipts
 *      written then are bound under THAT key.
 *   2. `byte_exact_raw` — `identityKeyMaterial(raw)` (raw bytes, at most one
 *      trailing newline removed). Receipts written by the fixed build are bound
 *      under that key.
 *   3. `versioned_credential` — an explicit `MAAT-KEY/1 <hex|base64>` credential,
 *      decoded by the SHARED parser (`parseIdentityCredential`, the same one the
 *      broker plane uses). Receipts written against a rotated credential bind to
 *      the decoded key. This rule CANNOT be expressed as "raw file bytes": the
 *      file is text, and keying it is not keying the credential.
 *
 * A journal written across a credential rotation is therefore MIXED, and a
 * verifier that insists on ONE rule for the whole corpus refuses to verify its
 * own history. That is a false negative, not a safety property.
 *
 * THE RULE THAT REPLACES IT (per-receipt attribution):
 *
 *   * Build the candidate derivations ONCE from every credential the operator put
 *     in evidence: the live credential (through the shared parser) and the
 *     byte-exact pre-rotation archives the rotation procedure writes.
 *   * Each receipt must be reproduced by EXACTLY ONE candidate.
 *       - zero  => hard stop (an unexplained receipt is never accepted);
 *       - more than one DISTINCT key material => hard stop (ambiguous);
 *       - several RULE NAMES resolving to the SAME key bytes is ONE derivation
 *         (e.g. a plain-ASCII legacy credential where trim() changes nothing):
 *         the names collapse, the receipt is counted once.
 *   * The tally is reported (e.g. legacy=204, byte_exact=3, versioned=3) so the
 *     operator sees the history the corpus actually has instead of a claim.
 *
 * NO SECRET IS EVER RETURNED FOR DISPLAY. Candidates carry their key (they must,
 * to compute the HMAC) but every public surface of this module only ever exposes
 * a `secretFingerprint` (sha256 prefix) of it.
 */
import { createHmac } from "node:crypto";
import { type ParsedIdentityCredential, secretFingerprint } from "./identity-credential.js";

/** Rule 1: `readFileSync(path,"utf8").trim()` — the deployed build. */
export const BINDING_RULE_LEGACY = "legacy_lossy_utf8_trim";
/** Rule 2: `identityKeyMaterial(raw)` — the current source. */
export const BINDING_RULE_BYTE_EXACT = "byte_exact_raw";
/** Rule 3: a validated, decoded `MAAT-KEY/1` credential. */
export const BINDING_RULE_VERSIONED = "versioned_credential";

export const BINDING_RULES = [BINDING_RULE_LEGACY, BINDING_RULE_BYTE_EXACT, BINDING_RULE_VERSIONED] as const;

/** The four halves of the message, in the order the producing plane joins them. */
export interface BindingDescriptor {
	actionId: string;
	correlationId: string;
	argumentHash: string;
	signature?: string | null;
}

/** One credential file the verifier is allowed to derive keys from. */
export interface CredentialSource {
	/** Operator-facing identity of the file (a path, never key bytes). */
	label: string;
	/** The file's bytes, exactly as read. */
	raw: Buffer;
	/** The SHARED parser's verdict on those bytes. */
	parsed: ParsedIdentityCredential;
}

/** A distinct derivation: one key, every rule name and source that resolve to it. */
export interface KeyCandidate {
	rule: string;
	rules: string[];
	key: Buffer;
	fingerprint: string;
	sources: string[];
}

/** A receipt-shaped record: the only two fields the derivation needs. */
export interface BindingReceipt {
	attemptId?: string;
	bindingHash?: string;
}

export interface BindingAttribution {
	ok: boolean;
	problems: string[];
	/** receipts reproduced by exactly one candidate, per effective rule label */
	tally: { rule: string; receipts: number }[];
	attributed: number;
	unexplained: number;
	ambiguous: number;
	/** receipts whose attempt has no readable EOJ bindingReference */
	orphaned: number;
	/** attemptId -> the derivation that explains its receipts */
	byAttempt: Map<string, KeyCandidate>;
	/** candidate derivations, fingerprinted (never keyed) */
	candidates: { rule: string; fingerprint: string; sources: string[] }[];
	report: string;
}

export function bindingMessage(binding: BindingDescriptor): string {
	return [binding.actionId, binding.correlationId, binding.argumentHash, binding.signature ?? ""].join("\n");
}

export function deriveBindingHash(key: Buffer | string, binding: BindingDescriptor): string {
	return createHmac("sha256", key).update(bindingMessage(binding)).digest("hex");
}

/**
 * The lawful derivations a SINGLE credential file supports.
 *
 * A versioned credential supports exactly one: the decoded key. Its raw file
 * bytes are ASCII header + hex/base64 text, which is not key material — keying
 * it would be keying a different secret, so the raw rules are not offered.
 *
 * A legacy (non-versioned) credential supports both raw rules, because both were
 * real readings of the same bytes. Often they coincide (an ASCII credential with
 * no trailing whitespace trims to itself); the caller collapses them by key.
 */
export function candidateRulesForSource(source: CredentialSource): { rule: string; key: Buffer }[] {
	if (source.parsed.versioned) {
		return source.parsed.key.length > 0 ? [{ rule: BINDING_RULE_VERSIONED, key: source.parsed.key }] : [];
	}
	const out: { rule: string; key: Buffer }[] = [];
	// Rule 1: the lossy read. `Buffer.from(text, "utf8")` is exactly what
	// `createHmac(key, "utf8")` did with the trim()ed string.
	const legacy = Buffer.from(source.raw.toString("utf8").trim(), "utf8");
	if (legacy.length > 0) out.push({ rule: BINDING_RULE_LEGACY, key: legacy });
	// Rule 2: the byte-exact read. `parsed.key` IS `identityKeyMaterial(raw)` for a
	// legacy file — taken from the shared parser so the two cannot drift.
	if (source.parsed.key.length > 0) out.push({ rule: BINDING_RULE_BYTE_EXACT, key: source.parsed.key });
	return out;
}

/**
 * The candidate derivations for a whole evidence set, de-duplicated BY KEY.
 *
 * De-duplication is the reason rule names never create false ambiguity: the live
 * credential and its LoadCredential copy, and several archive files taken from
 * the same generation, all carry the same bytes, and a legacy ASCII credential
 * makes rules 1 and 2 resolve to the same key. All of those are ONE derivation.
 */
export function bindingKeyCandidates(sources: CredentialSource[]): KeyCandidate[] {
	const byFingerprint = new Map<string, KeyCandidate>();
	for (const source of sources) {
		for (const { rule, key } of candidateRulesForSource(source)) {
			const fingerprint = secretFingerprint(key);
			const existing = byFingerprint.get(fingerprint);
			if (existing) {
				if (!existing.rules.includes(rule)) existing.rules.push(rule);
				if (!existing.sources.includes(source.label)) existing.sources.push(source.label);
				continue;
			}
			byFingerprint.set(fingerprint, {
				rule,
				rules: [rule],
				key,
				fingerprint,
				sources: [source.label],
			});
		}
	}
	return [...byFingerprint.values()].map((candidate) => ({
		...candidate,
		// `rule` becomes the effective label for reporting: one name when the key is
		// reachable by one rule, every name (joined) when several resolve to it.
		rule: candidate.rules.join("+"),
	}));
}

/**
 * Attribute each receipt to exactly one candidate. Never "use whichever passes":
 * zero matches and more than one match are both hard stops, and the caller is
 * expected to fail on `ok === false`.
 */
export function attributeReceiptsToCandidates(
	candidates: KeyCandidate[],
	receipts: BindingReceipt[],
	bindings: Map<string, BindingDescriptor>,
): BindingAttribution {
	const problems: string[] = [];
	const tallyCounts = new Map<string, number>();
	const byAttempt = new Map<string, KeyCandidate>();
	const conflicts = new Set<string>();
	let attributed = 0;
	let unexplained = 0;
	let ambiguous = 0;
	let orphaned = 0;

	if (candidates.length === 0)
		problems.push("no lawful key derivation could be built from the credentials in evidence");

	for (const receipt of receipts) {
		const attemptId = String(receipt.attemptId ?? "");
		const binding = bindings.get(attemptId);
		if (!binding) {
			// Torn provenance: the receipt claims a binding the EOJ cannot explain.
			// The corpus caller refuses on this count; keeping it separate makes the
			// report say WHICH fault it is.
			orphaned += 1;
			continue;
		}
		const matched = candidates.filter(
			(candidate) => deriveBindingHash(candidate.key, binding) === receipt.bindingHash,
		);
		if (matched.length === 0) {
			unexplained += 1;
			continue;
		}
		if (matched.length > 1) {
			ambiguous += 1;
			problems.push(
				`receipt ${String(receipt.bindingHash).slice(0, 12)} is explained by more than one key derivation ` +
					`(${matched.map((m) => `${m.rule}/${m.fingerprint}`).join(", ")}) — refusing`,
			);
			continue;
		}
		const [hit] = matched;
		attributed += 1;
		tallyCounts.set(hit.rule, (tallyCounts.get(hit.rule) ?? 0) + 1);
		const previous = byAttempt.get(attemptId);
		if (previous && previous.fingerprint !== hit.fingerprint) {
			conflicts.add(attemptId);
			continue;
		}
		if (!previous) byAttempt.set(attemptId, hit);
	}

	if (orphaned > 0) {
		problems.push(
			`${orphaned} receipt(s) carry a bindingHash but their attempt has no readable EOJ bindingReference (torn provenance)`,
		);
	}
	if (unexplained > 0) {
		problems.push(
			`${unexplained} receipt(s) are reproduced by NO lawful key derivation — a receipt no rule explains is never accepted`,
		);
	}
	for (const attemptId of conflicts) {
		problems.push(
			`attempt ${attemptId} has receipts attributed to DIFFERENT key derivations — one binding cannot have two keys`,
		);
	}

	const tally = [...tallyCounts.entries()]
		.map(([rule, count]) => ({ rule, receipts: count }))
		.sort((a, b) => b.receipts - a.receipts || a.rule.localeCompare(b.rule));

	const total = receipts.length;
	const report =
		`${attributed}/${total} receipts attributed (${tally.map((t) => `${t.rule}=${t.receipts}`).join(", ") || "none"})` +
		`; unexplained=${unexplained} ambiguous=${ambiguous} orphaned=${orphaned}`;

	return {
		ok: problems.length === 0,
		problems,
		tally,
		attributed,
		unexplained,
		ambiguous,
		orphaned,
		byAttempt,
		candidates: candidates.map((candidate) => ({
			rule: candidate.rule,
			fingerprint: candidate.fingerprint,
			sources: candidate.sources,
		})),
		report,
	};
}

/**
 * The full path used by the D10 CLI: credential sources -> candidates -> per
 * receipt attribution. `bindings` must already be the EOJ's attempt -> binding
 * map, so the caller owns the "is the EOJ readable" question.
 */
export function attributeBindingReceipts(
	sources: CredentialSource[],
	receipts: BindingReceipt[],
	bindings: Map<string, BindingDescriptor>,
): BindingAttribution {
	return attributeReceiptsToCandidates(bindingKeyCandidates(sources), receipts, bindings);
}
