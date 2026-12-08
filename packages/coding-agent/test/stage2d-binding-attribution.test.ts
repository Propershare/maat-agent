/**
 * Stage 2D — PER-RECEIPT binding attribution (the D10 verifier's key rules).
 *
 * THE REGRESSION THIS FILE EXISTS FOR: the operator CLI used to require exactly
 * ONE key rule across the whole evidence corpus. That was correct only while a
 * journal's whole history was written by one build. Once the identity credential
 * was read byte-exactly and then ROTATED into the versioned `MAAT-KEY/1` form,
 * ka2's journal became MIXED (204 receipts under the retired lossy key, 3 under
 * the retired byte-exact key) and the CLI refused to verify its own history. A
 * verifier that cannot verify a lawful past is a false negative, not a control.
 *
 * What is pinned here:
 *   1. a MIXED corpus verifies, and the tally names each rule's share;
 *   2. a VERSIONED (MAAT-KEY/1 hex) credential decodes through the shared parser
 *      and its receipts attribute to `versioned_credential` — the raw-bytes rules
 *      are NOT offered for a text credential, so nothing is double-explained;
 *   3. retired (archived) key material keeps OLD receipts verifiable after the
 *      live credential rotates — live and archive are both in evidence;
 *   4. a receipt NO rule reproduces is a hard stop (never "closest match");
 *   5. a receipt explained by MORE THAN ONE distinct key is a hard stop;
 *   6. several rule names resolving to the SAME key bytes are ONE derivation.
 *
 * No model, no network, no live journal, no privileged state: keys are generated
 * in-process and only ever compared by bytes/fingerprint.
 */
import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
	attributeBindingReceipts,
	attributeReceiptsToCandidates,
	BINDING_RULE_BYTE_EXACT,
	BINDING_RULE_LEGACY,
	BINDING_RULE_VERSIONED,
	type BindingDescriptor,
	type BindingReceipt,
	bindingKeyCandidates,
	deriveBindingHash,
} from "../src/governance/identity-binding-rules.js";
import { parseIdentityCredential, secretFingerprint } from "../src/governance/identity-credential.js";

interface Signed {
	attemptId: string;
	binding: BindingDescriptor;
	bindingHash: string;
}

/** One governed receipt signed under an explicit key, plus its EOJ binding. */
function receipt(seed: string, key: Buffer, index: number): Signed {
	const binding: BindingDescriptor = {
		actionId: `00000000-0000-4000-8000-${String(index).padStart(12, "0")}`,
		correlationId: `11111111-1111-4111-8111-${String(index).padStart(12, "0")}`,
		argumentHash: `sha256:${seed}${String(index).padStart(8, "0")}`,
		signature: index % 2 === 0 ? "ab".repeat(32) : null,
	};
	return { attemptId: `attempt:${seed}-${index}`, binding, bindingHash: deriveBindingHash(key, binding) };
}

function corpus(seed: string, key: Buffer, count: number, offset = 0): Signed[] {
	return Array.from({ length: count }, (_v, i) => receipt(seed, key, offset + i));
}

function bindingsOf(signed: Signed[]): Map<string, BindingDescriptor> {
	const map = new Map<string, BindingDescriptor>();
	for (const entry of signed) map.set(entry.attemptId, entry.binding);
	return map;
}

function receiptsOf(signed: Signed[]): BindingReceipt[] {
	return signed.map((entry) => ({ attemptId: entry.attemptId, bindingHash: entry.bindingHash }));
}

/** A legacy raw credential with bytes that are NOT valid UTF-8 (like the real ones). */
function legacyRawKey(): Buffer {
	const raw = Buffer.concat([Buffer.from([0x3e, 0x55, 0xef, 0xbf, 0xbd]), randomBytes(27)]);
	// Guarantee at least one byte the lossy read must replace.
	raw[10] = 0xff;
	raw[20] = 0x80;
	return raw;
}

/** A versioned credential holding 32 random key bytes, exactly as rotation writes it. */
function versionedCredential(key: Buffer): Buffer {
	return Buffer.concat([
		Buffer.from("MAAT-KEY/1 hex\n", "ascii"),
		Buffer.from(key.toString("hex"), "ascii"),
		Buffer.from("\n"),
	]);
}

function source(label: string, raw: Buffer) {
	return { label, raw, parsed: parseIdentityCredential(raw) };
}

describe("Stage 2D per-receipt binding attribution", () => {
	it("(1) a MIXED corpus (legacy + byte-exact) verifies and reports each rule's share", () => {
		const raw = legacyRawKey();
		const legacyKey = Buffer.from(raw.toString("utf8").trim(), "utf8");
		const exactKey = parseIdentityCredential(raw).key;
		expect(legacyKey.equals(exactKey)).toBe(false); // a genuinely lossy credential

		const legacyReceipts = corpus("legacy", legacyKey, 5);
		const exactReceipts = corpus("exact", exactKey, 2, 100);
		const all = [...legacyReceipts, ...exactReceipts];

		const attribution = attributeBindingReceipts([source("live:legacy", raw)], receiptsOf(all), bindingsOf(all));

		expect(attribution.ok).toBe(true);
		expect(attribution.problems).toEqual([]);
		expect(attribution.attributed).toBe(7);
		expect(attribution.unexplained).toBe(0);
		expect(attribution.ambiguous).toBe(0);
		expect(attribution.tally).toEqual([
			{ rule: BINDING_RULE_LEGACY, receipts: 5 },
			{ rule: BINDING_RULE_BYTE_EXACT, receipts: 2 },
		]);
		expect(attribution.report).toContain(`${BINDING_RULE_LEGACY}=5`);
		expect(attribution.report).toContain(`${BINDING_RULE_BYTE_EXACT}=2`);
		// Each attempt is attributed to the rule that actually produced it.
		expect(attribution.byAttempt.get(legacyReceipts[0].attemptId)?.rule).toBe(BINDING_RULE_LEGACY);
		expect(attribution.byAttempt.get(exactReceipts[0].attemptId)?.rule).toBe(BINDING_RULE_BYTE_EXACT);
	});

	it("(2) a VERSIONED credential decodes through the shared parser and only the versioned rule applies", () => {
		const key = randomBytes(32);
		const raw = versionedCredential(key);
		const parsed = parseIdentityCredential(raw);
		expect(parsed.versioned).toBe(true);
		expect(parsed.encoding).toBe("hex");
		expect(parsed.key.equals(key)).toBe(true);

		const signed = corpus("versioned", parsed.key, 3);
		const attribution = attributeBindingReceipts(
			[source("live:versioned", raw)],
			receiptsOf(signed),
			bindingsOf(signed),
		);
		expect(attribution.ok).toBe(true);
		expect(attribution.tally).toEqual([{ rule: BINDING_RULE_VERSIONED, receipts: 3 }]);
		expect(attribution.candidates).toHaveLength(1);
		expect(attribution.candidates[0].fingerprint).toBe(secretFingerprint(key));

		// The raw-bytes rules are NOT offered for a text credential: a receipt keyed
		// with the FILE TEXT (what the old byte_exact rule would have produced) is
		// explained by nothing and must stop the run.
		const asTextKey = corpus("asttext", Buffer.from(raw.toString("utf8").trim(), "utf8"), 1, 200);
		const mixed = [...signed, ...asTextKey];
		const refused = attributeBindingReceipts([source("live:versioned", raw)], receiptsOf(mixed), bindingsOf(mixed));
		expect(refused.ok).toBe(false);
		expect(refused.unexplained).toBe(1);
		expect(refused.attributed).toBe(3);
		expect(refused.problems.join(" ")).toContain("NO lawful key derivation");
	});

	it("(3) a retired ARCHIVE keeps pre-rotation receipts verifiable next to the live versioned key", () => {
		const retiredRaw = legacyRawKey();
		const retiredLegacyKey = Buffer.from(retiredRaw.toString("utf8").trim(), "utf8");
		const liveKey = randomBytes(32);
		const liveRaw = versionedCredential(liveKey);

		const old = corpus("old", retiredLegacyKey, 4);
		const fresh = corpus("new", liveKey, 2, 300);
		const all = [...old, ...fresh];

		const attribution = attributeBindingReceipts(
			[source("live:versioned", liveRaw), source("archive:ka2.identity.broker_store.pre-rotation", retiredRaw)],
			receiptsOf(all),
			bindingsOf(all),
		);
		expect(attribution.ok).toBe(true);
		expect(attribution.attributed).toBe(6);
		expect(attribution.tally).toEqual([
			{ rule: BINDING_RULE_LEGACY, receipts: 4 },
			{ rule: BINDING_RULE_VERSIONED, receipts: 2 },
		]);
		// Sources are reported (paths/labels only, never key bytes).
		expect(attribution.candidates.flatMap((c) => c.sources)).toContain(
			"archive:ka2.identity.broker_store.pre-rotation",
		);

		// Drop the archive: the same corpus is now 4/6 explained, and that is a REFUSAL.
		const withoutArchive = attributeBindingReceipts(
			[source("live:versioned", liveRaw)],
			receiptsOf(all),
			bindingsOf(all),
		);
		expect(withoutArchive.ok).toBe(false);
		expect(withoutArchive.unexplained).toBe(4);
	});

	it("(4) a receipt NO rule reproduces is a hard stop", () => {
		const raw = legacyRawKey();
		const exactKey = parseIdentityCredential(raw).key;
		const good = corpus("good", exactKey, 2);
		const forged = receipt("forged", randomBytes(32), 900);
		const all = [...good, forged];

		const attribution = attributeBindingReceipts([source("live:legacy", raw)], receiptsOf(all), bindingsOf(all));
		expect(attribution.ok).toBe(false);
		expect(attribution.unexplained).toBe(1);
		expect(attribution.attributed).toBe(2);
		expect(attribution.problems.join(" ")).toContain("reproduced by NO lawful key derivation");
	});

	it("(5) a receipt explained by MORE THAN ONE distinct key is a hard stop", () => {
		// Two candidates that would both explain a receipt cannot arise from real
		// HMAC collisions, so the guard is pinned directly at the attribution layer
		// with a deliberately aliased candidate list (same key twice, different
		// fingerprints would be a bug — here: two entries, both matching).
		const key = randomBytes(32);
		const signed = corpus("ambiguous", key, 1);
		const aliased = [
			{
				rule: BINDING_RULE_LEGACY,
				rules: [BINDING_RULE_LEGACY],
				key,
				fingerprint: "aaaa000000000001",
				sources: ["live"],
			},
			{
				rule: BINDING_RULE_VERSIONED,
				rules: [BINDING_RULE_VERSIONED],
				key,
				fingerprint: "aaaa000000000002",
				sources: ["live"],
			},
		];
		const attribution = attributeReceiptsToCandidates(aliased, receiptsOf(signed), bindingsOf(signed));
		expect(attribution.ok).toBe(false);
		expect(attribution.ambiguous).toBe(1);
		expect(attribution.attributed).toBe(0);
		expect(attribution.problems.join(" ")).toContain("more than one key derivation");
	});

	it("(6) several rule names resolving to the SAME key bytes are ONE derivation", () => {
		// A plain-ASCII legacy credential with no trailing whitespace: trim() changes
		// nothing, so legacy and byte-exact resolve to the same key. That is not
		// ambiguity — it is one key reachable by two names, counted once.
		const asciiKey = Buffer.from("pilot-ascii-identity-secret-0123456789", "utf8");
		const raw = asciiKey;
		const parsed = parseIdentityCredential(raw);
		const candidates = bindingKeyCandidates([source("live:ascii", raw)]);
		expect(candidates).toHaveLength(1);
		expect(candidates[0].rules).toEqual([BINDING_RULE_LEGACY, BINDING_RULE_BYTE_EXACT]);
		expect(candidates[0].key.equals(parsed.key)).toBe(true);

		const signed = corpus("ascii", parsed.key, 2);
		const attribution = attributeBindingReceipts([source("live:ascii", raw)], receiptsOf(signed), bindingsOf(signed));
		expect(attribution.ok).toBe(true);
		expect(attribution.ambiguous).toBe(0);
		expect(attribution.attributed).toBe(2);
		expect(attribution.tally).toHaveLength(1);
		expect(attribution.tally[0].rule).toBe(`${BINDING_RULE_LEGACY}+${BINDING_RULE_BYTE_EXACT}`);
		expect(attribution.tally[0].receipts).toBe(2);
	});

	it("(7) a receipt whose attempt has no EOJ binding is torn provenance, not a match", () => {
		const raw = legacyRawKey();
		const key = parseIdentityCredential(raw).key;
		const signed = corpus("torn", key, 2);
		const bindings = bindingsOf(signed);
		bindings.delete(signed[1].attemptId);
		const attribution = attributeBindingReceipts([source("live:legacy", raw)], receiptsOf(signed), bindings);
		expect(attribution.ok).toBe(false);
		expect(attribution.orphaned).toBe(1);
		expect(attribution.problems.join(" ")).toContain("torn provenance");
	});
});
