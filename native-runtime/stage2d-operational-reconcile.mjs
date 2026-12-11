#!/usr/bin/env node
/**
 * Stage 2D — ROOT-SIDE operational reconciliation CLI (D10 apply path).
 *
 * WHAT THIS IS
 *   The one privileged, operator-run step that closes the ka2 pilot's fenced
 *   `tool.write_file` generations by WIRING the accepted Stage 2C reconciler
 *   (`pilot.reconciliation.reconcile`) against the live journals. It does not
 *   invent an authority: it loads the root-owned reconciler membership
 *   (`/etc/maat/reconciler.json` + `/var/lib/maat/secrets/reconciler-secret`),
 *   builds the REAL `createPilotComposition` on the live state root, and uses
 *   only its lawful surface.
 *
 * THE ONLY WRITES IT MAY CAUSE
 *   * one EOJ `reconciled` line per identity (the reconciler's single write,
 *     D10) — which the EOJ projects into the ARJ as its attested `outcome_ref`
 *     index line;
 *   * one ARJ `resolve` line per identity with terminalClass `closed_absent`.
 *   It never rewrites, truncates or deletes a journal byte, never calls
 *   `resolve()` directly, never clears a fence by hand, and never mints an
 *   attestation outside `Reconciler.reconcile()` (HMAC over the canonical
 *   payload with the root-only key).
 *
 * WHAT IT REFUSES TO DO (hard stop, exit 2, nothing further reconciled)
 *   * any identity whose LIVE ORACLE VERDICT is not ABSENT — i.e. the target
 *     path exists, or a file whose content hashes to the declared sha256
 *     exists anywhere under the agent tree;
 *   * any identity whose evidence chain is not exactly the three broker
 *     receipts (authorized -> effect_invoked -> effect_unverified:
 *     independent_oracle_negative) chained by previousHash and bound to the
 *     same attempt / binding / argument hash as the reservation;
 *   * any refusal from the reconciler, the EOJ attestation verifier, or the
 *     ARJ resolve projection.
 *
 * USAGE (all modes require uid 0 — the state root and the config are root-only)
 *   node native-runtime/stage2d-operational-reconcile.mjs --verify-config
 *   node native-runtime/stage2d-operational-reconcile.mjs --plan
 *   node native-runtime/stage2d-operational-reconcile.mjs --apply
 *   node native-runtime/stage2d-operational-reconcile.mjs --verify
 *   node native-runtime/stage2d-operational-reconcile.mjs --verify-corpus
 *
 *   --plan    read-only: verify both journal chains + the evidence chain, select
 *             the trailing fenced generations, run the live oracle on each, and
 *             assert BOTH journals are byte-identical afterwards (write-free).
 *   --apply   byte-exact backups + sha before/after, then one identity at a
 *             time through pilot.reconciliation.reconcile(), then the full
 *             write-free post-verification (as --verify).
 *   --verify  re-run the post-verification only (no writes at all).
 *   --verify-corpus  read-only historical verifiability: verify the three chains,
 *             attribute EVERY receipt in the evidence journal to exactly one
 *             lawful key derivation (live credential + retired archives), print
 *             the per-rule tally, and assert both journals are byte-identical.
 *             It deliberately makes no claim about which generation set is in
 *             scope (that is --plan/--apply) — it answers one question: are the
 *             receipts this journal already holds still independently verifiable?
 */
import { createHash, randomBytes } from "node:crypto";
import {
	chmodSync,
	copyFileSync,
	existsSync,
	lstatSync,
	mkdirSync,
	readdirSync,
	readFileSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";

// ---------------------------------------------------------------------------
// fixed, operator-owned locations (never derived from model text or argv)
// ---------------------------------------------------------------------------
const REPO = resolve(new URL("..", import.meta.url).pathname);
const DIST = process.env.MAAT_RUNTIME_DIST?.trim() || join(REPO, "packages/coding-agent/dist");

const STATE_ROOT = "/var/lib/maat/state/ka2";
const AGENT_ROOT = "/var/lib/maat/agents/ka2";
const AGENT_NAME = "ka2";
const WORKSPACE = join(AGENT_ROOT, "work");
/** The declared intended-consequence path every scoped generation names. */
const TARGET_PATH = join(WORKSPACE, "ka2-note-1.md");
const JOURNAL_DIR = join(STATE_ROOT, "journals");
const ARJ_PATH = join(JOURNAL_DIR, "stage2c-arj.jsonl");
const EOJ_PATH = join(JOURNAL_DIR, "stage2c-eoj.jsonl");
const ARJ_MARKERS = `${ARJ_PATH}.commit-markers`;
const EOJ_MARKERS = `${EOJ_PATH}.commit-markers`;
const STATUS_PATH = join(STATE_ROOT, "evidence/pilot-execution-status.jsonl");
const EVIDENCE_PATH = join(STATE_ROOT, "evidence/pilot-evidence.jsonl");
const IDENTITY_FILE = join(STATE_ROOT, "secrets/ka2.identity");
/**
 * Where the rotation procedure keeps the byte-exact pre-rotation credentials
 * (`<root>/<stamp>/<agent>/<agent>.identity.<role>.pre-rotation`, root-only).
 * Those archives are what keep receipts written under a RETIRED key verifiable
 * after the live credential rotates. Overridable only to point at a different
 * root-only archive root; the ownership/mode checks below are not overridable.
 */
const IDENTITY_ARCHIVE_ROOT = process.env.MAAT_IDENTITY_ARCHIVE_DIR?.trim() || "/var/lib/maat/secrets/rotation-archive";
const BACKUP_ROOT = join(STATE_ROOT, "backups");

/** The live agent plane's actor (must match the reserve records we reconcile). */
const ACTOR = "ka2-master-researcher";
/** Hard invariant: exactly this many fenced generations are in scope. */
const EXPECTED_IDENTITIES = 8;
/** Hard invariant: their ARJ sequence span is the trailing window. */
const EXPECTED_SEQ_SPAN = [303, 342];

const RECEIPT_AUTHORIZED = { outcome: "authorized", reason: "stage2c_execute_authorized" };
const RECEIPT_INVOKED = { outcome: "effect_invoked", reason: "stage2c_handler_completed" };
const RECEIPT_UNVERIFIED = {
	outcome: "effect_unverified",
	reason: "stage2c_effect_unverified:independent_oracle_negative",
};

// ---------------------------------------------------------------------------
// tiny helpers
// ---------------------------------------------------------------------------
const HEX64 = /^[0-9a-f]{64}$/;
const nowIso = () => new Date().toISOString();
const sha256File = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");
const short = (value, n = 12) => (typeof value === "string" ? value.slice(0, n) : String(value));

function fail(message) {
	console.error(`REFUSED: ${message}`);
	process.exit(2);
}

function requireRoot() {
	if (typeof process.getuid !== "function" || process.getuid() !== 0) {
		fail("this CLI must run as uid 0 (root) — the state root and reconciler config are root-only");
	}
}

// ---------------------------------------------------------------------------
// RECEIPT-BINDING DERIVATION — reproduced from the code, never approximated
// ---------------------------------------------------------------------------
/**
 * Every Stage 2C governed-execution receipt carries a `bindingHash`. This CLI
 * must reproduce the derivation the PRODUCING plane used, EXACTLY, or refuse to
 * reconcile. What the code says (read at the cited lines, not guessed):
 *
 *   1. `packages/coding-agent/src/governance/index.ts:362`
 *        deriveEvidenceBindingHash(secret, binding)
 *          = HMAC-SHA256(secret, [binding.actionId, binding.correlationId,
 *                                 binding.argumentHash, binding.signature ?? ""]
 *                          .join("\n"))
 *      — four fields, in that order, newline-joined, signature last (empty
 *      string when absent). Nothing else (no nonce, actorId, epoch, attemptId).
 *      That message is FIXED for the life of the format and is reproduced by
 *      `bindingMessage` / `deriveBindingHash` in
 *      `src/governance/identity-binding-rules.ts`.
 *
 *   2. `src/governance/stage2c-execution.ts:230` calls it with
 *      `this.options.identitySecret` and `descriptor.binding`, and line 204
 *      writes `JSON.stringify(descriptor.binding)` into the EOJ as
 *      `bindingReference`. So the binding the CLI reads back out of the EOJ is
 *      byte-identical to the object that was signed: same actionId,
 *      correlationId, argumentHash, signature.
 *
 *   3. `src/maat/pilot-composition.ts:1043` builds that layer with
 *      `identitySecret: options.identitySecret`, which `src/core/sdk.ts` fills
 *      from the credential at `MAAT_PILOT_SECRET_FILE`; `/opt/maat/agent/run-agent.sh`
 *      sets that to the agent's LoadCredential identity (the same bytes as
 *      `$STATE/secrets/ka2.identity`, the file this CLI reads).
 *
 * THE DIVERGENCE IS THE KEY, NOT THE MESSAGE — and the KEY HAS CHANGED MORE THAN
 * ONCE. When the oldest receipts were written the deployed build read that
 * credential with `readFileSync(path,"utf8").trim()` (`/opt/maat/app/dist/core/sdk.js:249`,
 * and pre-fix `src/core/sdk.ts`). `*.identity` was 32 bytes of RAW key material,
 * so that read substituted U+FFFD for every invalid byte and re-encoded the
 * STRING: 32 raw bytes became 56 key bytes carrying 12 replacement characters.
 * The fixed source (`governance/identity-credential.ts` `readIdentityKeyFile`)
 * keys the RAW bytes instead, and a credential rotated since then is the
 * EXPLICIT versioned form `MAAT-KEY/1 hex`, whose key is the DECODED payload.
 *
 * So a journal written across both fixes is MIXED by construction, and demanding
 * one rule for the whole corpus would refuse to verify this system's own
 * history — a false negative, not a safety property. What is enforced instead is
 * PER-RECEIPT ATTRIBUTION (see `src/governance/identity-binding-rules.ts`):
 *
 *   * candidate derivations are built from every credential the operator put in
 *     evidence — the LIVE credential through the shared parser
 *     (`parseIdentityCredential`, the same function the agent plane's
 *     `readIdentityKeyFile` wraps, and the byte-for-byte twin of the broker's
 *     `parse_identity_credential`), plus each RETIRED pre-rotation archive the
 *     rotation procedure wrote;
 *   * every receipt that carries a `bindingHash` must be reproduced by EXACTLY
 *     ONE candidate: zero matches is a hard stop, and so is more than one
 *     DISTINCT key. (Several rule names resolving to the same key bytes are one
 *     derivation, counted once — otherwise a plain-ASCII legacy credential would
 *     "ambiguously" match itself.)
 *   * the tally is REPORTED, e.g. legacy=204, byte_exact=3, versioned=3, so the
 *     operator sees the history the journal actually has.
 *
 * The check is never relaxed to obtain a pass: a receipt that no lawful rule
 * reproduces still stops the run, and what is accepted is an exact HMAC over the
 * four binding halves under a key derived from a real, root-owned credential file
 * by a rule this repository implements.
 */
/** attemptId -> the binding object exactly as the producing plane serialized it. */
function attemptBindings(eoj) {
	const bindings = new Map();
	for (const record of eoj) {
		if (record.kind !== "attempt_started") continue;
		let parsed;
		try {
			parsed = JSON.parse(String(record.bindingReference ?? ""));
		} catch {
			continue;
		}
		if (parsed && typeof parsed.actionId === "string" && typeof parsed.argumentHash === "string") {
			bindings.set(record.attemptId, parsed);
		}
	}
	return bindings;
}

// ---------------------------------------------------------------------------
// credential sources — the live credential + the retired archives
// ---------------------------------------------------------------------------
/**
 * Every credential file this verifier may derive a key from, each through the
 * SHARED parser (never a local re-implementation of the format).
 *
 * The archive is not an arbitrary directory: the rotation procedure creates it
 * root-owned 0700 with 0600 member files, so a member that is not root-owned, is
 * a symlink, is group/world reachable, or is hard-linked is a REFUSAL rather
 * than a skipped file. Accepting a credential file somebody else can rewrite
 * would be accepting a key somebody else can choose.
 */
function credentialSources(parseIdentityCredential) {
	const sources = [];
	const read = (label, path) => {
		let raw;
		try {
			raw = readFileSync(path);
		} catch (error) {
			fail(`credential ${label} is unreadable: ${error instanceof Error ? error.message : String(error)}`);
		}
		let parsed;
		try {
			parsed = parseIdentityCredential(raw);
		} catch (error) {
			// The parser's messages name a code and a structural fault, never bytes.
			fail(`credential ${label} was REFUSED by the shared parser: ${error instanceof Error ? error.message : String(error)}`);
		}
		return { label, raw, parsed };
	};

	// 1. the live credential the agent signs with today
	sources.push(read(`live:${IDENTITY_FILE}`, IDENTITY_FILE));

	// 2. retired credentials, byte-exact and root-only by construction
	if (!existsSync(IDENTITY_ARCHIVE_ROOT)) {
		console.warn(
			`note: no identity archive at ${IDENTITY_ARCHIVE_ROOT} — only the live credential is in evidence ` +
				`(receipts written under a retired key would now be unexplained, and that is a refusal, not a pass)`,
		);
		return sources;
	}
	const rootStat = lstatSync(IDENTITY_ARCHIVE_ROOT);
	if (!rootStat.isDirectory() || rootStat.isSymbolicLink() || rootStat.uid !== 0 || (rootStat.mode & 0o077) !== 0) {
		fail(
			`identity archive root ${IDENTITY_ARCHIVE_ROOT} must be a real directory owned by uid 0 with no group/world ` +
				`access (saw uid ${rootStat.uid} mode ${(rootStat.mode & 0o777).toString(8)})`,
		);
	}
	const suffix = ".pre-rotation";
	for (const stamp of readdirSync(IDENTITY_ARCHIVE_ROOT).sort()) {
		const agentDir = join(IDENTITY_ARCHIVE_ROOT, stamp, AGENT_NAME);
		let stat;
		try {
			stat = lstatSync(agentDir);
		} catch {
			continue;
		}
		if (!stat.isDirectory() || stat.isSymbolicLink()) continue;
		for (const name of readdirSync(agentDir).sort()) {
			if (!name.startsWith(`${AGENT_NAME}.identity.`) || !name.endsWith(suffix)) continue;
			const path = join(agentDir, name);
			const member = lstatSync(path);
			const mode = member.mode & 0o777;
			if (!member.isFile() || member.isSymbolicLink()) fail(`archive member ${path} is not a regular file`);
			if (member.uid !== 0) fail(`archive member ${path} is not owned by uid 0 (uid ${member.uid})`);
			if ((mode & 0o077) !== 0) fail(`archive member ${path} is reachable by group/world (mode ${mode.toString(8)})`);
			if (member.nlink !== 1) fail(`archive member ${path} has ${member.nlink} hard links`);
			sources.push(read(`archive:${path}`, path));
		}
	}
	return sources;
}

/**
 * Attribute EVERY receipt in the corpus to exactly one lawful derivation, prove
 * it, and refuse on zero or multiple matches. Never "use whichever passes".
 */
function resolveBindingDerivation(mod, sources, eoj, receipts) {
	const bindings = attemptBindings(eoj);
	const bound = receipts.filter((r) => typeof r.bindingHash === "string" && HEX64.test(r.bindingHash));
	if (bound.length === 0) fail("no evidence receipt carries a bindingHash — the derivation cannot be reproduced");
	const attribution = mod.attributeBindingReceipts(sources, bound, bindings);
	console.log(`receipt attribution: ${attribution.report}`);
	for (const row of attribution.tally) console.log(`  rule ${row.rule.padEnd(36)} ${row.receipts} receipt(s)`);
	for (const row of attribution.candidates) {
		console.log(`  key  ${row.fingerprint}  rule=${row.rule}  sources=${row.sources.join(", ")}`);
	}
	if (attribution.unexplained > 0) {
		fail(
			`${attribution.unexplained} receipt(s) are reproduced by NO lawful key derivation ` +
				`(candidates: ${attribution.candidates.map((c) => `${c.rule}/${c.fingerprint}`).join(", ") || "none"}) ` +
				`— a receipt no rule explains is never accepted`,
		);
	}
	if (!attribution.ok) fail(`receipt attribution is NOT lawful: ${attribution.problems.join("; ")}`);
	return { ...attribution, bindings, receiptsVerified: attribution.attributed };
}

/** Tolerant JSONL reader: an unterminated trailing line is not yet durable. */
function readJsonl(path) {
	if (!existsSync(path)) return [];
	const raw = readFileSync(path, "utf8");
	const lines = raw.split("\n");
	const out = [];
	for (let i = 0; i < lines.length; i += 1) {
		const line = lines[i];
		if (!line.trim()) continue;
		const last = i === lines.length - 1;
		try {
			out.push(JSON.parse(line));
		} catch (error) {
			if (last) break; // torn/partial tail: not part of the durable chain
			throw new Error(`${path}:${i + 1} is malformed JSON: ${error.message}`);
		}
	}
	return out;
}

/** Every regular file under `root` (symlinks are never followed or hashed). */
function walkFiles(root, out = []) {
	let entries;
	try {
		entries = readdirSync(root, { withFileTypes: true });
	} catch {
		return out;
	}
	for (const entry of entries) {
		const path = join(root, entry.name);
		if (entry.isSymbolicLink()) continue;
		if (entry.isDirectory()) walkFiles(path, out);
		else if (entry.isFile()) out.push(path);
	}
	return out;
}

// ---------------------------------------------------------------------------
// live effect oracle — the ONLY source of the "absent" verdict
// ---------------------------------------------------------------------------
/**
 * Verdict for one declared sha256:
 *   absent                     target path missing AND no file under the agent
 *                              tree has content hashing to the declared sha
 *   present_target_exists      the target path itself exists (any content)
 *   present_content_elsewhere  the declared bytes exist under another name
 * Non-`absent` is a HARD STOP: a present effect must never be labelled absent.
 */
function liveOracleVerdict(declaredSha) {
	if (!HEX64.test(String(declaredSha))) return { verdict: "declared_sha_invalid", detail: declaredSha };
	let targetExists = false;
	try {
		targetExists = lstatSync(TARGET_PATH).isFile();
	} catch {
		targetExists = false;
	}
	if (targetExists) {
		const actual = sha256File(TARGET_PATH);
		return {
			verdict: "present_target_exists",
			detail: `target exists with sha256 ${actual}`,
			targetSha256: actual,
		};
	}
	const hits = [];
	for (const path of walkFiles(AGENT_ROOT)) {
		let digest;
		try {
			digest = sha256File(path);
		} catch {
			continue;
		}
		if (digest === declaredSha) hits.push(path);
	}
	if (hits.length > 0) {
		return { verdict: "present_content_elsewhere", detail: `declared bytes found at ${hits.join(", ")}` };
	}
	return { verdict: "absent", detail: `no file under ${AGENT_ROOT} hashes to the declared sha` };
}

// ---------------------------------------------------------------------------
// journal / evidence reading (read-only; the journal classes do the writes)
// ---------------------------------------------------------------------------
function eojByAttempt(eoj, attemptId) {
	return eoj.filter((record) => record.attemptId === attemptId);
}

function arjByIdentity(arj, logicalIdentity) {
	return arj.filter((record) => record.logicalIdentity === logicalIdentity);
}

/**
 * Select the trailing FENCED generations: a generation is fenced when its ARJ
 * has no `resolve` line and its EOJ tail is `attempt_uncertain`. Ordered by
 * their last ARJ sequence, newest first; the window is asserted, not trusted.
 */
function selectFencedGenerations(arj, eoj) {
	const byIdentity = new Map();
	for (const record of arj) {
		if (!record.logicalIdentity) continue;
		const entry = byIdentity.get(record.logicalIdentity) ?? { lastSeq: 0, hasResolve: false, reserve: undefined };
		entry.lastSeq = Math.max(entry.lastSeq, record.sequence ?? 0);
		if (record.kind === "resolve") entry.hasResolve = true;
		if (record.kind === "reserve") entry.reserve = record;
		byIdentity.set(record.logicalIdentity, entry);
	}
	const fenced = [];
	for (const [logicalIdentity, entry] of byIdentity) {
		if (entry.hasResolve) continue;
		if (!entry.reserve) continue;
		const attemptId = entry.reserve.attemptId;
		const own = eojByAttempt(eoj, attemptId);
		if (own.length === 0) continue;
		const tail = own[own.length - 1];
		if (tail.kind !== "attempt_uncertain") continue;
		fenced.push({
			logicalIdentity,
			attemptId,
			reserve: entry.reserve,
			firstSeq: entry.reserve.sequence,
			lastSeq: entry.lastSeq,
			eojTailSeq: tail.sequence,
		});
	}
	fenced.sort((a, b) => b.lastSeq - a.lastSeq);
	return fenced;
}

/** Load one identity's declared sha256 + the three broker receipts, strictly. */
function loadEvidenceFor(identity, statusRecords, receipts) {
	const problems = [];
	const status = statusRecords.filter(
		(record) => record.logicalIdentity === identity.logicalIdentity && record.attemptId === identity.attemptId,
	);
	if (status.length === 0) problems.push("no pilot-execution-status record for this identity/attempt");
	const observed = status.map((record) => record.observed).filter(Boolean);
	const declaredShas = [...new Set(observed.map((o) => o.intendedSha256).filter((v) => typeof v === "string"))];
	if (declaredShas.length !== 1) problems.push(`ambiguous declared sha256 set (${declaredShas.length})`);
	const declaredSha = declaredShas[0];
	if (!HEX64.test(String(declaredSha))) problems.push("declared sha256 is not 64 lowercase hex");
	const paths = [...new Set(observed.map((o) => o.path).filter((v) => typeof v === "string"))];
	if (paths.length !== 1) problems.push(`ambiguous declared path set (${paths.join(",")})`);
	if (paths[0] !== TARGET_PATH) problems.push(`declared path ${paths[0]} is not the scoped target ${TARGET_PATH}`);
	const bindings = status
		.map((record) => record.authorization?.binding?.sha256)
		.filter((value) => typeof value === "string");
	for (const binding of bindings) {
		if (binding !== declaredSha) problems.push(`authorization binding sha256 ${binding} != declared ${declaredSha}`);
	}

	const mine = receipts.filter((receipt) => receipt.attemptId === identity.attemptId);
	const pick = (want) => mine.filter((r) => r.outcome === want.outcome && r.reason === want.reason);
	const authorized = pick(RECEIPT_AUTHORIZED);
	const invoked = pick(RECEIPT_INVOKED);
	const unverified = pick(RECEIPT_UNVERIFIED);
	if (authorized.length !== 1) problems.push(`expected exactly 1 authorized receipt, found ${authorized.length}`);
	if (invoked.length !== 1) problems.push(`expected exactly 1 effect_invoked receipt, found ${invoked.length}`);
	if (unverified.length !== 1) problems.push(`expected exactly 1 oracle-negative receipt, found ${unverified.length}`);

	let refs = [];
	if (problems.length === 0) {
		const [a] = authorized;
		const [b] = invoked;
		const [c] = unverified;
		refs = [a.hash, b.hash, c.hash];
		for (const ref of refs) if (!HEX64.test(String(ref))) problems.push(`receipt hash ${ref} is not 64 hex`);
		if (new Set(refs).size !== 3) problems.push("receipt hashes are not distinct");
		// The three receipts must be CONSECUTIVE records of the signed chain.
		if (b.previousHash !== a.hash) problems.push("effect_invoked does not chain onto authorized");
		if (c.previousHash !== b.hash) problems.push("oracle-negative does not chain onto effect_invoked");
		// ... and bound to this attempt, this binding, this argument. The receipt
		// must name the SAME action/correlation/argument as the EOJ binding, and
		// its bindingHash must equal the HMAC this CLI DERIVES over that binding
		// (see resolveBindingDerivation) — never merely equal a sibling value.
		for (const receipt of [a, b, c]) {
			if (receipt.logicalIdentity !== identity.logicalIdentity) problems.push("receipt logicalIdentity mismatch");
			if (receipt.attemptId !== identity.attemptId) problems.push("receipt attemptId mismatch");
			if (receipt.actionId !== identity.binding.actionId)
				problems.push("receipt actionId does not match the EOJ binding");
			if (receipt.correlationId !== identity.binding.correlationId)
				problems.push("receipt correlationId does not match the EOJ binding");
			if (receipt.argumentHash !== identity.binding.argumentHash)
				problems.push("receipt argumentHash does not match the EOJ binding");
			if (receipt.bindingHash !== identity.reserveBindingHash)
				problems.push(
					`receipt bindingHash ${short(receipt.bindingHash)} does not match the derived ` +
						`${short(identity.reserveBindingHash)} (rule ${identity.derivationRule})`,
				);
			if (receipt.argumentHash !== identity.reserve.argumentHash)
				problems.push("receipt argumentHash does not match the reservation");
		}
		const intended = String(b.intendedConsequence ?? "");
		if (!intended.includes(declaredSha)) problems.push("receipt intendedConsequence does not name the declared sha256");
		if (!intended.includes(TARGET_PATH)) problems.push("receipt intendedConsequence does not name the scoped target");
	}
	return { problems, declaredSha, refs, status };
}

// ---------------------------------------------------------------------------
// modes
// ---------------------------------------------------------------------------
async function buildContext() {
	const { loadTrustedReconciliation } = await import(join(DIST, "maat/reconciliation-config.js"));
	const { readIdentityKeyFile, parseIdentityCredential, secretFingerprint } = await import(
		join(DIST, "governance/identity-credential.js")
	);
	const rules = await import(join(DIST, "governance/identity-binding-rules.js"));
	const { createPilotComposition } = await import(join(DIST, "maat/pilot-composition.js"));

	const trusted = loadTrustedReconciliation();
	if (!trusted.loaded || !trusted.reconciliation) {
		fail(
			`trusted reconciliation did not load (fail closed): ${trusted.warnings.join("; ") || "no detail"} ` +
				`[config=${trusted.source} secret=${trusted.secretSource}]`,
		);
	}
	const identityRaw = readFileSync(IDENTITY_FILE);
	const identityKey = readIdentityKeyFile(IDENTITY_FILE);
	if (!Buffer.isBuffer(identityKey) || identityKey.length === 0) {
		fail(`identity credential unusable at ${IDENTITY_FILE}`);
	}
	// One parser, two callers: the SIGNING key must be exactly what the agent
	// plane's own reader produces from these bytes, and the derivation candidates
	// must come from the same parse. A disagreement is a refusal, never a guess.
	const liveParsed = parseIdentityCredential(identityRaw);
	if (!liveParsed.key.equals(identityKey)) {
		fail(`readIdentityKeyFile and parseIdentityCredential disagree on ${IDENTITY_FILE} — refusing`);
	}

	const composition = createPilotComposition({
		actorId: ACTOR,
		identitySecret: identityKey,
		stateRoot: STATE_ROOT,
		workspace: WORKSPACE,
		reconciliation: trusted.reconciliation,
	});
	if (!composition.reconciliation) fail("composition did not expose a reconciliation authority");
	if (!composition.reconciliation.allowlisted(trusted.reconciliation.reconcilerId)) {
		fail("loaded reconcilerId is not allowlisted by its own composition (AT-06)");
	}
	console.log(
		`live credential: ${IDENTITY_FILE} (${liveParsed.versioned ? `versioned ${liveParsed.encoding}` : "legacy raw"}, ` +
			`${identityKey.length}-byte key, fp ${secretFingerprint(identityKey)}) — SIGNING key for anything this run appends`,
	);
	// Attribute every historical receipt to exactly one lawful derivation; the
	// keys themselves are only ever reported as fingerprints.
	const sources = credentialSources(parseIdentityCredential);
	const derivation = resolveBindingDerivation(rules, sources, readJsonl(EOJ_PATH), await composition.evidence.all());
	const identity = { key: identityKey, raw: identityRaw, parsed: liveParsed, derivation };
	return { trusted, composition, identity, derivation, rules };
}

async function verifyChains(ctx) {
	const { composition } = ctx;
	const arj = await composition.journals.reservation.verify();
	const eoj = await composition.journals.outcome.verify();
	const evidence = await composition.evidence.verify();
	for (const [name, result] of [
		["ARJ", arj],
		["EOJ", eoj],
		["evidence", evidence],
	]) {
		if (!result.valid) fail(`${name} chain is INVALID (broken at ${result.brokenAt ?? "?"}) — refusing to proceed`);
	}
	return {
		arj: { valid: arj.valid, records: arj.records, lastSequence: arj.lastValidSequence, lastHash: arj.lastHash },
		eoj: { valid: eoj.valid, records: eoj.records, lastSequence: eoj.lastValidSequence, lastHash: eoj.lastHash },
		evidence: { valid: evidence.valid, records: evidence.records },
	};
}

function loadLive() {
	const arj = readJsonl(ARJ_PATH);
	const eoj = readJsonl(EOJ_PATH);
	return { arj, eoj };
}

function scopedIdentities(arj, eoj) {
	const fenced = selectFencedGenerations(arj, eoj);
	if (fenced.length < EXPECTED_IDENTITIES) {
		fail(`expected at least ${EXPECTED_IDENTITIES} fenced generations, found ${fenced.length}`);
	}
	const scoped = fenced.slice(0, EXPECTED_IDENTITIES);
	const seqs = scoped.flatMap((g) => [g.firstSeq, g.lastSeq]);
	const min = Math.min(...seqs);
	const max = Math.max(...seqs);
	if (min !== EXPECTED_SEQ_SPAN[0] || max !== EXPECTED_SEQ_SPAN[1]) {
		fail(
			`trailing ${EXPECTED_IDENTITIES} fenced generations span ARJ seqs ${min}-${max}, expected ` +
				`${EXPECTED_SEQ_SPAN[0]}-${EXPECTED_SEQ_SPAN[1]} — refusing to reconcile an unexpected window`,
		);
	}
	// Journal order (oldest first) so the table reads chronologically.
	return scoped.reverse();
}

async function planMode(ctx) {
	requireRoot();
	const chains = await verifyChains(ctx);
	console.log("journal chains: OK", JSON.stringify(chains));

	const before = { arj: sha256File(ARJ_PATH), eoj: sha256File(EOJ_PATH) };
	const { arj, eoj } = loadLive();
	const scoped = scopedIdentities(arj, eoj);
	const receipts = await ctx.composition.evidence.all();
	const statusRecords = readJsonl(STATUS_PATH);

	const rows = [];
	for (const generation of scoped) {
		const identity = scopedIdentity(generation, ctx);
		const evidence = loadEvidenceFor(identity, statusRecords, receipts);
		const oracle = evidence.declaredSha ? liveOracleVerdict(evidence.declaredSha) : { verdict: "no_declared_sha" };
		rows.push({ identity, evidence, oracle });
		if (evidence.problems.length > 0) fail(`identity ${short(generation.logicalIdentity)}: ${evidence.problems.join("; ")}`);
	}
	printTable(
		"PLAN (no writes)",
		rows.map((row) => ({
			logicalIdentity: short(row.identity.logicalIdentity),
			attemptId: row.identity.attemptId,
			declaredSha256: row.evidence.declaredSha,
			verdict: row.oracle.verdict,
		})),
	);

	const after = { arj: sha256File(ARJ_PATH), eoj: sha256File(EOJ_PATH) };
	if (after.arj !== before.arj || after.eoj !== before.eoj) {
		fail(`--plan was NOT write-free: ARJ ${before.arj}->${after.arj} EOJ ${before.eoj}->${after.eoj}`);
	}
	const nonAbsent = rows.filter((row) => row.oracle.verdict !== "absent");
	if (nonAbsent.length > 0) {
		fail(
			`${nonAbsent.length} identity/identities are NOT confirmed absent by the live oracle: ` +
				nonAbsent.map((row) => `${short(row.identity.logicalIdentity)}=${row.oracle.verdict}`).join(", "),
		);
	}
	console.log(`plan: ${rows.length}/${EXPECTED_IDENTITIES} identities would be reconciled (all ABSENT)`);
	console.log(`plan: journals byte-identical (ARJ ${before.arj}, EOJ ${before.eoj})`);
}

/**
 * The binding object this attempt was authorized under, plus the bindingHash
 * DERIVED from it with the derivation the corpus ATTRIBUTED to this attempt —
 * the only accepted value. Attribution is per attempt: one journal can hold
 * receipts bound under a retired key and receipts bound under the live one, and
 * each must be checked under the key that actually produced it.
 */
function scopedIdentity(generation, ctx) {
	const binding = ctx.derivation.bindings.get(generation.attemptId);
	if (!binding) fail(`attempt ${generation.attemptId} has no readable EOJ bindingReference — refusing`);
	const attributed = ctx.derivation.byAttempt.get(generation.attemptId);
	if (!attributed) {
		fail(
			`attempt ${generation.attemptId} has no attributed key derivation — its receipts were not reproduced ` +
				`by any lawful rule, so nothing about it can be reconciled`,
		);
	}
	return {
		...generation,
		binding,
		derivationRule: attributed.rule,
		derivationFingerprint: attributed.fingerprint,
		reserveBindingHash: ctx.rules.deriveBindingHash(attributed.key, binding),
	};
}

async function applyMode(ctx) {
	requireRoot();
	const chains = await verifyChains(ctx);
	console.log("journal chains: OK", JSON.stringify(chains));

	const arjBeforeRaw = readFileSync(ARJ_PATH);
	const eojBeforeRaw = readFileSync(EOJ_PATH);
	const before = {
		arj: createHash("sha256").update(arjBeforeRaw).digest("hex"),
		eoj: createHash("sha256").update(eojBeforeRaw).digest("hex"),
	};
	console.log(`sha256 BEFORE  arj=${before.arj}  eoj=${before.eoj}`);

	// ---- byte-exact backups (verified, root-only dir) ---------------------
	const stamp = nowIso().replace(/[:.]/g, "").replace("Z", "Z");
	const backupDir = join(BACKUP_ROOT, `stage2d-reconcile-${stamp}`);
	mkdirSync(backupDir, { recursive: true, mode: 0o700 });
	const backups = [];
	for (const path of [ARJ_PATH, EOJ_PATH, ARJ_MARKERS, EOJ_MARKERS]) {
		if (!existsSync(path)) continue;
		const target = join(backupDir, path.split("/").pop());
		copyFileSync(path, target);
		chmodSync(target, 0o600);
		const src = sha256File(path);
		const dst = sha256File(target);
		if (src !== dst) fail(`backup of ${path} is not byte-exact (${src} != ${dst})`);
		backups.push({ path, backup: target, bytes: statSync(path).size, sha256: src });
	}
	writeFileSync(
		join(backupDir, "MANIFEST.json"),
		`${JSON.stringify({ createdAt: nowIso(), stateRoot: STATE_ROOT, backups, chains }, null, 2)}\n`,
		{ mode: 0o600 },
	);
	console.log(`backups: ${backupDir} (${backups.length} files, byte-exact verified)`);

	// ---- reconcile, ONE identity at a time --------------------------------
	const { arj, eoj } = loadLive();
	const scoped = scopedIdentities(arj, eoj);
	const statusRecords = readJsonl(STATUS_PATH);
	const preResolved = new Set(
		arj.filter((record) => record.kind === "resolve").map((record) => record.logicalIdentity),
	);

	const rows = [];
	const results = [];
	for (const [index, generation] of scoped.entries()) {
		const identity = scopedIdentity(generation, ctx);
		const evidence = loadEvidenceFor(identity, statusRecords, await ctx.composition.evidence.all());
		if (evidence.problems.length > 0) {
			finish(backupDir, before, rows, `identity ${short(generation.logicalIdentity)}: ${evidence.problems.join("; ")}`);
		}
		const oracle = liveOracleVerdict(evidence.declaredSha);
		if (oracle.verdict !== "absent") {
			printTable("APPLY (stopped)", rows);
			finish(
				backupDir,
				before,
				rows,
				`HARD STOP at identity ${index + 1}: live oracle verdict ${oracle.verdict} (${oracle.detail}) — a present effect is never closed absent`,
			);
		}

		const stateBefore = await ctx.composition.journals.reservation.stateFor(generation.logicalIdentity);
		if (stateBefore.state !== "released_pending_resolve") {
			finish(
				backupDir,
				before,
				rows,
				`HARD STOP at identity ${index + 1}: expected released_pending_resolve, got ${stateBefore.state}`,
			);
		}

		const result = await ctx.composition.reconciliation.reconcile({
			logicalIdentity: generation.logicalIdentity,
			attemptId: generation.attemptId,
			finding: "effect_confirmed_absent",
			authorization: "resolve_absent",
			evidenceRefs: evidence.refs,
		});
		if (!result.ok || result.terminalClass !== "closed_absent" || result.resolution !== "appended") {
			printTable("APPLY (stopped)", rows);
			finish(
				backupDir,
				before,
				rows,
				`HARD STOP at identity ${index + 1}: reconcile failed (stage=${result.stage} resolution=${result.resolution} message=${result.message ?? "-"})`,
			);
		}

		// Read the committed truth back — never trust the return value alone.
		const after = loadAfter(arj);
		const projection = after.find(
			(record) =>
				record.kind === "outcome_ref" &&
				record.eojKind === "reconciled" &&
				record.eojAttemptId === generation.attemptId,
		);
		const resolve = after.find((record) => record.kind === "resolve" && record.attemptId === generation.attemptId);
		const eojRecord = readJsonl(EOJ_PATH).find((record) => record.hash === result.eoj?.hash);
		const problems = [];
		if (!projection) problems.push("no attested outcome_ref projection");
		if (!resolve) problems.push("no resolve record");
		if (resolve && resolve.terminalClass !== "closed_absent") problems.push(`resolve class ${resolve.terminalClass}`);
		if (!eojRecord) problems.push("EOJ reconciled line not found by hash");
		let attestation;
		if (projection?.eojAttestation) {
			try {
				attestation = JSON.parse(projection.eojAttestation);
			} catch {
				problems.push("projection attestation is not JSON");
			}
		}
		if (attestation) {
			if (!HEX64.test(String(attestation.hmac))) problems.push("attestation hmac is not 64 hex");
			if (attestation.reconcilerId !== ctx.trusted.reconciliation.reconcilerId)
				problems.push(`attestation reconcilerId ${attestation.reconcilerId} is not the allowlisted id`);
			if (eojRecord && eojRecord.attestation !== projection.eojAttestation)
				problems.push("EOJ attestation differs from the ARJ projection");
			if (projection.eojRecordHash !== eojRecord?.hash) problems.push("projection eojRecordHash mismatch");
		}
		const stateAfter = await ctx.composition.journals.reservation.stateFor(generation.logicalIdentity);
		if (stateAfter.state !== "terminal_closed_absent") problems.push(`ARJ state ${stateAfter.state}`);
		if (problems.length > 0) {
			printTable("APPLY (stopped)", rows);
			finish(backupDir, before, rows, `HARD STOP at identity ${index + 1}: post-write verification failed: ${problems.join("; ")}`);
		}

		const row = {
			index: index + 1,
			logicalIdentity: generation.logicalIdentity,
			attemptId: generation.attemptId,
			declaredSha256: evidence.declaredSha,
			verdict: oracle.verdict,
			attestationId: attestation.hmac,
			attestation,
			eoj: { sequence: result.eoj.sequence, hash: result.eoj.hash },
			arj: {
				resolveSequence: resolve.sequence,
				projectionSequence: projection.sequence,
				terminalClass: resolve.terminalClass,
				state: stateAfter.state,
			},
			evidenceRefs: evidence.refs,
		};
		rows.push(row);
		results.push(row);
		console.log(
			`[${row.index}/${EXPECTED_IDENTITIES}] ${short(row.logicalIdentity)} verdict=absent ` +
				`attestation=${short(row.attestationId)} eoj=${row.eoj.sequence} state=${row.arj.state}`,
		);
	}

	printTable(
		"APPLIED",
		rows.map((row) => ({
			logicalIdentity: short(row.logicalIdentity),
			attemptId: row.attemptId,
			declaredSha256: row.declaredSha256,
			verdict: row.verdict,
			attestationId: row.attestationId,
			eojSeq: row.eoj.sequence,
			arjState: row.arj.state,
		})),
	);

	// ---- post-verification (same code path as --verify) --------------------
	const verification = await postVerify(ctx, results, preResolved);
	if (!verification.ok) finish(backupDir, before, rows, `post-verification failed: ${verification.problems.join("; ")}`);

	const afterShas = { arj: sha256File(ARJ_PATH), eoj: sha256File(EOJ_PATH) };
	console.log(`sha256 AFTER   arj=${afterShas.arj}  eoj=${afterShas.eoj}`);
	console.log(
		`sequence delta arj=${readJsonl(ARJ_PATH).length - 342} eoj=${readJsonl(EOJ_PATH).length - 136} ` +
			`(expected: +${EXPECTED_IDENTITIES * 2} ARJ [projection+resolve], +${EXPECTED_IDENTITIES} EOJ)`,
	);
	const report = {
		createdAt: nowIso(),
		mode: "apply",
		reconcilerId: ctx.trusted.reconciliation.reconcilerId,
		configSource: ctx.trusted.source,
		chains,
		journals: { before, after: afterShas },
		backupDir,
		rows,
		verification,
	};
	writeFileSync(join(backupDir, "REPORT.json"), `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 });
	console.log(`report: ${join(backupDir, "REPORT.json")}`);
	console.log("verification: OK — every identity terminal_closed_absent, probe reports generation_closed, no other generation closed");
}

function loadAfter(_arj) {
	return readJsonl(ARJ_PATH);
}

function finish(backupDir, before, rows, message) {
	const report = {
		createdAt: nowIso(),
		mode: "apply",
		status: "halted",
		reason: message,
		journals: { before, after: { arj: sha256File(ARJ_PATH), eoj: sha256File(EOJ_PATH) } },
		rows,
	};
	writeFileSync(join(backupDir, "REPORT.json"), `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 });
	console.error(`${message}\nreport: ${join(backupDir, "REPORT.json")}`);
	process.exit(2);
}

/** Write-free proof that a closed generation no longer reads as fenced. */
async function postVerify(ctx, rows, preResolved) {
	const problems = [];
	const arjNow = readJsonl(ARJ_PATH);
	const eojNow = readJsonl(EOJ_PATH);

	const arjShaBeforeProbe = sha256File(ARJ_PATH);
	const eojShaBeforeProbe = sha256File(EOJ_PATH);

	for (const row of rows) {
		const state = await ctx.composition.journals.reservation.stateFor(row.logicalIdentity);
		if (state.state !== "terminal_closed_absent") problems.push(`${short(row.logicalIdentity)}: state ${state.state}`);

		const resolves = arjNow.filter((r) => r.kind === "resolve" && r.logicalIdentity === row.logicalIdentity);
		if (resolves.length !== 1) problems.push(`${short(row.logicalIdentity)}: ${resolves.length} resolve records`);
		if (resolves[0] && resolves[0].terminalClass !== "closed_absent")
			problems.push(`${short(row.logicalIdentity)}: resolve class ${resolves[0].terminalClass}`);
		const projection = arjNow.find(
			(r) => r.kind === "outcome_ref" && r.eojKind === "reconciled" && r.eojAttemptId === row.attemptId,
		);
		if (!projection) problems.push(`${short(row.logicalIdentity)}: no reconciled projection`);
		else {
			const wire = JSON.parse(projection.eojAttestation ?? "{}");
			if (wire.hmac !== row.attestationId) problems.push(`${short(row.logicalIdentity)}: attestation id mismatch`);
		}
		const eojLine = eojNow.find((r) => r.kind === "reconciled" && r.attemptId === row.attemptId);
		if (!eojLine) problems.push(`${short(row.logicalIdentity)}: no EOJ reconciled line`);
		else if (eojLine.hash !== row.eoj.hash) problems.push(`${short(row.logicalIdentity)}: EOJ hash mismatch`);

		// WRITE-FREE PROBE: a fresh reserve on the closed identity must be
		// refused with generation_closed (NOT fence_active), and a brand-new
		// logical identity must read no_generation.
		const reserve = arjNow.find((r) => r.kind === "reserve" && r.logicalIdentity === row.logicalIdentity);
		const identity = {
			actorId: String(reserve.actorId),
			operation: String(reserve.operation),
			resource: String(reserve.resource),
			argumentHash: String(reserve.argumentHash),
		};
		const probed = await ctx.composition.journals.reservation.reserve({
			logicalIdentity: row.logicalIdentity,
			identity,
			attemptId: `attempt:reconcile-probe:${randomBytes(8).toString("hex")}`,
		});
		if (probed.appended) problems.push(`${short(row.logicalIdentity)}: PROBE APPENDED a reservation (must be write-free)`);
		else if (probed.reason !== "generation_closed")
			problems.push(`${short(row.logicalIdentity)}: probe reason ${probed.reason} (expected generation_closed)`);
		row.probe = { reason: probed.reason ?? null, appended: probed.appended, state: state.state };

		const fresh = createHash("sha256").update(`fresh-probe-${randomBytes(16).toString("hex")}`).digest("hex");
		const freshState = await ctx.composition.journals.reservation.stateFor(fresh);
		if (freshState.state !== "no_generation") problems.push(`fresh identity state ${freshState.state} (expected no_generation)`);
		row.freshProbe = { state: freshState.state };
	}

	// Nothing OUTSIDE the applied set may have gained a resolve.
	const resolvedNow = new Set(arjNow.filter((r) => r.kind === "resolve").map((r) => r.logicalIdentity));
	for (const identity of resolvedNow) {
		if (preResolved.has(identity)) continue;
		if (!rows.some((row) => row.logicalIdentity === identity)) {
			problems.push(`${short(identity)} was force-closed but is NOT one of the applied identities`);
		}
	}
	if (resolvedNow.size !== preResolved.size + rows.length) {
		problems.push(`resolve count ${resolvedNow.size} != ${preResolved.size} + ${rows.length}`);
	}

	// The probes must not have written a byte.
	const arjShaAfterProbe = sha256File(ARJ_PATH);
	const eojShaAfterProbe = sha256File(EOJ_PATH);
	if (arjShaAfterProbe !== arjShaBeforeProbe) problems.push("probe wrote to the ARJ");
	if (eojShaAfterProbe !== eojShaBeforeProbe) problems.push("probe wrote to the EOJ");

	return { ok: problems.length === 0, problems, probe: "reserve(closed identity) -> generation_closed; stateFor(fresh sha256) -> no_generation; journals byte-identical across both" };
}

/**
 * The reconciled window read back from the journals: identities whose ARJ
 * carries exactly one `resolve` with terminalClass `closed_absent` and whose
 * reserve sequence lies inside the scoped span. `--verify` runs AFTER `--apply`,
 * when nothing is fenced any more, so it selects by the RESOLVE (not by the
 * fence) and asserts the same 8-identity window.
 */
function resolvedScopedIdentities(arj) {
	const byIdentity = new Map();
	for (const record of arj) {
		if (!record.logicalIdentity) continue;
		const entry = byIdentity.get(record.logicalIdentity) ?? { reserve: undefined, resolves: [], lastSeq: 0 };
		entry.lastSeq = Math.max(entry.lastSeq, record.sequence ?? 0);
		if (record.kind === "reserve") entry.reserve = record;
		if (record.kind === "resolve") entry.resolves.push(record);
		byIdentity.set(record.logicalIdentity, entry);
	}
	const scoped = [];
	for (const [logicalIdentity, entry] of byIdentity) {
		if (!entry.reserve || entry.resolves.length !== 1) continue;
		if (entry.resolves[0].terminalClass !== "closed_absent") continue;
		const firstSeq = entry.reserve.sequence ?? 0;
		if (firstSeq < EXPECTED_SEQ_SPAN[0] || entry.lastSeq > EXPECTED_SEQ_SPAN[1]) continue;
		scoped.push({
			logicalIdentity,
			attemptId: entry.reserve.attemptId,
			reserve: entry.reserve,
			resolve: entry.resolves[0],
			firstSeq,
			lastSeq: entry.lastSeq,
		});
	}
	scoped.sort((a, b) => a.firstSeq - b.firstSeq);
	if (scoped.length !== EXPECTED_IDENTITIES) {
		fail(
			`expected exactly ${EXPECTED_IDENTITIES} reconciled identities inside ARJ seqs ` +
				`${EXPECTED_SEQ_SPAN[0]}-${EXPECTED_SEQ_SPAN[1]}, found ${scoped.length}`,
		);
	}
	return scoped;
}

async function verifyCorpusMode(ctx) {
	requireRoot();
	const before = { arj: sha256File(ARJ_PATH), eoj: sha256File(EOJ_PATH) };
	const chains = await verifyChains(ctx);
	console.log("journal chains: OK", JSON.stringify(chains));

	const { arj, eoj } = loadLive();
	const receipts = await ctx.composition.evidence.all();
	const bound = receipts.filter((r) => typeof r.bindingHash === "string" && HEX64.test(r.bindingHash));
	const resolves = arj.filter((r) => r.kind === "resolve");
	const fenced = selectFencedGenerations(arj, eoj);

	// Per-ATTEMPT census of what the corpus actually is, alongside the per-receipt
	// tally resolveBindingDerivation already printed.
	const attemptsByRule = new Map();
	for (const candidate of ctx.derivation.byAttempt.values()) {
		attemptsByRule.set(candidate.rule, (attemptsByRule.get(candidate.rule) ?? 0) + 1);
	}
	printTable(
		"HISTORICAL VERIFIABILITY (read-only)",
		ctx.derivation.tally.map((row) => ({
			rule: row.rule,
			receipts: row.receipts,
			attempts: attemptsByRule.get(row.rule) ?? 0,
			sources: (ctx.derivation.candidates.find((c) => c.rule === row.rule)?.sources ?? []).length,
		})),
	);

	console.log(`receipts carrying a bindingHash: ${bound.length}`);
	console.log(`  attributed to exactly one derivation: ${ctx.derivation.attributed}`);
	console.log(`  unexplained: ${ctx.derivation.unexplained}   ambiguous: ${ctx.derivation.ambiguous}   orphaned: ${ctx.derivation.orphaned}`);
	console.log(`per-rule tally: ${ctx.derivation.tally.map((row) => `${row.rule}=${row.receipts}`).join(", ") || "none"}`);
	for (const candidate of ctx.derivation.candidates) {
		console.log(`  derivation fp ${candidate.fingerprint} (${candidate.rule}) from ${candidate.sources.join(", ")}`);
	}
	console.log(
		`journals: ARJ ${arj.length} records, EOJ ${eoj.length}, evidence ${chains.evidence.records}; resolves ${resolves.length} ` +
			`(${[...new Set(resolves.map((r) => r.terminalClass))].sort().join(",") || "none"})`,
	);
	const trailing = fenced.slice(0, EXPECTED_IDENTITIES);
	const seqs = trailing.flatMap((g) => [g.firstSeq, g.lastSeq]);
	const span = seqs.length > 0 ? `${Math.min(...seqs)}-${Math.max(...seqs)}` : "n/a";
	console.log(
		`fenced generations: ${fenced.length}; trailing ${EXPECTED_IDENTITIES} span ARJ seqs ${span} ` +
			`(window the apply path asserts: ${EXPECTED_SEQ_SPAN[0]}-${EXPECTED_SEQ_SPAN[1]} — ` +
			`${span === `${EXPECTED_SEQ_SPAN[0]}-${EXPECTED_SEQ_SPAN[1]}` ? "MATCHES" : "DIFFERS; reported, not asserted here"})`,
	);

	const after = { arj: sha256File(ARJ_PATH), eoj: sha256File(EOJ_PATH) };
	if (after.arj !== before.arj || after.eoj !== before.eoj) {
		fail(`--verify-corpus was NOT write-free: ARJ ${before.arj}->${after.arj} EOJ ${before.eoj}->${after.eoj}`);
	}
	if (!ctx.derivation.ok) fail(`receipt attribution is NOT lawful: ${ctx.derivation.problems.join("; ")}`);
	console.log(`journals byte-identical across the run (arj ${before.arj}, eoj ${before.eoj})`);
	console.log(
		"verify-corpus: OK — every receipt this journal holds is independently reproducible under exactly one lawful derivation",
	);
}

async function verifyMode(ctx) {
	requireRoot();
	const chains = await verifyChains(ctx);
	console.log("journal chains: OK", JSON.stringify(chains));
	const { arj, eoj } = loadLive();
	const scoped = resolvedScopedIdentities(arj);
	const applied = new Set(scoped.map((generation) => generation.logicalIdentity));
	// Every OTHER resolve predates this run; the applied 8 must be exactly the
	// delta (nothing else was closed).
	const preResolved = new Set(
		arj
			.filter((record) => record.kind === "resolve" && !applied.has(record.logicalIdentity))
			.map((record) => record.logicalIdentity),
	);
	const rows = [];
	for (const generation of scoped) {
		const projection = arj.find(
			(r) => r.kind === "outcome_ref" && r.eojKind === "reconciled" && r.eojAttemptId === generation.attemptId,
		);
		const eojLine = eoj.find((r) => r.kind === "reconciled" && r.attemptId === generation.attemptId);
		rows.push({
			logicalIdentity: generation.logicalIdentity,
			attemptId: generation.attemptId,
			attestationId: projection ? JSON.parse(projection.eojAttestation ?? "{}").hmac : undefined,
			eoj: { sequence: eojLine?.sequence, hash: eojLine?.hash },
		});
	}
	const verification = await postVerify(ctx, rows, preResolved);
	printTable("VERIFY", rows.map((row) => ({ ...row, state: row.probe?.state })));
	console.log(JSON.stringify(verification, null, 2));
	if (!verification.ok) fail(verification.problems.join("; "));
}

// ---------------------------------------------------------------------------
// --verify-config : prove the trusted loader LOADS and still FAILS CLOSED
// ---------------------------------------------------------------------------
async function verifyConfigMode() {
	const { loadTrustedReconciliation, RECONCILER_FILE_ENV } = await import(
		join(DIST, "maat/reconciliation-config.js")
	);
	const { Reconciler } = await import(join(DIST, "governance/reconciliation.js"));
	const { mkdtempSync, rmSync } = await import("node:fs");
	const { tmpdir } = await import("node:os");

	const loaded = loadTrustedReconciliation();
	const summary = {
		source: loaded.source,
		secretSource: loaded.secretSource,
		loaded: loaded.loaded,
		reconcilerId: loaded.reconciliation?.reconcilerId,
		allowlist: loaded.reconciliation?.allowlist,
		secretPresent: Boolean(loaded.reconciliation?.secret),
		secretChars: loaded.reconciliation?.secret?.length,
		warnings: loaded.warnings,
	};
	console.log("1. default paths:", JSON.stringify(summary, null, 2));
	if (!loaded.loaded) throw new Error(`loader did NOT load the provisioned config: ${loaded.warnings.join("; ")}`);
	if (!loaded.reconciliation.allowlist.includes(loaded.reconciliation.reconcilerId)) {
		throw new Error("reconcilerId is not in the allowlist");
	}

	// 2. an operator-UNTRUSTED copy of the very same document (group-writable)
	//    must be refused: identity of the file matters, not its content.
	const dir = mkdtempSync(join(tmpdir(), "maat-recon-verify-"));
	try {
		const untrusted = join(dir, "reconciler.json");
		writeFileSync(untrusted, readFileSync(loaded.source), { mode: 0o666 });
		chmodSync(untrusted, 0o664);
		const refused = loadTrustedReconciliation({ env: { ...process.env, [RECONCILER_FILE_ENV]: untrusted } });
		console.log("2. same bytes, group-writable, env-pointed:", JSON.stringify({ loaded: refused.loaded, warnings: refused.warnings }));
		if (refused.loaded) throw new Error("loader ACCEPTED a group-writable config");

		// 3. reconcilerId outside the allowlist must fail closed (AT-06).
		const outsider = join(dir, "outsider.json");
		writeFileSync(
			outsider,
			JSON.stringify({ reconcilerId: "not-on-the-list", allowlist: loaded.reconciliation.allowlist }),
			{ mode: 0o644 },
		);
		const outsiderLoad = loadTrustedReconciliation({ path: outsider, secretPath: loaded.secretSource });
		console.log("3. id not allowlisted:", JSON.stringify({ loaded: outsiderLoad.loaded, warnings: outsiderLoad.warnings }));
		if (outsiderLoad.loaded) throw new Error("loader ACCEPTED a non-allowlisted reconcilerId");

		// 4. the composition gate refuses the same id at construction time.
		let gateError;
		try {
			new Reconciler({
				outcomeJournal: {
					appendReconciled: async () => ({ ok: false, appended: false, reason: "unused" }),
				},
				reconcilerId: "not-on-the-list",
				allowlist: [...loaded.reconciliation.allowlist],
				reconciliationSecret: loaded.reconciliation.secret,
			});
		} catch (error) {
			gateError = error;
		}
		console.log("4. Reconciler composition gate:", gateError?.message ?? "NO ERROR (BAD)");
		if (!gateError || !String(gateError.message).includes("reconciler_id_not_allowlisted")) {
			throw new Error("Reconciler accepted a non-allowlisted reconcilerId");
		}
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
	console.log("verify-config: OK — loads the provisioned config, refuses untrusted copy, non-allowlisted id fails closed");
}

function printTable(title, rows) {
	console.log(`\n=== ${title} ===`);
	if (rows.length === 0) {
		console.log("(no rows)");
		return;
	}
	const columns = [...new Set(rows.flatMap((row) => Object.keys(row)))];
	const widths = columns.map((column) =>
		Math.max(column.length, ...rows.map((row) => String(row[column] ?? "").length)),
	);
	const line = (cells) => cells.map((cell, i) => String(cell ?? "").padEnd(widths[i])).join("  ");
	console.log(line(columns));
	console.log(widths.map((w) => "-".repeat(w)).join("  "));
	for (const row of rows) console.log(line(columns.map((column) => row[column])));
	console.log("");
}

// ---------------------------------------------------------------------------
// entry
// ---------------------------------------------------------------------------
const mode = process.argv[2];
if (!["--verify-config", "--plan", "--apply", "--verify", "--verify-corpus"].includes(mode)) {
	console.error("usage: stage2d-operational-reconcile.mjs [--verify-config|--plan|--apply|--verify|--verify-corpus]");
	process.exit(64);
}
try {
	if (mode === "--verify-config") {
		await verifyConfigMode();
	} else {
		const ctx = await buildContext();
		if (mode === "--plan") await planMode(ctx);
		else if (mode === "--apply") await applyMode(ctx);
		else if (mode === "--verify-corpus") await verifyCorpusMode(ctx);
		else await verifyMode(ctx);
	}
} catch (error) {
	console.error(`ERROR: ${error instanceof Error ? error.message : String(error)}`);
	process.exit(1);
}
