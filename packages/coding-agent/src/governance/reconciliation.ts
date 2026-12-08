import { createHmac, timingSafeEqual } from "node:crypto";
import {
	authorizeMapping,
	type ReconciliationAuthorization,
	type ReconciliationFinding,
} from "./action-reservation-journal.js";
import type { ExecutionOutcomeJournal, ReconcilerAttestationVerifier } from "./execution-outcome-journal.js";
import { hasSecretMaterial, type SecretMaterial, secretMaterialEquals } from "./identity-credential.js";
import { canonicalJson } from "./journal-lock.js";

/**
 * Stage 2C reconciliation authority (design REV-1 §8.1–§8.5, D5/D10, AT-06/07/10/19).
 *
 * THE RECONCILER TRUST RING. This module is the only holder of
 * `reconciliationSecret` and the only lawful CALLER of
 * `ExecutionOutcomeJournal.appendReconciled` — the reconciler's single
 * write (D10). Findings are external truth, authorizations are system
 * permission; they are NEVER interchangeable (§8.1/§8.2). Every closed
 * §8.3 pair check reuses `authorizeMapping` from the reservation journal
 * so the reconciler append and the reservation outcome_ref index enforce
 * the SAME table (no second, drifting copy of the law).
 *
 * Isolation invariants enforced HERE, at construction (fail closed, AT-07):
 *  - reconciliationSecret must be present, min 32 chars, and must not equal
 *    any identitySecret the reconciler is forbidden from holding;
 *  - reconcilerId MUST be a member of the explicit allowlist;
 *  - this object exposes no broker, executor, effect, or reservation-write
 *    path — only verify() (a callback the EOJ invokes) and reconcile()
 *    (which does exactly one journal call).
 */

export const RECONCILIATION_ATTESTATION_VERSION = "maat.reconciliation-attestation.v1";
export const RECONCILIATION_HMAC_DOMAIN = "maat:reconciliation:hmac:v1";
export const RECONCILIATION_SECRET_MIN_CHARS = 32;

export type ReconciliationCompositionFailure =
	| "missing_secret"
	| "weak_secret"
	| "secret_equals_identity_secret"
	| "reconciler_id_not_allowlisted"
	| "empty_allowlist";

export class ReconciliationCompositionError extends Error {
	readonly failure: ReconciliationCompositionFailure;
	constructor(failure: ReconciliationCompositionFailure, message: string) {
		super(`[reconciliation-composition] ${failure}: ${message}`);
		this.name = "ReconciliationCompositionError";
		this.failure = failure;
	}
}

export interface ReconciliationHmacPayload {
	readonly logicalIdentity: string;
	readonly attemptId: string;
	readonly finding: ReconciliationFinding;
	readonly authorization: ReconciliationAuthorization;
	readonly evidenceRefs: readonly string[];
	readonly reconcilerId: string;
}

/** Canonical payload: versioned domain, fixed key order, evidenceRefs as given-but-deduped order is NOT trusted — sorted for determinism. */
export function reconciliationCanonicalPayload(payload: ReconciliationHmacPayload): string {
	return canonicalJson({
		v: RECONCILIATION_ATTESTATION_VERSION,
		domain: RECONCILIATION_HMAC_DOMAIN,
		logicalIdentity: payload.logicalIdentity,
		attemptId: payload.attemptId,
		finding: payload.finding,
		authorization: payload.authorization,
		evidenceRefs: [...payload.evidenceRefs].sort(),
		reconcilerId: payload.reconcilerId,
	});
}

/**
 * Composition gate (AT-07). Fail closed; never repair.
 *
 * `secret` and `identitySecret` are `SecretMaterial` (BYTES after a read from
 * disk). Length is measured per kind — UTF-16 code units for a `string` (exactly
 * what this check measured before the unification) and BYTES for a `Buffer` —
 * so accepting buffers tightens the floor, it never relaxes it.
 *
 * The AT-07 comparison is BYTE-WISE on purpose. `===` on two `Buffer`s asks
 * "same object?", not "same key", so an identity secret read twice (broker plane
 * + agent plane) would sail through this guard while holding the reconciler's
 * forbidden key. `secretMaterialEquals` compares content, so a Buffer and a
 * string holding the same bytes are correctly seen as the same secret.
 */
function assertUsableSecret(
	secret: SecretMaterial,
	identitySecret: SecretMaterial | undefined,
	allowlist: readonly string[],
	reconcilerId: string,
): void {
	if (!hasSecretMaterial(secret)) {
		throw new ReconciliationCompositionError(
			"missing_secret",
			"reconciliationSecret is required (D5: reconciler holds it; executors never do)",
		);
	}
	if (secret.length < RECONCILIATION_SECRET_MIN_CHARS) {
		throw new ReconciliationCompositionError(
			"weak_secret",
			`reconciliationSecret must be >= ${RECONCILIATION_SECRET_MIN_CHARS} chars`,
		);
	}
	if (identitySecret !== undefined && secretMaterialEquals(secret, identitySecret)) {
		throw new ReconciliationCompositionError(
			"secret_equals_identity_secret",
			"reconciler must hold NO identitySecret (D5); reconciliationSecret may not double as one",
		);
	}
	if (allowlist.length === 0) {
		throw new ReconciliationCompositionError(
			"empty_allowlist",
			"reconciler membership is an explicit allowlist (§8.5); empty = reject-all, wire it deliberately instead",
		);
	}
	if (!allowlist.includes(reconcilerId)) {
		throw new ReconciliationCompositionError(
			"reconciler_id_not_allowlisted",
			`reconcilerId ${reconcilerId} is not in the allowlist (AT-06)`,
		);
	}
}

function constantTimeEqualHex(aHex: string, bHex: string): boolean {
	const a = Buffer.from(aHex, "utf8");
	const b = Buffer.from(bHex, "utf8");
	return a.length === b.length && timingSafeEqual(a, b);
}

/** HMAC over the canonical payload (caller MUST have passed composition checks first). */
export function reconciliationHmac(secret: SecretMaterial, payload: ReconciliationHmacPayload): string {
	return createHmac("sha256", secret).update(reconciliationCanonicalPayload(payload), "utf8").digest("hex");
}

export interface ReconciliationAttestationWire {
	v: string;
	reconcilerId: string;
	hmac: string;
}

/** The attestation string carried in the EOJ `reconciled` line. */
export function reconciliationAttestationWire(payload: ReconciliationHmacPayload, hmac: string): string {
	const wire: ReconciliationAttestationWire = {
		v: RECONCILIATION_ATTESTATION_VERSION,
		reconcilerId: payload.reconcilerId,
		hmac,
	};
	return canonicalJson(wire);
}

function parseAttestationWire(attestation: string): ReconciliationAttestationWire | undefined {
	let parsed: unknown;
	try {
		parsed = JSON.parse(attestation);
	} catch {
		return undefined;
	}
	if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return undefined;
	const wire = parsed as Partial<ReconciliationAttestationWire>;
	if (typeof wire.v !== "string" || typeof wire.reconcilerId !== "string" || typeof wire.hmac !== "string") {
		return undefined;
	}
	if (wire.v !== RECONCILIATION_ATTESTATION_VERSION) return undefined;
	if (!/^[0-9a-f]{64}$/.test(wire.hmac)) return undefined;
	return { v: wire.v, reconcilerId: wire.reconcilerId, hmac: wire.hmac };
}

export interface ReconcilerOptions {
	outcomeJournal: ExecutionOutcomeJournal;
	reconcilerId: string;
	/** Explicit membership allowlist (§8.5). Must match the EOJ's reconcilerAllowlist option. */
	allowlist: readonly string[];
	/** Lives ONLY here (D5). Never passes through the broker or an executor. */
	reconciliationSecret: SecretMaterial;
	/** Optional: composition guard that the reconciler holds no identitySecret (AT-07). */
	forbiddenIdentitySecret?: SecretMaterial;
	now?: () => Date;
}

export interface ReconcileRequest {
	logicalIdentity: string;
	attemptId: string;
	finding: ReconciliationFinding;
	authorization: ReconciliationAuthorization;
	/** Evidence refs (receipt/pair hashes from the hardened evidence chain). Non-empty, distinct. */
	evidenceRefs: string[];
}

export type ReconcileResult =
	| { ok: true; appended: true; eojResult: Awaited<ReturnType<ExecutionOutcomeJournal["appendReconciled"]>> }
	| {
			ok: false;
			stage: "mapping" | "write";
			message: string;
			eojResult?: Awaited<ReturnType<ExecutionOutcomeJournal["appendReconciled"]>>;
	  };

/**
 * The reconciler. Construction is the AT-07 gate: any isolation violation
 * throws before any write is possible. Its surface is exactly two methods:
 *   verify()    — passed to the EOJ as attestationVerifier (D10: the EOJ
 *                 fail-closes without it);
 *   reconcile() — checks the §8.3 pair, builds the attestation, and makes
 *                 THE single lawful write: appendReconciled. It never
 *                 touches reservations, intents, claims, or effects.
 */
export class Reconciler {
	private readonly outcomeJournal: ExecutionOutcomeJournal;
	private readonly reconcilerId: string;
	private readonly allowlist: ReadonlySet<string>;
	private readonly secret: SecretMaterial;
	private readonly now: () => Date;

	constructor(options: ReconcilerOptions) {
		assertUsableSecret(
			options.reconciliationSecret,
			options.forbiddenIdentitySecret,
			options.allowlist,
			options.reconcilerId,
		);
		this.outcomeJournal = options.outcomeJournal;
		this.reconcilerId = options.reconcilerId;
		this.allowlist = new Set(options.allowlist);
		this.secret = options.reconciliationSecret;
		this.now = options.now ?? (() => new Date());
	}

	/** D10/I-11: wired into ExecutionOutcomeJournal as attestationVerifier. */
	readonly verify: ReconcilerAttestationVerifier = async (input) => {
		if (!this.allowlist.has(input.reconcilerId)) return false;
		const wire = parseAttestationWire(input.attestation);
		if (!wire) return false;
		// AT-06: attestation must be self-consistent AND bound to the exact
		// EOJ line it accompanies — every field is recomputed from the input.
		if (wire.reconcilerId !== input.reconcilerId) return false;
		const payload: ReconciliationHmacPayload = {
			logicalIdentity: input.logicalIdentity,
			attemptId: input.attemptId,
			finding: input.finding,
			authorization: input.authorization,
			evidenceRefs: input.evidenceRefs,
			reconcilerId: input.reconcilerId,
		};
		const expected = reconciliationHmac(this.secret, payload);
		return constantTimeEqualHex(expected, wire.hmac);
	};

	/** The reconciler's ONLY write (D10). Illegal mappings never reach the journal. */
	async reconcile(request: ReconcileRequest): Promise<ReconcileResult> {
		const mapping = authorizeMapping(request.finding, request.authorization);
		if (!mapping.allowed) {
			return { ok: false, stage: "mapping", message: mapping.message ?? "illegal mapping (§8.3/AT-19)" };
		}
		if (request.evidenceRefs.length === 0) {
			return { ok: false, stage: "mapping", message: "reconciled requires >= 1 evidenceRef (AT-06/D10)" };
		}
		const payload: ReconciliationHmacPayload = {
			logicalIdentity: request.logicalIdentity,
			attemptId: request.attemptId,
			finding: request.finding,
			authorization: request.authorization,
			evidenceRefs: request.evidenceRefs,
			reconcilerId: this.reconcilerId,
		};
		const attestation = reconciliationAttestationWire(payload, reconciliationHmac(this.secret, payload));
		const eojResult = await this.outcomeJournal.appendReconciled({
			logicalIdentity: request.logicalIdentity,
			attemptId: request.attemptId,
			finding: request.finding,
			authorization: request.authorization,
			evidenceRefs: [...request.evidenceRefs],
			reconcilerId: this.reconcilerId,
			attestation,
		});
		if (!eojResult.appended) {
			return { ok: false, stage: "write", message: eojResult.reason ?? "reconciled append refused", eojResult };
		}
		return { ok: true, appended: true, eojResult };
	}

	/** Exposed for tests only: membership view. Never the secret. */
	isAllowlisted(reconcilerId: string): boolean {
		return this.allowlist.has(reconcilerId);
	}

	createdAt(): Date {
		return this.now();
	}
}
