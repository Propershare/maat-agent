/**
 * Effect-failure propagation — refusal causality correction (KNOWN-ISSUES KI-1).
 *
 * The defect this module exists to close: a handler that REFUSED an operation
 * (e.g. a governed write whose broker answered `write_authorize_denied`) used to
 * signal the refusal by returning an object
 *
 *     { ok: false, denied: false, executed: false, reason: "authorize:..." }
 *
 * or by throwing an error that the broker flattened into that same object. Both
 * shapes reached the Stage 2C layer as a NORMAL return value, so the layer
 * recorded `stage2c_handler_completed` → `effect_invoked`, the end-state oracle
 * still matched a stale pre-existing artifact, and the attempt was committed as
 * `attempt_succeeded` — a refusal recorded as a verified execution.
 *
 * Authority rules encoded here:
 *  - A refusal/failure must travel as a TYPED failure (an error carrying its
 *    kind, stage and code), never as a plain value a caller may read as success.
 *  - A handler RESULT that says it failed is still a failure: `ok:false`,
 *    `refused:true`, `denied:true` or `executed:false` can never be completion.
 *  - Classification never upgrades: an unrecognised failure is `failed`, never
 *    `denied`, and never a success.
 */

/** How a governed effect failed. `denied`/`refused` are pre-effect refusals. */
export type EffectFailureKind = "refused" | "denied" | "failed";

/** Journal-safe facts about a handler failure (never the raw error object). */
export interface EffectFailureFacts {
	kind: EffectFailureKind;
	/** The governed stage that failed (`authorize` | `local_write` | `settlement` | `artifact`). */
	stage?: string;
	/** The operation's own failure code (e.g. `overwrite_not_declared`). */
	code?: string;
	message: string;
	/** true only for a refusal/denial: the effect was NOT invoked. */
	refused: boolean;
}

/** A typed handler failure that can traverse the layers without losing its kind. */
export class EffectFailureError extends Error {
	readonly kind: EffectFailureKind;
	readonly stage?: string;
	readonly code?: string;
	readonly refused: boolean;

	constructor(kind: EffectFailureKind, message: string, detail: { stage?: string; code?: string } = {}) {
		super(message);
		this.name = "EffectFailureError";
		this.kind = kind;
		this.refused = kind !== "failed";
		if (detail.stage !== undefined) this.stage = detail.stage;
		if (detail.code !== undefined) this.code = detail.code;
	}

	get facts(): EffectFailureFacts {
		return {
			kind: this.kind,
			...(this.stage !== undefined ? { stage: this.stage } : {}),
			...(this.code !== undefined ? { code: this.code } : {}),
			message: this.message,
			refused: this.refused,
		};
	}
}

interface ErrorLike {
	name?: unknown;
	stage?: unknown;
	code?: unknown;
	denied?: unknown;
	refused?: unknown;
	ok?: unknown;
	executed?: unknown;
	message?: unknown;
	reason?: unknown;
}

function asErrorLike(value: unknown): ErrorLike | undefined {
	return typeof value === "object" && value !== null ? (value as ErrorLike) : undefined;
}

/** `authorize` stage = nothing was placed (a denial); anything later = uncertainty. */
function kindForStage(stage: string | undefined): EffectFailureKind {
	if (stage === "authorize") return "denied";
	return "failed";
}

/**
 * Classify a THROWN handler failure into a typed error.
 *
 * Recognises (in order): our own typed error, an error that already declares
 * `refused`/`denied`, and the governed write's `GovernedWriteFileError` shape
 * (`name` + `stage` + `code`). Anything else is `failed` — never `denied`.
 */
export function classifyHandlerFailure(error: unknown): EffectFailureError {
	if (error instanceof EffectFailureError) return error;
	const like = asErrorLike(error);
	const message =
		(error instanceof Error ? error.message : undefined) ??
		(typeof like?.message === "string" ? like.message : typeof like?.reason === "string" ? like.reason : String(error));
	const stage = typeof like?.stage === "string" ? like.stage : undefined;
	const code = typeof like?.code === "string" ? like.code : undefined;
	// The governed write is the canonical refusal source.
	if (like?.name === "GovernedWriteFileError" || (stage !== undefined && code !== undefined)) {
		return new EffectFailureError(kindForStage(stage), message, {
			...(stage !== undefined ? { stage } : {}),
			...(code !== undefined ? { code } : {}),
		});
	}
	if (like?.refused === true) return new EffectFailureError("refused", message, code !== undefined ? { code } : {});
	if (like?.denied === true) return new EffectFailureError("denied", message, code !== undefined ? { code } : {});
	return new EffectFailureError("failed", message, code !== undefined ? { code } : {});
}

/**
 * Inspect what a handler RETURNED. A handler that signals failure by value must
 * be treated exactly like one that threw: a `{ok:false,...}` result is not
 * completion, and `executed:false` is never a success claim.
 *
 * Returns `undefined` only when the value carries no failure signal at all.
 */
export function inspectHandlerResult(value: unknown): EffectFailureError | undefined {
	const like = asErrorLike(value);
	if (!like) return undefined;
	const reason =
		typeof like.reason === "string" ? like.reason : typeof like.message === "string" ? like.message : "handler reported failure";
	const stage = typeof like.stage === "string" ? like.stage : undefined;
	const code = typeof like.code === "string" ? like.code : undefined;
	const detail = { ...(stage !== undefined ? { stage } : {}), ...(code !== undefined ? { code } : {}) };
	if (like.refused === true) return new EffectFailureError("refused", reason, detail);
	if (like.ok === false) {
		// `denied:true` on a failure value is a refusal; anything else is a failure.
		return new EffectFailureError(like.denied === true ? "denied" : "failed", reason, detail);
	}
	if (like.denied === true) return new EffectFailureError("denied", reason, detail);
	// A bare `executed:false` only counts as a failure signal when it names a
	// reason; an unrelated result object may carry the field for other purposes.
	if (like.executed === false && typeof like.reason === "string") {
		return new EffectFailureError("failed", reason, detail);
	}
	return undefined;
}

/** true when a broker/operation result explicitly carries a failure signal. */
export function isFailureValue(value: unknown): boolean {
	return inspectHandlerResult(value) !== undefined;
}
