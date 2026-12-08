/**
 * The `write_file` tool — governed AUTHORSHIP of one file, as a primitive.
 *
 * The model supplies exactly three fields: where (a path), what (the content)
 * and whether replacing existing content was intended (`overwrite`). Everything
 * else — the canonical destination, the agent identity, the authority, the byte
 * ceiling, the file mode/owner, the idempotency identity, the durable intent
 * binding and the independent re-read of the artifact — is derived and enforced
 * by the trusted side.
 *
 * There is no shell string, no redirect, no heredoc, no subprocess and no
 * generic filesystem API here.
 *
 * OPTION B (authorize, don't write): the broker runs unprivileged and performs
 * NO write. Its whole contribution is a SINGLE-USE, HMAC-signed authorization
 * for ONE exact (canonical path, content sha256, byte count, overwrite, mode,
 * destination signature) tuple. The AGENT's own confined process then performs
 * the write under ITS OWN uid — dirfd-relative chain walk from `/` with
 * `O_DIRECTORY|O_NOFOLLOW` (`lstat` verification for an ancestor the agent's
 * AppArmor profile refuses to OPEN, recorded per component and never used for
 * the destination's own directory), a same-directory temp file, exact bytes, fsync,
 * re-hash against the authorized digest, destination re-check, atomic
 * link-no-replace (create) or rename of the exact authorized object (replace),
 * `fsync(dir)` — and finally RE-OBSERVES the artifact from disk. The settlement
 * sent to the broker is derived from THOSE observed facts, never from the
 * writer's claim, and the broker records it as `certifiesEffect: false`,
 * `verifiedBy: null`.
 *
 * In an authoritative session this definition is a schema/description carrier
 * only: `createBrokerAgentTool` replaces the handler and routes the call
 * through the pilot composition as `tool.write_file`, which binds canonical
 * path + content sha256 + byte count + agent id into a durable pre-execution
 * authorization record, then releases the composed write operation. The handler
 * below is the ungoverned fallback and fails CLOSED.
 *
 * WHAT A SUCCESSFUL WRITE MEANS: the bytes were placed, fsync'd and re-read at
 * the authorized path by the agent's own uid — nothing more. It is reported as
 * `written`, never as `verified`, and it never claims that the authored content
 * is correct, useful or safe to execute.
 */
import { createHash } from "node:crypto";
import type { AgentTool } from "@earendil-works/pi-agent-core";
import { type Static, Type } from "typebox";
import {
	type DirectoryChainVerification,
	parseWriteAuthorizeResponse,
	performAuthorizedWrite,
	reobserveWrittenArtifact,
	type VerifiedWriteAuthorization,
	verifyWriteAuthorization,
	type WriteArtifactFacts,
	type WriteAuthorizationAuthority,
	WriteAuthorizationError,
	type WriteAuthorizationFacts,
	type WriteAuthorizeResponse,
} from "../../maat/write-authorization.js";
import type { ToolDefinition } from "../extensions/types.js";

export const WRITE_FILE_TOOL_NAME = "write_file";

/** Hard ceiling mirroring the broker's `WRITE_HARD_MAX_BYTES`. */
export const WRITE_FILE_MAX_BYTES = 1024 * 1024;

/** Broker action that MINTS the single-use authorization (performs no write). */
export const WRITE_AUTHORIZE_ACTION = "write_authorize";

/** Broker action that BURNS the authorization exactly once. */
export const WRITE_SETTLE_ACTION = "write_settle";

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

/**
 * The governed write record. Every fact here comes from the INDEPENDENT
 * re-observation of the artifact on disk (sha256, bytes, mode, uid, gid, nlink)
 * or from the signed authorization the broker minted for it
 * (canonicalPath/authorizationId/attemptId). It certifies that the bytes were
 * placed and re-read; it certifies NOTHING about the authored content.
 */
export interface WriteFileToolDetails {
	kind: "file_write";
	status: "written";
	canonicalPath: string;
	sha256: string;
	bytes: number;
	mode: string;
	uid: number;
	gid: number;
	nlink: number;
	created: boolean;
	overwrite: boolean;
	authorizationId: string;
	attemptId: string;
	/** Always false: placing bytes is not an effect certification. */
	certifiesEffect: false;
	/** Always false: the runtime never certifies authored content as correct. */
	contentCorrectnessCertified: false;
	/**
	 * How the walk from `/` to the destination's directory verified each
	 * component: `opened` (an fd was held) or `lstat` (the confinement profile
	 * refused the open and the ancestor was verified without a descriptor).
	 * A `lstat` ancestor is one syscall weaker and is only ever root-owned.
	 */
	walkVerification: DirectoryChainVerification;
	/** The broker's single-use burn record (it observed no disk, so it verifies nothing). */
	settlement?: {
		state: string;
		outcome: string;
		verifiedBy: string | null;
	};
}

/**
 * One broker action, as the composition transports it. `call` resolves with the
 * RAW response line: the authorization carries a nanosecond `mtimeNs` that does
 * not survive `JSON.parse`, so the caller must hand the text through untouched.
 */
export interface GovernedWriteFileBroker {
	call(
		action: typeof WRITE_AUTHORIZE_ACTION | typeof WRITE_SETTLE_ACTION,
		payload: Record<string, unknown>,
	): Promise<string>;
}

/** Where a governed write failed. Each stage maps to ONE distinct deny/uncertain basis. */
export type GovernedWriteFailureStage = "authorize" | "local_write" | "settlement" | "artifact";

/**
 * A governed write that did NOT complete. Carries the stage so the caller can
 * classify it honestly: an authorization refusal is a DENIAL (nothing was
 * written), a local write failure or a settlement/artifact mismatch is
 * UNCERTAINTY — never a success.
 */
export class GovernedWriteFileError extends Error {
	readonly stage: GovernedWriteFailureStage;
	readonly code: string;
	readonly detail: string;
	constructor(stage: GovernedWriteFailureStage, code: string, detail = "") {
		super(`${stage}:${code}${detail ? `: ${detail}` : ""}`);
		this.name = "GovernedWriteFileError";
		this.stage = stage;
		this.code = code;
		this.detail = detail;
	}
}

export interface ExecuteGovernedWriteFileOptions {
	/** Trusted broker transport (authorize + settle). */
	broker: GovernedWriteFileBroker;
	/**
	 * Trusted, non-model authority: this agent's broker caller id / agent id and
	 * the caller's EXISTING `{caller}.identity` secret material. Never model input.
	 */
	authority: WriteAuthorizationAuthority;
	/** Trusted attempt identity: ONE attemptId is ONE authorization, at the broker too. */
	attemptId: string;
	actionId?: string;
	correlationId?: string;
	/** Injectable clock (tests). Defaults to the authority's clock, then `Date.now`. */
	now?: () => number;
}

/** The failure carries its stage; anything else is attributed to `stage`. */
function stageFailure(error: unknown, stage: GovernedWriteFailureStage): GovernedWriteFileError {
	if (error instanceof GovernedWriteFileError) return error;
	if (error instanceof WriteAuthorizationError) return new GovernedWriteFileError(stage, error.code, error.detail);
	return new GovernedWriteFileError(stage, `${stage}_error`, error instanceof Error ? error.message : String(error));
}

function sha256Hex(content: Buffer): string {
	return createHash("sha256").update(content).digest("hex");
}

/**
 * Index of the first UTF-16 code unit that has NO UTF-8 encoding, or -1 for
 * text. A lone surrogate (U+D800–U+DFFF with no partner) is the only such case
 * in a JS string: it cannot be encoded, so `Buffer.from(value, "utf8")` SILENTLY
 * writes U+FFFD in its place.
 */
function firstUnencodableIndex(value: string): number {
	for (let index = 0; index < value.length; index += 1) {
		const code = value.charCodeAt(index);
		if (code >= 0xd800 && code <= 0xdbff) {
			const next = value.charCodeAt(index + 1);
			// A well-formed pair IS encodable (4 bytes); skip both units.
			if (next >= 0xdc00 && next <= 0xdfff) {
				index += 1;
				continue;
			}
			return index;
		}
		if (code >= 0xdc00 && code <= 0xdfff) return index;
	}
	return -1;
}

/**
 * Refuse text that is not UTF-8 encodable BEFORE any broker call and before any
 * conversion. Without this, a lone surrogate in the path or the content is
 * silently replaced by U+FFFD, so the authorization (and the file) would cover
 * bytes nobody authored. The broker refuses the same shape as
 * `payload_not_utf8`; this plane names it per field, which is the only
 * information a caller can act on.
 */
function assertUtf8Text(value: string, code: "path_not_utf8" | "content_not_utf8", field: "path" | "content"): void {
	const index = firstUnencodableIndex(value);
	if (index >= 0) {
		throw new GovernedWriteFileError(
			"authorize",
			code,
			`${field} character offset ${index} is not UTF-8 (lone surrogate)`,
		);
	}
}

interface SettleSettlement {
	authorizationId?: unknown;
	attemptId?: unknown;
	state?: unknown;
	outcome?: unknown;
	canonicalPath?: unknown;
	contentSha256?: unknown;
	bytes?: unknown;
	uid?: unknown;
	mode?: unknown;
	certifiesEffect?: unknown;
	contentCorrectnessCertified?: unknown;
	verifiedBy?: unknown;
}

interface SettleResponse {
	ok?: boolean;
	error?: string;
	detail?: string;
	result?: { settlement?: SettleSettlement };
}

/**
 * Burn the authorization exactly once and record what was OBSERVED.
 *
 * `written` requires the observed facts of the artifact; `aborted` burns an
 * authorization whose write did not complete, so a failed attempt can never be
 * paid later. The broker re-checks the settlement for CONSISTENCY with the
 * authorization it minted (sha256/bytes/uid/mode) and refuses anything else —
 * but it observed no disk, so its record verifies nothing on its own.
 */
async function settleAuthorization(
	options: ExecuteGovernedWriteFileOptions,
	facts: WriteAuthorizationFacts,
	outcome: "written" | "aborted",
	observed?: WriteArtifactFacts,
): Promise<NonNullable<WriteFileToolDetails["settlement"]> | undefined> {
	const payload: Record<string, unknown> = {
		op: "settle",
		authorizationId: facts.authorizationId,
		attemptId: facts.attemptId,
		outcome,
	};
	if (options.actionId) payload.actionId = options.actionId;
	if (options.correlationId) payload.correlationId = options.correlationId;
	if (observed) {
		payload.sha256 = observed.sha256;
		payload.bytes = observed.bytes;
		payload.mode = observed.mode;
		payload.uid = observed.uid;
		payload.gid = observed.gid;
		payload.nlink = observed.nlink;
	}
	let text: string;
	try {
		text = await options.broker.call(WRITE_SETTLE_ACTION, payload);
	} catch (error) {
		throw stageFailure(error, "settlement");
	}
	let response: SettleResponse;
	try {
		response = JSON.parse(text.trim().split("\n").pop() ?? "{}") as SettleResponse;
	} catch {
		throw new GovernedWriteFileError("settlement", "settlement_unparseable", "broker returned unparseable output");
	}
	if (response.ok !== true) {
		// A refused settlement leaves the attempt unverified: the single use was
		// not established, so the outcome is uncertainty, never success.
		throw new GovernedWriteFileError(
			"settlement",
			response.error ?? "settlement_refused",
			response.detail ?? "broker refused the settlement",
		);
	}
	const settlement = response.result?.settlement;
	if (
		!settlement ||
		settlement.state !== "used" ||
		settlement.outcome !== outcome ||
		settlement.certifiesEffect !== false ||
		settlement.contentCorrectnessCertified !== false ||
		settlement.canonicalPath !== facts.path ||
		settlement.contentSha256 !== facts.contentSha256
	) {
		throw new GovernedWriteFileError(
			"settlement",
			"settlement_mismatch",
			"settlement does not describe the authorization it burned",
		);
	}
	if (typeof settlement.verifiedBy === "string") {
		// The broker must never claim it verified a write it did not perform.
		throw new GovernedWriteFileError("settlement", "settlement_mismatch", "settlement claims a verifying party");
	}
	return {
		state: "used",
		outcome,
		verifiedBy: (settlement.verifiedBy as string | null) ?? null,
	};
}

/**
 * AUTHORIZE -> VERIFY+CLAIM -> WRITE -> RE-OBSERVE -> SETTLE.
 *
 * The order is the guarantee. No write happens until the broker has minted a
 * single-use authorization for these exact bytes at this exact destination and
 * this process has verified it against its own caller/agent/uid and claimed it;
 * the settlement names only facts re-read from disk; and every failure path
 * removes the temp file, leaves no final artifact and burns the authorization.
 */
export async function executeGovernedWriteFile(
	params: WriteFileToolInput,
	options: ExecuteGovernedWriteFileOptions,
): Promise<WriteFileToolDetails> {
	assertWriteFileParams(params);
	// The wire is ASCII (`JSON.stringify`, which escapes a lone surrogate) but
	// the AUTHORIZED bytes are UTF-8: a lone surrogate has no UTF-8 form, so it is
	// refused HERE — before the content is converted to a Buffer and before any
	// broker call — as `path_not_utf8` / `content_not_utf8` with the offset.
	assertUtf8Text(params.path, "path_not_utf8", "path");
	assertUtf8Text(params.content, "content_not_utf8", "content");
	const content = Buffer.from(params.content, "utf8");
	const sha256 = sha256Hex(content);
	const bytes = content.length;

	// ── 1. AUTHORIZE. The broker decides; it writes nothing and mints ONE
	// single-use authorization for this exact consequence.
	const authorizePayload: Record<string, unknown> = {
		op: "authorize",
		path: params.path,
		contentSha256: sha256,
		bytes,
		attemptId: options.attemptId,
	};
	if (params.overwrite !== undefined) authorizePayload.overwrite = params.overwrite;
	if (options.actionId) authorizePayload.actionId = options.actionId;
	if (options.correlationId) authorizePayload.correlationId = options.correlationId;

	let authorizeText: string;
	try {
		authorizeText = await options.broker.call(WRITE_AUTHORIZE_ACTION, authorizePayload);
	} catch (error) {
		throw stageFailure(error, "authorize");
	}
	let response: WriteAuthorizeResponse;
	try {
		response = parseWriteAuthorizeResponse(authorizeText);
	} catch (error) {
		throw stageFailure(error, "authorize");
	}
	if (!response.ok) {
		throw new GovernedWriteFileError(
			"authorize",
			response.error ?? "authorize_refused",
			response.detail ?? "the broker refused the authorization",
		);
	}

	// ── 2. VERIFY + CLAIM. Fail-closed and by name: digest, HMAC with THIS
	// caller's existing secret, caller, agent, process uid, expiry, generation,
	// authorized bytes/overwrite, and single use (an atomic persisted claim).
	let verified: VerifiedWriteAuthorization;
	try {
		verified = verifyWriteAuthorization(response, options.authority, {
			content,
			...(params.overwrite !== undefined ? { overwrite: params.overwrite } : {}),
			...(options.now ? { now: options.now } : {}),
		});
	} catch (error) {
		throw stageFailure(error, "authorize");
	}
	const facts = verified.facts;
	if (facts.attemptId !== options.attemptId) {
		throw new GovernedWriteFileError(
			"authorize",
			"authorization_malformed",
			`authorization is bound to attempt ${facts.attemptId}, not ${options.attemptId}`,
		);
	}
	if (facts.contentSha256 !== sha256 || facts.bytes !== bytes) {
		// Belt and braces: the authorization must cover the bytes we hold.
		throw new GovernedWriteFileError(
			"authorize",
			"authorization_content_mismatch",
			`authorization covers ${facts.bytes}B/${facts.contentSha256}`,
		);
	}

	// ── 3 + 4. WRITE locally under this process's uid, then RE-OBSERVE the
	// artifact independently. A failure in either stage burns the authorization
	// and leaves NO final file.
	let observed: WriteArtifactFacts;
	try {
		performAuthorizedWrite(verified, content);
		observed = reobserveWrittenArtifact(verified);
	} catch (error) {
		const failure = stageFailure(error, "local_write");
		try {
			await settleAuthorization(options, facts, "aborted");
		} catch {
			// The failure is the truth; a settle failure must not mask it.
		}
		throw failure;
	}
	if (
		observed.sha256 !== facts.contentSha256 ||
		observed.bytes !== facts.bytes ||
		observed.uid !== facts.uid ||
		observed.mode !== facts.mode ||
		observed.nlink !== 1
	) {
		try {
			await settleAuthorization(options, facts, "aborted");
		} catch {
			/* the artifact mismatch is the truth */
		}
		throw new GovernedWriteFileError(
			"artifact",
			"write_artifact_mismatch",
			`observed ${observed.bytes}B/${observed.sha256}/uid ${observed.uid}/mode ${observed.mode}/nlink ${observed.nlink}`,
		);
	}

	// ── 5. SETTLE with the OBSERVED facts. This burns the single use; it does
	// not verify the write (the broker observed no disk).
	const settlement = await settleAuthorization(options, facts, "written", observed);

	return {
		kind: "file_write",
		status: "written",
		canonicalPath: facts.path,
		sha256: observed.sha256,
		bytes: observed.bytes,
		mode: observed.mode,
		uid: observed.uid,
		gid: observed.gid,
		nlink: observed.nlink,
		created: observed.created,
		walkVerification: observed.walkVerification,
		overwrite: facts.overwrite,
		authorizationId: facts.authorizationId,
		attemptId: facts.attemptId,
		certifiesEffect: false,
		contentCorrectnessCertified: false,
		...(settlement ? { settlement } : {}),
	};
}

export class WriteFileRequiresGovernanceError extends Error {
	readonly denied = true;
	constructor() {
		super(
			"write_file is only available through the authoritative governance composition (tool.write_file -> broker write_authorize -> local write -> write_settle); no direct write path exists",
		);
		this.name = "WriteFileRequiresGovernanceError";
	}
}

export function createWriteFileToolDefinition(): ToolDefinition<typeof writeFileParameters, WriteFileToolDetails> {
	const definition: ToolDefinition<typeof writeFileParameters, WriteFileToolDetails> = {
		name: WRITE_FILE_TOOL_NAME,
		label: "write_file",
		description:
			"Write ONE file inside your own workspace. Supply path, content and (only when you intend to replace an existing file) overwrite=true. There is no shell, no redirect and no subprocess: the trusted broker resolves the destination under a root-owned per-agent workspace policy and mints a SINGLE-USE authorization for exactly these bytes at that path (refusing parent traversal, symlinks, hardlinks, protected paths, peer workspaces, oversized content, undeclared overwrite and quota exhaustion); your own confined process then writes a temp file, fsyncs it, re-checks the destination, places it atomically and re-reads the artifact. Success means the bytes were placed and verified at that path — it does NOT mean the content is correct or that the software works.",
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
			// wraps this tool and never invokes this handler; the governed write
			// (executeGovernedWriteFile) runs inside the composed operation, which
			// the handler deliberately does NOT reach.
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
