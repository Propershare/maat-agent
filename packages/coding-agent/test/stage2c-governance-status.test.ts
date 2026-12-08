/**
 * Task 5 / Steps C-E — governance status surface, trusted effect intents, observation tool.
 *
 * Pinned behaviour:
 *  C. Intended-consequence declarations come ONLY from a protected operator file.
 *     Absent/unreadable/malformed => no intents => consequential attempts stay
 *     unverified/uncertain (never a certificate). Model/tool params can never
 *     declare an effect: a declaration is only *selected* by exact pre-declared
 *     parameter match.
 *  D. The tool layer reports a structured five-state GovernanceExecutionStatus
 *     (verified | unverified | denial | failure | uncertainty) instead of a bare
 *     reason string; failures are typed errors that keep the raw reason in the
 *     message so a refusal can never be read as success.
 *  E. A governed `read` definition exists and is registered only for governed
 *     sessions (no ungoverned privileged read surface).
 */
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createAllToolDefinitions, createReadTool } from "../src/core/tools/index.js";
import {
	deriveGovernanceExecutionStatus,
	GovernanceExecutionError,
	type GovernanceExecutionState,
} from "../src/maat/broker-tool.js";
import {
	DEFAULT_EFFECT_INTENTS_FILE,
	DEFAULT_EFFECT_OWNER_NAME,
	loadTrustedEffectIntents,
} from "../src/maat/effect-intents.js";

const state = (status: GovernanceExecutionState["status"]): GovernanceExecutionState => ({
	status,
	reason: "effect_unverified:independent_oracle_negative",
	actionId: "a",
	correlationId: "c",
	toolName: "bash",
	modelTextCertified: false,
});

describe("Step D — five-state governance execution status", () => {
	it("maps ok => verified", () => {
		expect(
			deriveGovernanceExecutionStatus({
				ok: true,
				denied: false,
				reason: "executed once; effect independently verified",
			}).status,
		).toBe("verified");
	});

	it("maps pilot effect_unverified + oracle negative => unverified", () => {
		expect(
			deriveGovernanceExecutionStatus({
				ok: false,
				denied: false,
				reason: "effect_unverified:independent_oracle_negative",
			}).status,
		).toBe("unverified");
	});

	it("maps unknown outcome bases => uncertainty (never success)", () => {
		for (const reason of [
			"effect_unverified:no_verification_supplied",
			"effect_unverified:oracle_verified_but_outcome_not_committed",
		]) {
			expect(deriveGovernanceExecutionStatus({ ok: false, denied: false, reason }).status).toBe("uncertainty");
		}
	});

	it("maps a governed WRITE stage: a refused authorization is a denial, everything past it is uncertainty", () => {
		// The AUTHORIZATION was refused, so no byte was ever released: a denial
		// with zero effect, and the basis keeps the exact refusal code.
		for (const basis of [
			"authorize_refused:content_too_large",
			"authorize_refused:overwrite_not_declared",
			"authorize_refused:path_not_authorized",
			"authorize_refused:authority_not_configured",
		]) {
			const denied = deriveGovernanceExecutionStatus({ ok: false, denied: true, reason: `denied:${basis}` });
			expect(denied.status, basis).toBe("denial");
			expect(denied.basis, basis).toBe(basis);
		}
		// Past authorization the bytes may be on disk but the consequence could
		// not be established: uncertainty — never `unverified`, never `verified`.
		for (const basis of [
			"local_write_failed:write_destination_substituted",
			"local_write_failed:write_digest_mismatch",
			"settlement_mismatch",
			"artifact_mismatch",
		]) {
			const uncertain = deriveGovernanceExecutionStatus({
				ok: false,
				denied: false,
				reason: `effect_unverified:${basis}`,
			});
			expect(uncertain.status, basis).toBe("uncertainty");
			// The fence keeps the exact failing stage/code visible.
			expect(uncertain.basis, basis).toBe(basis);
		}
		// The legacy write bases still classify as before.
		expect(
			deriveGovernanceExecutionStatus({ ok: false, denied: true, reason: "write_denied:content_too_large" }).status,
		).toBe("denial");
		expect(
			deriveGovernanceExecutionStatus({ ok: false, denied: false, reason: "write_unverified:artifact" }).status,
		).toBe("uncertainty");
	});

	it("maps pilot denial and broker denials => denial", () => {
		expect(
			deriveGovernanceExecutionStatus({ ok: false, denied: true, reason: "denied:containment_denied_no_effect" })
				.status,
		).toBe("denial");
		expect(deriveGovernanceExecutionStatus({ ok: false, denied: true, reason: "action_not_authorized" }).status).toBe(
			"denial",
		);
		expect(
			deriveGovernanceExecutionStatus({ ok: false, denied: false, reason: "operation not allowlisted" }).status,
		).toBe("denial");
		expect(
			deriveGovernanceExecutionStatus({
				ok: false,
				denied: false,
				reason: "resource outside authorized workspace: /etc/passwd",
			}).status,
		).toBe("denial");
	});

	it("maps pre-effect infrastructure problems => failure", () => {
		expect(
			deriveGovernanceExecutionStatus({ ok: false, denied: true, reason: "Security broker unavailable: boom" })
				.status,
		).toBe("failure");
		expect(
			deriveGovernanceExecutionStatus({ ok: false, denied: true, reason: "Security broker is required" }).status,
		).toBe("failure");
	});

	it("typed error carries the status and keeps the raw reason substring", () => {
		const error = new GovernanceExecutionError(state("unverified"), { denied: false });
		expect(error).toBeInstanceOf(Error);
		expect(error.name).toBe("GovernanceExecutionError");
		expect(error.status).toBe("unverified");
		expect(error.governance.modelTextCertified).toBe(false);
		expect(error.message).toContain("effect_unverified");
		expect(error.denied).toBe(false);
	});
});

describe("Step C — trusted operation→intent map", () => {
	const withFile = (content: string, fn: (path: string) => void) => {
		const dir = mkdtempSync(join(tmpdir(), "maat-intents-"));
		try {
			const path = join(dir, "effect-intents.json");
			writeFileSync(path, content);
			fn(path);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	};

	it("absent file => no intents, trusted owner default", () => {
		const set = loadTrustedEffectIntents({ path: "/nonexistent/maat/effect-intents.json", env: {} });
		expect(set.loaded).toBe(false);
		expect(set.effectIntents).toEqual({});
		expect(set.effectOwner).toEqual({ name: DEFAULT_EFFECT_OWNER_NAME });
		expect(DEFAULT_EFFECT_INTENTS_FILE).toBe("/etc/maat/effect-intents.json");
	});

	it("overrides the path from the environment (tests only)", () => {
		withFile("{}", (path) => {
			expect(loadTrustedEffectIntents({ env: { MAAT_EFFECT_INTENTS_FILE: path } }).source).toBe(path);
		});
	});

	it("malformed JSON => no intents (fail closed)", () => {
		withFile("{ nope", (path) => {
			const set = loadTrustedEffectIntents({ path, env: {} });
			expect(set.loaded).toBe(false);
			expect(set.effectIntents).toEqual({});
		});
	});

	it("declarations are selected by exact params; model params cannot declare an effect", () => {
		const declared = join(tmpdir(), "declared-effect.txt");
		withFile(
			JSON.stringify({
				effectOwner: { name: "maat-agent" },
				operations: {
					bash: [{ when: { command: "declared-cmd" }, intent: { path: declared, content: "ok" } }],
				},
			}),
			(path) => {
				const set = loadTrustedEffectIntents({ path, env: {} });
				expect(set.loaded).toBe(true);
				expect(set.effectOwner).toEqual({ name: "maat-agent" });
				expect(set.effectIntents.bash?.({ command: "declared-cmd" })?.path).toBe(declared);
				// A model-declared `expectedEffect` is ignored: it is not an operator declaration.
				expect(
					set.effectIntents.bash?.({ command: "rm -rf /", expectedEffect: { path: "/etc/passwd", content: "x" } }),
				).toBeUndefined();
			},
		);
	});

	it("relative and non-hex-commitment entries are refused, not repaired", () => {
		withFile(
			JSON.stringify({
				operations: {
					bash: [
						{ intent: { path: "relative/out.txt", content: "x" } },
						{ intent: { path: "/tmp/x.txt", sha256: "nothex" } },
					],
				},
			}),
			(path) => {
				const set = loadTrustedEffectIntents({ path, env: {} });
				expect(set.loaded).toBe(false);
				expect(set.effectIntents).toEqual({});
				expect(set.warnings.join("\n")).toMatch(/absolute/);
				expect(set.warnings.join("\n")).toMatch(/sha256/);
			},
		);
	});
});

describe("Step E — governed observation tool", () => {
	it("read definition is registered only when a governed session asks for it", () => {
		const plain = Object.keys(createAllToolDefinitions(process.cwd()));
		expect(plain).not.toContain("read");
		const governed = Object.keys(createAllToolDefinitions(process.cwd(), { read: {} }));
		expect(governed).toContain("read");
		expect(governed).toContain("bash");
	});

	it("read returns bounded file content (observation only)", async () => {
		const dir = mkdtempSync(join(tmpdir(), "maat-read-"));
		try {
			const path = join(dir, "source.txt");
			writeFileSync(path, "observation-payload\n");
			const tool = createReadTool(dir);
			const result = await tool.execute("call-read", { path: "source.txt" });
			expect(result.content[0]).toMatchObject({ type: "text", text: "observation-payload\n" });
			expect(result.details?.path).toBe(path);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	it("read fails loudly for a missing file instead of returning empty success", async () => {
		const dir = mkdtempSync(join(tmpdir(), "maat-read-"));
		try {
			const tool = createReadTool(dir);
			await expect(tool.execute("call-read", { path: "absent.txt" })).rejects.toThrow(/ENOENT/);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});
});
