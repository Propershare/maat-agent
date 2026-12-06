import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { ActionReservationJournal, computeLogicalIdentity } from "../src/governance/action-reservation-journal.js";
import { ExecutionOutcomeJournal } from "../src/governance/execution-outcome-journal.js";
import { GitMaatEvidenceLog } from "../src/governance/index.js";
import { type JournalIO, nodeJournalIO } from "../src/governance/journal-lock.js";
import { Stage2CGovernedExecutionLayer } from "../src/governance/stage2c-execution.js";

const tempDirs: string[] = [];

afterEach(() => {
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function _tmpPath(name: string): string {
	const dir = mkdtempSync(join(tmpdir(), "maat-2c-isolation-"));
	tempDirs.push(dir);
	return join(dir, name);
}

const CLAIM_LINE_HASH = "c".repeat(64);
const UNIQUE_SECRET = "nova-2026-unique-isolation-charlie-xray-echo";

interface Paths {
	dir: string;
	arjPath: string;
	eojPath: string;
	evidencePath: string;
}

function paths(): Paths {
	const dir = mkdtempSync(join(tmpdir(), "maat-2c-isolation-"));
	tempDirs.push(dir);
	return {
		dir,
		arjPath: join(dir, "arj.jsonl"),
		eojPath: join(dir, "eoj.jsonl"),
		evidencePath: join(dir, "evidence.jsonl"),
	};
}

interface Wiring {
	arj: ActionReservationJournal;
	eoj: ExecutionOutcomeJournal;
	evidenceLog: GitMaatEvidenceLog;
	layer: Stage2CGovernedExecutionLayer;
}

function wire(p: Paths, opts: { eojIo?: JournalIO; evidenceVerifier?: () => Promise<boolean> } = {}): Wiring {
	const arj = new ActionReservationJournal({ path: p.arjPath });
	const eoj = new ExecutionOutcomeJournal({
		path: p.eojPath,
		reservation: arj,
		...(opts.eojIo ? { io: opts.eojIo } : {}),
		evidenceVerifier: opts.evidenceVerifier ?? (async () => true),
		attestationVerifier: async () => ({ valid: false }),
	});
	const evidenceLog = new GitMaatEvidenceLog(p.evidencePath);
	const layer = new Stage2CGovernedExecutionLayer({
		reservationJournal: arj,
		outcomeJournal: eoj,
		evidenceLog,
		identitySecret: UNIQUE_SECRET,
	});
	return { arj, eoj, evidenceLog, layer };
}

function descriptorFor(attemptId: string, effectClass: "pure" | "impure", resource: string) {
	return {
		binding: {
			actionId: `act-${resource}`,
			correlationId: `corr-${resource}`,
			nonce: `nonce-${attemptId}`,
			issuedAt: Date.now(),
			expiresAt: Date.now() + 600_000,
			argumentHash: `sha256:arg-${attemptId}`,
			actorId: "actor-1",
		},
		effectClass,
		idempotent: false,
		operation: "fixture-op",
		resource,
		attemptId,
		evidence: { actorRing: "outer-ring", action: "fixture.write", resource, toolName: "fixture-tool" },
		effectVerification: { intendedConsequence: "fixture in-process effect", inProcess: true },
	};
}

async function runPure(h: Wiring, resource: string): Promise<{ li: string; attemptId: string; res: unknown }> {
	const attemptId = `attempt-${resource}`;
	const desc = descriptorFor(attemptId, "pure", resource);
	const identity = h.layer.logicalIdentityFor(desc);
	h.layer.pinClaim({ identity, attemptId, claimLineHash: CLAIM_LINE_HASH });
	const res = await h.layer.execute(desc, () => "effect-value");
	const li = (res as { logicalIdentity?: string }).logicalIdentity ?? computeLogicalIdentity(identity);
	return { li, attemptId, res };
}

function fileLines(path: string, needle: string): string[] {
	return readFileSync(path, "utf8")
		.split("\n")
		.filter((line) => line.includes(needle));
}

/** Crash-injection seam: one forced failure on the first sync() of the target journal handle. */
class CrashOnSyncIO implements JournalIO {
	private failed = false;

	constructor(
		private readonly base: JournalIO,
		private readonly targetPath: string,
	) {}

	async mkdir(path: string): Promise<void> {
		await this.base.mkdir(path);
	}

	async open(path: string, flags: "a" | "r" | "wx") {
		const handle = await this.base.open(path, flags);
		if (path !== this.targetPath) return handle;
		const self = this;
		return {
			write(data: Uint8Array) {
				return handle.write(data);
			},
			async sync() {
				if (!self.failed) {
					self.failed = true;
					throw Object.assign(new Error("simulated mid-write crash"), { code: "EIO" });
				}
				await handle.sync();
			},
			close() {
				return handle.close();
			},
		};
	}

	readFile(path: string): Promise<string> {
		return this.base.readFile(path);
	}

	stat(path: string): Promise<{ size: number; mtimeMs: number }> {
		return this.base.stat(path);
	}

	truncate(path: string, length: number): Promise<void> {
		return this.base.truncate(path, length);
	}

	unlink(path: string): Promise<void> {
		return this.base.unlink(path);
	}

	syncDirectory(path: string): Promise<void> {
		return this.base.syncDirectory(path);
	}
}

describe("Stage 2C acceptance: isolation + crash-hardened evidence pairs", () => {
	it("AT-12 secret never enters an event or broker payload", async () => {
		const p = paths();
		const h = wire(p);
		const callbackEvents: string[] = [];
		const attemptId = "attempt-at12";
		const desc = descriptorFor(attemptId, "pure", "res-at12");
		const li = h.layer.logicalIdentityFor(desc);
		h.layer.pinClaim({ identity: li, attemptId, claimLineHash: CLAIM_LINE_HASH });
		const res = await h.layer.execute(desc, () => {
			callbackEvents.push(JSON.stringify(desc));
			return "effect-return";
		});
		callbackEvents.push(JSON.stringify(res ?? null));
		expect((res as { ok?: boolean }).ok).toBe(true);

		const corpus = [
			...callbackEvents,
			readFileSync(p.arjPath, "utf8"),
			readFileSync(p.eojPath, "utf8"),
			readFileSync(p.evidencePath, "utf8"),
		].join("\n");
		expect(corpus).not.toContain(UNIQUE_SECRET);
	});

	it("AT-26 evidence pairs survive crash; EOJ success refused when pair absent", async () => {
		const p = paths();
		const crashing = wire(p, { eojIo: new CrashOnSyncIO(nodeJournalIO, p.eojPath) });
		const crashed = await runPure(crashing, "res-at26");
		expect((crashed.res as { ok?: boolean }).ok).toBe(false);

		const reopened = wire(p);
		const eojVerify = await reopened.eoj.verify();
		expect((eojVerify as { valid?: boolean }).valid).toBe(true);
		expect(fileLines(p.eojPath, '"attempt_succeeded"').length).toBe(0);

		const evidenceVerify = await reopened.evidenceLog.verify();
		expect((evidenceVerify as { valid?: boolean }).valid).toBe(true);
		expect(
			readFileSync(p.evidencePath, "utf8")
				.split("\n")
				.filter((l) => l.trim().length > 0).length,
		).toBeGreaterThanOrEqual(2);

		const p2 = paths();
		const noPair = wire(p2, { evidenceVerifier: async () => false });
		const denied = await runPure(noPair, "res-at26b");
		expect((denied.res as { ok?: boolean }).ok).toBe(false);
		expect(fileLines(p2.eojPath, '"attempt_succeeded"').length).toBe(0);
	});
});
