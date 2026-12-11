/**
 * PER-BLOCKER EVIDENCE — B5, B6, B7, B8, B9, B10, B14.
 *
 * HONESTY NOTE ON "FAIL-BEFORE / PASS-AFTER"
 * -------------------------------------------
 * The successor 25aa541 has no receipt API at all: `EffectReceiptStore` and
 * `establishEffectReceipt` do not exist there. So this file, on 25aa541, fails
 * at IMPORT — that is the failing-before (the mechanism is absent). It cannot be
 * made to fail per-assertion against 25aa541 because there is nothing to call.
 *
 * To keep the claim behavioural rather than merely "import error", every test
 * below ALSO drives the LEGACY no-store path (`verifyPilotEffect` without a
 * `receiptStore`) on the SAME scenario and asserts the vulnerable verdict the
 * 25aa541 code produces. That legacy assertion records exactly what the receipt
 * path eliminates; it is the fail-before behaviour, made explicit and runnable.
 *
 * Dispositions:
 *   B5  ELIMINATED (governed_write)  — identical in-place rewrite now verifies.
 *   B6  ELIMINATED (governed_write)  — a back-dated creation mints no receipt.
 *   B7  ELIMINATED (governed_write) / IRREDUCIBLE (supervised window)
 *   B8  ELIMINATED (governed_write: no probe) / SAFE UNCERTAINTY (supervised)
 *   B9  ELIMINATED                   — receipt verdict ignores the process counter.
 *   B10 ELIMINATED (governed_write) / SAFE UNCERTAINTY (supervised same-tick)
 *   B14 ELIMINATED                   — durable single-use marker, not caller rotation.
 */
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, renameSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { EffectReceiptStore } from "../src/maat/attempt-receipts.js";
import {
	captureFilesystemPreState,
	establishEffectReceipt,
	nextCaptureSeq,
	type PilotEffectIntent,
	type PilotEffectPreState,
	sha256Text,
	verifyPilotEffect,
} from "../src/maat/pilot-effect-verification.js";

const RECEIPT_MODULE = fileURLToPath(new URL("../src/maat/attempt-receipts.ts", import.meta.url));
const UID = process.getuid?.() ?? 0;
const SECRET = `blocker-test-secret-${process.pid}-${Date.now()}`;

const dirs: string[] = [];
afterAll(() => {
	for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function freshDir(tag: string): string {
	const dir = mkdtempSync(join(tmpdir(), `maat-blocker-${tag}-`));
	dirs.push(dir);
	return dir;
}

function newStore(dir: string): EffectReceiptStore {
	const store = new EffectReceiptStore({ dir: join(dir, "effect-receipts"), secret: SECRET });
	store.ensureDir();
	return store;
}

function intentFor(path: string, content: string): PilotEffectIntent {
	return { path, content, sha256: sha256Text(content), ownerUid: UID };
}

interface Ids {
	attemptId: string;
	actionId: string;
	operation: string;
	argumentDigest: string;
}

function ids(tag: string): Ids {
	return {
		attemptId: `attempt-${tag}-${Math.random().toString(16).slice(2)}`,
		actionId: `action-${tag}-${Math.random().toString(16).slice(2)}`,
		operation: "tool.write_file",
		argumentDigest: sha256Text(`args-${tag}`),
	};
}

function mint(
	store: EffectReceiptStore,
	intent: PilotEffectIntent,
	pre: PilotEffectPreState,
	id: Ids,
	producer: "governed_write" | "supervised_effect",
	executionOutcome = "written",
) {
	return establishEffectReceipt(store, {
		intent,
		defaults: { ownerUid: UID },
		preState: pre,
		attemptId: id.attemptId,
		actionId: id.actionId,
		executorId: `executor-${UID}`,
		operation: id.operation,
		argumentDigest: id.argumentDigest,
		executionOutcome,
		producer,
	});
}

function verifyReceipt(store: EffectReceiptStore, intent: PilotEffectIntent, pre: PilotEffectPreState, id: Ids) {
	return verifyPilotEffect(intent, { ownerUid: UID }, {
		preState: pre,
		attemptId: id.attemptId,
		actionId: id.actionId,
		receiptStore: store,
		operation: id.operation,
		argumentDigest: id.argumentDigest,
	});
}

function verifyLegacy(intent: PilotEffectIntent, pre: PilotEffectPreState, id: Ids) {
	return verifyPilotEffect(intent, { ownerUid: UID }, { preState: pre, attemptId: id.attemptId, actionId: id.actionId });
}

function checksOf(outcome: ReturnType<typeof verifyPilotEffect>): Record<string, string> {
	return ((outcome.observed?.checks as Record<string, string> | undefined) ?? {}) as Record<string, string>;
}

// ── B5 ──────────────────────────────────────────────────────────────────────
describe("B5 — same-tick identical in-place rewrite (ELIMINATED for governed_write)", () => {
	it("legacy reports preexisting_artifact; the receipt path verifies the governed write", () => {
		const dir = freshDir("b5");
		const path = join(dir, "target.txt");
		const content = "rewrite the same bytes\n";
		writeFileSync(path, content, "utf8");
		const intent = intentFor(path, content);
		const id = ids("b5");
		const pre = captureFilesystemPreState(intent, { attemptId: id.attemptId, actionId: id.actionId });

		// FAIL-BEFORE (25aa541 behaviour): nothing observable changed, so the legal
		// identical rewrite is written off as a pre-existing artifact.
		const legacy = verifyLegacy(intent, pre, id);
		expect(legacy.verified).toBe(false);
		expect(legacy.code).toBe("preexisting_artifact");

		// PASS-AFTER: the component that performed the write minted a receipt; the
		// governed write is credited without depending on any timing transition.
		const store = newStore(dir);
		mint(store, intent, pre, id, "governed_write");
		const receipt = verifyReceipt(store, intent, pre, id);
		expect(receipt.verified).toBe(true);
		expect(receipt.outcome).toBe("verified");
	});
});

// ── B6 ──────────────────────────────────────────────────────────────────────
describe("B6 — back-dated creation (ELIMINATED for governed_write)", () => {
	it("legacy verifies a 1970-mtime creation; the receipt path mints nothing and refuses", () => {
		const dir = freshDir("b6");
		const path = join(dir, "target.txt");
		const content = "created by a foreign hand\n";
		const intent = intentFor(path, content);
		const id = ids("b6");
		const pre = captureFilesystemPreState(intent, { attemptId: id.attemptId, actionId: id.actionId }); // absent

		// A foreign writer places the declared bytes and back-dates them to 1970.
		writeFileSync(path, content, "utf8");
		utimesSync(path, 0, 0);

		// FAIL-BEFORE: creation with no pre-state short-circuits the transition check,
		// so the back-dated foreign artifact verifies as this attempt's creation.
		const legacy = verifyLegacy(intent, pre, id);
		expect(legacy.verified).toBe(true);

		// PASS-AFTER: this attempt performed no governed write, so no receipt was
		// minted (and the foreign writer cannot mint one — it lacks the secret).
		const store = newStore(dir);
		const receipt = verifyReceipt(store, intent, pre, id);
		expect(receipt.verified).toBe(false);
		expect(receipt.code).toBe("no_attempt_receipt");
	});
});

// ── B7 ──────────────────────────────────────────────────────────────────────
describe("B7 — foreign writer inside the observation window", () => {
	it("governed_write: a foreign artifact mints no receipt and is refused (ELIMINATED)", () => {
		const dir = freshDir("b7-gw");
		const path = join(dir, "target.txt");
		const content = "landed by a third party\n";
		const intent = intentFor(path, content);
		const id = ids("b7gw");
		const pre = captureFilesystemPreState(intent, { attemptId: id.attemptId, actionId: id.actionId });
		writeFileSync(path, content, "utf8"); // foreign writer lands the declared bytes
		const store = newStore(dir);
		// No governed write ran for THIS attempt → nothing was minted.
		const receipt = verifyReceipt(store, intent, pre, id);
		expect(receipt.verified).toBe(false);
		expect(receipt.code).toBe("no_attempt_receipt");
	});

	it("supervised_effect: a foreign artifact inside the window is IRREDUCIBLE here (documented)", () => {
		const dir = freshDir("b7-sv");
		const path = join(dir, "target.txt");
		const content = "supervised effect window\n";
		const intent = intentFor(path, content);
		const id = ids("b7sv");
		const pre = captureFilesystemPreState(intent, { attemptId: id.attemptId, actionId: id.actionId });
		writeFileSync(path, content, "utf8"); // indistinguishable from the supervised process writing it
		const store = newStore(dir);
		// A supervised producer observes a real change from an absent baseline and
		// mints; verification credits it. No mechanism on this host can tell an
		// uninstrumented supervised effect from a foreign writer that landed the same
		// bytes in the same window — hence IRREDUCIBLE, and asserted as such rather
		// than claimed eliminated.
		const minted = mint(store, intent, pre, id, "supervised_effect");
		expect(minted).toBeDefined();
		const receipt = verifyReceipt(store, intent, pre, id);
		expect(receipt.verified).toBe(true);
	});
});

// ── B8 ──────────────────────────────────────────────────────────────────────
describe("B8 — the quiescence probe on a busy path", () => {
	it("governed_write has NO quiescence probe: the checks carry no quiescence gate (ELIMINATED)", () => {
		const dir = freshDir("b8-gw");
		const path = join(dir, "target.txt");
		const content = "no probe on a governed write\n";
		writeFileSync(path, content, "utf8");
		const intent = intentFor(path, content);
		const id = ids("b8gw");
		const pre = captureFilesystemPreState(intent, { attemptId: id.attemptId, actionId: id.actionId });
		const store = newStore(dir);
		mint(store, intent, pre, id, "governed_write");
		const receipt = verifyReceipt(store, intent, pre, id);
		expect(receipt.verified).toBe(true);
		const checks = checksOf(receipt);
		// The busy-path false-uncertain cannot arise because the probe does not exist
		// on this producer's path.
		expect(checks.quiescence).toBeUndefined();
		expect(checks.producer).toBe("governed_write");
	});

	it("supervised_effect still probes for quiescence and yields uncertain:concurrent_modification under churn (SAFE UNCERTAINTY)", async () => {
		const dir = freshDir("b8-sv");
		const path = join(dir, "target.txt");
		const content = "supervised effect under load\n";
		writeFileSync(path, content, "utf8");
		const intent = intentFor(path, content);

		// A real child rewrites the SAME bytes continuously via atomic rename, so the
		// inode/mtime/ctime churn during the 6 ms probe while a reader always sees
		// the complete declared content (never a partial write).
		//
		// READY HANDSHAKE: the child announces liveness (job.readyPath) only AFTER
		// its first COMPLETE churn cycle. Without it the loop below races tsx
		// startup (~hundreds of ms) and can finish before a single rewrite lands,
		// which makes the gate look absent rather than exercised.
		const churnSrc = `(async () => {
			const fs = await import("node:fs");
			const job = JSON.parse(fs.readFileSync(process.env.CHURN_JOB, "utf8"));
			const tmp = job.path + "." + process.pid + ".churn";
			const deadline = Date.now() + job.ms;
			let announced = false;
			while (Date.now() < deadline) {
				fs.writeFileSync(tmp, job.content);
				fs.renameSync(tmp, job.path);
				if (!announced) { fs.writeFileSync(job.readyPath, "churning", "utf8"); announced = true; }
			}
		})();`;
		const workerPath = join(dir, "churn.ts");
		writeFileSync(workerPath, churnSrc, "utf8");
		const jobPath = join(dir, "churn.json");
		const readyPath = join(dir, "churn.ready");
		writeFileSync(jobPath, JSON.stringify({ path, content, ms: 20_000, readyPath }), "utf8");
		const churn = spawn(process.execPath, ["--import", "tsx", workerPath], {
			cwd: process.cwd(),
			env: { ...process.env, CHURN_JOB: jobPath },
			stdio: "ignore",
		});
		let exited: { code: number | null; signal: NodeJS.Signals | null } | null = null;
		const onExit = new Promise<void>((resolve) => {
			churn.on("exit", (code, signal) => {
				exited = { code, signal };
				resolve();
			});
		});

		try {
			// Wait for proof that the writer is actually looping before probing.
			const readyDeadline = Date.now() + 30_000;
			while (!existsSync(readyPath)) {
				const gone = exited as { code: number | null; signal: NodeJS.Signals | null } | null;
				if (gone) throw new Error(`churn child exited before churning (code=${gone.code} signal=${gone.signal})`);
				if (Date.now() > readyDeadline) throw new Error("churn child never announced readiness");
				await new Promise((r) => setTimeout(r, 10));
			}

			const store = newStore(dir);
			let concurrent = 0;
			let sawGate = false;
			let credited = 0;
			let attempts = 0;
			// Why a histogram: a probe that never reaches the quiescence gate is
			// indistinguishable from a missing gate. Recording every outcome code
			// makes the difference visible in the failure message.
			const codes: Record<string, number> = {};
			const note = (code: string): void => {
				codes[code] = (codes[code] ?? 0) + 1;
			};
			// Keep probing while the writer is demonstrably alive: on a loaded host
			// the child can be descheduled between the pre-state capture and the
			// mint (no observed change -> no receipt), so a fixed iteration count
			// can measure the scheduler instead of the gate.
			const probeDeadline = Date.now() + 20_000;
			while (attempts < 64 && Date.now() < probeDeadline) {
				if (exited) break; // the writer finished its own budget: a quiet path proves nothing here
				const id = ids(`b8sv-${attempts}`);
				const pre = captureFilesystemPreState(intent, { attemptId: id.attemptId, actionId: id.actionId });
				const minted = mint(store, intent, pre, id, "supervised_effect");
				if (!minted) {
					note("mint:none");
					continue; // no observed change at mint: no receipt, nothing to verify
				}
				attempts += 1;
				const outcome = verifyReceipt(store, intent, pre, id);
				note(outcome.verified ? "verified" : (outcome.code ?? "unknown"));
				const checks = checksOf(outcome);
				if (checks.quiescence !== undefined) sawGate = true;
				if (outcome.code === "concurrent_modification") concurrent += 1;
				if (outcome.verified) credited += 1;
				if (attempts >= 16 && sawGate && concurrent > 0) break;
			}
			// The gate exists on the supervised path and, under an active writer,
			// produces the fail-safe uncertainty — a busy path is NEVER credited.
			expect(sawGate, `quiescence gate never reached; outcomes=${JSON.stringify(codes)}`).toBe(true);
			expect(concurrent, `no concurrent_modification; outcomes=${JSON.stringify(codes)}`).toBeGreaterThan(0);
			expect(credited, `a busy path was credited; outcomes=${JSON.stringify(codes)}`).toBe(0);

			// CONTROL: the same supervised accounting on the now-quiet path DOES
			// verify. This proves the refusal above is caused by the concurrent
			// writer and not by a branch that can never credit anything.
			churn.kill("SIGKILL");
			await onExit;
			const quietId = ids("b8sv-quiet");
			const quietPre = captureFilesystemPreState(intent, {
				attemptId: quietId.attemptId,
				actionId: quietId.actionId,
			});
			const tmpQuiet = `${path}.quiet.${process.pid}`;
			writeFileSync(tmpQuiet, content, "utf8"); // one supervised write, no churn
			renameSync(tmpQuiet, path);
			const quietMinted = mint(store, intent, quietPre, quietId, "supervised_effect");
			expect(quietMinted).toBeDefined();
			const quiet = verifyReceipt(store, intent, quietPre, quietId);
			expect(quiet.verified).toBe(true);
			expect(checksOf(quiet).quiescence).toBe("ok");
		} finally {
			churn.kill("SIGKILL");
		}
	}, 60_000);
});

// ── B9 ──────────────────────────────────────────────────────────────────────
describe("B9 — captureSeq assumes one executor process (ELIMINATED)", () => {
	it("legacy degrades to uncertain on a foreign captureSeq; the receipt path verifies", () => {
		const dir = freshDir("b9");
		const path = join(dir, "target.txt");
		const content = "ordering must not live in a process counter\n";
		const intent = intentFor(path, content);
		const id = ids("b9");
		// Capture the baseline BEFORE the change so the legacy path reaches its
		// sequence conjunct (an unchanged path would short-circuit earlier).
		const pre = captureFilesystemPreState(intent, { attemptId: id.attemptId, actionId: id.actionId });
		writeFileSync(path, content, "utf8");
		// Simulate a baseline captured in ANOTHER process: its counter is far ahead
		// of this process's module-global counter.
		const foreignPre: PilotEffectPreState = { ...pre, captureSeq: "999999999999999" };

		// FAIL-BEFORE: the legacy verdict orders the observation by this process's
		// counter only, so a foreign baseline "from the future" is rejected.
		const legacy = verifyLegacy(intent, foreignPre, id);
		expect(legacy.verified).toBe(false);
		expect(legacy.code).toBe("capture_sequence_violation");

		// PASS-AFTER: the receipt verdict never consults captureSeq; a durable,
		// authenticated receipt is process-independent.
		const store = newStore(dir);
		mint(store, intent, foreignPre, id, "governed_write");
		const receipt = verifyReceipt(store, intent, foreignPre, id);
		expect(receipt.verified).toBe(true);
		expect(checksOf(receipt).capture_sequence).toBe("receipt-bound");
	});
});

// ── B10 ─────────────────────────────────────────────────────────────────────
describe("B10 — same-inode same-tick different bytes", () => {
	it("governed_write verifies without any inode transition (ELIMINATED)", () => {
		const dir = freshDir("b10-gw");
		const path = join(dir, "target.txt");
		const content = "same inode, same tick, new bytes\n";
		writeFileSync(path, content, "utf8");
		const intent = intentFor(path, content);
		const id = ids("b10gw");
		// Fabricate the exact sub-granularity race: the pre-state has the SAME
		// ino/mtime/ctime as now but DIFFERENT bytes, so no inode-local transition
		// is observable even though the content genuinely changed.
		const st = statSync(path, { bigint: true });
		const pre: PilotEffectPreState = {
			path,
			exists: true,
			isFile: true,
			size: Number(st.size),
			mtimeNs: st.mtimeNs.toString(),
			ctimeNs: st.ctimeNs.toString(),
			ino: st.ino.toString(),
			sha256: sha256Text("older bytes"),
			capturedAtNs: (BigInt(Date.now()) * 1_000_000n).toString(),
			captureSeq: nextCaptureSeq().toString(),
			capturedAtMonoNs: process.hrtime.bigint().toString(),
			attemptId: id.attemptId,
			actionId: id.actionId,
		};
		const store = newStore(dir);
		mint(store, intent, pre, id, "governed_write");
		const receipt = verifyReceipt(store, intent, pre, id);
		expect(receipt.verified).toBe(true);
		expect(checksOf(receipt).inode_local_transition).toBeUndefined();
	});

	it("supervised_effect still depends on the inode transition -> uncertain:no_inode_transition (SAFE UNCERTAINTY)", () => {
		const dir = freshDir("b10-sv");
		const path = join(dir, "target.txt");
		const content = "supervised, same tick\n";
		writeFileSync(path, content, "utf8");
		const intent = intentFor(path, content);
		const id = ids("b10sv");
		const st = statSync(path, { bigint: true });
		const pre: PilotEffectPreState = {
			path,
			exists: true,
			isFile: true,
			size: Number(st.size),
			mtimeNs: st.mtimeNs.toString(),
			ctimeNs: st.ctimeNs.toString(),
			ino: st.ino.toString(),
			sha256: sha256Text("older bytes"),
			capturedAtNs: (BigInt(Date.now()) * 1_000_000n).toString(),
			captureSeq: nextCaptureSeq().toString(),
			capturedAtMonoNs: process.hrtime.bigint().toString(),
			attemptId: id.attemptId,
			actionId: id.actionId,
		};
		const store = newStore(dir);
		const minted = mint(store, intent, pre, id, "supervised_effect");
		expect(minted).toBeDefined();
		const receipt = verifyReceipt(store, intent, pre, id);
		expect(receipt.verified).toBe(false);
		expect(receipt.outcome).toBe("uncertain");
		expect(receipt.code).toBe("no_inode_transition");
	});
});

// ── B14 ─────────────────────────────────────────────────────────────────────
describe("B14 — replay protection lives in the mechanism, not the caller (ELIMINATED)", () => {
	it("legacy verifies twice on a reused attemptId; the receipt path credits exactly once", () => {
		const dir = freshDir("b14");
		const path = join(dir, "target.txt");
		const content = "exactly one credit per attempt\n";
		const intent = intentFor(path, content);
		const id = ids("b14");
		// Baseline captured before the change so both legacy verifications reach a
		// genuine "verified" (the replay defect requires a real change to credit).
		const pre = captureFilesystemPreState(intent, { attemptId: id.attemptId, actionId: id.actionId });
		writeFileSync(path, content, "utf8");

		// FAIL-BEFORE: the module holds no memory, so the same attemptId verifies
		// twice — replay protection depended on the CALLER rotating the id.
		const legacy1 = verifyLegacy(intent, pre, id);
		const legacy2 = verifyLegacy(intent, pre, id);
		expect(legacy1.verified).toBe(true);
		expect(legacy2.verified).toBe(true);

		// PASS-AFTER: the durable consume marker makes a second credit impossible,
		// no matter what the caller does.
		const store = newStore(dir);
		mint(store, intent, pre, id, "governed_write");
		const first = verifyReceipt(store, intent, pre, id);
		expect(first.verified).toBe(true);
		const second = verifyReceipt(store, intent, pre, id);
		expect(second.verified).toBe(false);
		expect(second.code).toBe("receipt_replayed");
	});
});
