/**
 * Stage 2C acceptance lane — journal integrity (AT-22) + lifecycle derivation
 * table (AT-05), per lane brief 2026-11-28.
 *
 * AT-22: torn last line in the ARJ AND in the EOJ recovered via
 * recoverIncompleteTail. Produced two ways: (a) spawned child does real ops,
 * writes half a line into BOTH journals, then SIGKILLs itself; (b) direct
 * appendFileSync of a truncated line. Reopen in fresh instances: verify()
 * reports a valid chain, the verified record count EXCLUDES the torn line, the
 * torn bytes are truncated on disk, and the next append to each journal links
 * to the last verified hash.
 *
 * AT-05: one-identity lifecycle derivation walk (reserve -> acquireLease ->
 * EOJ attempt_started -> succeeded) asserting stateFor at every step; plus the
 * closed_absent-style terminal case with NO outcome_ref; plus quarantine
 * (corrupt MIDDLE ARJ line -> verify invalid + appends refused).
 *
 * PRODUCT NOTE (orchestrator fix 2026-11-28): the EOJ->ARJ outcome_ref
 * auto-projection self-poison (lease-line content-hash mismatch -> chain
 * 'broken_chain' -> appends throw 'journal_unverifiable') was a product defect
 * in canonicalJson handling of undefined-valued keys and is FIXED. The
 * succeeded terminal walk below asserts the fixed behaviour end-to-end.
 * PRODUCT NOTE (D2/D3 fix 2026-12-06): the multi-record torn-tail
 * mis-truncation (truncate to the byte length of ONE record line instead of
 * the byte end offset of the last VALIDATED record) is FIXED in BOTH journals
 * (snapshot() now exposes recordEndOffsets[]/unterminatedTailValid). The
 * AT-22 multi-record block was therefore corrected from the old pinned-buggy
 * expectation to the REQUIRED invariant — a defect correction, never a
 * weakening: append must succeed, no valid record may be lost, the torn bytes
 * must be gone and the chain must stay valid.
 * Remaining pinned gap: AT-05 closed_absent derivation with NO outcome_ref
 * (resolve_evidence_missing; no default terminal). Assertions encode OBSERVED,
 * never weakened.
 */
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import {
	ActionReservationJournal,
	computeLogicalIdentity,
	currentLeaseOwnerToken,
} from "../src/governance/action-reservation-journal.js";
import { ExecutionOutcomeJournal } from "../src/governance/execution-outcome-journal.js";

const here = resolve(import.meta.dirname);
const tsx = resolve(here, "..", "..", "..", "node_modules", ".bin", "tsx");

function moduleUrl(name: string): string {
	return pathToFileURL(join(here, "..", "src", "governance", name)).href;
}

function hex64(seed: string): string {
	return createHash("sha256").update(seed).digest("hex");
}

const TORN_FRAGMENT = '{"schemaVersion":2,"sequence":999,"previousHash":"0000000000000000';

function identityFor(resource: string) {
	return {
		actorId: "actor-integrity",
		operation: "op-integrity",
		resource,
		argumentHash: `sha256:arg-${resource}`,
	};
}

function jsonLines(path: string): Record<string, unknown>[] {
	return readFileSync(path, "utf8")
		.split("\n")
		.filter((line) => line.length > 0)
		.map((line) => JSON.parse(line) as Record<string, unknown>);
}

interface ChildResult {
	code: number | null;
	signal: string | null;
	stdout: string;
	stderr: string;
}

function runChild(fixturePath: string, args: string[]): Promise<ChildResult> {
	return new Promise((runResolve, runReject) => {
		const child = spawn(tsx, [fixturePath, ...args], {
			cwd: process.cwd(),
			stdio: ["ignore", "pipe", "pipe"],
		});
		let stdout = "";
		let stderr = "";
		child.stdout.on("data", (chunk: unknown) => {
			stdout += String(chunk);
		});
		child.stderr.on("data", (chunk: unknown) => {
			stderr += String(chunk);
		});
		child.once("error", runReject);
		child.once("exit", (code, signal) => {
			runResolve({ code, signal: signal ?? null, stdout, stderr });
		});
	});
}

// Crash fixture (AT-22a): EXACTLY ONE reserve record on the ARJ (no lease, no
// EOJ outcome line) + a torn fragment appended to BOTH journals, then SIGKILL.
// One verified record is deliberate: the product's recoverIncompleteTailRecord
// truncates to byteLength(JSON.stringify(lastVerifiedRecord)+"\n") — a single
// record line's length, which is only the correct file offset when there is
// exactly one (or zero) verified records. Multi-record recovery is broken and
// is pinned separately as a documented GAP case below.
function tornTailFixtureSource(): string {
	return [
		`import { createHash } from "node:crypto";`,
		`import { appendFileSync } from "node:fs";`,
		`import { ActionReservationJournal, computeLogicalIdentity, currentLeaseOwnerToken } from ${JSON.stringify(moduleUrl("action-reservation-journal.js"))};`,
		`import { ExecutionOutcomeJournal } from ${JSON.stringify(moduleUrl("execution-outcome-journal.js"))};`,
		`const TORN = ${JSON.stringify(TORN_FRAGMENT)};`,
		`const [arjPath, eojPath, resource] = process.argv.slice(2);`,
		`(async () => {`,
		`  const arj = new ActionReservationJournal({ path: arjPath });`,
		`  const eoj = new ExecutionOutcomeJournal({ path: eojPath, reservation: arj });`,
		`  const ident = { actorId: "actor-integrity", operation: "op-integrity", resource, argumentHash: "sha256:arg-" + resource };`,
		`  const logicalIdentity = computeLogicalIdentity(ident);`,
		`  const attemptId = "attempt-at22a-" + resource;`,
		`  const rs = await arj.reserve({ logicalIdentity, logicalActionId: "la-at22-" + resource, attemptId, identity: ident });`,
		`  if (!rs.appended) { console.error("reserve-refused " + JSON.stringify(rs)); process.exit(2); }`,
		`  const arjVer = await arj.verify();`,
		`  if (!arjVer.valid) { console.error("precrash-arj-invalid " + JSON.stringify(arjVer)); process.exit(5); }`,
		`  const eojVer = await eoj.verify();`,
		`  console.log(JSON.stringify({ arjRecords: arjVer.records, arjLastHash: arjVer.lastHash, eojRecords: eojVer.records, eojLastHash: eojVer.lastHash }));`,
		`  appendFileSync(arjPath, TORN);`,
		`  appendFileSync(eojPath, TORN);`,
		`  process.kill(process.pid, "SIGKILL");`,
		`})().catch((err) => { console.error("fixture-error " + String(err && err.message)); process.exit(1); });`,
	].join("\n");
}

interface TailMeta {
	arjRecords: number;
	arjLastHash: string;
	eojRecords: number;
	eojLastHash: string;
}

// Shared AT-22 core: torn fragment is really on disk in BOTH journals
// (unterminated). A fresh instance with recoverIncompleteTail detects the torn
// tail (verify reports incomplete_tail and the verified count EXCLUDES the
// torn line, chain tip at the last verified hash); the next append fires
// recoverIncompleteTailRecord, truncates the torn bytes, and links to the last
// verified hash; verify() then reports a valid chain.
// NOTE (observed vs required, reported as gap): recovery is LAZY — it fires
// inside appendRecord, so verify() on a bare reopen still reports
// incomplete_tail until the first append; the valid-chain state is asserted
// after that first append. The single-record pre-crash state is deliberate
// (see fixture comment): multi-record recovery mis-truncates (pinned GAP case).
async function assertTornTailRecovery(arjPath: string, eojPath: string, meta: TailMeta, tag: string): Promise<void> {
	const arjText = readFileSync(arjPath, "utf8");
	const eojText = readFileSync(eojPath, "utf8");
	expect(
		arjText.endsWith(TORN_FRAGMENT) && !arjText.endsWith("\n"),
		`AT-22(${tag}) ARJ must end with the unterminated torn fragment`,
	).toBe(true);
	expect(
		eojText.endsWith(TORN_FRAGMENT) && !eojText.endsWith("\n"),
		`AT-22(${tag}) EOJ must end with the unterminated torn fragment`,
	).toBe(true);
	expect(
		arjText.split("\n").filter((l) => l.length > 0).length,
		`AT-22(${tag}) ARJ on-disk lines = verified records + 1 torn line`,
	).toBe(meta.arjRecords + 1);
	expect(
		eojText.split("\n").filter((l) => l.length > 0).length,
		`AT-22(${tag}) EOJ on-disk lines = verified records + 1 torn line`,
	).toBe(meta.eojRecords + 1);

	const arj = new ActionReservationJournal({ path: arjPath, recoverIncompleteTail: true });
	const eoj = new ExecutionOutcomeJournal({ path: eojPath, reservation: arj, recoverIncompleteTail: true });

	// Detection: torn line EXCLUDED from verified counts; ARJ chain tip is the
	// last verified hash pre-crash.
	const detArj = await arj.verify();
	expect({ valid: detArj.valid, condition: detArj.condition }, `AT-22(${tag}) ARJ must detect the torn tail`).toEqual({
		valid: false,
		condition: "incomplete_tail",
	});
	expect(detArj.records, `AT-22(${tag}) ARJ verified count excludes the torn line`).toBe(meta.arjRecords);
	expect(detArj.lastHash, `AT-22(${tag}) ARJ chain tip = last pre-crash verified hash`).toBe(meta.arjLastHash);
	const detEoj = await eoj.verify();
	expect({ valid: detEoj.valid, condition: detEoj.condition }, `AT-22(${tag}) EOJ must detect the torn tail`).toEqual({
		valid: false,
		condition: "incomplete_tail",
	});
	expect(detEoj.records, `AT-22(${tag}) EOJ verified count excludes the torn line`).toBe(meta.eojRecords);

	// Subsequent ARJ append: recoverIncompleteTailRecord truncates the torn
	// bytes, the append succeeds, links to the last VERIFIED hash, and
	// verify() then reports a valid chain.
	const afterIdent = identityFor(`${tag}-after`);
	const afterLid = computeLogicalIdentity(afterIdent);
	const afterAttempt = `attempt-after-${tag}`;
	const r2 = await arj.reserve({
		logicalIdentity: afterLid,
		logicalActionId: `la-after-${tag}`,
		attemptId: afterAttempt,
		identity: afterIdent,
	});
	expect(r2.appended, `AT-22(${tag}) post-recovery ARJ reserve refused: ${JSON.stringify(r2)}`).toBe(true);
	expect(readFileSync(arjPath, "utf8").endsWith(TORN_FRAGMENT), `AT-22(${tag}) ARJ torn bytes truncated`).toBe(false);
	const recArj = await arj.verify();
	expect(
		{ valid: recArj.valid, condition: recArj.condition, message: recArj.message },
		`AT-22(${tag}) ARJ verify after recoverIncompleteTail must report a valid chain`,
	).toEqual({ valid: true, condition: undefined, message: undefined });
	expect(recArj.records, `AT-22(${tag}) ARJ records after recovery`).toBe(meta.arjRecords + 1);
	const arjTail = jsonLines(arjPath).at(-1) as Record<string, unknown>;
	expect(arjTail.previousHash, `AT-22(${tag}) next ARJ record links to last verified hash`).toBe(meta.arjLastHash);

	// Subsequent EOJ append through a real live lease: recovers the EOJ torn
	// tail and links to the EOJ last verified hash.
	const token = await currentLeaseOwnerToken();
	const lease2 = await arj.acquireLease({
		logicalIdentity: afterLid,
		attemptId: afterAttempt,
		leaseTokenHash: hex64(`at22-${tag}-lease`),
		ownerPid: token.pid,
		ownerProcessStartTimeMs: token.processStartTimeMs,
		leaseExpiryMs: Date.now() + 600000,
	});
	expect(lease2.appended, `AT-22(${tag}) post-recovery lease refused: ${JSON.stringify(lease2)}`).toBe(true);
	const as2 = await eoj.appendAttemptStarted({
		logicalIdentity: afterLid,
		attemptId: afterAttempt,
		epoch: 1,
		releaseId: `rel-after-${tag}`,
		bindingReference: `bind-after-${tag}`,
	});
	expect(as2.appended, `AT-22(${tag}) post-recovery EOJ append refused: ${JSON.stringify(as2)}`).toBe(true);
	expect(readFileSync(eojPath, "utf8").endsWith(TORN_FRAGMENT), `AT-22(${tag}) EOJ torn bytes truncated`).toBe(false);
	const recEoj = await eoj.verify();
	expect(
		{ valid: recEoj.valid, condition: recEoj.condition, message: recEoj.message },
		`AT-22(${tag}) EOJ verify after recoverIncompleteTail must report a valid chain`,
	).toEqual({ valid: true, condition: undefined, message: undefined });
	expect(recEoj.records, `AT-22(${tag}) EOJ records after recovery`).toBe(meta.eojRecords + 1);
	const eojTail = jsonLines(eojPath).at(-1) as Record<string, unknown>;
	expect(eojTail.previousHash, `AT-22(${tag}) next EOJ record links to last verified hash`).toBe(detEoj.lastHash);
}

describe("Stage 2C journal integrity + lifecycle derivation (AT-22 / AT-05)", () => {
	it("AT-22 torn-tail recovery for ARJ and EOJ via recoverIncompleteTail", async () => {
		// (a) spawned child: real journal ops, half line into BOTH files, SIGKILL.
		const dirA = mkdtempSync(join(tmpdir(), "at22a-"));
		try {
			const arjPath = join(dirA, "arj.jsonl");
			const eojPath = join(dirA, "eoj.jsonl");
			const fixturePath = join(dirA, "torn-tail-fixture.ts");
			writeFileSync(fixturePath, tornTailFixtureSource());
			const child = await runChild(fixturePath, [arjPath, eojPath, "at22a"]);
			const killed = child.signal === "SIGKILL" || child.code === 137;
			expect(
				killed,
				`AT-22(a) fixture must die by SIGKILL (code=${child.code} signal=${child.signal}) stderr=${child.stderr.slice(0, 400)}`,
			).toBe(true);
			const lastLine = child.stdout.trim().split("\n").at(-1) ?? "";
			expect(
				lastLine.startsWith("{"),
				`AT-22(a) fixture must print meta JSON; stderr=${child.stderr.slice(0, 400)}`,
			).toBe(true);
			const metaA = JSON.parse(lastLine) as TailMeta;
			expect(metaA.arjRecords, "AT-22(a) pre-crash ARJ chain must have exactly 1 verified record").toBe(1);
			await assertTornTailRecovery(arjPath, eojPath, metaA, "a");
		} finally {
			rmSync(dirA, { recursive: true, force: true });
		}

		// (b) direct write of a truncated line (no child process).
		const dirB = mkdtempSync(join(tmpdir(), "at22b-"));
		try {
			const arjPath = join(dirB, "arj.jsonl");
			const eojPath = join(dirB, "eoj.jsonl");
			const ident = identityFor("at22b");
			const lid = computeLogicalIdentity(ident);
			const attemptId = "attempt-at22b";
			const arj0 = new ActionReservationJournal({ path: arjPath });
			const eoj0 = new ExecutionOutcomeJournal({ path: eojPath, reservation: arj0 });
			const rs = await arj0.reserve({
				logicalIdentity: lid,
				logicalActionId: "la-at22b",
				attemptId,
				identity: ident,
			});
			expect(rs.appended, `AT-22(b) reserve refused: ${JSON.stringify(rs)}`).toBe(true);
			const baseArj = await arj0.verify();
			const baseEoj = await eoj0.verify();
			expect(baseArj.valid, "AT-22(b) baseline ARJ must be valid pre-tail-write").toBe(true);
			expect(baseEoj.valid, "AT-22(b) baseline EOJ must be valid pre-tail-write").toBe(true);

			appendFileSync(arjPath, TORN_FRAGMENT);
			appendFileSync(eojPath, TORN_FRAGMENT);

			await assertTornTailRecovery(
				arjPath,
				eojPath,
				{
					arjRecords: baseArj.records,
					arjLastHash: baseArj.lastHash,
					eojRecords: baseEoj.records,
					eojLastHash: baseEoj.lastHash,
				},
				"b",
			);
		} finally {
			rmSync(dirB, { recursive: true, force: true });
		}

		// DEFECT CORRECTION (documented, not a weakened assertion). This block
		// used to assert the OBSERVED buggy behaviour — append refused with
		// journal_unverifiable and committed bytes mis-truncated — and was
		// written to "flip red the moment the product is fixed". The product
		// defect (D3): recoverIncompleteTailRecord truncated the file to
		// byteLength(JSON.stringify(lastVerifiedRecord)+"\n") — the length of
		// ONE record line — instead of the byte END OFFSET of the last
		// VALIDATED record. ftruncate keeps the FIRST N bytes, so with >= 2
		// records it kept the head of the journal, cut it mid-record, destroyed
		// committed reservations and left a chain that could not be re-verified.
		// The invariants asserted below are the REQUIRED ones from AT-22 and are
		// strictly stronger than the old expectation: recovery must SUCCEED, no
		// valid record may be lost, the torn bytes must be gone, the chain must
		// be valid and the next append must link to the last verified hash.
		const dirC = mkdtempSync(join(tmpdir(), "at22c-"));
		try {
			const arjPath = join(dirC, "arj.jsonl");
			const ident = identityFor("at22c");
			const lid = computeLogicalIdentity(ident);
			const attemptId = "attempt-at22c";
			const arj0 = new ActionReservationJournal({ path: arjPath });
			const rs0 = await arj0.reserve({
				logicalIdentity: lid,
				logicalActionId: "la-at22c",
				attemptId,
				identity: ident,
			});
			expect(rs0.appended, `AT-22 multi-record baseline reserve refused: ${JSON.stringify(rs0)}`).toBe(true);
			const tok = await currentLeaseOwnerToken();
			const lease0 = await arj0.acquireLease({
				logicalIdentity: lid,
				attemptId,
				leaseTokenHash: hex64("at22c-lease"),
				ownerPid: tok.pid,
				ownerProcessStartTimeMs: tok.processStartTimeMs,
				leaseExpiryMs: Date.now() + 600000,
			});
			expect(lease0.appended, `AT-22 multi-record baseline lease refused: ${JSON.stringify(lease0)}`).toBe(true);
			const preGap = await arj0.verify();
			expect(
				{ valid: preGap.valid, records: preGap.records },
				"AT-22 multi-record baseline: 2 verified records, valid chain",
			).toEqual({ valid: true, records: 2 });
			const preRecordHashes = jsonLines(arjPath).map((rec) => rec.hash);
			const sizeBefore = statSync(arjPath).size;
			appendFileSync(arjPath, TORN_FRAGMENT);
			const sizeTorn = statSync(arjPath).size;
			expect(sizeTorn - sizeBefore, "AT-22 multi-record: torn fragment is really on disk").toBe(
				Buffer.byteLength(TORN_FRAGMENT, "utf8"),
			);

			const arj1 = new ActionReservationJournal({ path: arjPath, recoverIncompleteTail: true });
			const det = await arj1.verify();
			expect(
				{ valid: det.valid, condition: det.condition, records: det.records },
				"AT-22 multi-record: torn tail detected, verified count excludes it",
			).toEqual({ valid: false, condition: "incomplete_tail", records: 2 });

			const afterIdent = identityFor("at22c-after");
			const appended = await arj1.reserve({
				logicalIdentity: computeLogicalIdentity(afterIdent),
				logicalActionId: "la-at22c-after",
				attemptId: "attempt-at22c-after",
				identity: afterIdent,
			});
			expect(
				appended.appended,
				`AT-22 multi-record: recovery MUST admit the append (REQUIRED); got ${JSON.stringify(appended)}`,
			).toBe(true);

			// 2 -> 3 records: the torn tail is repaired, no verified record lost.
			const post = await arj1.verify();
			expect(
				{ valid: post.valid, records: post.records },
				"AT-22 multi-record: append succeeds, chain valid, records 2 -> 3",
			).toEqual({ valid: true, records: 3 });

			const postLines = jsonLines(arjPath);
			expect(
				postLines.map((rec) => rec.hash).slice(0, 2),
				"AT-22 multi-record: the two committed records survive recovery byte-for-byte in order",
			).toEqual(preRecordHashes);
			expect(
				postLines.at(-1)?.previousHash,
				"AT-22 multi-record: next record links to the last verified hash",
			).toBe(preGap.lastHash);
			const onDisk = readFileSync(arjPath, "utf8");
			expect(onDisk.endsWith("\n"), "AT-22 multi-record: recovered journal is fully terminated").toBe(true);
			expect(
				onDisk.includes(TORN_FRAGMENT),
				"AT-22 multi-record: torn bytes removed from disk",
			).toBe(false);
			// Recovery truncates to the byte END OFFSET of the last validated
			// record, i.e. exactly the pre-torn size before the new append.
			const sizeAfter = statSync(arjPath).size;
			const appendedBytes = Buffer.byteLength(`${onDisk.split("\n").at(-2)}\n`, "utf8");
			expect(
				sizeAfter,
				`AT-22 multi-record: size = committed end offset (${sizeBefore}) + exactly one new record line, got ${sizeAfter}`,
			).toBe(sizeBefore + appendedBytes);
		} finally {
			rmSync(dirC, { recursive: true, force: true });
		}
	});

	it("AT-05 lifecycle derivation: walk states, closed_absent w/o outcome_ref, quarantine", async () => {
		const dir = mkdtempSync(join(tmpdir(), "at05-"));
		try {
			const token = await currentLeaseOwnerToken();

			// ---- (1) one logical identity walk, step-by-step stateFor ----
			const arjPath = join(dir, "walk-arj.jsonl");
			const eojPath = join(dir, "walk-eoj.jsonl");
			const ident = identityFor("at05-walk");
			const lid = computeLogicalIdentity(ident);
			const attemptId = "attempt-at05-walk";
			const leaseTokenHash = hex64("at05-walk-lease");
			const arj = new ActionReservationJournal({ path: arjPath });
			// evidenceVerifier=true so any refusal below is provably NOT caused
			// by evidence verification (isolates the projection-poison gap).
			const eoj = new ExecutionOutcomeJournal({
				path: eojPath,
				reservation: arj,
				evidenceVerifier: async () => true,
			});

			// reserve -> reserved_open
			const rs = await arj.reserve({
				logicalIdentity: lid,
				logicalActionId: "la-at05-walk",
				attemptId,
				identity: ident,
			});
			expect(rs.appended, `AT-05 reserve refused: ${JSON.stringify(rs)}`).toBe(true);
			const s1 = await arj.stateFor(lid);
			expect({ state: s1.state, leaseLive: s1.leaseLive }, "AT-05 after reserve").toEqual({
				state: "reserved_open",
				leaseLive: false,
			});

			// acquireLease (real live lease) -> executing_live
			const lease = await arj.acquireLease({
				logicalIdentity: lid,
				attemptId,
				leaseTokenHash,
				ownerPid: token.pid,
				ownerProcessStartTimeMs: token.processStartTimeMs,
				leaseExpiryMs: Date.now() + 600000,
			});
			expect(lease.appended, `AT-05 acquireLease refused: ${JSON.stringify(lease)}`).toBe(true);
			const s2 = await arj.stateFor(lid);
			expect(
				{
					state: s2.state,
					leaseLive: s2.leaseLive,
					activeEpoch: s2.activeEpoch,
					activeAttemptId: s2.activeAttemptId,
				},
				"AT-05 after acquireLease",
			).toEqual({ state: "executing_live", leaseLive: true, activeEpoch: 1, activeAttemptId: attemptId });

			// EOJ appendAttemptStarted through the real live lease.
			const as = await eoj.appendAttemptStarted({
				logicalIdentity: lid,
				attemptId,
				epoch: s2.activeEpoch ?? 1,
				releaseId: "rel-at05-walk",
				bindingReference: "bind-at05-walk",
			});
			expect(as.appended, `AT-05 attemptStarted refused: ${JSON.stringify(as)}`).toBe(true);
			// The attempt_started auto-projection DID land as an outcome_ref line
			// in the ARJ file (hash-bound projection record).
			const projection = jsonLines(arjPath).find((rec) => rec.kind === "outcome_ref");
			expect(projection, "AT-05 outcome_ref auto-projection must land in the ARJ").toBeDefined();
			expect(typeof projection?.eojRecordHash, "AT-05 projection binds the EOJ record hash").toBe("string");
			const s3 = await arj.stateFor(lid);
			expect(
				{ state: s3.state, leaseLive: s3.leaseLive, terminal: s3.state.startsWith("terminal_") },
				"AT-05 after attemptStarted: still executing_live; no terminal from attempt_started alone",
			).toEqual({ state: "executing_live", leaseLive: true, terminal: false });

			// appendAttemptSucceeded: evidence pair + claimLineHash. On the
			// FIXED product (orchestrator canonicalJson fix 2026-11-28) this is
			// ADMITTED: EOJ line appended, outcome_ref auto-projection lands in
			// the ARJ, chain stays valid. (This lane's earlier pin — throws
			// journal_unverifiable / verify() broken_chain — was the pre-fix
			// lease-hash defect; per orchestrator the delta is asserted as
			// correct behaviour, not weakened.)
			const succeeded = await eoj.appendAttemptSucceeded({
				logicalIdentity: lid,
				attemptId,
				epoch: s2.activeEpoch ?? 1,
				evidenceRefs: [hex64("at05-effect-a"), hex64("at05-effect-b")],
				evidencePairHashes: [hex64("at05-pair-a"), hex64("at05-pair-b")],
				claimLineHash: hex64(`at05-walk-claim-${lid}`),
			});
			expect(succeeded.appended, `AT-05 appendAttemptSucceeded refused: ${JSON.stringify(succeeded)}`).toBe(true);
			const afterProjection = await arj.verify();
			expect(
				{ valid: afterProjection.valid, records: afterProjection.records },
				"AT-05 outcome_ref auto-projection must LAND in ARJ and chain stay valid (reserve+lease+2x outcome_ref)",
			).toEqual({ valid: true, records: 4 });
			const eojAfter = await eoj.verify();
			expect(
				{ valid: eojAfter.valid, records: eojAfter.records },
				"AT-05 EOJ chain valid with attempt_started + attempt_succeeded",
			).toEqual({ valid: true, records: 2 });

			// Clean-terminal derivation. OBSERVED: attempt_succeeded alone does
			// NOT terminalize — still executing_live with lease live. Terminal
			// derives via releaseLease -> resolve(succeeded) with the projected
			// outcome_ref evidence present.
			const s4 = await arj.stateFor(lid);
			expect(
				{ state: s4.state, leaseLive: s4.leaseLive, terminal: s4.state.startsWith("terminal_") },
				"AT-05 after attemptSucceeded: executing_live; no terminal from success alone",
			).toEqual({ state: "executing_live", leaseLive: true, terminal: false });

			const resLive = await arj.resolve({ logicalIdentity: lid, attemptId, terminalClass: "succeeded" });
			expect(
				{ appended: resLive.appended, reason: resLive.reason },
				"AT-05 resolve while lease still live: refused lease_mismatch",
			).toEqual({ appended: false, reason: "lease_mismatch" });

			const walkRelease = await arj.releaseLease({
				logicalIdentity: lid,
				attemptId,
				epoch: s4.activeEpoch ?? 1,
				leaseTokenHash,
			});
			expect(walkRelease.appended, `AT-05 walk releaseLease refused: ${JSON.stringify(walkRelease)}`).toBe(true);
			const s5 = await arj.stateFor(lid);
			expect(
				{ state: s5.state, leaseLive: s5.leaseLive },
				"AT-05 after releaseLease: released_pending_resolve, lease no longer live",
			).toEqual({ state: "released_pending_resolve", leaseLive: false });

			const resTerm = await arj.resolve({ logicalIdentity: lid, attemptId, terminalClass: "succeeded" });
			expect(
				resTerm.appended,
				`AT-05 resolve(succeeded) with outcome_ref evidence refused: ${JSON.stringify(resTerm)}`,
			).toBe(true);
			const s6 = await arj.stateFor(lid);
			expect(
				{ state: s6.state, terminal: s6.state.startsWith("terminal_") },
				"AT-05 clean-terminal derivation: releaseLease + resolve(succeeded) => terminal_succeeded",
			).toEqual({ state: "terminal_succeeded", terminal: true });

			const resAgain = await arj.resolve({ logicalIdentity: lid, attemptId, terminalClass: "closed_absent" });
			expect(
				{ appended: resAgain.appended, reason: resAgain.reason },
				"AT-05 re-resolve on closed generation: refused generation_closed",
			).toEqual({ appended: false, reason: "generation_closed" });

			const walkFinal = await arj.verify();
			expect(
				{ valid: walkFinal.valid, records: walkFinal.records },
				"AT-05 walk journal chain valid through terminal derivation (6 records)",
			).toEqual({ valid: true, records: 6 });

			// ---- (2) terminal derivation expressible on a CLEAN journal ----
			// (own file: clean journal proves the no-evidence denial path in isolation)
			const cleanPath = join(dir, "clean-arj.jsonl");
			const cleanEojPath = join(dir, "clean-eoj.jsonl");
			const cleanArj = new ActionReservationJournal({ path: cleanPath });
			const _cleanEoj = new ExecutionOutcomeJournal({ path: cleanEojPath, reservation: cleanArj });
			const cIdent = identityFor("at05-clean");
			const cLid = computeLogicalIdentity(cIdent);
			const cAttempt = "attempt-at05-clean";
			const cToken = hex64("at05-clean-lease");
			const rsC = await cleanArj.reserve({
				logicalIdentity: cLid,
				logicalActionId: "la-at05-clean",
				attemptId: cAttempt,
				identity: cIdent,
			});
			expect(rsC.appended, `AT-05 clean reserve refused: ${JSON.stringify(rsC)}`).toBe(true);
			const leaseC = await cleanArj.acquireLease({
				logicalIdentity: cLid,
				attemptId: cAttempt,
				leaseTokenHash: cToken,
				ownerPid: token.pid,
				ownerProcessStartTimeMs: token.processStartTimeMs,
				leaseExpiryMs: Date.now() + 600000,
			});
			expect(leaseC.appended, `AT-05 clean lease refused: ${JSON.stringify(leaseC)}`).toBe(true);
			const relC = await cleanArj.releaseLease({
				logicalIdentity: cLid,
				attemptId: cAttempt,
				epoch: 1,
				leaseTokenHash: cToken,
			});
			expect(relC.appended, `AT-05 clean releaseLease refused: ${JSON.stringify(relC)}`).toBe(true);
			const sC = await cleanArj.stateFor(cLid);
			expect(
				{ state: sC.state, leaseLive: sC.leaseLive },
				"AT-05 after lease_release: released_pending_resolve, lease no longer live",
			).toEqual({ state: "released_pending_resolve", leaseLive: false });

			// closed_absent-style terminal when NO outcome_ref exists: the code
			// CANNOT derive any terminal — resolve(closed_absent) is DENIED
			// (resolve_evidence_missing, D10 no-default) and the identity stays
			// non-terminal. Observed == required here; reported as expressiveness
			// note: terminal_closed_absent is unreachable without an attested
			// outcome_ref projection.
			const resAbsent = await cleanArj.resolve({
				logicalIdentity: cLid,
				attemptId: cAttempt,
				terminalClass: "closed_absent",
			});
			expect(
				{ appended: resAbsent.appended, reason: resAbsent.reason },
				"AT-05 closed_absent WITHOUT outcome_ref: denied resolve_evidence_missing (no default terminal)",
			).toEqual({ appended: false, reason: "resolve_evidence_missing" });
			const resSucc = await cleanArj.resolve({
				logicalIdentity: cLid,
				attemptId: cAttempt,
				terminalClass: "succeeded",
			});
			expect(
				{ appended: resSucc.appended, reason: resSucc.reason },
				"AT-05 succeeded WITHOUT outcome_ref: also denied (never defaulted)",
			).toEqual({ appended: false, reason: "resolve_evidence_missing" });
			const sC2 = await cleanArj.stateFor(cLid);
			expect(
				{ state: sC2.state, terminal: sC2.state.startsWith("terminal_") },
				"AT-05 denied-resolve identity must remain NON-terminal",
			).toEqual({ state: "released_pending_resolve", terminal: false });

			// ---- (3) quarantine: corrupt a MIDDLE line of the ARJ ----
			const qPath = join(dir, "quarantine-arj.jsonl");
			const arjQ = new ActionReservationJournal({ path: qPath });
			for (const name of ["q1", "q2", "q3"]) {
				const qi = identityFor(`at05-qua-${name}`);
				const qr = await arjQ.reserve({
					logicalIdentity: computeLogicalIdentity(qi),
					logicalActionId: `la-at05-qua-${name}`,
					attemptId: `attempt-at05-qua-${name}`,
					identity: qi,
				});
				expect(qr.appended, `AT-05 pre-corrupt reserve(${name}) refused: ${JSON.stringify(qr)}`).toBe(true);
			}
			const qLines = readFileSync(qPath, "utf8").split("\n");
			const victim = JSON.parse(qLines[1]) as Record<string, unknown>;
			victim.logicalActionId = "la-at05-qua-q2-TAMPERED";
			qLines[1] = JSON.stringify(victim);
			writeFileSync(qPath, `${qLines.join("\n")}\n`);

			const qVer = await arjQ.verify();
			expect(
				{ valid: qVer.valid, condition: qVer.condition },
				"AT-05 corrupt middle line: verify() must report an INVALID chain",
			).toEqual({ valid: false, condition: "broken_chain" });
			expect(qVer.records, "AT-05 invalid chain: verified records stop before the corrupt line").toBeLessThan(3);

			// Further appends are refused per source semantics: appendRecord
			// throws journal_unverifiable on an invalid snapshot.
			let refused = false;
			let refusalCode = "";
			let refusalMessage = "";
			try {
				const qi = identityFor("at05-qua-after");
				await arjQ.reserve({
					logicalIdentity: computeLogicalIdentity(qi),
					logicalActionId: "la-at05-qua-after",
					attemptId: "attempt-at05-qua-after",
					identity: qi,
				});
			} catch (err) {
				refused = true;
				const e = err as { condition?: string; code?: string; message?: string };
				refusalCode = e.condition ?? e.code ?? "";
				refusalMessage = e.message ?? String(err);
			}
			expect(refused, "AT-05 quarantine: append onto unverifiable ARJ must THROW, not append").toBe(true);
			expect(refusalCode, `AT-05 quarantine refusal condition (message=${refusalMessage})`).toBe(
				"journal_unverifiable",
			);
			expect(
				readFileSync(qPath, "utf8")
					.split("\n")
					.filter((l) => l.length > 0).length,
				"AT-05 refusal must not mutate the journal",
			).toBe(3);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});
});
