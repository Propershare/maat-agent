/**
 * RECEIPT AUTHENTICITY — every one of the eight owner fields is bound.
 *
 * The receipt body is covered by an HMAC-SHA256 over its canonicalised JSON with
 * the composition secret. This suite mutates EACH field, one at a time, keeping
 * the stored HMAC — the receipt must then fail authentication (`receipt_forged`)
 * every single time. It also exercises the semantic binding checks that fire when
 * an AUTHENTIC receipt does not match what this attempt declares (arguments
 * changed after authorization, wrong action/operation, changed consequence), and
 * proves field 5 (`executionOutcome`) is recorded but NEVER consulted.
 *
 * Field map (owner spec):
 *   1 executorId · 2 operation · 3 argumentDigest · 4a actionId · 4b attemptId
 *   5 executionOutcome · 6 observedConsequence · 7 durable single-use · 8 no
 *   reliance on a handler asserting success.
 */
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { EffectReceiptStore, type ConsumeExpectation } from "../src/maat/attempt-receipts.js";
import { sha256Text } from "../src/maat/pilot-effect-verification.js";

const UID = process.getuid?.() ?? 0;
const SECRET = `authenticity-test-secret-${process.pid}-${Date.now()}`;

const dirs: string[] = [];
afterAll(() => {
	for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface Fixture {
	store: EffectReceiptStore;
	storeDir: string;
	targetPath: string;
	content: string;
	argumentDigest: string;
	attemptId: string;
	receiptPath: string;
	expectation: ConsumeExpectation;
}

function fixture(tag: string): Fixture {
	const dir = mkdtempSync(join(tmpdir(), `maat-receipt-auth-${tag}-`));
	dirs.push(dir);
	const targetPath = join(dir, "target.txt");
	const content = `authentic body ${tag}\n`;
	writeFileSync(targetPath, content, "utf8");
	const storeDir = join(dir, "effect-receipts");
	const store = new EffectReceiptStore({ dir: storeDir, secret: SECRET });
	store.ensureDir();
	const attemptId = `attempt-auth-${Math.random().toString(16).slice(2)}`;
	const actionId = `action-auth-${Math.random().toString(16).slice(2)}`;
	const argumentDigest = sha256Text(`args-${tag}`);
	store.mint({
		executorId: `executor-${UID}`,
		operation: "tool.write_file",
		argumentDigest,
		actionId,
		attemptId,
		executionOutcome: "written",
		observedConsequence: {
			path: targetPath,
			exists: true,
			sha256: sha256Text(content),
			uid: UID,
			observedMonoNs: process.hrtime.bigint().toString(),
		},
		producer: "governed_write",
	});
	const receiptsDir = join(storeDir, "receipts");
	const receipts = readdirSync(receiptsDir).filter((name) => name.endsWith(".json"));
	const key = createHash("sha256").update(attemptId, "utf8").digest("hex");
	expect(receipts).toEqual([`${key}.json`]);
	return {
		store,
		storeDir,
		targetPath,
		content,
		argumentDigest,
		attemptId,
		receiptPath: join(receiptsDir, `${key}.json`),
		expectation: {
			attemptId,
			actionId,
			operation: "tool.write_file",
			argumentDigest,
			path: targetPath,
			sha256: sha256Text(content),
			uid: UID,
		},
	};
}

type Mutator = (receipt: Record<string, unknown>) => void;

const MUTATIONS: Array<{ field: string; mutate: Mutator }> = [
	{ field: "executorId", mutate: (r) => void (r.executorId = "attacker-executor") },
	{ field: "operation", mutate: (r) => void (r.operation = "tool.rm_rf") },
	{ field: "argumentDigest", mutate: (r) => void (r.argumentDigest = sha256Text("attacker-args")) },
	{ field: "actionId", mutate: (r) => void (r.actionId = "action-attacker") },
	{ field: "attemptId", mutate: (r) => void (r.attemptId = "attempt-attacker") },
	{ field: "executionOutcome", mutate: (r) => void (r.executionOutcome = "refused_but_claimed_written") },
	{
		field: "observedConsequence.sha256",
		mutate: (r) => void ((r.observedConsequence as Record<string, unknown>).sha256 = sha256Text("attacker-bytes")),
	},
	{ field: "producer", mutate: (r) => void (r.producer = "supervised_effect") },
];

describe("attempt receipt — authenticity of all eight fields (field 1)", () => {
	for (const { field, mutate } of MUTATIONS) {
		it(`a mutated ${field} fails authentication (receipt_forged)`, () => {
			const f = fixture(`mut-${field.replace(".", "-")}`);
			const receipt = JSON.parse(readFileSync(f.receiptPath, "utf8")) as Record<string, unknown>;
			mutate(receipt);
			// Keep the ORIGINAL hmac: only the body changed, so the HMAC no longer matches.
			writeFileSync(f.receiptPath, JSON.stringify(receipt), "utf8");

			const res = f.store.consume({ expect: f.expectation });
			expect(res.ok).toBe(false);
			expect(res.code).toBe("receipt_forged");
			// A forged receipt must not be consumed.
			expect(f.store.isConsumed(f.attemptId)).toBe(false);
		});
	}
});

describe("attempt receipt — semantic binding of an AUTHENTIC receipt", () => {
	it("field 3: arguments changed after authorization -> argument_mismatch", () => {
		const f = fixture("args");
		const res = f.store.consume({
			expect: { ...f.expectation, argumentDigest: sha256Text("different-arguments-after-auth") },
		});
		expect(res.ok).toBe(false);
		expect(res.code).toBe("argument_mismatch");
	});

	it("field 4a: a different action -> action_mismatch", () => {
		const f = fixture("action");
		const res = f.store.consume({ expect: { ...f.expectation, actionId: "action-someone-else" } });
		expect(res.ok).toBe(false);
		expect(res.code).toBe("action_mismatch");
	});

	it("field 2: a different operation -> operation_mismatch", () => {
		const f = fixture("op");
		const res = f.store.consume({ expect: { ...f.expectation, operation: "tool.append_file" } });
		expect(res.ok).toBe(false);
		expect(res.code).toBe("operation_mismatch");
	});

	it("field 6: the declared consequence changed -> consequence_binding_mismatch", () => {
		const f = fixture("consequence");
		const res = f.store.consume({ expect: { ...f.expectation, sha256: sha256Text("a different declared consequence") } });
		expect(res.ok).toBe(false);
		expect(res.code).toBe("consequence_binding_mismatch");
	});

	it("field 5: executionOutcome is HMAC-covered but NEVER consulted — a 'failed' outcome on an authentic receipt still consumes", () => {
		// Mint an authentic receipt whose recorded outcome is a failure claim. Field 5
		// is audit only; the verdict is driven by the HMAC and the independent
		// consequence, so consumption succeeds. (Mutating this field, above, still
		// breaks the HMAC — it is covered; it is just never trusted as success.)
		const dir = mkdtempSync(join(tmpdir(), "maat-receipt-auth-outcome-"));
		dirs.push(dir);
		const targetPath = join(dir, "target.txt");
		const content = "outcome is not proof\n";
		writeFileSync(targetPath, content, "utf8");
		const store = new EffectReceiptStore({ dir: join(dir, "effect-receipts"), secret: SECRET });
		store.ensureDir();
		const attemptId = `attempt-auth-${Math.random().toString(16).slice(2)}`;
		const actionId = `action-auth-${Math.random().toString(16).slice(2)}`;
		store.mint({
			executorId: `executor-${UID}`,
			operation: "tool.write_file",
			argumentDigest: sha256Text("outcome-args"),
			actionId,
			attemptId,
			executionOutcome: "FAILED-do-not-credit-me",
			observedConsequence: {
				path: targetPath,
				exists: true,
				sha256: sha256Text(content),
				uid: UID,
				observedMonoNs: process.hrtime.bigint().toString(),
			},
			producer: "governed_write",
		});
		const res = store.consume({
			expect: { attemptId, actionId, operation: "tool.write_file", argumentDigest: sha256Text("outcome-args"), path: targetPath, sha256: sha256Text(content), uid: UID },
		});
		expect(res.ok).toBe(true);
	});

	it("field 7: a receipt is single-use — the second consume is refused", () => {
		const f = fixture("single-use");
		const first = f.store.consume({ expect: f.expectation });
		expect(first.ok).toBe(true);
		const second = f.store.consume({ expect: f.expectation });
		expect(second.ok).toBe(false);
		expect(second.code).toBe("receipt_replayed");
	});
});
