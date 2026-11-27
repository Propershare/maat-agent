import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
	EXECUTION_INTENT_SCHEMA_VERSION,
	type ExecutionIntent,
	FileExecutionIntentJournal,
	type ReleaseClaimExpectation,
} from "../src/governance/execution-intent-journal.js";

const dirs: string[] = [];
afterEach(() => {
	for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function journalPath(): string {
	const dir = mkdtempSync(join(tmpdir(), "maat-release-claim-"));
	dirs.push(dir);
	return join(dir, "intents.jsonl");
}

function intent(id: string): ExecutionIntent {
	return {
		schemaVersion: EXECUTION_INTENT_SCHEMA_VERSION,
		actionId: "action-" + id,
		intentId: id,
		correlationId: "corr-" + id,
		actorId: "claim-agent",
		actorRing: "outer-ring",
		operation: "fixture_write",
		resource: "/tmp/" + id,
		argumentHash: "sha256:argument-" + id,
		guardDecisionReference: "guard-" + id,
		policyVersion: "1",
		bindingReference: "binding-" + id,
		timestamp: new Date("2026-11-26T12:00:00.000Z").toISOString(),
	};
}

function claim(id: string, overrides: Partial<ReleaseClaimExpectation> = {}): ReleaseClaimExpectation {
	return {
		intentId: id,
		releaseId: "release-" + id,
		actionId: "action-" + id,
		correlationId: "corr-" + id,
		actorId: "claim-agent",
		actorRing: "outer-ring",
		operation: "fixture_write",
		resource: "/tmp/" + id,
		argumentHash: "sha256:argument-" + id,
		guardDecisionReference: "guard-" + id,
		policyVersion: "1",
		bindingReference: "binding-" + id,
		...overrides,
	};
}

async function append(path: string, id: string): Promise<FileExecutionIntentJournal> {
	const journal = new FileExecutionIntentJournal({ path });
	await journal.append(intent(id));
	return journal;
}

describe("durable release claims", () => {
	it("claims a valid durable intent and persists the release artifact", async () => {
		const path = journalPath();
		const journal = await append(path, "valid");
		const result = await journal.claimRelease(claim("valid"));
		expect(result).toMatchObject({ claimed: true, duplicate: false, uncertain: false });
		expect(readFileSync(path + ".release-claims", "utf8")).toContain("release-valid");
	});

	it("rejects duplicate release after restart", async () => {
		const path = journalPath();
		await (await append(path, "restart")).claimRelease(claim("restart"));
		const restarted = new FileExecutionIntentJournal({ path });
		const result = await restarted.claimRelease(claim("restart"));
		expect(result).toMatchObject({ claimed: false, duplicate: true });
	});

	it("rejects a missing intent", async () => {
		const journal = new FileExecutionIntentJournal({ path: journalPath() });
		const result = await journal.claimRelease(claim("missing"));
		expect(result).toMatchObject({ claimed: false, uncertain: false });
	});

	it("rejects mismatched intent identity", async () => {
		const journal = await append(journalPath(), "mismatch");
		const result = await journal.claimRelease(claim("mismatch", { actorId: "other-agent" }));
		expect(result).toMatchObject({ claimed: false, uncertain: false });
	});

	it("denies release when the commit marker is missing", async () => {
		const path = journalPath();
		const journal = await append(path, "no-marker");
		rmSync(path + ".commit-markers");
		const result = await journal.claimRelease(claim("no-marker"));
		expect(result).toMatchObject({ claimed: false, uncertain: true });
	});

	it("denies release for a corrupt marker journal", async () => {
		const path = journalPath();
		const journal = await append(path, "corrupt-marker");
		writeFileSync(path + ".commit-markers", "{not-json}\n", "utf8");
		const result = await journal.claimRelease(claim("corrupt-marker"));
		expect(result).toMatchObject({ claimed: false, uncertain: true });
	});

	it("denies release for an incomplete begin/marker/finish transaction", async () => {
		const path = journalPath();
		const journal = await append(path, "incomplete");
		const markerPath = path + ".commit-markers";
		const lines = readFileSync(markerPath, "utf8").split("\n").filter(Boolean);
		writeFileSync(markerPath, lines.slice(0, 2).join("\n") + "\n", "utf8");
		const result = await journal.claimRelease(claim("incomplete"));
		expect(result).toMatchObject({ claimed: false, uncertain: true });
	});
});
