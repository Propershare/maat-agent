import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { TehutiGuard } from "../src/governance/index.js";
import type { BrokerClient } from "../src/maat/governed-actions.js";
import {
	createKa2ResearchGuard,
	GovernedResearchGateway,
	type GovernedResearchOptions,
} from "../src/maat/governed-research.js";
import { Ka2ResearchEngine } from "../src/maat/ka2-research-engine.js";
import { LocalDocumentSource } from "../src/maat/local-document-source.js";
import { MethodologyLoader } from "../src/maat/methodology-loader.js";
import type { ResearchGuard } from "../src/maat/researcher.js";
import { createTestGateway, TEST_ACTOR, testSecurity } from "./ka2-test-governance.js";

async function journalFixture(overrides: Partial<GovernedResearchOptions> = {}) {
	const journalDir = await mkdtemp(join(tmpdir(), "ka2-intent-journal-"));
	try {
		const fixture = await createTestGateway({
			intentJournalPath: join(journalDir, "execution-intents.jsonl"),
			...overrides,
		});
		return {
			...fixture,
			cleanup: async () => {
				await fixture.cleanup();
				await rm(journalDir, { recursive: true, force: true });
			},
		};
	} catch (error) {
		await rm(journalDir, { recursive: true, force: true });
		throw error;
	}
}

const architecture = fileURLToPath(new URL("../../../docs/maat-runtime/ARCHITECTURE.md", import.meta.url));
const docs = [architecture];
const allow: ResearchGuard = { authorize: async () => ({ allowed: true, reason: "test allow" }) };
const corpusPath =
	process.env.MAAT_UKMT_CORPUS ?? "/home/suspect/.n8n/maatlangchain/docs/art_of_research/25_Research_Template.txt";

function governedSource(gateway: GovernedResearchGateway): LocalDocumentSource {
	return new LocalDocumentSource({
		documents: docs,
		guard: allow,
		readDocument: async (path) => {
			const read = await gateway.readDocument(path);
			return { text: read.result, actionId: read.actionId, receiptHash: read.receipt.hash };
		},
	});
}

describe("Ka2 governed research operations", () => {
	it("authorizes method loading and document retrieval, and verifies GitMaat receipts", async () => {
		const fixture = await journalFixture();
		try {
			const method = await fixture.gateway.loadMethodology("ka2", corpusPath);
			expect(Buffer.isBuffer(method.result)).toBe(true);
			expect(method.actionId).toBeTruthy();
			expect(method.receipt.hash).toMatch(/^[a-f0-9]{64}$/);

			const document = await fixture.gateway.readDocument(architecture);
			expect(document.result).toContain("Ka2 Master Researcher");
			expect(document.actionId).toBeTruthy();
			expect(await fixture.gateway.verifyEvidence()).toMatchObject({ valid: true });
		} finally {
			await fixture.cleanup();
		}
	});

	it("links governed action IDs into evidence and methodology records", async () => {
		const fixture = await journalFixture();
		try {
			const engine = new Ka2ResearchEngine(governedSource(fixture.gateway), {
				guard: allow,
				loader: new MethodologyLoader(corpusPath),
				governed: fixture.gateway,
			});
			const result = await engine.research({
				question: "What does the architecture document say about the Ka2 Master Researcher and governance?",
				methods: ["case-study"],
			});
			expect(result.methodology.document.governedActionId).toBeTruthy();
			expect(result.evidenceLedger.retrievedEvidence.length).toBeGreaterThan(0);
			expect(result.evidenceLedger.retrievedEvidence.every((record) => record.governedActionId)).toBe(true);
			expect(result.evidenceLedger.retrievedEvidence.every((record) => record.gitMaatReceiptHash)).toBe(true);
		} finally {
			await fixture.cleanup();
		}
	});

	it("fails closed on Guard denial", async () => {
		const deny: TehutiGuard = { decide: async () => ({ decision: "deny", reason: "guard denied" }) };
		const fixture = await journalFixture({ guard: deny });
		try {
			await expect(fixture.gateway.readDocument(architecture)).rejects.toThrow("guard denied");
		} finally {
			await fixture.cleanup();
		}
	});

	it("fails closed on Guard outage", async () => {
		const outage: TehutiGuard = {
			decide: async () => {
				throw new Error("guard unavailable");
			},
		};
		const fixture = await journalFixture({ guard: outage });
		try {
			await expect(fixture.gateway.readDocument(architecture)).rejects.toThrow("Governance guard unavailable");
		} finally {
			await fixture.cleanup();
		}
	});

	it("rejects invalid signatures and replayed authorizations", async () => {
		const fixture = await journalFixture();
		try {
			const params = { path: architecture };
			const invalid = fixture.gateway.buildBinding("research.source.read", architecture, params);
			invalid.signature = "0".repeat(64);
			await expect(
				fixture.gateway.executeWithBinding("research.source.read", architecture, params, invalid),
			).rejects.toThrow("identity signature invalid");

			const valid = fixture.gateway.buildBinding("research.source.read", architecture, params);
			await expect(
				fixture.gateway.executeWithBinding("research.source.read", architecture, params, valid),
			).resolves.toBeTruthy();
			await expect(
				fixture.gateway.executeWithBinding("research.source.read", architecture, params, valid),
			).rejects.toThrow("replay detected");
		} finally {
			await fixture.cleanup();
		}
	});

	it("rejects missing security configuration", () => {
		const base: GovernedResearchOptions = {
			actorId: TEST_ACTOR,
			evidencePath: "/tmp/ka2-config-test.jsonl",
			intentJournalPath: "/tmp/ka2-config-test-intents.jsonl",
			guard: createKa2ResearchGuard(TEST_ACTOR),
			security: testSecurity(),
		};
		expect(() => new GovernedResearchGateway({ ...base, actorId: "" })).toThrow("explicit actor identity");
		expect(() => new GovernedResearchGateway({ ...base, evidencePath: "" })).toThrow(
			"explicit evidence storage path",
		);
		expect(() => new GovernedResearchGateway({ ...base, intentJournalPath: "" })).toThrow(
			"explicit execution intent journal path",
		);
		expect(() => new GovernedResearchGateway({ ...base, guard: undefined as unknown as TehutiGuard })).toThrow(
			"explicit guard adapter",
		);
		expect(
			() => new GovernedResearchGateway({ ...base, security: undefined as unknown as typeof base.security }),
		).toThrow("explicit signing secret");
		expect(
			() => new GovernedResearchGateway({ ...base, security: { ...base.security, identitySecret: "" } }),
		).toThrow("explicit signing secret");
		expect(
			() =>
				new GovernedResearchGateway({ ...base, security: { ...base.security, replayStore: undefined as never } }),
		).toThrow("explicit replay store");
		expect(() => new GovernedResearchGateway({ ...base, security: { ...base.security, maxTtlMs: 0 } })).toThrow(
			"explicit authorization TTL",
		);
	});

	it("rejects legacy engine construction and direct source access", () => {
		expect(() => new Ka2ResearchEngine({} as never, {} as never)).toThrow("governed research gateway is required");
		expect(() => new LocalDocumentSource({ documents: docs } as never)).toThrow(
			"authorized readDocument callback is required",
		);
	});

	it("cannot substitute an arbitrary broker through production construction", async () => {
		const fixture = await journalFixture();
		const inlineJournalDir = await mkdtemp(join(tmpdir(), "ka2-inline-journal-"));
		try {
			const ignoredBroker: BrokerClient = {
				execute: async () => {
					throw new Error("arbitrary broker must not be used");
				},
			};
			const gateway = new GovernedResearchGateway({
				actorId: TEST_ACTOR,
				evidencePath: fixture.evidencePath,
				intentJournalPath: join(inlineJournalDir, "execution-intents.jsonl"),
				guard: createKa2ResearchGuard(TEST_ACTOR),
				security: testSecurity(),
				brokerClient: ignoredBroker,
			} as unknown as GovernedResearchOptions);
			await expect(gateway.readDocument(architecture)).resolves.toBeTruthy();
		} finally {
			await fixture.cleanup();
			await rm(inlineJournalDir, { recursive: true, force: true });
		}
	});
});
