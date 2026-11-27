import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { TehutiGuard } from "../src/governance/index.js";
import type { GovernedResearchOptions } from "../src/maat/governed-research.js";
import { Ka2ResearchEngine } from "../src/maat/ka2-research-engine.js";
import { LocalDocumentSource } from "../src/maat/local-document-source.js";
import { MethodologyLoader } from "../src/maat/methodology-loader.js";
import {
	ART_OF_RESEARCH_METHODS,
	ART_OF_RESEARCH_PUBLICATION,
	UnavailableMethodError,
} from "../src/maat/research-methods.js";
import type { ResearchGuard } from "../src/maat/researcher.js";
import { createTestGateway } from "./ka2-test-governance.js";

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

const corpusPath =
	process.env.MAAT_UKMT_CORPUS ?? "/home/suspect/.n8n/maatlangchain/docs/art_of_research/25_Research_Template.txt";
const docs = [
	fileURLToPath(new URL("../../../docs/maat-runtime/ARCHITECTURE.md", import.meta.url)),
	fileURLToPath(new URL("../../../docs/maat-runtime/INTEGRATION.md", import.meta.url)),
	fileURLToPath(new URL("../../../docs/maat-runtime/CONFIGURATION.md", import.meta.url)),
	fileURLToPath(new URL("../../../docs/maat-runtime/MAAT_ISFET_GOVERNANCE.md", import.meta.url)),
];
const allow: ResearchGuard = { authorize: async () => ({ allowed: true, reason: "test allow" }) };

function governedSource(gateway: Awaited<ReturnType<typeof createTestGateway>>["gateway"]): LocalDocumentSource {
	return new LocalDocumentSource({
		documents: docs,
		guard: allow,
		readDocument: async (path) => {
			const read = await gateway.readDocument(path);
			return { text: read.result, actionId: read.actionId, receiptHash: read.receipt.hash };
		},
	});
}

describe("Ka2 operational research engine", () => {
	it("loads KA2 and Case Study, executes steps, retrieves real local documents, and traces evidence", async () => {
		const fixture = await journalFixture();
		try {
			const source = governedSource(fixture.gateway);
			const engine = new Ka2ResearchEngine(source, {
				guard: allow,
				loader: new MethodologyLoader(corpusPath),
				governed: fixture.gateway,
			});
			const result = await engine.research({
				question:
					"What does the Ma'at Runtime architecture document say about the Ka2 Master Researcher, methodology execution, governance, and evidence?",
				methods: ["case-study"],
				maxEvidence: 20,
			});

			expect(result.methodology.organizingMethod).toBe("ka2");
			expect(result.methodology.document.title).toBe("KA2 Methodology");
			expect(result.methodology.document.governedActionId).toBeTruthy();
			expect(result.methodology.document.steps).toHaveLength(6);
			expect(result.methodology.specialized[0]?.title).toBe("Case Study Research");
			expect(result.methodology.specialized[0]?.steps.length).toBeGreaterThan(0);
			expect(result.methodology.audit.ok).toBe(true);
			expect(result.evidenceLedger.retrievedEvidence.length).toBeGreaterThan(0);
			expect(result.evidenceLedger.retrievedEvidence.every((record) => record.governedActionId)).toBe(true);
			expect(result.sources.length).toBeGreaterThan(0);

			for (const evidence of result.evidenceLedger.retrievedEvidence) {
				expect(evidence.locator).toContain(".md:");
				expect(evidence.contentHash).toMatch(/^[a-f0-9]{64}$/);
			}
			for (const finding of result.findings) {
				expect(result.sources).toContain(finding.source);
			}
			const statuses = new Set(
				[
					...result.methodology.document.steps,
					...result.methodology.specialized.flatMap((document) => document.steps),
				].map((step) => step.status),
			);
			expect(statuses.size).toBeGreaterThan(0);
			expect(
				[...statuses].every((status) =>
					[
						"executed",
						"partially_executed",
						"designed_only",
						"prepared_for_human_execution",
						"skipped_not_applicable",
						"blocked",
						"failed",
					].includes(status),
				),
			).toBe(true);
			expect(result.reportText).toContain("Ka2 Research Report");
			expect(result.reportText).toContain("Retrieved evidence");
		} finally {
			await fixture.cleanup();
		}
	});

	it("rejects unverified capabilities and keeps publication non-executable", async () => {
		const fixture = await journalFixture();
		try {
			const engine = new Ka2ResearchEngine(governedSource(fixture.gateway), {
				guard: allow,
				loader: new MethodologyLoader(corpusPath),
				governed: fixture.gateway,
			});
			await expect(engine.research({ question: "test", methods: ["content-analysis"] })).rejects.toBeInstanceOf(
				UnavailableMethodError,
			);
			expect(ART_OF_RESEARCH_METHODS.some((method) => method.id === "research-process-templates")).toBe(false);
			expect(ART_OF_RESEARCH_PUBLICATION.kind).toBe("publication");
		} finally {
			await fixture.cleanup();
		}
	});

	it("fails closed when governed guard denies access", async () => {
		const deny: TehutiGuard = { decide: async () => ({ decision: "deny", reason: "guard denied" }) };
		const fixture = await journalFixture({ guard: deny });
		try {
			const engine = new Ka2ResearchEngine(governedSource(fixture.gateway), {
				guard: allow,
				loader: new MethodologyLoader(corpusPath),
				governed: fixture.gateway,
			});
			await expect(engine.research({ question: "architecture", methods: ["case-study"] })).rejects.toThrow(
				"guard denied",
			);
		} finally {
			await fixture.cleanup();
		}
	});

	it("rejects legacy engine construction without a governed gateway", () => {
		expect(() => new Ka2ResearchEngine({} as never, {} as never)).toThrow("governed research gateway is required");
	});

	it("loads actual corpus and verifies the six KA2 modes", async () => {
		const bytes = await readFile(corpusPath);
		expect(bytes.length).toBeGreaterThan(0);
		const loader = new MethodologyLoader(corpusPath, async (_id, path) => await readFile(path));
		const ka2 = await loader.load("ka2");
		expect(ka2.entry.title).toBe("KA2 Methodology");
		expect(ka2.steps).toHaveLength(6);
		expect(ka2.steps.map((step) => step.title)).toEqual([
			"Mode of Appropriation (Research Preparation)",
			"Process Definition & Measurement",
			"Mode of Inquiry",
			"Contradiction & Transformation Engine",
			"Resolution Dynamics",
			"Mode of Presentation",
		]);
	});
});
