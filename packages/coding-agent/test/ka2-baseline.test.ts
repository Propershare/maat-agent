import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { GovernedResearchOptions } from "../src/maat/governed-research.js";
import { Ka2ResearchEngine } from "../src/maat/ka2-research-engine.js";
import { LocalDocumentSource } from "../src/maat/local-document-source.js";
import { MethodologyLoader } from "../src/maat/methodology-loader.js";
import { Ka2Researcher, type ResearchGuard } from "../src/maat/researcher.js";
import { createTestGateway } from "./ka2-test-governance.js";

const corpusPath =
	process.env.MAAT_UKMT_CORPUS ?? "/home/suspect/.n8n/maatlangchain/docs/art_of_research/25_Research_Template.txt";
const docs = [
	fileURLToPath(new URL("../../../docs/maat-runtime/ARCHITECTURE.md", import.meta.url)),
	fileURLToPath(new URL("../../../docs/maat-runtime/INTEGRATION.md", import.meta.url)),
	fileURLToPath(new URL("../../../docs/maat-runtime/CONFIGURATION.md", import.meta.url)),
	fileURLToPath(new URL("../../../docs/maat-runtime/MAAT_ISFET_GOVERNANCE.md", import.meta.url)),
];
const allow: ResearchGuard = { authorize: async () => ({ allowed: true, reason: "test allow" }) };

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
const question =
	"What does the Ma'at Runtime architecture document say about the Ka2 Master Researcher, methodology execution, governance, and evidence?";

describe("Ka2 baseline comparison", () => {
	it("compares methodology execution with the same-source legacy baseline", async () => {
		const fixture = await journalFixture();
		try {
			const source = new LocalDocumentSource({
				documents: docs,
				guard: allow,
				readDocument: async (path) => {
					const read = await fixture.gateway.readDocument(path);
					return { text: read.result, actionId: read.actionId, receiptHash: read.receipt.hash };
				},
			});
			const engine = new Ka2ResearchEngine(source, {
				guard: allow,
				loader: new MethodologyLoader(corpusPath),
				governed: fixture.gateway,
			});

			const engineStart = performance.now();
			const engineResult = await engine.research({
				question,
				methods: ["case-study"],
				maxEvidence: 20,
			});
			const engineMs = performance.now() - engineStart;

			const baselineStart = performance.now();
			const baseline = new Ka2Researcher(source, { guard: allow });
			const baselineResult = await baseline.research({ question, methods: ["case-study"], maxEvidence: 20 });
			const baselineMs = performance.now() - baselineStart;

			const engineAgain = await engine.research({
				question,
				methods: ["case-study"],
				maxEvidence: 20,
			});
			const reproducible = engineAgain.reportText === engineResult.reportText;

			const metrics = {
				question,
				sameDocuments: true,
				sameModel: "none (deterministic local-source engine)",
				engineMs: Number(engineMs.toFixed(2)),
				baselineMs: Number(baselineMs.toFixed(2)),
				engineFindings: engineResult.findings.length,
				baselineFindings: baselineResult.findings.length,
				engineSources: engineResult.sources.length,
				baselineSources: baselineResult.sources.length,
				engineMethodologySteps: engineResult.methodology.document.steps.length,
				caseStudySteps: engineResult.methodology.specialized[0]?.steps.length ?? 0,
				baselineMethodologySteps: 0,
				engineRetrievedEvidence: engineResult.evidenceLedger.retrievedEvidence.length,
				baselineRetrievedEvidence: baselineResult.findings.length,
				citationTraceable: engineResult.findings.every((finding) => engineResult.sources.includes(finding.source)),
				contradictions: engineResult.contradictions.length,
				uncertainty: engineResult.uncertainty.level,
				reportChars: engineResult.reportText.length,
				reproducible,
				apiCost: 0,
				accuracy: "not independently scored in this test",
			};

			console.log("KA2_BASELINE_METRICS " + JSON.stringify(metrics));
			expect(engineResult.methodology.document.steps).toHaveLength(6);
			expect(engineResult.methodology.specialized[0]?.steps.length ?? 0).toBeGreaterThan(0);
			expect(engineResult.evidenceLedger.retrievedEvidence.length).toBeGreaterThan(0);
			expect(metrics.citationTraceable).toBe(true);
			expect(reproducible).toBe(true);
			expect(baselineResult.findings.length).toBeGreaterThan(0);
		} finally {
			await fixture.cleanup();
		}
	});
});
