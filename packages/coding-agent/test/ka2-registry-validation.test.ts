import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import { MethodologyLoader } from "../src/maat/methodology-loader.js";
import {
	ART_OF_RESEARCH_METHODS,
	ART_OF_RESEARCH_PUBLICATION,
	getUnverifiedMethods,
	getVerifiedMethods,
} from "../src/maat/research-methods.js";

const corpusPath =
	process.env.MAAT_UKMT_CORPUS ?? "/home/suspect/.n8n/maatlangchain/docs/art_of_research/25_Research_Template.txt";

describe("corrected methodology registry", () => {
	it("has 16 verified methods, 11 unverified capabilities, and separate publication material", () => {
		expect(getVerifiedMethods()).toHaveLength(16);
		expect(getUnverifiedMethods()).toHaveLength(11);
		expect(ART_OF_RESEARCH_METHODS).toHaveLength(27);
		expect(ART_OF_RESEARCH_METHODS.some((method) => method.id === "k2")).toBe(true);
		expect(ART_OF_RESEARCH_METHODS.some((method) => method.id === "ka2")).toBe(true);
		expect(ART_OF_RESEARCH_METHODS.some((method) => method.id === "research-process-templates")).toBe(false);
		expect(ART_OF_RESEARCH_PUBLICATION.kind).toBe("publication");
		expect(ART_OF_RESEARCH_PUBLICATION.id).toBe("research-process-templates");
	});

	it("does not read without an authorized reader", async () => {
		const loader = new MethodologyLoader("/tmp/ka2-corpus-must-not-be-read.txt");
		await expect(loader.load("ka2")).rejects.toThrow("authorized methodology reader is required");
	});

	it("loads every verified methodology from its exact canonical section", async () => {
		const loader = new MethodologyLoader(corpusPath, async (_id, path) => await readFile(path));
		for (const method of getVerifiedMethods()) {
			const loaded = await loader.load(method.id);
			expect(loaded.entry.id).toBe(method.id);
			expect(loaded.entry.title).toBe(method.title);
			expect(loaded.steps.length).toBeGreaterThan(0);
			expect(loaded.documentSha256).toMatch(/^[a-f0-9]{64}$/);
			expect(loaded.sectionSha256).toMatch(/^[a-f0-9]{64}$/);
		}
	});
});
