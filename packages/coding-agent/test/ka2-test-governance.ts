import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { InMemoryReplayStore, type SecurityConfig } from "../src/governance/security.js";
import {
	createKa2ResearchGuard,
	GovernedResearchGateway,
	type GovernedResearchOptions,
} from "../src/maat/governed-research.js";

export const TEST_ACTOR = "ka2-master-researcher";

export function testSecurity(): SecurityConfig {
	return {
		identitySecret: "test-signing-secret-" + Math.random().toString(36).slice(2),
		maxTtlMs: 5_000,
		replayStore: new InMemoryReplayStore(),
	};
}

export async function createTestGateway(
	overrides: Partial<GovernedResearchOptions> = {},
): Promise<{ gateway: GovernedResearchGateway; evidencePath: string; cleanup: () => Promise<void> }> {
	const dir = await mkdtemp(join(tmpdir(), "ka2-governed-"));
	const evidencePath = join(dir, "gitmaat.jsonl");
	const gateway = new GovernedResearchGateway({
		actorId: TEST_ACTOR,
		evidencePath,
		intentJournalPath: join(dir, "execution-intents.jsonl"),
		guard: createKa2ResearchGuard(TEST_ACTOR),
		security: testSecurity(),
		...overrides,
	});
	return {
		gateway,
		evidencePath,
		cleanup: async () => await rm(dir, { recursive: true, force: true }),
	};
}
