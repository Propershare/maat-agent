// Stage 2B targeted acceptance: combined durability failure writer.
//
// One independent OS process attempts one durable execution-intent commit:
//   - the commit-marker transaction synchronization is injected to fail at
//     the real marker fsync point (markerSyncs === N), before the final
//     (finish-phase) marker line can exist on disk;
//   - the rollback of the journal record file is injected to fail at the real
//     io.truncate point for the journal file;
//   - persisted artifacts (the record line, whatever marker lines survive)
//     remain visible on disk afterwards.
//
// The process prints one JSON line: injection firing counters, exact visible
// artifacts read back from disk, and inspectCommit classification. Then the
// process terminates; a separate process attempts the release.
//
// Usage: --journal PATH --action-id ID [--marker-sync-failure N]

import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
	EXECUTION_INTENT_SCHEMA_VERSION,
	type ExecutionIntent,
	ExecutionIntentJournalError,
	FileExecutionIntentJournal,
	type JournalFileHandle,
	type JournalIO,
	nodeExecutionIntentIO,
} from "../../src/governance/execution-intent-journal.js";

function arg(name: string, fallback?: string): string {
	const index = process.argv.indexOf("--" + name);
	if (index === -1 || index + 1 >= process.argv.length) {
		if (fallback !== undefined) return fallback;
		throw new Error("missing --" + name);
	}
	return process.argv[index + 1];
}

const journalPath = resolve(arg("journal"));
const actionId = arg("action-id");
const markerSyncFailureAt = Number(arg("marker-sync-failure", "2"));
const markerPath = journalPath + ".commit-markers";

if (!Number.isInteger(markerSyncFailureAt) || markerSyncFailureAt < 1) {
	throw new Error("marker-sync-failure must be a positive integer");
}

const intent: ExecutionIntent = {
	schemaVersion: EXECUTION_INTENT_SCHEMA_VERSION,
	actionId,
	intentId: actionId,
	correlationId: "corr-" + actionId,
	actorId: "actor-" + actionId,
	actorRing: "ring1" as const,
	operation: "targeted_exclusivity",
	resource: "/target/" + actionId,
	argumentHash: "sha256:argument-" + actionId,
	guardDecisionReference: "guard-" + actionId,
	policyVersion: "1",
	bindingReference: "binding-" + actionId,
	timestamp: new Date("2026-11-27T00:00:00.000Z").toISOString(),
};

let markerSyncs = 0;
let markerSyncFailureFired = false;
let journalTruncateAttempts = 0;
let rollbackFailureFired = false;

const durabilityIO: JournalIO = {
	...nodeExecutionIntentIO,
	open: async (file: string, mode: "a" | "r" | "wx"): Promise<JournalFileHandle> => {
		const handle = await nodeExecutionIntentIO.open(file, mode);
		const origSync = handle.sync.bind(handle);
		handle.sync = async (): Promise<void> => {
			if (resolve(file) === markerPath) {
				markerSyncs += 1;
				if (!markerSyncFailureFired && markerSyncs === markerSyncFailureAt) {
					markerSyncFailureFired = true;
					throw new Error("injected marker transaction synchronization failure");
				}
			}
			await origSync();
		};
		return handle;
	},
	truncate: async (file: string, length: number): Promise<void> => {
		if (resolve(file) === journalPath) {
			journalTruncateAttempts += 1;
			rollbackFailureFired = true;
			throw new Error("injected rollback durability failure");
		}
		await nodeExecutionIntentIO.truncate(file, length);
	},
};

const journal = new FileExecutionIntentJournal({ path: journalPath, io: durabilityIO });

let appendError: { message: string; condition?: string } | undefined;
try {
	await journal.append(intent);
} catch (error) {
	if (error instanceof ExecutionIntentJournalError) {
		appendError = { message: error.message, condition: error.condition };
	} else {
		appendError = { message: error instanceof Error ? error.message : String(error) };
	}
}

function readMaybe(path: string): string | undefined {
	try {
		return readFileSync(path, "utf8");
	} catch {
		return undefined;
	}
}

const journalRaw = readMaybe(journalPath);
const markerRaw = readMaybe(markerPath);
const claimsRaw = readMaybe(journalPath + ".release-claims");
const recordLines = (journalRaw ?? "").split("\n").filter((line) => line.trim());
const markerPhases = (markerRaw ?? "")
	.split("\n")
	.filter((line) => line.trim())
	.map((line) => {
		try {
			return String((JSON.parse(line) as { phase?: unknown }).phase);
		} catch {
			return "<corrupt>";
		}
	});

const observer = new FileExecutionIntentJournal({ path: journalPath });
const inspection = await observer.recoverCommit(actionId);

process.stdout.write(
	JSON.stringify({
		actionId,
		appendError,
		injections: {
			markerSyncFailureAt,
			markerSyncs,
			markerSyncFailureFired,
			journalTruncateAttempts,
			rollbackFailureFired,
		},
		artifacts: {
			journalFileExists: journalRaw !== undefined,
			journalRecordLineCount: recordLines.length,
			markerFileExists: existsSync(markerPath),
			markerPhasesVisible: markerPhases,
			claimsFileExists: claimsRaw !== undefined,
			claimsLineCount: (claimsRaw ?? "").split("\n").filter((line) => line.trim()).length,
		},
		inspection,
	}) + "\n",
);

process.exit(0);
