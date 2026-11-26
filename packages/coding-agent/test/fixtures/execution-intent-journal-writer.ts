import { readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { ExecutionIntent } from "../../src/governance/execution-intent-journal.js";
import {
	EXECUTION_INTENT_SCHEMA_VERSION,
	FileExecutionIntentJournal,
	type JournalFileHandle,
	type JournalIO,
	nodeExecutionIntentIO,
} from "../../src/governance/execution-intent-journal.js";

const [path, prefix, countRaw, crashMode] = process.argv.slice(2);
if (!path || !prefix || !countRaw) {
	throw new Error("usage: writer.ts <path> <prefix> <count> [crash-mode]");
}
const count = Number.parseInt(countRaw, 10);

function processStartTime(pid: number): string | null {
	const stat = readFileSync("/proc/" + pid + "/stat", "utf8");
	const endOfCommand = stat.lastIndexOf(")");
	if (endOfCommand < 0) return null;
	return stat.slice(endOfCommand + 2).split(" ")[19] ?? null;
}

function killAtBoundary(): never {
	process.kill(process.pid, "SIGKILL");
	process.exit(137);
}

if (crashMode === "hold-lock") {
	const startTime = processStartTime(process.pid);
	if (!startTime) throw new Error("cannot establish process start time");
	writeFileSync(
		path + ".lock",
		JSON.stringify({
			pid: process.pid,
			processStartTime: startTime,
			token: "held-by-test",
			acquiredAt: new Date().toISOString(),
		}),
	);
	process.stdout.write("LOCKED\n");
	setInterval(() => {}, 1_000);
	await new Promise<never>(() => {});
}

function intent(intentId: string): ExecutionIntent {
	return {
		schemaVersion: EXECUTION_INTENT_SCHEMA_VERSION,
		actionId: "action-" + intentId,
		intentId,
		correlationId: "corr-" + intentId,
		actorId: "process-writer",
		actorRing: "outer-ring",
		operation: "fixture_write",
		resource: "/tmp/" + intentId,
		argumentHash: "sha256:argument-" + intentId,
		guardDecisionReference: "guard-" + intentId,
		policyVersion: "1",
		bindingReference: "binding-" + intentId,
		timestamp: new Date("2026-11-26T12:00:00.000Z").toISOString(),
	};
}

function crashIO(targetPath: string, mode: string | undefined): JournalIO {
	if (!mode) return nodeExecutionIntentIO;
	let dataWritten = false;
	return {
		...nodeExecutionIntentIO,
		async open(filePath: string, flags: "a" | "r" | "wx"): Promise<JournalFileHandle> {
			const handle = await nodeExecutionIntentIO.open(filePath, flags);
			if (filePath !== targetPath) return handle;
			return {
				async write(data: Uint8Array) {
					if (mode === "before-write") killAtBoundary();
					if (mode === "partial-write") {
						await handle.write(data.subarray(0, Math.max(1, Math.floor(data.length / 2))));
						killAtBoundary();
					}
					const result = await handle.write(data);
					dataWritten = true;
					if (mode === "after-write") killAtBoundary();
					return result;
				},
				async sync() {
					await handle.sync();
					if (mode === "after-file-sync") killAtBoundary();
				},
				async close() {
					await handle.close();
				},
			};
		},
		async syncDirectory(directory: string): Promise<void> {
			await nodeExecutionIntentIO.syncDirectory(directory);
			if (
				dataWritten &&
				directory === dirname(targetPath) &&
				(mode === "after-directory-sync" || mode === "after-durable-before-ack")
			) {
				killAtBoundary();
			}
		},
	};
}

const journal = new FileExecutionIntentJournal({ path, io: crashIO(path, crashMode) });
for (let index = 0; index < count; index++) {
	const ack = await journal.append(intent(prefix + index));
	process.stdout.write(JSON.stringify({ intentId: ack.intentId, sequence: ack.sequence, hash: ack.hash }) + "\n");
}
