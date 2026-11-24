import { createHash, randomUUID } from "node:crypto";
import type { MethodologyStepStatus } from "./methodology-loader.js";

export interface ExecutedMethodologyStep {
	stepId: string;
	title: string;
	status: MethodologyStepStatus;
	reason?: string;
	evidenceIds: readonly string[];
	instructionRef: {
		lineStart: number;
		lineEnd: number;
		sectionSha256: string;
	};
	outputHash?: string;
}

export interface MethodologyExecutionRecord {
	runId: string;
	methodId: string;
	title: string;
	lineStart: number;
	lineEnd: number;
	documentSha256: string;
	sectionSha256: string;
	steps: readonly ExecutedMethodologyStep[];
	finalReportHash?: string;
	governedActionId?: string;
	createdAt: string;
	previousHash: string;
	recordHash: string;
}

export interface MethodologyAuditResult {
	ok: boolean;
	failures: readonly string[];
}

const SUCCESS_STATUSES = new Set<MethodologyStepStatus>(["executed", "partially_executed"]);

function hash(value: unknown): string {
	return createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

export class MethodologyExecutionLedger {
	private readonly records: MethodologyExecutionRecord[] = [];
	private lastHash = "GENESIS";

	record(input: {
		methodId: string;
		title: string;
		lineStart: number;
		lineEnd: number;
		documentSha256: string;
		sectionSha256: string;
		steps: readonly ExecutedMethodologyStep[];
		finalReportHash?: string;
		governedActionId?: string;
	}): MethodologyExecutionRecord {
		const payload = {
			runId: randomUUID(),
			methodId: input.methodId,
			title: input.title,
			lineStart: input.lineStart,
			lineEnd: input.lineEnd,
			documentSha256: input.documentSha256,
			sectionSha256: input.sectionSha256,
			steps: input.steps,
			finalReportHash: input.finalReportHash,
			governedActionId: input.governedActionId,
			createdAt: new Date().toISOString(),
			previousHash: this.lastHash,
		};
		const record = { ...payload, recordHash: hash(payload) };
		this.records.push(record);
		this.lastHash = record.recordHash;
		return record;
	}

	audit(): MethodologyAuditResult {
		const failures: string[] = [];
		if (this.records.length === 0) failures.push("no methodology execution records");
		for (const record of this.records) {
			if (record.methodId === "research-process-templates") failures.push("publication record executed");
			if (!/^[a-f0-9]{64}$/.test(record.documentSha256)) failures.push(record.methodId + ": invalid document hash");
			if (!/^[a-f0-9]{64}$/.test(record.sectionSha256)) failures.push(record.methodId + ": invalid section hash");
			if (record.steps.length === 0) failures.push(record.methodId + ": no steps recorded");
			for (const step of record.steps) {
				if (!/^[a-f0-9]{64}$/.test(step.instructionRef.sectionSha256)) {
					failures.push(record.methodId + "/" + step.stepId + ": invalid instruction hash");
				}
				if (SUCCESS_STATUSES.has(step.status)) {
					if (step.evidenceIds.length === 0 && !step.outputHash) {
						failures.push(record.methodId + "/" + step.stepId + ": completed step has no evidence or output");
					}
				} else if (!step.reason) {
					failures.push(record.methodId + "/" + step.stepId + ": unexecuted step has no reason");
				}
			}
			const { recordHash, ...payload } = record;
			if (hash(payload) !== recordHash) failures.push(record.methodId + ": record hash mismatch");
		}
		return { ok: failures.length === 0, failures };
	}

	all(): readonly MethodologyExecutionRecord[] {
		return [...this.records];
	}
}
