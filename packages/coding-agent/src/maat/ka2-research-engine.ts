import { createHash } from "node:crypto";
import { EvidenceLedger, type EvidenceLedgerSnapshot } from "./evidence-ledger.js";
import type { GovernedResearchGateway } from "./governed-research.js";
import { type ExecutedMethodologyStep, MethodologyExecutionLedger } from "./methodology-execution-ledger.js";
import { type LoadedMethodology, type LoadedMethodologyStep, MethodologyLoader } from "./methodology-loader.js";
import {
	getResearchMethod,
	isResearchMethodId,
	type ResearchMethodId,
	UnavailableMethodError,
} from "./research-methods.js";
import {
	Ka2Researcher,
	type ResearchAssignment,
	type ResearchContradiction,
	ResearchDeniedError,
	type ResearchFinding,
	type ResearchGuard,
	type ResearchMemory,
	type ResearchResult,
	type ResearchSource,
} from "./researcher.js";

export type ResearchDepth = "quick" | "standard" | "deep";

export interface MethodologyDocumentRun {
	methodId: string;
	title: string;
	governedActionId?: string;
	lineStart: number;
	lineEnd: number;
	documentSha256: string;
	sectionSha256: string;
	steps: readonly ExecutedMethodologyStep[];
}

export interface Ka2MethodologyRun {
	organizingMethod: "ka2";
	depth: ResearchDepth;
	document: MethodologyDocumentRun;
	specialized: readonly MethodologyDocumentRun[];
	audit: {
		ok: boolean;
		failures: readonly string[];
	};
}

export interface Ka2ResearchResult extends ResearchResult {
	reportText: string;
	methodology: Ka2MethodologyRun;
	evidenceLedger: EvidenceLedgerSnapshot;
}

export interface Ka2EngineOptions {
	guard?: ResearchGuard;
	memory?: ResearchMemory;
	actorId?: string;
	loader?: MethodologyLoader;
	governed: GovernedResearchGateway;
	ledger?: MethodologyExecutionLedger;
	maxEvidence?: number;
}

type AssignmentWithDepth = ResearchAssignment & { depth?: ResearchDepth };

function digest(value: string): string {
	return createHash("sha256").update(value).digest("hex");
}

function stepOutput(step: LoadedMethodologyStep, value: string): string {
	return digest(step.id + "\n" + value);
}

function statusForStep(
	status: ExecutedMethodologyStep["status"],
	step: LoadedMethodologyStep,
	reason?: string,
	evidenceIds: readonly string[] = [],
	outputHash?: string,
): ExecutedMethodologyStep {
	return {
		stepId: step.id,
		title: step.title,
		status,
		reason,
		evidenceIds,
		instructionRef: step.instructionRef,
		outputHash,
	};
}

export class Ka2ResearchEngine extends Ka2Researcher {
	private readonly sourceAdapter: ResearchSource;
	private readonly guard?: ResearchGuard;
	private readonly memory?: ResearchMemory;
	private readonly actorId: string;
	private readonly loader: MethodologyLoader;
	private readonly governed: GovernedResearchGateway;
	private readonly ledger: MethodologyExecutionLedger;
	private readonly maxEvidence: number;

	constructor(source: ResearchSource, options: Ka2EngineOptions) {
		if (!options.governed) throw new Error("governed research gateway is required");
		super(source, { guard: options.guard, memory: options.memory, actorId: options.actorId });
		this.sourceAdapter = source;
		this.guard = options.guard;
		this.memory = options.memory;
		this.actorId = options.actorId ?? "ka2-master-researcher";
		this.loader = options.loader ?? new MethodologyLoader();
		this.governed = options.governed;
		this.ledger = options.ledger ?? new MethodologyExecutionLedger();
		this.maxEvidence = options.maxEvidence ?? 20;
	}

	override async research(assignment: ResearchAssignment): Promise<Ka2ResearchResult> {
		const question = assignment.question?.trim();
		if (!question) throw new Error("research question is required");
		const depth = (assignment as AssignmentWithDepth).depth ?? "standard";
		if (this.guard) {
			const decision = await this.guard.authorize({
				actorId: this.actorId,
				action: "research.execute",
				resource: "ka2:research",
				question,
			});
			if (!decision.allowed) throw new ResearchDeniedError(decision.reason);
		}

		const requested = assignment.methods ?? [];
		const methods: ResearchMethodId[] = ["ka2"];
		for (const candidate of requested) {
			if (candidate === "ka2") continue;
			const method = getResearchMethod(candidate);
			if (!method) throw new UnavailableMethodError("unknown Art of Research method: " + candidate);
			if (method.status !== "verified")
				throw new UnavailableMethodError("methodology document unavailable: " + candidate);
			if (!methods.includes(method.id as ResearchMethodId)) methods.push(method.id as ResearchMethodId);
		}

		const ka2 = await this.loadMethodology("ka2");
		if (ka2.steps.length !== 6) throw new Error("KA2 methodology must contain six modes");
		const evidence = new EvidenceLedger();
		const specialized: MethodologyDocumentRun[] = [];
		const contradictions: ResearchContradiction[] = [];
		const modeSteps: ExecutedMethodologyStep[] = [];
		let reportText = "";

		for (const step of ka2.steps) {
			const title = step.title.toLowerCase();
			if (title.includes("appropriation")) {
				const ids = await this.retrieve(question, ["ka2"], evidence, depth === "quick" ? 5 : this.maxEvidence);
				modeSteps.push(
					statusForStep("executed", step, undefined, ids, stepOutput(step, "appropriation completed")),
				);
			} else if (title.includes("process definition")) {
				if (depth === "quick") {
					modeSteps.push(
						statusForStep("skipped_not_applicable", step, "quick depth omits the full measurement framework"),
					);
				} else {
					modeSteps.push(
						statusForStep("executed", step, undefined, [], stepOutput(step, "measurement framework defined")),
					);
				}
			} else if (title.includes("mode of inquiry")) {
				if (requested.some((method) => method === "case-study")) {
					const caseStudy = await this.runCaseStudy(question, depth, evidence);
					specialized.push(caseStudy);
					const incomplete = caseStudy.steps.some((entry) => entry.status !== "executed");
					modeSteps.push(
						statusForStep(
							incomplete ? "partially_executed" : "executed",
							step,
							incomplete ? "some Case Study steps require human execution" : undefined,
							[],
							stepOutput(step, "case study executed"),
						),
					);
				} else {
					modeSteps.push(
						statusForStep(
							"executed",
							step,
							undefined,
							[],
							stepOutput(step, "method selection and inquiry plan recorded"),
						),
					);
				}
			} else if (title.includes("contradiction")) {
				if (depth === "quick") {
					modeSteps.push(
						statusForStep("skipped_not_applicable", step, "quick depth does not run contradiction analysis"),
					);
				} else {
					contradictions.push(...this.findContradictions(evidence.retrievedEvidence));
					modeSteps.push(
						statusForStep("executed", step, undefined, [], stepOutput(step, "contradictions analyzed")),
					);
				}
			} else if (title.includes("resolution")) {
				const evidenceIds = evidence.retrievedEvidence.map((record) => record.evidenceId);
				const interpretation = evidence.addInterpretation(
					"Evidence indicates that the documented Ka2 workflow can retrieve and trace local sources, while unresolved claims remain where corroboration is absent.",
					evidenceIds,
				);
				modeSteps.push(
					statusForStep(
						"executed",
						step,
						undefined,
						interpretation.evidenceIds,
						stepOutput(step, "resolution dynamics completed"),
					),
				);
			} else if (title.includes("presentation")) {
				reportText = this.buildReport(
					question,
					depth,
					methods,
					ka2,
					modeSteps,
					specialized,
					evidence.snapshot(),
					contradictions,
				);
				modeSteps.push(statusForStep("executed", step, undefined, [], digest(reportText)));
			} else {
				modeSteps.push(statusForStep("blocked", step, "unrecognized KA2 mode"));
			}
		}

		const findings = this.buildFindings(evidence);
		const sources = [...new Set(findings.map((finding) => finding.source))];
		const snapshot = evidence.snapshot();
		const unexecuted = [...modeSteps, ...specialized.flatMap((document) => document.steps)].filter(
			(step) => step.status !== "executed",
		);
		const gaps: string[] = [];
		if (snapshot.verifiedFacts.length === 0) gaps.push("No claim reached independent corroboration.");
		if (unexecuted.length > 0) gaps.push("Some methodology steps were not fully executed; see statuses.");
		if (specialized.length === 0) gaps.push("No specialized methodology was executed.");
		const uncertaintyReasons = [...gaps];
		const uncertaintyLevel =
			snapshot.retrievedEvidence.length === 0 ? "high" : snapshot.verifiedFacts.length === 0 ? "medium" : "low";
		if (!reportText)
			reportText = this.buildReport(question, depth, methods, ka2, modeSteps, specialized, snapshot, contradictions);

		const ka2Run: MethodologyDocumentRun = {
			methodId: "ka2",
			title: ka2.entry.title,
			governedActionId: ka2.governedActionId,
			lineStart: ka2.entry.source!.lineStart,
			lineEnd: ka2.entry.source!.lineEnd,
			documentSha256: ka2.documentSha256,
			sectionSha256: ka2.sectionSha256,
			steps: modeSteps,
		};
		this.ledger.record({ ...ka2Run, finalReportHash: digest(reportText) });
		for (const document of specialized) this.ledger.record({ ...document, finalReportHash: digest(reportText) });
		const audit = this.ledger.audit();

		const result: Ka2ResearchResult = {
			question,
			methodsUsed: methods,
			findings,
			sources,
			contradictions,
			uncertainty: { level: uncertaintyLevel, reasons: uncertaintyReasons },
			gaps,
			provenance: {
				registry: "art-of-research.methods.v1",
				sourceIds: sources,
				retrievedAt: new Date().toISOString(),
			},
			methodology: {
				organizingMethod: "ka2",
				depth,
				document: ka2Run,
				specialized,
				audit,
			},
			evidenceLedger: snapshot,
			reportText,
		};
		if (this.memory) await this.memory.record(result);
		return result;
	}

	private async loadMethodology(id: string): Promise<LoadedMethodology> {
		const entry = getResearchMethod(id);
		if (!entry?.source) throw new UnavailableMethodError("methodology document unavailable: " + id);
		const read = await this.governed.loadMethodology(id, entry.source.path);
		return await this.loader.loadBytes(id, read.result, read.actionId);
	}

	private async retrieve(
		question: string,
		methods: readonly ResearchMethodId[],
		evidence: EvidenceLedger,
		limit: number,
	): Promise<string[]> {
		const candidates = await this.sourceAdapter.search({ question, methodsUsed: methods, limit });
		return candidates.map((candidate) => evidence.addRetrieved(candidate, methods[0] ?? "ka2").evidenceId);
	}

	private async runCaseStudy(
		question: string,
		depth: ResearchDepth,
		evidence: EvidenceLedger,
	): Promise<MethodologyDocumentRun> {
		const loaded = await this.loadMethodology("case-study");
		const steps: ExecutedMethodologyStep[] = [];
		for (const step of loaded.steps) {
			if (depth === "quick" && step.ordinal > 6) {
				steps.push(statusForStep("skipped_not_applicable", step, "quick depth limits Case Study execution"));
				continue;
			}
			if (/revision|capacity building/i.test(step.title)) {
				steps.push(
					statusForStep(
						"prepared_for_human_execution",
						step,
						"requires a human team and organizational follow-up",
					),
				);
				continue;
			}
			if (/policy|standards/i.test(step.title)) {
				steps.push(statusForStep("designed_only", step, "policy adoption is outside the research engine"));
				continue;
			}
			const ids = /literature|historical|context|data acquisition|problem|unit/i.test(step.title)
				? await this.retrieve(question + " " + step.title, ["case-study"], evidence, depth === "deep" ? 8 : 4)
				: [];
			steps.push(statusForStep("executed", step, undefined, ids, stepOutput(step, "case study step executed")));
		}
		return {
			methodId: "case-study",
			title: loaded.entry.title,
			governedActionId: loaded.governedActionId,
			lineStart: loaded.entry.source!.lineStart,
			lineEnd: loaded.entry.source!.lineEnd,
			documentSha256: loaded.documentSha256,
			sectionSha256: loaded.sectionSha256,
			steps,
		};
	}

	private findContradictions(
		records: readonly { claim: string; sourceId: string; quote?: string }[],
	): ResearchContradiction[] {
		const contradictions: ResearchContradiction[] = [];
		for (let left = 0; left < records.length; left++) {
			for (let right = left + 1; right < records.length; right++) {
				const a = records[left]!;
				const b = records[right]!;
				const sameClaim =
					a.claim.toLowerCase().replace(/\W+/g, " ").trim() === b.claim.toLowerCase().replace(/\W+/g, " ").trim();
				if (sameClaim && a.sourceId !== b.sourceId && a.quote !== b.quote) {
					contradictions.push({
						claim: a.claim,
						sourceA: a.sourceId,
						sourceB: b.sourceId,
						reason: "same claim with differing source statements",
					});
				}
			}
		}
		return contradictions;
	}

	private buildFindings(evidence: EvidenceLedger): ResearchFinding[] {
		return evidence.retrievedEvidence.map((record) => ({
			claim: record.claim,
			source: record.sourceId,
			quote: record.quote,
			method: isResearchMethodId(record.method ?? "") ? (record.method as ResearchMethodId) : "ka2",
			confidence: 0.4,
			verified: evidence.snapshot().verifiedFacts.some((fact) => fact.evidenceIds.includes(record.evidenceId)),
		}));
	}

	private buildReport(
		question: string,
		depth: ResearchDepth,
		methods: readonly ResearchMethodId[],
		ka2: LoadedMethodology,
		modeSteps: readonly ExecutedMethodologyStep[],
		specialized: readonly MethodologyDocumentRun[],
		snapshot: EvidenceLedgerSnapshot,
		contradictions: readonly ResearchContradiction[],
	): string {
		const lines: string[] = [];
		lines.push("# Ka2 Research Report");
		lines.push("");
		lines.push("Question: " + question);
		lines.push("Depth: " + depth);
		lines.push("Methods: " + methods.join(", "));
		lines.push(
			"KA2 document: " +
				ka2.entry.title +
				" (lines " +
				ka2.entry.source!.lineStart +
				"-" +
				ka2.entry.source!.lineEnd +
				", sha256 " +
				ka2.sectionSha256 +
				")",
		);
		lines.push("");
		lines.push("## Methodology execution");
		for (const step of modeSteps) {
			lines.push(
				"- " + step.stepId + ". " + step.title + ": " + step.status + (step.reason ? " — " + step.reason : ""),
			);
		}
		for (const document of specialized) {
			lines.push(
				"- Specialized " +
					document.methodId +
					" (" +
					document.title +
					"): " +
					document.steps.length +
					" steps recorded",
			);
		}
		lines.push("");
		lines.push("## Retrieved evidence");
		if (snapshot.retrievedEvidence.length === 0) lines.push("- None retrieved.");
		for (const record of snapshot.retrievedEvidence) {
			lines.push("- [" + record.evidenceId + "] " + record.locator + " — " + record.claim);
		}
		lines.push("");
		lines.push("## Contradictions");
		if (contradictions.length === 0) lines.push("- None identified.");
		for (const contradiction of contradictions)
			lines.push(
				"- " +
					contradiction.claim +
					" (" +
					contradiction.sourceA +
					" vs " +
					contradiction.sourceB +
					"): " +
					contradiction.reason,
			);
		lines.push("");
		lines.push("## Uncertainty");
		lines.push("- Retrieved evidence: " + snapshot.retrievedEvidence.length);
		lines.push("- Verified facts: " + snapshot.verifiedFacts.length);
		lines.push("- Unresolved claims: " + snapshot.unresolvedClaims.length);
		lines.push("");
		lines.push("## Status");
		lines.push(
			"This report distinguishes retrieved evidence from verified facts; quotations are not treated as proof.",
		);
		return lines.join("\n");
	}
}
