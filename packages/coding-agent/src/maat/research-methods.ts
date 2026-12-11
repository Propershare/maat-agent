// Art of Research methodology registry.
// Source corpus: 25_Research_Template.txt (University of Kmt Press, 2021).
// The corpus is referenced, not redistributed.
export type MethodologyStatus = "verified" | "unverified";

export interface MethodologySource {
	corpusId: "ukmt-art-of-research-2021";
	path: string;
	lineStart: number;
	lineEnd: number;
	title: string;
}

export interface MethodologyVariant {
	title: string;
	lineStart: number;
	lineEnd: number;
}

export interface ResearchMethod {
	id: string;
	name?: string;
	title: string;
	description?: string;
	family: "art-of-research";
	status: MethodologyStatus;
	kind: "methodology";
	source?: MethodologySource;
	variants?: readonly MethodologyVariant[];
	processFile?: string;
}

export interface PublicationRecord {
	kind: "publication";
	id: "research-process-templates";
	title: string;
	source: MethodologySource;
	publisher: string;
	copyright: string;
}

export class UnavailableMethodError extends Error {}

// The corpus is referenced, not redistributed, so no host-specific location is compiled in.
// Deployments must point MAAT_UKMT_CORPUS at their own copy of 25_Research_Template.txt;
// without it the relative default below is used and methodology loading fails closed.
const CORPUS_PATH = process.env.MAAT_UKMT_CORPUS ?? "25_Research_Template.txt";

function source(title: string, lineStart: number, lineEnd: number): MethodologySource {
	return {
		corpusId: "ukmt-art-of-research-2021",
		path: CORPUS_PATH,
		lineStart,
		lineEnd,
		title,
	};
}

function verified(
	id: string,
	title: string,
	lineStart: number,
	lineEnd: number,
	options: {
		variants?: ReadonlyArray<MethodologyVariant>;
		processFile?: string;
	} = {},
): ResearchMethod {
	return {
		id,
		title,
		family: "art-of-research",
		status: "verified",
		kind: "methodology",
		source: source(title, lineStart, lineEnd),
		variants: options.variants,
		processFile: options.processFile,
	};
}

function unverified(id: string, title: string, processFile?: string): ResearchMethod {
	return {
		id,
		title,
		family: "art-of-research",
		status: "unverified",
		kind: "methodology",
		processFile,
	};
}

export const ART_OF_RESEARCH_METHODS = [
	verified("k2", "K2 Methodology", 2131, 2350, {
		variants: [{ title: "K2 Methodology (Dialectical Development Template)", lineStart: 1, lineEnd: 206 }],
	}),
	verified("ka2", "KA2 Methodology", 2351, 2546),
	verified("ka-process", "KA Process Methodology", 1939, 2130, {
		variants: [
			{ title: "KA Process Methodology", lineStart: 782, lineEnd: 957 },
			{ title: "KA Process Methodology (Extended Diagram)", lineStart: 958, lineEnd: 1155 },
		],
	}),
	verified("case-study", "Case Study Research", 207, 460, {
		variants: [{ title: "Case Study Research (alternate transcription)", lineStart: 3617, lineEnd: 3859 }],
		processFile: "art-of-research/casestudy_analysis.txt",
	}),
	verified("research-methods-statistics", "Research Methods and Statistics", 542, 781, {
		variants: [
			{ title: "Research Methods and Statistics (alternate transcription)", lineStart: 1721, lineEnd: 1938 },
		],
	}),
	verified("statistical-decision-template", "Statistical Procedure Decision Template", 1156, 1371),
	verified("statistics", "Statistics", 1372, 1553, {
		variants: [{ title: "Statistics (alternate transcription)", lineStart: 1554, lineEnd: 1720 }],
	}),
	verified("focus-group", "Focus Group Research", 2547, 2783),
	verified("participant-observation", "Participant Observation Research", 2784, 3045),
	verified("feminist", "Feminist Research Process", 3046, 3361),
	verified("survey", "Survey Research", 3362, 3616, {
		processFile: "art-of-research/SURVEY RESEARCH PROCESS.txt",
	}),
	verified("experimental", "Experimental Research", 3860, 4132, {
		processFile: "art-of-research/EXPERIMENTAL RESEARCH PROCESS.txt",
	}),
	verified("fundamentals-101", "Fundamentals of Research 101", 4133, 4352),
	verified("process-fundamentals", "Process Fundamentals of Basic Research", 4353, 4584),
	verified("action-research", "Action Research", 4585, 4792),
	verified("research-process-whole", "Research Process as a Whole", 4793, 5044),
	unverified(
		"content-analysis",
		"Content Analysis Research Process",
		"art-of-research/CONTENT ANALYSIS RESEARCH PROCESS.txt",
	),
	unverified(
		"critical-discourse-analysis",
		"Critical Discourse Analysis",
		"art-of-research/CRITICAL DISCOURSE ANALYSIS RESEARCH PROCESS.txt",
	),
	unverified("discourse-analysis", "Discourse Analysis", "art-of-research/DISCOURSE ANALYSIS RESEARCH.txt"),
	unverified("ethnographic", "Ethnographic Research Process", "art-of-research/ETHNOGRAPHIC RESEARCH PROCESS.txt"),
	unverified(
		"grounded-theory",
		"Grounded Theory Research Process",
		"art-of-research/GROUNDED THEORY RESEARCH PROCESS.txt",
	),
	unverified("longitudinal", "Longitudinal Research Process", "art-of-research/LONGITUDINAL RESEARCH PROCESS.txt"),
	unverified("mixed-methods", "Mixed Methods Research Process", "art-of-research/MIXED METHODS RESEARCH PROCESS.txt"),
	unverified("narrative", "Narrative Research Process", "art-of-research/NARRATIVE RESEARCH PROCESS.txt"),
	unverified(
		"participatory-action-research",
		"Participatory Action Research",
		"art-of-research/ARTICIPATORY ACTION RESEARCH.txt",
	),
	unverified(
		"phenomenological",
		"Phenomenological Research Process",
		"art-of-research/PHENOMENOLOGICAL RESEARCH PROCESS.txt",
	),
	unverified(
		"systematic-review",
		"Systematic Review Research Process",
		"art-of-research/SYSTEMATIC REVIEW RESEARCH PROCESS.txt",
	),
] as const;

export const ART_OF_RESEARCH_PUBLICATION: PublicationRecord = {
	kind: "publication",
	id: "research-process-templates",
	title: "Research Process Templates",
	source: source("Research Process Templates", 5045, 5142),
	publisher: "University of Kmt Press",
	copyright: "© 2021 Tdka Kilimanjaro, Ife Kilimanjaro, Yahra Aneb",
};

export type ResearchMethodId = (typeof ART_OF_RESEARCH_METHODS)[number]["id"];

const METHOD_IDS = new Set<string>(ART_OF_RESEARCH_METHODS.map((method) => method.id));

export function isResearchMethodId(value: string): value is ResearchMethodId {
	return METHOD_IDS.has(value);
}

export function getResearchMethod(value: string): (typeof ART_OF_RESEARCH_METHODS)[number] | undefined {
	return ART_OF_RESEARCH_METHODS.find((method) => method.id === value);
}

export function getVerifiedMethods(): ReadonlyArray<(typeof ART_OF_RESEARCH_METHODS)[number]> {
	return ART_OF_RESEARCH_METHODS.filter((method) => method.status === "verified");
}

export function getUnverifiedMethods(): ReadonlyArray<(typeof ART_OF_RESEARCH_METHODS)[number]> {
	return ART_OF_RESEARCH_METHODS.filter((method) => method.status === "unverified");
}

export function isExecutableMethod(value: string): boolean {
	const method = getResearchMethod(value);
	return method?.status === "verified" && method.source !== undefined;
}

export function assertExecutableMethod(value: string): (typeof ART_OF_RESEARCH_METHODS)[number] {
	const method = getResearchMethod(value);
	if (!method) throw new UnavailableMethodError("unknown Art of Research method: " + value);
	if (method.status !== "verified" || !method.source) {
		throw new UnavailableMethodError("methodology document unavailable: " + value);
	}
	return method;
}

export function getRegisteredMethodCount(): number {
	return ART_OF_RESEARCH_METHODS.length;
}

export function getMethodDescription(id: string): string | undefined {
	const method = getResearchMethod(id);
	if (!method) return undefined;
	return method.description ?? method.title;
}
