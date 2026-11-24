import { createHash } from "node:crypto";
import { isAbsolute, resolve } from "node:path";
import { type EvidenceCandidate, ResearchDeniedError, type ResearchGuard, type ResearchSource } from "./researcher.js";

export interface LocalDocumentReadResult {
	text: string;
	actionId?: string;
	receiptHash?: string;
}

export interface LocalDocumentSourceOptions {
	documents: readonly string[];
	guard?: ResearchGuard;
	actorId?: string;
	readDocument: (path: string) => Promise<LocalDocumentReadResult | string>;
}

function terms(question: string): string[] {
	return question
		.toLowerCase()
		.split(/[^a-z0-9]+/)
		.filter((term) => term.length > 2);
}

function cleanLine(line: string): string {
	return line
		.replace(/^#+\s*/, "")
		.replace(/\*\*/g, "")
		.trim();
}

export class LocalDocumentSource implements ResearchSource {
	readonly id = "local-document-source";
	private readonly actorId: string;

	constructor(private readonly options: LocalDocumentSourceOptions) {
		if (typeof options.readDocument !== "function") {
			throw new Error("authorized readDocument callback is required");
		}
		this.actorId = options.actorId ?? "ka2-master-researcher";
	}

	async search(input: {
		question: string;
		methodsUsed: readonly string[];
		sourceChannels?: readonly string[];
		limit: number;
	}): Promise<readonly EvidenceCandidate[]> {
		const queryTerms = terms(input.question);
		const retrievedAt = new Date().toISOString();
		const candidates: EvidenceCandidate[] = [];

		for (const document of this.options.documents) {
			const path = isAbsolute(document) ? document : resolve(process.cwd(), document);
			if (this.options.guard) {
				const decision = await this.options.guard.authorize({
					actorId: this.actorId,
					action: "research.source.read",
					resource: path,
					question: input.question,
				});
				if (!decision.allowed) throw new ResearchDeniedError(decision.reason);
			}
			let text: string;
			let governedActionId: string | undefined;
			let receiptHash: string | undefined;
			const read = await this.options.readDocument(path);
			if (typeof read === "string") {
				text = read;
			} else {
				text = read.text;
				governedActionId = read.actionId;
				receiptHash = read.receiptHash;
			}
			const contentHash = createHash("sha256").update(text).digest("hex");
			const lines = text.split(/\r?\n/);
			let matched = 0;
			for (let index = 0; index < lines.length; index++) {
				const line = lines[index]!.trim();
				if (!line || /^[-=]{3,}$/.test(line)) continue;
				const lower = line.toLowerCase();
				const score = queryTerms.reduce((count, term) => count + (lower.includes(term) ? 1 : 0), 0);
				if (score === 0) continue;
				matched++;
				candidates.push({
					id: path + ":" + (index + 1),
					claim: cleanLine(line),
					source: path,
					quote: line,
					method: input.methodsUsed[0] ?? "ka2",
					confidence: Math.min(0.9, 0.35 + score * 0.1),
					metadata: {
						sourceId: path,
						locator: path + ":" + (index + 1),
						retrievedAt,
						contentHash,
						sourceType: "local-document",
						governedActionId,
						gitMaatReceiptHash: receiptHash,
					},
				});
			}
			if (matched === 0) {
				for (let index = 0; index < Math.min(3, lines.length); index++) {
					const line = lines[index]!.trim();
					if (!line) continue;
					candidates.push({
						id: path + ":" + (index + 1),
						claim: cleanLine(line),
						source: path,
						quote: line,
						method: input.methodsUsed[0] ?? "ka2",
						confidence: 0.2,
						metadata: {
							sourceId: path,
							locator: path + ":" + (index + 1),
							retrievedAt,
							contentHash,
							sourceType: "local-document",
							governedActionId,
							gitMaatReceiptHash: receiptHash,
						},
					});
				}
			}
		}
		return candidates.sort((a, b) => (b.confidence ?? 0) - (a.confidence ?? 0)).slice(0, Math.max(1, input.limit));
	}
}
