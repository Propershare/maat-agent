import { createHash } from "node:crypto";
import {
	getResearchMethod,
	type MethodologySource,
	type ResearchMethod,
	UnavailableMethodError,
} from "./research-methods.js";

export type MethodologyStepStatus =
	| "executed"
	| "partially_executed"
	| "designed_only"
	| "prepared_for_human_execution"
	| "skipped_not_applicable"
	| "blocked"
	| "failed";

export interface MethodologyInstructionRef {
	lineStart: number;
	lineEnd: number;
	sectionSha256: string;
}

export interface LoadedMethodologyStep {
	id: string;
	ordinal: number;
	title: string;
	instruction: string;
	instructionRef: MethodologyInstructionRef;
}

export interface ReadMethodologyBytes {
	bytes: Buffer;
	actionId?: string;
}

export interface LoadedMethodology {
	entry: ResearchMethod;
	governedActionId?: string;
	documentSha256: string;
	documentByteLength: number;
	sectionByteStart: number;
	sectionByteEnd: number;
	sectionSha256: string;
	sectionText: string;
	steps: LoadedMethodologyStep[];
}

export class MethodologyLoadError extends Error {}
export class MethodologyIntegrityError extends Error {}

function sha256(bytes: Uint8Array): string {
	return createHash("sha256").update(bytes).digest("hex");
}

function lineOffsets(raw: Buffer): number[] {
	const offsets = [0];
	for (let index = 0; index < raw.length; index++) {
		if (raw[index] === 0x0a) offsets.push(index + 1);
	}
	return offsets;
}

function sectionBytes(
	raw: Buffer,
	lineStart: number,
	lineEnd: number,
): {
	bytes: Buffer;
	byteStart: number;
	byteEnd: number;
} {
	const offsets = lineOffsets(raw);
	const byteStart = offsets[lineStart - 1];
	const byteEnd = lineEnd < offsets.length ? offsets[lineEnd] : raw.length;
	if (byteStart === undefined || byteEnd === undefined || byteStart >= byteEnd) {
		throw new MethodologyIntegrityError("section boundaries are empty or invalid");
	}
	return { bytes: raw.subarray(byteStart, byteEnd), byteStart, byteEnd };
}

function sectionTitle(text: string): string {
	const line = text.split(/\r?\n/).find((candidate) => candidate.trim().length > 0);
	if (!line) return "";
	return line.replace(/^#+\s*/, "").trim();
}

function parseSteps(
	text: string,
	sectionLineStart: number,
	_sectionLineEnd: number,
	sectionSha256: string,
): LoadedMethodologyStep[] {
	const lines = text.split(/\r?\n/);
	const headings: Array<{
		id: string;
		title: string;
		lineIndex: number;
	}> = [];
	for (let index = 0; index < lines.length; index++) {
		const line = lines[index]!;
		const heading = /^(#{2,3})\s+(.+?)\s*$/.exec(line);
		if (!heading) continue;
		const match = /^(?:([IVXLC]+)|(\d+(?:[–-]\d+)?))\.\s+(.+)$/.exec(heading[2]!.trim());
		if (!match) continue;
		const id = (match[1] ?? match[2] ?? "").trim();
		const title = (match[3] ?? "").trim();
		if (!id || !title) continue;
		headings.push({ id, title, lineIndex: index });
	}
	if (headings.length === 0) {
		throw new MethodologyIntegrityError("no methodology steps found in section");
	}
	return headings.map((heading, index) => {
		const next = headings[index + 1];
		const lineIndexEnd = next ? next.lineIndex - 1 : lines.length - 1;
		const instruction = lines
			.slice(heading.lineIndex, lineIndexEnd + 1)
			.join("\n")
			.trim();
		return {
			id: heading.id,
			ordinal: index + 1,
			title: heading.title,
			instruction,
			instructionRef: {
				lineStart: sectionLineStart + heading.lineIndex,
				lineEnd: sectionLineStart + lineIndexEnd,
				sectionSha256,
			},
		};
	});
}

export class MethodologyLoader {
	constructor(
		private readonly corpusPath?: string,
		private readonly readSource?: (methodId: string, path: string) => Promise<Buffer | ReadMethodologyBytes>,
	) {}

	/** @internal Prefer the governed Ka2 engine path. This method requires an explicit authorized reader. */
	async load(id: string): Promise<LoadedMethodology> {
		const entry = getResearchMethod(id);
		if (!entry) throw new UnavailableMethodError("unknown Art of Research method: " + id);
		if (entry.status !== "verified" || !entry.source) {
			throw new UnavailableMethodError("methodology document unavailable: " + id);
		}
		return await this.loadSource(entry, entry.source);
	}

	async loadVariant(id: string, variantIndex: number): Promise<LoadedMethodology> {
		const entry = getResearchMethod(id);
		if (!entry || !entry.variants || !entry.variants[variantIndex]) {
			throw new UnavailableMethodError("methodology variant unavailable: " + id);
		}
		const variant = entry.variants[variantIndex]!;
		return await this.loadSource(
			entry,
			{
				corpusId: "ukmt-art-of-research-2021",
				path: this.corpusPath ?? entry.source?.path ?? "",
				lineStart: variant.lineStart,
				lineEnd: variant.lineEnd,
				title: variant.title,
			},
			variant.title,
		);
	}

	async loadBytes(id: string, raw: Buffer, governedActionId?: string): Promise<LoadedMethodology> {
		const entry = getResearchMethod(id);
		if (!entry) throw new UnavailableMethodError("unknown Art of Research method: " + id);
		if (entry.status !== "verified" || !entry.source) {
			throw new UnavailableMethodError("methodology document unavailable: " + id);
		}
		return this.parseSource(entry, entry.source, raw, governedActionId);
	}

	private async loadSource(
		entry: ResearchMethod,
		source: MethodologySource,
		expectedTitle = source.title,
	): Promise<LoadedMethodology> {
		const path = this.corpusPath ?? source.path;
		let raw: Buffer;
		let governedActionId: string | undefined;
		try {
			if (this.readSource) {
				const result = await this.readSource(entry.id, path);
				if (Buffer.isBuffer(result)) {
					raw = result;
				} else {
					raw = result.bytes;
					governedActionId = result.actionId;
				}
			} else {
				throw new MethodologyLoadError("authorized methodology reader is required");
			}
		} catch (error) {
			throw new MethodologyLoadError(
				"unable to read methodology corpus " +
					path +
					": " +
					(error instanceof Error ? error.message : String(error)),
			);
		}
		return this.parseSource(entry, source, raw, governedActionId, expectedTitle);
	}

	private parseSource(
		entry: ResearchMethod,
		source: MethodologySource,
		raw: Buffer,
		governedActionId?: string,
		expectedTitle = source.title,
	): LoadedMethodology {
		const section = sectionBytes(raw, source.lineStart, source.lineEnd);
		const sectionText = section.bytes.toString("utf8");
		const actualTitle = sectionTitle(sectionText);
		if (actualTitle !== expectedTitle) {
			throw new MethodologyIntegrityError(
				"methodology title mismatch for " + entry.id + ": expected " + expectedTitle + ", found " + actualTitle,
			);
		}
		const sectionSha256 = sha256(section.bytes);
		const steps = parseSteps(sectionText, source.lineStart, source.lineEnd, sectionSha256);
		return {
			entry,
			governedActionId,
			documentSha256: sha256(raw),
			documentByteLength: raw.length,
			sectionByteStart: section.byteStart,
			sectionByteEnd: section.byteEnd,
			sectionSha256,
			sectionText,
			steps,
		};
	}
}
