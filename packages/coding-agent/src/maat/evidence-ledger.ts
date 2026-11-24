import { createHash } from "node:crypto";
import type { EvidenceCandidate } from "./researcher.js";

export interface LedgerEvidence {
	evidenceId: string;
	claim: string;
	sourceId: string;
	locator: string;
	quote?: string;
	retrievedAt: string;
	contentHash?: string;
	method?: string;
	governedActionId?: string;
	gitMaatReceiptHash?: string;
}

export interface VerifiedFact {
	claim: string;
	evidenceIds: readonly string[];
}

export interface Interpretation {
	claim: string;
	evidenceIds: readonly string[];
}

export interface UnresolvedClaim {
	claim: string;
	reason: string;
	evidenceIds: readonly string[];
}

export interface EvidenceLedgerSnapshot {
	retrievedEvidence: readonly LedgerEvidence[];
	verifiedFacts: readonly VerifiedFact[];
	interpretations: readonly Interpretation[];
	unresolvedClaims: readonly UnresolvedClaim[];
}

function digest(value: string): string {
	return createHash("sha256").update(value).digest("hex");
}

export class EvidenceLedger {
	private readonly retrieved: LedgerEvidence[] = [];
	private readonly verified: VerifiedFact[] = [];
	private readonly interpretations: Interpretation[] = [];
	private readonly unresolved: UnresolvedClaim[] = [];

	addRetrieved(candidate: EvidenceCandidate, fallbackMethod: string): LedgerEvidence {
		const metadata = candidate.metadata ?? {};
		const sourceId = String(metadata.sourceId ?? candidate.source);
		const locator = String(metadata.locator ?? candidate.source);
		const retrievedAt = String(metadata.retrievedAt ?? new Date().toISOString());
		const contentHash = metadata.contentHash ? String(metadata.contentHash) : undefined;
		const governedActionId = metadata.governedActionId ? String(metadata.governedActionId) : undefined;
		const gitMaatReceiptHash = metadata.gitMaatReceiptHash ? String(metadata.gitMaatReceiptHash) : undefined;
		const quote = candidate.quote?.trim();
		const evidenceId = "ev-" + digest(sourceId + "\n" + locator + "\n" + (quote ?? candidate.claim)).slice(0, 16);
		const existing = this.retrieved.find((record) => record.evidenceId === evidenceId);
		if (existing) return existing;
		const record: LedgerEvidence = {
			evidenceId,
			claim: candidate.claim.trim(),
			sourceId,
			locator,
			quote,
			retrievedAt,
			contentHash,
			method: candidate.method ?? fallbackMethod,
			governedActionId,
			gitMaatReceiptHash,
		};
		this.retrieved.push(record);
		return record;
	}

	verifyFact(claim: string, evidenceIds: readonly string[]): VerifiedFact | undefined {
		const records = this.retrieved.filter((record) => evidenceIds.includes(record.evidenceId));
		const sourceIds = new Set(records.map((record) => record.sourceId));
		if (records.length < 2 || sourceIds.size < 2) return undefined;
		if (records.some((record) => !record.quote)) return undefined;
		const fact = { claim: claim.trim(), evidenceIds: records.map((record) => record.evidenceId) };
		this.verified.push(fact);
		return fact;
	}

	addInterpretation(claim: string, evidenceIds: readonly string[]): Interpretation {
		const record = { claim: claim.trim(), evidenceIds: [...evidenceIds] };
		this.interpretations.push(record);
		return record;
	}

	addUnresolved(claim: string, reason: string, evidenceIds: readonly string[] = []): UnresolvedClaim {
		const record = { claim: claim.trim(), reason, evidenceIds: [...evidenceIds] };
		this.unresolved.push(record);
		return record;
	}

	get retrievedEvidence(): readonly LedgerEvidence[] {
		return this.retrieved;
	}

	snapshot(): EvidenceLedgerSnapshot {
		return {
			retrievedEvidence: [...this.retrieved],
			verifiedFacts: [...this.verified],
			interpretations: [...this.interpretations],
			unresolvedClaims: [...this.unresolved],
		};
	}
}
