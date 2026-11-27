// Stage 2B: durable intent -> release-claim handoff.
//
// Every composition root that reaches a side effect through the broker must
// FIRST append a durable execution intent to the execution-intent journal,
// and THEN attach the matching durable release-claim expectation to the
// broker request. The broker claims that expectation against the same
// journal immediately before invoking the effect handler and fails closed on
// a missing, duplicate, uncertain, or unverifiable claim. There is no mode,
// flag, or composition root that bypasses this handoff.
//
// The claim expectation mirrors the full intent identity (the journal compares
// every identity field) so a claim can never release a different action than
// the intent that was journaled. releaseId is unique per action so the
// release-claim journal also pins one release per intent across restarts.

import { randomUUID } from "node:crypto";
import {
	EXECUTION_INTENT_SCHEMA_VERSION,
	type ExecutionIntent,
	type ReleaseClaimExpectation,
} from "./execution-intent-journal.js";

/** Minimal journal port: the append must be durable and may throw (duplicate/unverifiable). */
export interface ExecutionIntentJournalAppend {
	append(intent: ExecutionIntent): Promise<unknown>;
}

export interface IntentHandoffInput {
	journal: ExecutionIntentJournalAppend;
	intent: ExecutionIntent;
	releaseId?: string;
}

export interface IntentHandoffResult {
	intent: ExecutionIntent;
	releaseClaim: ReleaseClaimExpectation;
}

/** Builds the release-claim expectation that mirrors a journaled intent identity. */
export function buildReleaseClaim(intent: ExecutionIntent, releaseId: string): ReleaseClaimExpectation {
	return {
		intentId: intent.intentId,
		releaseId,
		actionId: intent.actionId,
		correlationId: intent.correlationId,
		actorId: intent.actorId,
		actorRing: intent.actorRing,
		operation: intent.operation,
		resource: intent.resource,
		argumentHash: intent.argumentHash,
		guardDecisionReference: intent.guardDecisionReference,
		policyVersion: intent.policyVersion,
		bindingReference: intent.bindingReference,
	};
}

/**
 * Journals the durable execution intent FIRST, then returns the matching
 * broker release-claim expectation. A throwing append (duplicate intent,
 * unverifiable journal, persistence failure) propagates and MUST fail the
 * caller closed: without a durable intent there is no release and no effect.
 */
export async function journalExecutionIntentHandoff(input: IntentHandoffInput): Promise<IntentHandoffResult> {
	if (!input.journal || typeof input.journal.append !== "function") {
		throw new Error("durable execution intent journal is required");
	}
	const intent = input.intent;
	if (!intent || typeof intent !== "object") {
		throw new Error("execution intent is required");
	}
	if (intent.schemaVersion !== EXECUTION_INTENT_SCHEMA_VERSION) {
		throw new Error("execution intent schema version mismatch");
	}
	// Deterministic per action: the intent id is the action id, and the claim
	// journal pins that intent id, so one action can never release twice even
	// across process restarts.
	await input.journal.append(intent);
	return {
		intent,
		releaseClaim: buildReleaseClaim(intent, input.releaseId ?? "release-" + randomUUID()),
	};
}

/** Convenience for roots that derive the intent identity from their own binding fields. */
export function buildExecutionIntent(fields: {
	actionId: string;
	correlationId: string;
	actorId: string;
	actorRing: ExecutionIntent["actorRing"];
	operation: string;
	resource: string;
	argumentHash: string;
	guardDecisionReference: string;
	policyVersion: string;
	bindingReference: string;
	timestamp?: string;
}): ExecutionIntent {
	return {
		schemaVersion: EXECUTION_INTENT_SCHEMA_VERSION,
		actionId: fields.actionId,
		intentId: fields.actionId,
		correlationId: fields.correlationId,
		actorId: fields.actorId,
		actorRing: fields.actorRing,
		operation: fields.operation,
		resource: fields.resource,
		argumentHash: fields.argumentHash,
		guardDecisionReference: fields.guardDecisionReference,
		policyVersion: fields.policyVersion,
		bindingReference: fields.bindingReference,
		timestamp: fields.timestamp ?? new Date().toISOString(),
	};
}
