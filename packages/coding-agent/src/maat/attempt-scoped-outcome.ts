/**
 * Attempt-scoped outcome binding for report assembly.
 *
 * WHY THIS EXISTS
 * ---------------
 * The governed path already binds every outcome to an attempt: Stage 2C emits
 * one record per `attemptId` and the EOJ only writes `attempt_succeeded` for
 * the attempt the independent oracle verified. Report assemblers, however, read
 * the append-only status log (`evidence/pilot-execution-status.jsonl`) — which
 * survives across turns and assignments. Taking "the last line" therefore
 * surfaces a PREVIOUS assignment's `effect_verified` as evidence for a new one.
 *
 * The rule this module enforces: an outcome may only be reported for the
 * assignment that actually produced it. A record is admissible only when its
 * own identity (`attemptId`, and `actionId` when known) matches, and — when the
 * caller supplies a `since` watermark — when it was written during the current
 * assignment. With no concrete identity there is no outcome: absence of
 * evidence is reported as absence, never as success.
 */

/** One row of `evidence/pilot-execution-status.jsonl` (pilot/Stage 2C vocabulary). */
export interface AttemptOutcomeRecord {
	/** `effect_verified` | `effect_unverified` | `denied`. */
	status?: string;
	basis?: string;
	reason?: string;
	actionId?: string;
	attemptId?: string;
	/** ISO-8601 timestamp written by the composition (`recordedAt`). */
	recordedAt?: string;
}

/** Identity of the assignment whose outcome is being reported. */
export interface CurrentAssignment {
	/** Stage 2C attempt identity — the strongest binding. */
	attemptId?: string;
	/** Action identity, when the caller knows it. */
	actionId?: string;
	/**
	 * Watermark: only records recorded at/after this instant belong to the
	 * current assignment (guards against a reused actionId across turns).
	 */
	since?: string;
}

/**
 * Select the outcome record that belongs to `assignment`.
 *
 * Fail-closed: with no `attemptId` and no `actionId` nothing is selected. When
 * an identity field is supplied it must match exactly — there is no fallback to
 * "the most recent record".
 */
export function selectAttemptOutcome<T extends AttemptOutcomeRecord>(
	records: readonly T[],
	assignment: CurrentAssignment,
): T | undefined {
	if (!assignment.attemptId && !assignment.actionId) return undefined;
	const since = assignment.since;
	let chosen: T | undefined;
	for (const record of records) {
		if (assignment.attemptId !== undefined && record.attemptId !== assignment.attemptId) continue;
		if (assignment.actionId !== undefined && record.actionId !== assignment.actionId) continue;
		if (since !== undefined) {
			// A record with no timestamp cannot be proven to belong to the current
			// assignment; exclude it rather than assume.
			if (record.recordedAt === undefined || record.recordedAt < since) continue;
		}
		if (!chosen || (record.recordedAt ?? "") >= (chosen.recordedAt ?? "")) chosen = record;
	}
	return chosen;
}

/** All records belonging to `assignment`, oldest first. */
export function selectAttemptOutcomes<T extends AttemptOutcomeRecord>(
	records: readonly T[],
	assignment: CurrentAssignment,
): T[] {
	if (!assignment.attemptId && !assignment.actionId) return [];
	return records.filter((record) => {
		if (assignment.attemptId !== undefined && record.attemptId !== assignment.attemptId) return false;
		if (assignment.actionId !== undefined && record.actionId !== assignment.actionId) return false;
		if (assignment.since !== undefined) {
			if (record.recordedAt === undefined || record.recordedAt < assignment.since) return false;
		}
		return true;
	});
}

/**
 * True only when THIS assignment's own record established the declared
 * consequence. A prior assignment's verification can never answer for a new one.
 */
export function effectVerifiedForAttempt(
	records: readonly AttemptOutcomeRecord[],
	assignment: CurrentAssignment,
): boolean {
	return selectAttemptOutcome(records, assignment)?.status === "effect_verified";
}

/**
 * Bind a reported outcome to the current assignment.
 *
 * Returns the record plus the identity it is bound to, or an explicit
 * "unbound" shape (no record, `effectVerified: false`) so a consumer cannot
 * mistake "nothing happened this assignment" for "the last assignment passed".
 */
export function bindOutcomeToAttempt<T extends AttemptOutcomeRecord>(
	records: readonly T[],
	assignment: CurrentAssignment,
): {
	record: T | undefined;
	effectVerified: boolean;
	binding: { actionId: string | null; attemptId: string | null };
} {
	const record = selectAttemptOutcome(records, assignment);
	return {
		record,
		effectVerified: record?.status === "effect_verified",
		binding: {
			actionId: record?.actionId ?? assignment.actionId ?? null,
			attemptId: record?.attemptId ?? assignment.attemptId ?? null,
		},
	};
}
