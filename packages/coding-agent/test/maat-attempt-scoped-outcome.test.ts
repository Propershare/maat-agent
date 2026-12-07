/**
 * Regression: reported outcomes MUST bind to the CURRENT task+actionId+attemptId.
 *
 * Defect this locks shut: the report assembler read the per-agent append-only
 * status log and took "the last line", so a PREVIOUS assignment's
 * `effect_verified` surfaced as evidence for a NEW assignment that produced no
 * effect at all (observed live: orch turn reporting `effectVerified: true`
 * inherited from action `52aa93eb`).
 *
 * Two sequential assignments is the required regression: the second must never
 * inherit the first's verification.
 */
import { describe, expect, it } from "vitest";

import {
	type AttemptOutcomeRecord,
	bindOutcomeToAttempt,
	effectVerifiedForAttempt,
	selectAttemptOutcome,
	selectAttemptOutcomes,
} from "../src/maat/attempt-scoped-outcome.js";

const FIRST: AttemptOutcomeRecord = {
	status: "effect_verified",
	basis: "independent_oracle",
	actionId: "action-1",
	attemptId: "attempt:action-1:aaaaaaaaaaaa",
	recordedAt: "2026-12-07T10:00:00.000Z",
};

describe("attempt-scoped outcome binding", () => {
	it("does not let a second assignment inherit the first's effect_verified", () => {
		// Assignment 2 ran, was denied, and wrote its own record.
		const second: AttemptOutcomeRecord = {
			status: "denied",
			basis: "stage2c_gate:fenced",
			actionId: "action-2",
			attemptId: "attempt:action-2:bbbbbbbbbbbb",
			recordedAt: "2026-12-07T10:05:00.000Z",
		};
		const log = [FIRST, second];

		// The report for assignment 2 must be about assignment 2 only.
		const bound = bindOutcomeToAttempt(log, {
			actionId: "action-2",
			attemptId: "attempt:action-2:bbbbbbbbbbbb",
		});
		expect(bound.effectVerified).toBe(false);
		expect(bound.record?.status).toBe("denied");
		expect(bound.binding).toEqual({
			actionId: "action-2",
			attemptId: "attempt:action-2:bbbbbbbbbbbb",
		});
		expect(effectVerifiedForAttempt(log, { attemptId: "attempt:action-2:bbbbbbbbbbbb" })).toBe(false);
	});

	it("reports no outcome (never success) when the new assignment wrote nothing", () => {
		// Assignment 2 produced no record at all; the log still holds assignment 1.
		const bound = bindOutcomeToAttempt([FIRST], {
			actionId: "action-2",
			attemptId: "attempt:action-2:cccccccccccc",
		});
		expect(bound.record).toBeUndefined();
		expect(bound.effectVerified).toBe(false);
		expect(bound.binding.actionId).toBe("action-2");
		expect(bound.binding.attemptId).toBe("attempt:action-2:cccccccccccc");
	});

	it("still verifies the assignment that actually produced the effect", () => {
		expect(effectVerifiedForAttempt([FIRST], { attemptId: FIRST.attemptId })).toBe(true);
		expect(selectAttemptOutcome([FIRST], { actionId: "action-1" })).toEqual(FIRST);
	});

	it("fails closed with no attempt/action identity", () => {
		expect(selectAttemptOutcome([FIRST], {})).toBeUndefined();
		expect(effectVerifiedForAttempt([FIRST], {})).toBe(false);
		expect(selectAttemptOutcomes([FIRST], {})).toEqual([]);
		expect(bindOutcomeToAttempt([FIRST], {}).effectVerified).toBe(false);
	});

	it("does NOT inherit a prior effect_verified when the current assignment made ZERO tool calls", () => {
		// A turn that called no tool has no attempt and no action identity — only the
		// turn's start watermark. The log still ends with a prior `effect_verified`,
		// and that record can even have been written AFTER the watermark; neither
		// fact may be read as this assignment's outcome. Zero effects must report as
		// zero, never as the previous assignment's success.
		const since = "2026-12-07T09:00:00.000Z"; // before FIRST.recordedAt on purpose
		expect(FIRST.recordedAt && FIRST.recordedAt > since).toBe(true);

		const zeroToolCalls = bindOutcomeToAttempt([FIRST], { since });
		expect(zeroToolCalls.record).toBeUndefined();
		expect(zeroToolCalls.effectVerified).toBe(false);
		expect(zeroToolCalls.binding).toEqual({ actionId: null, attemptId: null });

		expect(selectAttemptOutcome([FIRST], { since })).toBeUndefined();
		expect(selectAttemptOutcomes([FIRST], { since })).toEqual([]);
		expect(effectVerifiedForAttempt([FIRST], { since })).toBe(false);

		// The same holds when the identity-less read is made against a log that holds
		// several prior successes: there is no "latest record" fallback to inherit.
		const later: AttemptOutcomeRecord = {
			status: "effect_verified",
			basis: "independent_oracle",
			actionId: "action-9",
			attemptId: "attempt:action-9:999999999999",
			recordedAt: "2026-12-07T11:00:00.000Z",
		};
		expect(effectVerifiedForAttempt([FIRST, later], { since })).toBe(false);
		expect(bindOutcomeToAttempt([FIRST, later], { since }).effectVerified).toBe(false);
	});

	it("honours the since watermark so a reused actionId cannot leak an old attempt", () => {
		const recycled: AttemptOutcomeRecord = {
			status: "denied",
			basis: "stage2c_gate:fenced",
			actionId: "action-1",
			attemptId: "attempt:action-1:dddddddddddd",
			recordedAt: "2026-12-07T10:10:00.000Z",
		};
		// Same actionId, new attempt, watermark after the first record: the first
		// record must not be admissible evidence for this assignment.
		const chosen = selectAttemptOutcome([FIRST, recycled], {
			actionId: "action-1",
			since: "2026-12-07T10:09:00.000Z",
		});
		expect(chosen).toEqual(recycled);
		expect(effectVerifiedForAttempt([FIRST], { actionId: "action-1", since: "2026-12-07T10:09:00.000Z" })).toBe(
			false,
		);
	});

	it("excludes untimestamped records when a watermark is required", () => {
		const noStamp: AttemptOutcomeRecord = {
			status: "effect_verified",
			actionId: "action-3",
			attemptId: "attempt:action-3:eeeeeeeeeeee",
		};
		expect(effectVerifiedForAttempt([noStamp], { attemptId: noStamp.attemptId, since: "2026-12-07T10:00:00Z" })).toBe(
			false,
		);
	});

	it("selects every record for the assignment, oldest first, and ignores peers", () => {
		const a2a: AttemptOutcomeRecord = {
			status: "effect_unverified",
			basis: "independent_oracle_negative",
			actionId: "action-2",
			attemptId: "attempt:action-2:ffffffffffff",
			recordedAt: "2026-12-07T10:01:00.000Z",
		};
		const a2b: AttemptOutcomeRecord = {
			status: "effect_verified",
			actionId: "action-2",
			attemptId: "attempt:action-2:ffffffffffff",
			recordedAt: "2026-12-07T10:02:00.000Z",
		};
		const selected = selectAttemptOutcomes([FIRST, a2a, a2b], { attemptId: "attempt:action-2:ffffffffffff" });
		expect(selected.map((r) => r.recordedAt)).toEqual(["2026-12-07T10:01:00.000Z", "2026-12-07T10:02:00.000Z"]);
		// Latest record wins for the single-outcome view.
		expect(selectAttemptOutcome([FIRST, a2a, a2b], { attemptId: "attempt:action-2:ffffffffffff" })).toEqual(a2b);
	});
});
