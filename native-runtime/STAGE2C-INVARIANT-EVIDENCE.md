# STAGE 2C INVARIANT + JOURNAL-INTEGRITY EVIDENCE (Task 1)

Verified by Hermes (build + harness + vitest re-run), not only subagent self-report.

## Defects and corrections
- **D1** `pilot-composition.ts:348` — exported `PilotExecutionStatus` used identity-scoped `outcomesFor(logicalIdentity)`, so a denied/fenced attempt could surface a **sibling attempt's `attempt_succeeded`**. FIX: filter by `stage.attemptId`. AttemptId binding confirmed (harness case 8).
- **D2** `execution-outcome-journal.ts` & **D3** `action-reservation-journal.ts` — torn-tail recovery truncated to `byteLength(JSON.stringify(lastRecord)+"\n")` (length of LAST record) instead of the **byte end-offset of the last VALIDATED record**; with ≥2 records it kept the head and cut mid-record from the start → chain invalid → all later appends failed `journal_unverifiable`. FIX: `scanJournalLines()` (journal-lock.ts) tracks byte start/end offsets; recovery truncates to `recordEndOffsets.at(-1)`; appends missing `"\n"` when the tail is valid (never deletes a hashed record); interior corruption still refused.
- Pinned test `AT-22` encoded the buggy behavior; flipped to the required invariant (append succeeds, 2→3 records, torn bytes gone, chain valid) — documented **defect correction, not weakening**.
- **Out-of-scope same-class defect (reported, NOT fixed):** `execution-intent-journal.ts:870-874` uses `raw.lastIndexOf("\n")+1` (UTF-16 char index) as a **byte** offset — follow-up recommended.

## Results (measured)
| Check | Result |
|---|---|
| `npm run build` | exit 0 |
| invariant harness `native-runtime/stage2c-invariant-check.mjs` | **13/13 ALL PASS** |
| pilot acceptance `native-runtime/stage2c-pilot-acceptance.mjs` | **5/5 ALL PASS** |
| pinned `test/stage2c-acceptance-journal-integrity.test.ts` (+flipped AT-22) + new `test/stage2c-torn-tail-byte-offset.test.ts` | **2 files / 22 tests passed** (vitest) |
| pre-fix (emulated, measured) | harness 11/13; new torn-tail suite 12/20 fail; ARJ corrupt 1062→586 B, lease record destroyed |

Invariants empirically exercised & PASS: concurrent execution (one effect), exclusive release (one claim), durable ack I-4 (refused without live lease), lease fencing, crash between ack and claim (1 durable `attempt_started`, 0 claim, no effect, recovery idempotent), I-6 uncertain co-append, duplicate prevention, historical v1 receipts preserved, exported status agrees with EOJ for the same attemptId.

## Deviation verdict
"Claim committed inside the Stage 2C operation after the ack" preserves all SAFETY invariants; **no pin race** (pin key `identity:attemptId`, fresh attemptId per request, ARJ reserve fences a 2nd attempt before any ack). It adds an **"acked-but-unclaimed"** cross-journal state = availability cost (reconciler required to unstick), not a safety defect. No automatic retry of uncertain effects.

## Notes
- Original "10/13" is parent/historical (D1 open); reproducible pre-fix emulation = 11/13.
- Working tree uncommitted (owner acceptance pending). Production journals untouched; all test state under `$TMPDIR`/scratch.
