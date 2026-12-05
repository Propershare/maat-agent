# STAGE 2C — FINAL EVIDENCE PACK (2026-12-05)

Base: `88358cf1b215f1cdfd543584e010463afc38eec7` · branch `milestone-1b-app-stage2c`
Worktree `/mnt/stash/clawd/maat-agent-phase1-stage2c` · **0 commits since base**
(standing no-commit order honored; no merges/pushes/publication).

Node v22 (`nvm v22.22.2`) required for vitest 4.x. `TMPDIR=/home/suspect/.hermes/cache/scratch` (ext4).

## Artifact hashes (this session)

```
b228e3acc647f7627473d79e05cb8fa50fdf251e027d439e1b7cbd1783b94f8c  test/stage2c-acceptance-cross-process-reservation.test.ts  (AT-03)
e452c8cd2bf178108d54d3c9f085644a0baad5b0221b4ff21692f3a61fefb21e  test/stage2c-acceptance-live-fence.test.ts                  (AT-04)
c4a4ae9b6846d41d4fb9c81d429be3b74ad770212ff1dd7b97a9fa62416c7804  test/fixtures/arj-reserve-executor.ts
91b9df718bc3009c34a00a0b5d211413fad14992bcd230fcd119df6fc1bf65af  test/fixtures/arj-live-lease-holder.ts
0ca4600720315fd9d02d8b36cfd69ec2032ae148052d4f837a6a6b49083e1572  test/execution-intent-cross-process-acceptance.test.ts      (storage correction)
c8e7448e8a3ab4c35544c31e0230a1c6fce1a727531298a95b76e2ae85c9addb  docs/MAAT-DOCTRINE-v2.md
17a6f76c670d8a111e1cb574dbcbd72463af394308acf4079d2827df3b8d108a  docs/STAGE2C_CHECKPOINT.md
```

Design canon: `STAGE2C-DESIGN-REV1-2026-11-27.md` sha256 `25adfe2b3ce5ebfb…` (verified).

## I-1 .. I-14 invariant matrix (updated; AT-03 now covers I-3)

| Inv | Implementation | Test(s) | Result |
|---|---|---|---|
| I-1 No effect without committed claimRelease | intent-journal claimRelease; stage2c-execution ack gate | uncertain-ack S1–S5; AT-24 | PASS |
| I-2 No effect without attempt_started ack (live epoch) | EOJ appendAttemptStarted; stage2c-execution | lease/outcome/layer AT-08/13 | PASS |
| I-3 Fence-at-reservation | ARJ reserve:857 | lease/roots AT-06/12; **AT-03 (4-proc race)** | PASS |
| I-4 One live lease/identity; epoch monotonic | ARJ acquireLease:952; validateAttemptStart:1378 | lease/outcome AT-06/08/13; **AT-04** | PASS |
| I-5 Recovery writes observation records ONLY | outcome-recovery.ts; ARJ appendAbandonObserved | crash-recovery AT-16/17/18/19; **AT-04** | PASS |
| I-6 Impure exception ⇒ uncertainty, never closure | EOJ appendAttemptFailed; stage2c-execution | layer/lease AT-02; lifecycle W8 | PASS |
| I-7 Retry requires new attemptId + retry_permitted | ARJ abandon gate:996; EOJ appendReconciled | reconciled AT-21; uncertain-ack S3/S4 | PASS |
| I-8 Ownership loss never authorizes re-execution | outcome-recovery; ARJ:1126 | crash-recovery AT-10/18; **AT-04** | PASS |
| I-9 No success without evidence pair | EOJ appendAttemptSucceeded:514 | outcome/layer/reconciled AT-09/15 | PASS |
| I-10 Released-unacked resumable only same attemptId | ARJ:981 | lifecycle W2; uncertain-ack S1/S2 | PASS |
| I-11 Reconciliation only terminal; HMAC-attested | EOJ appendReconciled:640; reconciliation.ts | reconciled AT-20/21; lifecycle W6 | PASS |
| I-12 Reconciler authority isolated | reconciliation.ts guard | reconciled AT-07; isolation AT-12 | PASS |
| I-13 Evidence chain fsync under lock/quarantine | index.ts GitMaatEvidenceLog | evidence-log AT-26; journal-integrity AT-22 | PASS |
| I-14 Stage 2B guarantees hold bit-for-bit | AT-24 full suite | split1/split2 (see below) | PASS (modulo proven pre-existing flakes) |

## AT-01 .. AT-26 acceptance matrix (updated 2026-12-05)

| AT | Coverage | Result |
|---|---|---|
| AT-01 | lease/layer duplicate suppression | PASS |
| AT-02 | lease/layer uncertain path | PASS |
| **AT-03** | **cross-process-reservation (4 real OS procs)** | **PASS (NEW 2026-12-05)** |
| **AT-04** | **live-fence (live holder proc; recovery observational; expiry never unfences)** | **PASS (NEW 2026-12-05)** |
| AT-05 | journal-integrity lifecycle derivation | PASS |
| AT-06 | lease/layer attempt fencing | PASS |
| AT-07 | reconciled reconciler isolation | PASS |
| AT-08 | outcome/layer attempt_started live lease | PASS |
| AT-09 | outcome/layer succeeded requires evidence | PASS |
| AT-10 | crash-recovery abandon-only | PASS |
| AT-11 | reconciled uncertainty on invalid chain | PASS |
| AT-12 | isolation/roots cross-root + secret | PASS |
| AT-13 | lease/layer single attempt | PASS |
| AT-14 | outcome/layer claim-pin gate | PASS |
| AT-15 | outcome/reconciled resolve_evidence_missing | PASS |
| AT-16 | crash-recovery abandon_requires_dead_lease | PASS |
| AT-17 | crash-recovery no clean terminal after abandon | PASS |
| AT-18 | crash-recovery crash after attempt_started | PASS |
| AT-19 | crash-recovery crash between claim and attempt_started | PASS |
| AT-20 | reconciled valid attestation required | PASS |
| AT-21 | reconciled uncertain + evidence-backed | PASS |
| AT-22 | journal-integrity torn-tail ARJ+EOJ | PASS |
| AT-23 | intent-reservation torn intent + torn ARJ | PASS |
| AT-24 | intent-reservation full 2B regression | PASS (modulo proven pre-existing flakes) |
| AT-25 | layer/outcome evidence-before-outcome | PASS |
| AT-26 | lifecycle-derivation + uncertain-ack | PASS (17 tests) |

**AT-01..AT-26: all covered. AT-03/AT-04 no longer outstanding.**

## Cross-process execution evidence

- **AT-03** (`cross-process-reservation`): 4 spawned `tsx` children, filesystem `ready-<pid>` barrier, shared ARJ. Asserts: 4 distinct OS pids; exactly 1 `reserved`; losers `fence_active`/duplicate, `handlerExecuted=false`; exactly 1 effect line; exactly 1 reserve + 1 lease_acquire record; `arj.verify().valid===true`; `stateFor.lastSequence===2`. Stable 3/3.
- **AT-04** (`live-fence`): real `arj-live-lease-holder` child holds a live lease (real pid/start token via `currentLeaseOwnerToken`); after advisory `leaseExpiryMs` lapses: `OutcomeRecovery.recoverOne` → `live_report_only`, `writes:[]`; journal bytes + mtime unchanged; rival `acquireLease` → `fence_active`; `stateFor` stays `executing_live`, `leaseLive:true`. Stable 3/3.

## Verified filesystem placement (D3)

- `os.tmpdir()` = `/home/suspect/.hermes/cache/scratch` → **ext4** (`/dev/mapper/ubuntu--vg-myRoots`, f_type 0xef53).
- Corrected cross-process test baseDir = `resolve(tmpdir(), "stage2b-runtime-<pid>")`; `assertExt4()` asserts f_type at run time (throws otherwise).
- Old exFAT repo `scratch/stage2b-runtime` path removed. Source repo on exFAT untouched (code storage ≠ runtime state).

## Complete regression results

- **2C acceptance (14 files):** 14 passed / 55 tests passed → `gate2c-acceptance.log`
- **2B micro (5 files):** 5 passed / 33 tests passed → `gate-micro.log`
- **2B split1 (292 files):** 1 failed | 282 passed | 9 skipped; 1 failed | 3593 passed | 63 skipped → `gate2b-split1.log`
- **2B split2 (77 files):** 2 failed | 75 passed; 901 passed | 1 skipped → `gate2b-split2.log`

### Proven pre-existing failures (documented separately, not waived)

| Failure | Category | Proof |
|---|---|---|
| `package-manager > should resolve symlinked user and project resources once` | TMPDIR-location artifact (PM double-counts a skill when TMPDIR under `~/.hermes`) | Fails identically on unchanged **2B baseline** (`baseline2b-pkgmgr-symlink.log`); passes with `TMPDIR=/tmp`; file sha identical both trees |
| `4600-supervisor-singleton` | daemon/supervisor load-flake | PASSES in isolation on **both** 2B (`baseline2b-daemon.log` 19/19) and 2C (`2c-daemon-isolated.log` 19/19); fails only under full-suite load; file sha identical |
| `4603-worker-recovery` | daemon timing load-flake | same as above (19/19 isolated both trees) |

None imports `governance`; none caused by AT-03/AT-04 or the storage correction.

## TypeScript + Biome

- tsgo (`tsconfig.build.json --noEmit`): **EXIT 0**.
- biome (new/changed files): **errors fixed** (format + import order via `--write`); remaining are `lint/style/useTemplate` **infos**, matching the pre-existing codebase style class.

## Remaining limitations (unchanged, do not overclaim)

- No OS containment (Milestone 1C).
- No power-loss durability claim (application-level fsync evidence only).
- No exactly-once delivery claim.
- GitMaat full durability integration: **planned**, not implemented.
- AT-03/AT-04 use advisory FUSE-safe primitives on ext4; the `/proc/<pid>/stat` owner proof is Linux-only (see D3).
