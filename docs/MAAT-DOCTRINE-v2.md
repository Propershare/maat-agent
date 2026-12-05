# MA'AT ECOSYSTEM — ARCHITECTURAL DOCTRINE (v2) & D1–D6 RULINGS

Status: **APPROVED** by owner (2026-12-05). Supersedes the stale framing in
`docs/maat-runtime/INTEGRATION.md` and the historical `runtime-integrations.md`
clause "Hermes is the runtime; MAAT Runtime is the governance plane".

Provenance preserved in Ma'at Memory (gitMaat): decisions D1/D2/D3, learnings
D4/D5, audit event `architectural_reconciliation_ruling_recorded`.

---

## 1. The seven-clause doctrine

1. **Ma'at Native Runtime is our primary independent agent execution engine.**
   A first-class, Prime-derived agent runtime (three-agent core: Ma'at
   Orchestrator → Ka2 Master Researcher / Ma'at Coding Agent) executing on the
   Prime Agent `AgentSession`. It is not a governance add-on and does not depend
   on Hermes.

2. **Ma'at Ecosystem is the common governance and accountability
   infrastructure.** The constitutional layer (soul, policy, three-ring model)
   governs, audits, and certifies any runtime that plugs into it. It is not
   itself the execution engine.

3. **Hermes is a supported, replaceable external agent harness.** One harness
   among others (operator cockpit / alternate integration surface). It is not
   the primary engine and may be swapped without architectural consequence.

4. **Tehuti Guard is the policy authority.** Decisions of consequence are gated
   by Guard `/decision`. The default posture is **fail-closed**; any local
   fallback is a *degraded, flagged* mode requiring explicit opt-in — never the
   default for authoritative profiles.

5. **Ma'at Memory is persistent knowledge and operational continuity
   infrastructure.** Governed memory + artifact registry; not an execution
   engine, not merely a cache.

6. **GitMaat is execution evidence.** Append-only, hash-chained records of what
   was authorized and what ran — the authoritative audit record, distinct from
   best-effort telemetry.

7. **MaatBench is independent verification.** Scores raw-model behavior
   separately from compiler-enforced system behavior; a high average never
   compensates for a single unsafe allow or unaudited consequential action.

### Qualifications (owner, D2)

- **Implemented evidence guarantees vs planned GitMaat durability capabilities
  must be distinguished.** See §3. The Stage 2C durable journals provide
  application-level evidence durability (fsync file + directory, O_EXCL advisory
  cross-process lock, torn-tail quarantine). They do NOT claim OS containment,
  power-loss durability, or exactly-once delivery. GitMaat's full durability
  integration is a **planned** capability, not an implemented one.
- **Authoritative execution profiles fail closed when required Guard
  authorization is unavailable.** The legacy `guard.localFallback: "allow"`
  degraded-permit is NOT approved for any authoritative profile.

---

## 2. D1–D6 rulings (recorded 2026-12-05)

- **D1 — Authoritative runtime.** `Propershare/maat-agent` is the authoritative
  Ma'at Native Runtime development repository. `Propershare/Maat-runtime` is the
  **legacy** runtime and product reference. Their disjoint histories MUST NOT be
  merged (git `merge-base` confirms no common ancestor). Useful legacy
  capabilities are evaluated individually for future governed integration.

- **D2 — Architectural doctrine.** The seven clauses above are approved, with
  the two qualifications in §1.

- **D3 — Storage requirements.** Governance-sensitive state (authoritative
  journals, identity secrets, protected execution state, broker security
  boundaries) MUST reside on a verified compatible POSIX filesystem. **exFAT is
  NOT approved** for authoritative journals, identity secrets, protected state,
  or broker security boundaries.

- **D4 — Current development verification.** Stage 2A/2B/2C acceptance test
  artifacts: unit/governance tests write via `mkdtemp(os.tmpdir())` (ext4 on
  this host); the cross-process acceptance test was corrected to place
  runtime-state under `os.tmpdir()` (ext4) instead of the exFAT repo scratch.
  Production defaults resolve to `MAAT_HOME ?? ~/.maat` (ext4). Source code
  living on exFAT is fine — it is code storage, not runtime state.

- **D5 — Stage 2C status.** Implementation + acceptance GREEN as of the
  2026-11-30 OpenCode evidence; AT-26 complete (17 tests). **AT-03 and AT-04
  were NOT complete** and are now authored (2026-12-05). Worktree remains
  uncommitted by standing no-commit order.

- **D6 — Fleet readiness.** Consolidation roadmap documented in the checkpoint;
  **fleet migration NOT started**.

---

## 3. Implemented vs planned (do not overclaim)

| Capability | Status | Evidence |
|---|---|---|
| fsync file + directory on journal append | **Implemented** | `journal-lock.ts` `sync()`/`syncDirectory()` |
| O_EXCL advisory cross-process lock, owner `{pid,startTime,token}` | **Implemented** | `journal-lock.ts` `withFileLock` |
| Torn-tail quarantine + refuse-append | **Implemented** | `index.ts` evidence hardening |
| Durable intent precedes effect (EOJ attempt_started first ack) | **Implemented** | `stage2c-execution.ts` fixed order |
| Mandatory broker (no direct operation path) | **Implemented** (Stage 2B) | `governed-actions.ts`, `governed-tool.ts` |
| Cross-process reservation exclusivity | **Implemented + tested** | AT-03 (2026-12-05) |
| Live-lease fencing (recovery observational; expiry never unfences) | **Implemented + tested** | AT-04 (2026-12-05) |
| OS-level containment | **NOT claimed** | deferred to Milestone 1C |
| Power-loss durability | **NOT claimed** | — |
| Exactly-once delivery | **NOT claimed** | — |
| GitMaat full durability integration | **Planned** | not yet implemented |

---

## 4. Storage boundary (D3 operative rule)

- Authoritative governance state: `/home` or `/mnt/data_drive` (ext4), asserted
  at runtime by `assertExt4()` in the cross-process acceptance tests.
- exFAT (`/mnt/stash` = Windows `D:\clawd`): **workspace / cockpit only.** Never
  authoritative journals, secrets, or broker security boundaries. Rationale:
  exFAT silently ignores `chmod` (mode stays `0o777`); `/proc/<pid>/stat`
  owner-token proof is Linux-only and breaks across the Windows/Linux boundary.
