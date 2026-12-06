# TASK: Integrate accepted Stage 2C execution lifecycle into the pilot composition

Repo: `/mnt/data_drive/hermes/workspace/maat-stash/stage2d/maat-agent-1c/packages/coding-agent`
Base: 621fd56428e65a3135ebbb1e8f0b47fe83354aed (local worktree has uncommitted governance changes).

## Goal
Route the pilot's consequential `bash` execution through the ALREADY-ACCEPTED Stage 2C lifecycle so the authoritative outcome distinguishes authorization / invocation / handler completion / verified effect / failure / denial / uncertainty. NO new effect-verification system. Reuse:
- `src/governance/stage2c-execution.ts` — `EffectEvidenceContract`, `EffectVerificationOutcome`, outcomes `effect_verified` / `effect_unverified` / `external_effect_unverified`.
- `src/governance/execution-outcome-journal.ts` — `ExecutionOutcomeJournal` (the only place outcomes are asserted).
- `src/governance/reconciliation.ts`, `src/governance/outcome-recovery.ts`.
- `src/governance/action-reservation-journal.ts` (reservation/fencing) if Stage 2C requires it.

## Why (do not re-diagnose)
`src/maat/pilot-composition.ts` currently builds `GovernedActionService(runtime, broker, intentJournal, evidence)` and lets the broker invoke `op.run` directly; evidence is a coarse v1 receipt (`decision`+`outcome:"executed"`). It never invokes Stage 2C, so verified-vs-unverified effect is absent on the AgentSession path.

## Implement
1. In `pilot-composition.ts`, route each consequential op through the Stage 2C execution path with a **trusted, operation-specific `EffectEvidenceContract`**. For the initial filesystem test (`bash` that creates/touches a file), the contract must independently verify: target path exists, content/hash matches intent, and ownership/effect is observable — NOT inferred from command text or handler return.
2. Assert the outcome to `ExecutionOutcomeJournal` (`effect_verified` / `effect_unverified` / `external_effect_unverified`); wire reservation/fencing if Stage 2C requires it.
3. Guarantee ONE execution authority, ONE release path, no nested/duplicate handler execution (the broker still owns invocation; Stage 2C governs the outcome assertion).
4. Export authoritative status (verified effect / failure / denial / uncertainty) independently of model text. Preserve historical signed receipts (do not rewrite).
5. If the intended effect cannot be independently established → preserve uncertainty (`effect_unverified` / `external_effect_unverified`), never certify success from handler return.

## Acceptance (must run and show evidence)
Deterministic tests through the real pilot composition + `createBrokerAgentTool`:
- authorized op with **verified** effect (file exists/hash matches) → `effect_verified`.
- op blocked by containment (e.g., write to /var/lib/maat/journals) → denied, no effect.
- handler completes but intended effect absent → `effect_unverified`/`external_effect_unverified` (NOT success).
- model false success claim → status contradicts it; not certified.
- unverifiable outcome → uncertainty preserved.
Show durable records written to the ExecutionOutcomeJournal and the effect checks.

## Stage 2C API surfaces (read from accepted source — for exact wiring)
- `Stage2CGovernedExecutionLayer` (`governance/stage2c-execution.ts:136`), ctor `Stage2CLayerOptions`:
  `{ reservationJournal: ActionReservationJournal, outcomeJournal: ExecutionOutcomeJournal, evidenceLog: GitMaatEvidenceLog, identitySecret, leaseExpiryMs?, ownerPid?, ownerProcessStartTimeMs? }`.
- `execute` descriptor (Stage2CExecutionDescriptor, ~:30–61):
  `{ actionId?, operation?: ()=>Promise<unknown>, resource?, releaseId?, attemptId?, evidence: Stage2CEvidenceIdentity{actorRing,action,resource,toolName,policyVersion?}, effectVerification?: EffectEvidenceContract }`.
- `EffectEvidenceContract` (:79): `{ intendedConsequence: string; verify?: ()=>Promise<EffectVerificationOutcome>|EffectVerificationOutcome; inProcess?: boolean }`.
- `EffectVerificationOutcome` (:64): `{ verified: boolean; observed?: Record<string,unknown>; detail?: string }`.
- Outcomes the layer writes via `evidence.append`: `effect_invoked` (handler COMPLETED — never success), `effect_verified` (independent oracle positive, `verification:"independent_oracle"`), `effect_unverified` (deny; `no_verification_supplied`/`oracle_error`/`in_process_refused_impure`). A `pure` effect may declare `inProcess:true`; a CONSEQUENTIAL (impure) op may NOT bypass verification.
- **Hard coupling:** requires a Stage 2B release claim pairing (claim pin from `GovernedActionService`/`SideEffectBroker` handoff) + `ActionReservationJournal` lease + `ExecutionOutcomeJournal` invariant I-4/I-6. Do NOT fabricate a claim pin or bypass the lease; the pilot must obtain the real release from the governed broker handoff.

### Required wiring (next session)
1. Construct `ActionReservationJournal` + `ExecutionOutcomeJournal` on `/var/lib/maat` (ext4) with proper lock domains; construct `GitMaatEvidenceLog` (existing).
2. In `pilot-composition`, replace the direct `broker.execute(req, op)` effect invocation with `Stage2CGovernedExecutionLayer.execute(descriptor)` where `operation` runs the contained `maat-agent-run.sh` command and `effectVerification.verify()` independently checks the filesystem consequence (e.g., file at intended path with expected content/hash, owned by maat-agent).
3. Supply the real `releaseId`/claim from the Stage 2B handoff (one execution authority; no nested handler run).
4. Export status from the EOJ/evidence (`effect_verified`/`effect_unverified`) independently of model text; never certify a model success claim when unverified; preserve historical v1 receipts.
5. Tests (5 cases): verified effect / containment-blocked / handler-completed-no-effect → effect_unverified / false model claim not certified / unverifiable → uncertain.

## Constraints
- Node 22 (`export PATH=/home/suspect/.nvm/versions/node/v22.22.2/bin:$PATH`), build with `npm run build`. Do not commit. Do not touch production. One execution authority only.
- Write results/tests to `native-runtime/STAGE2C-INTEGRATION-EVIDENCE.md` and report a concise summary + build exit code + test PASS/FAIL lines.
