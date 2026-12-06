# ASSIGNMENT 2/3 — REAL-COMPONENT INTEGRATION EVIDENCE (2026-12-06)

Harness: `/tmp/a2-integration.mjs` · runs against built `dist/` · **7/7 PASS**.
Substrate = the real accepted components (no mocks): `GovernedToolRuntime` + `PolicyGuard` (MaatPolicyEngine), `FileExecutionIntentJournal` (also the durable release store), `SideEffectBroker`, `GovernedActionService`, `GitMaatEvidenceLog`. Execution boundary = the actual **`createBrokerAgentTool`** that the registry replacement installs, so the broker owns the effect (handler not invoked after authorization).

## Results
```
PASS  authorized -> executes, one effect, evidence recorded      [effects=1 evidence=1 receipt=yes]
PASS  unauthorized -> denied, zero effects                       [effects=0]
PASS  broker unavailable -> fail closed, zero effects            [effects=0]
PASS  guard unavailable -> fail closed, zero effects             [effects=0]
PASS  duplicate request -> replay denied, single observed effect [effects=1 first=true secondDenied=true]
PASS  unknown tool -> denied (not presumed safe), zero effects   [effects=0]
PASS  external success requires valid evidence (verify)          [valid=true records>=1]
```
Observed: real effect written exactly once on the authorized path; zero effects on every denial/fail-closed path; durable execution-intent journal + evidence log written; duplicate binding rejected by the release claim (single observed effect — **not** claimed as formal exactly-once). A first run showed the empty-`resource` intent requirement (fixed) and confirmed fail-closed paths already behaved.

## What this proves vs. what remains
- **Proven:** the accepted governed path (`service.execute` → Guard → durable intent+release claim → SideEffectBroker → effect → verify → evidence) executes real effects and denies/fails-closed correctly through `createBrokerAgentTool`.
- **Remaining to reach the live AgentSession:**
  1. **Registry replacement patch** in `core/agent-session.ts` `_buildRuntime` (:8901): for each consequential/unknown tool, `createBrokerAgentTool({service, actorId, secret, name, label, description, parameters, resource:`tool:${name}`})`; if authoritative and no service → omit (fail closed); protect injection (set-once, non-removable). Needs a static import of `createBrokerAgentTool` + a `governanceService` field (guarded setter).
  2. **A3 substrate bootstrap** from protected ext4 + maat-gov/maat-agent: real `SecurityBrokerServer` socket, Tehuti Guard endpoint, journals, evidence, identity secret, contained executor (`maat-agent-run.sh`) as the broker operation — so real tool handlers run OS-contained.
  3. **Daemon lifecycle fix**: socket-ownership + pid identity + liveness probe before unlinking a stale socket (no indiscriminate kill).
  4. **Live model** authorized/unauthorized tool calls through the completed dispatcher.
- **OS-containment note:** this harness exercises the governance ownership path in-process; the *contained* execution of the real handler is provided by the A3 broker operation (`maat-agent-run.sh`), which is the next wiring step (not yet executed here).

## Status
Real-component governance integration verified (7/7). Not yet: registry swap into AgentSession, A3 substrate/pilot install, daemon-liveness code, live-model pass.
