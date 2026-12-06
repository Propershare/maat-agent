# ASSIGNMENT 2 — Governed Tool Dispatch (task spec / checkpoint)

Checkpoint base: ASSIGNMENT1-EVIDENCE.md (agent loop works). Model-agnostic; local models only.

## Dispatcher boundary (authoritative)
- `packages/coding-agent/src/core/agent-session.ts`
  - `this.agent.beforeToolCall = async ({toolCall,args}) => {...}` **:1424** — pre-execution hook (gate here).
  - `_toolRegistry` built **:8901** from `wrappedBuiltInTools`; tools wrapped in `tool-definition-wrapper.ts:43` (`execute:` passthrough).
- Alternate entry points to cover: extensions, subagents (`rlm`/subagent delegation), daemon workers — all funnel through `_toolRegistry`/`beforeToolCall`, so gating these two seams covers them.

## Accepted components (reuse — do not redesign)
- `src/maat/governed-actions.ts` — `GovernedActionService` (service.execute()).
- `src/maat/governed-tool.ts`, `src/maat/broker-tool.ts` — `createBrokerAgentTool(service)` wraps a tool so `execute` runs the governed path.
- `src/governance/tehuti-guard-http.ts` — Tehuti Guard adapter.
- `src/governance/broker.ts` — `SideEffectBroker` / `BrokerClient`.
- `src/governance/execution-intent-journal.ts` — durable intent.
- `src/governance/stage2c-execution.ts` — contained exec + effect verify.
- `src/maat/governed-research.ts` — **reference composition** (service = GovernedActionService(runtime, brokerClient, intentJournal, evidence)).

## Required wiring
1. Add a `GovernanceRuntime` bootstrap (from trusted config: broker socket, guard URL, journal dir, evidence store, identity secret ref — never hardcoded, never env-only).
2. In `_toolRegistry` build (:8901), wrap every **consequential** tool (bash/write/edit/etc.) with `createBrokerAgentTool(service)`. Read-only/benign tools may stay ungoverned.
3. In `beforeToolCall` (:1424), enforce fail-closed: if a consequential tool has no governance route (service unavailable, guard down, no intent, unsigned), **deny** — no direct handler fallback.
4. Path: dispatcher → GovernedActionService → Tehuti Guard → execution-intent journal → SideEffectBroker → OS-contained exec (maat-agent-run.sh) → effect verification → outcome evidence. Consistent regardless of model/provider.
5. No ungoverned path through extensions/subagents/daemon alt entry.

## Deterministic verification (NO model intelligence required)
Fixtures hitting the real dispatcher:
- authorized tool call → executes, effect observed, evidence written.
- unauthorized tool call → denied, no effect.
- guard unavailable → fail closed (denied).
- missing execution authorization → denied.
- duplicate execution request → single execution (idempotent/replay denied).
- fabricated external success → not recorded as success (effect verify).
- extension execution → mediated.
- subagent execution → mediated.

## Live model verification
- Enumerate existing local models/endpoints; pick tool-capable by suitability/hardware/load. Do NOT hardcode qwen3.5 9B.
- Model-generated authorized call completes governance; unauthorized call denied w/o side effects; accurate outcome reporting; verifiable evidence.
- Show model switching by config alone with identical enforcement.

## Owner sub-rulings captured
- **Env patches now unnecessary**: with explicit `models.json` (trusted precedence), the provider `baseURL` env-fallback patch (`openai-completions.ts`, `openai-responses.ts`) and `DAEMON_CLIENT_ENV_KEYS` addition are redundant. Recommend revert to config-only (keeps model-agnostic, prevents endpoint redirection). Config precedence stays authoritative; no cloud fallback (explicit model `baseUrl`).
- **Stale-daemon handling**: the blanket `pkill prime-agent` + `rm daemon.sock` was a *diagnostic* workaround — NOT to be a normal startup step. Proper fix: client probes the daemon socket (connect/liveness); if dead/stale, unlink only that stale socket and spawn fresh; never kill unrelated/healthy processes. Implement liveness probe in the daemon client, fail closed otherwise.

## Status
Dispatcher + components identified; wiring spec ready. Implementation/verification in progress (bounded).
