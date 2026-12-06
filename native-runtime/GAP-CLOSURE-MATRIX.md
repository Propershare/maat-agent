# Eight-Gap Closure Matrix — FINAL OPERATIONAL WIRING (2026-12-06)

Base: `Propershare/maat-agent` @ `ff4924ec0` · Node22 `/opt/maat/node` (v22.22.2) · no commits (owner acceptance pending).

| # | Gap | Status | Evidence / detail |
|---|---|---|---|
| 1 | Build + deps | **CLOSED** | `npm run build` (tsgo + bundle) exit 0 → `dist/maat/cli.js`, `dist/bundle/cli.js`, `dist/cli.js` produced. |
| 2 | Shared Node ≥22 for service identities | **CLOSED** | `/opt/maat/node/bin/node` = v22.22.2, `root:root 0755`; `sudo -u maat-gov /opt/maat/node/bin/node --version` → v22.22.2. System node untouched. |
| 3 | maat-bridge import defect | **ROOT-CAUSED, NOT FIXED** | Extension `~/.prime/agent/extensions/maat-bridge/index.ts` imports `@mariozechner/pi-coding-agent`; under the runtime it fails to load (`Cannot find module '.../packages/ai/src/index.ts/mcp'`). Also the CLI runs in **daemon mode** and times out (`Timed out after 30000ms waiting for the Prime Agent daemon response to "create"`). Requires extension import correction + daemon/session config. |
| 4 | Configurable baseUrl for OpenAI-compatible local providers | **CLOSED (code + verified)** | Patched `packages/ai/src/providers/openai-completions.ts` and `openai-responses.ts` → `baseURL = model.baseUrl ?? MAAT_OPENAI_BASE_URL ?? OPENAI_BASE_URL`. Verified **real request/response**: `POST http://127.0.0.1:11434/v1/chat/completions` (model `maat-cpu:1.5b`) → `MAAT_AGENT_OK`. No paid-provider fallback. |
| 5 | Protected runtime staging under /opt/maat | **OPEN** | `dist/` built but not yet copied to `/opt/maat/app` with ownership/perm/integrity verification. Bounded `cp -a` + chown task. |
| 6 | AgentSession tool lifecycle → Guard→intent→broker→contained→verify→evidence | **OPEN** | Deep agent-loop surgery not performed. Components exist (`governed-actions.ts`, `broker-tool.ts`, `tehuti-guard-http.ts`, `stage2c-execution.ts`, `sandbox-provisioner.ts`) but not bound into the live tool dispatcher. |
| 7 | Pilot agent bootstrap (identity/config/memory/guard/state/blood/session) | **OPEN** | `maat status` shows Identity missing / Config not found; no pilot identity registered. |
| 8 | Local CPU model (no GPU, no workload impact) | **CLOSED** | Created `maat-cpu:1.5b` (`PARAMETER num_gpu 0`); runs on CPU; ComfyUI/Strata untouched. |

## Actual agent acceptance A–E
- **NOT ACHIEVED.** The built agent starts, registers the local model, and reaches the provider layer (patched baseUrl works), but fails before producing a turn because (a) the `maat-bridge` extension load throws and (b) the **daemon session `create` times out**. This is a **runtime/daemon+extension failure — not a model-capability failure** (the 1.5B model answered correctly via the exact `/v1` endpoint the provider now uses).
- A/B/D/E therefore not demonstrated autonomously; C denial was previously verified at the broker/containment layer (not autonomous agent tool call).

## Honest blockers to finish (bounded, not research)
1. Fix/replace `maat-bridge` extension import for `@earendil-works/pi-coding-agent`.
2. Diagnose daemon `create` timeout (daemon startup/session env) or run the CLI in a no-daemon/in-process mode.
3. Stage `dist/` + `node_modules` to `/opt/maat/app` (root-owned, agent-readable) [gap 5].
4. Bind the AgentSession tool dispatcher through `GovernedActionService`→`SideEffectBroker`→`maat-agent-run.sh` sandbox [gap 6].
5. Bootstrap pilot identity/config/memory/guard/state [gap 7].
6. Re-run GOV-EVIDENCE-001 + IC + Stage 2B/2C + AgentSession governance tests on the integrated candidate.

## What is genuinely verified this pass
- Runtime builds (Node22). · Shared protected Node22 installed. · Local CPU model real (`maat-cpu:1.5b` → `MAAT_AGENT_OK`). · Configurable OpenAI-compatible baseUrl works with real request/response. · No paid API used; no reboot; no workload stopped.
