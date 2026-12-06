# CONTINUATION — Assignments 1–4 (checkpoint 2026-12-06)

Base `ff4924ec0` · uncommitted work preserved · Node22 `/opt/maat/node` · CPU model `maat-cpu:1.5b`.

## Assignment 1 — Restore agent loop (IN PROGRESS — deep blocker isolated)

### Root cause chain found
1. **Stale daemons wedged `create`.** Two leaked `prime-agent` processes (older runs) held `daemon.sock`; the client connected to a hung daemon and `create` timed out at 30 s (`closing 0 active session(s)`). **FIX (verified):** kill stale `prime-agent` procs + `rm daemon.sock worker-*.sock` before each run → `create` succeeds and the model request fires.
2. **The model request uses `openai-responses.ts`**, not `openai-completions.ts` (verified: a debug line in completions never printed; 401 originates from the Responses client).
3. **baseUrl env not reaching the requesting worker.** Both provider files now prefer `MAAT_OPENAI_BASE_URL`/`OPENAI_BASE_URL` over `model.baseUrl`, and `DAEMON_CLIENT_ENV_KEYS` includes both keys — yet the request still hits `api.openai.com` (401, key `ollama`). ⇒ the daemon session **worker's** `process.env` is not the client env window; env must be supplied another way.
4. Telemetry note: set `DO_NOT_TRACK=1 PRIME_AGENT_TELEMETRY=0`.

### Exact repro
```
export PATH=/home/suspect/.nvm/versions/node/v22.22.2/bin:$PATH
cd packages/coding-agent && npm run build
for p in $(ps -eo pid,cmd|awk '/[p]rime-agent$/{print $1}'); do kill -9 $p; done
rm -f /home/suspect/.hermes/cache/scratch/prime-agent-1000/{daemon.sock,worker-*.sock}
HOME=/tmp/maathome MAAT_OPENAI_BASE_URL=http://127.0.0.1:11434/v1 OPENAI_BASE_URL=http://127.0.0.1:11434/v1 \
 OPENAI_API_KEY=ollama DO_NOT_TRACK=1 PRIME_AGENT_TELEMETRY=0 \
 node dist/cli.js -p --no-session --provider openai --model maat-cpu:1.5b "Reply with exactly: MAAT_AGENT_OK"
```

### Next steps (ordered, decisive)
1. **Make baseUrl env-independent (fastest win):** define the local provider/model with `baseUrl` in a config file the agent reads (inspect `config.ts` / `~/.prime/agent/` schema; or `src/core/model-registry.ts` custom-model construction). Set `baseUrl: http://127.0.0.1:11434/v1` on the model object → no env/daemon dependency.
2. **OR** trace why the worker env lacks the var: read `daemon-mode.ts` / `daemon-worker-protocol.ts` — how the worker is spawned and whether `execEnvForSession`/`withClientEnv` apply to the model call. Apply client env in the worker's model-call scope.
3. Verify `maat-bridge` extension: it imports `@mariozechner/pi-coding-agent`; runtime is `@earendil-works/pi-coding-agent`. Port the extension to the real API (register tool via the runtime's `defineTool`/ExtensionAPI). Confirm it loads in `dist` runs.
4. Confirm a real model-driven turn prints output → then Assignment 2.

## Assignment 2 — Govern the loop (NOT STARTED)
- Dispatcher to patch: `src/main.ts` tool dispatch / `src/core/*` AgentSession tool execution (locate `beforeToolCall`/tool-runner).
- Bind every consequential tool → `GovernedActionService.execute()` → `SideEffectBroker` → `maat-agent-run.sh` (contained) → effect verify → evidence. Reuse `governed-actions.ts`, `broker-tool.ts`, `tehuti-guard-http.ts`, `stage2c-execution.ts`. No direct fallback.

## Assignment 3 — Install/bootstrap (NOT STARTED)
- `cp -a dist + node_modules → /opt/maat/app` (root:root 0755, integrity hash). Pilot identity/config/memory/guard/blood/state. `maat identity` bootstrap.

## Assignment 4 — Acceptance (BLOCKED on 1–3)
- A–E autonomous; re-run GOV-EVIDENCE-001 + IC + 2B/2C + AgentSession tests on integrated candidate.

## Uncommitted changes present (owner acceptance pending)
- `packages/ai/src/providers/openai-completions.ts` — baseUrl env-preferred (reverted debug line).
- `packages/ai/src/providers/openai-responses.ts` — baseUrl env-preferred.
- `packages/coding-agent/src/modes/daemon/daemon-protocol.ts` — DAEMON_CLIENT_ENV_KEYS += OPENAI_BASE_URL, MAAT_OPENAI_BASE_URL.
- `native-runtime/GAP-CLOSURE-MATRIX.md` (untracked) + this file.
- `dist/` built (gitignored).
