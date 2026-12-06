# ASSIGNMENT 1 EVIDENCE — Agent Loop RESTORED (2026-12-06)

Base `ff4924ec0` · runtime `dist/` built · isolated HOME `/tmp/maathome` · CPU models (GPU untouched).

## Result: loop closed, real agent-driven output + tool call
- **Model-driven response:** `MAAT_AGENT_OK` (exit 0) — real agent loop, local model.
- **Model-generated tool call:** model `qwen3.5:9b-cpu` emitted a bash tool call; the **actual dispatcher** executed it and the model reported `Output: MAAT_TOOL_OK` (exit 0). No cloud, no env, no broker harness.

## Root causes fixed
1. **Stale daemon wedge** — leaked `prime-agent` procs held `daemon.sock`; `create` hung 30 s. Fix: kill stale `prime-agent` + `rm daemon.sock worker-*.sock` before runs.
2. **Env-independent trusted model config** — env did not reach the daemon worker. Fix: explicit **`models.json`** (trusted precedence), no env reliance:
   `~/.prime/agent/models.json` →
   ```json
   {"providers":{"openai":{
     "baseUrl":"http://127.0.0.1:11434/v1","api":"openai-completions","apiKey":"ollama",
     "models":[
       {"id":"maat-cpu:1.5b","name":"...","baseUrl":"http://127.0.0.1:11434/v1","reasoning":false,"input":["text"],"contextWindow":32768,"maxTokens":4096},
       {"id":"qwen3.5:9b-cpu","name":"...","baseUrl":"http://127.0.0.1:11434/v1","reasoning":false,"input":["text"],"contextWindow":65536,"maxTokens":8192}
     ]}}}
   ```
   `api:"openai-completions"` is the correct adapter for ollama `/v1/chat/completions`. Explicit `baseUrl` prevents cloud fallback; daemon and worker both read the same trusted config ⇒ same endpoint.
3. **maat-bridge extension**: not needed for the isolated test — the runtime runs clean in `/tmp/maathome` with no maat-bridge extension loaded (no import error, tool call works). Established unnecessary for this isolated smoke test.

## Exact repro (tool call)
```
export PATH=/home/suspect/.nvm/versions/node/v22.22.2/bin:$PATH
cd packages/coding-agent
for p in $(ps -eo pid,cmd|awk '/[p]rime-agent$/{print $1}'); do kill -9 $p; done
rm -f /home/suspect/.hermes/cache/scratch/prime-agent-1000/{daemon.sock,worker-*.sock}
HOME=/tmp/maathome DO_NOT_TRACK=1 PRIME_AGENT_TELEMETRY=0 \
 node dist/cli.js -p --no-session --provider openai --model qwen3.5:9b-cpu \
 "Use your bash tool to run exactly this command: echo MAAT_TOOL_OK . Then tell me the output."
# => Output: `MAAT_TOOL_OK`   (exit 0)
```

## Model capability vs runtime (per ruling)
- 1.5B (`maat-cpu:1.5b`): replies, but does not reliably emit tool calls → **model capability** limit, not runtime.
- 9B (`qwen3.5:9b-cpu`, CPU): tool-calls correctly → **runtime tool loop verified**. Chosen because CPU (no GPU/ComfyUI/Strata impact).

## Next — Assignment 2 (deterministic governance, independent of LLM)
1. Locate dispatcher: `packages/coding-agent/src/main.ts` tool dispatch + AgentSession tool runner (grep `beforeToolCall`, `runTool`, `toolRegistry`).
2. Route every consequential tool → `GovernedActionService.execute()` → `SideEffectBroker` (socket) → `maat-agent-run.sh` (contained) → effect verify → evidence. Reuse `governed-actions.ts`, `broker-tool.ts`, `tehuti-guard-http.ts`, `stage2c-execution.ts`. No direct handler fallback.
3. Prove with deterministic tool-call fixtures (no LLM needed), then validate via the 9B model's real tool calls.
4. A3: stage `dist`+`node_modules`→`/opt/maat/app`; pilot identity/config/memory/guard/blood/state. A4: acceptance A–E + re-run GOV-EVIDENCE-001/IC/2B/2C/AgentSession tests.

## Uncommitted (owner acceptance pending)
`openai-completions.ts`, `openai-responses.ts` (baseUrl env-preferred), `daemon-protocol.ts` (env allowlist), `native-runtime/{GAP-CLOSURE-MATRIX,CONTINUATION,ASSIGNMENT1-EVIDENCE}.md`, `~/.prime/agent/models.json` (outside repo, test HOME). `dist/` gitignored.
