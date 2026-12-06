# Identified Integration Wiring Gaps (operational readiness)

These are the concrete gaps between the verified governance/containment core and a
fully operational Native Runtime **agent loop**. Nothing here is fabricated as working.

1. **No built `dist` / incomplete deps in the consolidated tree.** `bin.maat`→`dist/maat/cli.js`, `bin.pi`→`dist/bundle/cli.js` don't exist; the 1C worktree had no `node_modules`. Dev workaround: symlink deps from a full tree + run via `tsx`. Production: `npm ci && npm run build`.
2. **Node version mismatch for the agent.** `src/cli.ts` asserts Node **≥22**; the shared system node is **v18.20.8**. The only Node 22 lives under `~/.nvm` (0750 `suspect` home) → unreachable by `maat-gov`/`maat-agent`. Need a Node ≥22 in a shared path (e.g., `/opt/maat/node`).
3. **`maat-bridge` extension fails to load.** `~/.prime/agent/extensions/maat-bridge/index.ts` errors: `Cannot find module '.../packages/ai/src/index.ts/mcp'` (bad specifier) → Ma'at governance bridge not active during agent runs.
4. **Local model provider not wired.** `--provider openai` ignores `OPENAI_BASE_URL` (only `azure-openai-responses` honors a custom base). Local ollama is reachable and returns real output (verified: `qwen2.5:1.5b` → `MAAT_AGENT_OK`, CPU, 1.42 s) but the agent's provider layer has no local base-URL entry. Needs a custom/openai-compatible provider registration + model entry.
5. **Runtime not in a `maat-agent`-readable path.** Agent code lives under `/mnt/data_drive/hermes/...` (0750 `suspect`); `maat-agent` cannot traverse it. Contained agent execution requires staging the runtime + Node into `/opt/maat` (root-owned, `maat-agent`-readable).
6. **Tool execution not bound to broker/sandbox in the agent loop.** `sandbox-provisioner.ts` + `governed-actions.ts` + `broker-tool.ts` exist, but the agent's shell/file tools aren't bound through `SideEffectBroker`→confined sandbox, so effects during a live agent turn aren't yet mediated/contained by default.
7. **Agent identity/config not provisioned** (`maat status`: Identity missing, Config not found, Manifest missing) — needs `maat identity` + config bootstrap in the runtime home.
8. **GPU contention for local inference.** Large local models OOM (`cudaMalloc`) while ComfyUI holds the 3080 Ti; CPU fallback (`num_gpu:0`) works. Operational config should pin a CPU path or reserve VRAM.

**Delivered now (verified):** containment (17/17) · real broker (7/7) · hash-chained evidence · memory persist/retrieve · 7/7 organs healthy. **Remaining for full pilot:** items 1–7 (a bounded build/staging/binding task, not research).
