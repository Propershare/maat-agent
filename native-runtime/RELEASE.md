# Native Runtime — Release Readiness

## Commits (scoped local; no push)
- **maat-agent** `850ed3212d7f94b260e3c375c7535019108193f7` (tree `43c673889…`) — Milestone 1C consolidation.
- **maatbenchmark** `b9621cf1614a757c3ba8ab6a2b935ecb8192aa8d` — independent containment verification.
- Base runtime: `621fd56428e65a3135ebbb1e8f0b47fe83354aed`.

## Resource requirements
- Ubuntu 22.04+, kernel ≥5.15 (Landlock≥v1), systemd ≥249, AppArmor enabled, `libseccomp2`, cgroup v2.
- **Node ≥22** in a shared (non-home) path for the agent + a build (`npm ci && npm run build`).
- Dedicated **ext4** state volume (`/var/lib/maat`), ~1 GB for runtime + evidence.
- Local model: ollama; CPU path verified (GPU optional; reserve VRAM if shared with ComfyUI).

## Installation
```
deploy/install.sh --check                 # read-only preflight (ext4, apparmor, no collisions)
sudo deploy/install.sh --approve          # identities, ext4 state, AppArmor, units (NO auto-start)
deploy/healthcheck.sh                      # runs IC acceptance (expect 17/17) before traffic
```

## Model configuration
- Local (verified path): ollama at `127.0.0.1:11434`; call with `options.num_gpu=0` when GPU is shared.
- Wire into agent: register an openai-compatible provider with `baseUrl=http://127.0.0.1:11434/v1` and a model entry (see WIRING-GAPS #4).
- Cloud providers already supported (anthropic/openrouter/bedrock/azure/google/mistral/cloudflare) via their env keys.

## Agent registration
```
systemctl start maat-gov.service                 # manual; NOT enabled
/opt/maat/bin/maat-agent-run.sh <agent-id> <task> # contained execution as maat-agent
maat identity / maat agents                       # runtime identity + registry (bootstrap pending)
```

## Upgrade
Transactional: stage new images/units/profile → run IC suite in a shadow unit → flip live on all-green → keep prior pinned.

## Rollback
`sudo deploy/install.sh --rollback && sudo deploy/install.sh --verify-rollback` — removes units/profile/launchers/identities, **preserves `/var/lib/maat`** for audit. Verified CLEAN (Milestone 1C integrated acceptance §12).

## Known limitations
See `WIRING-GAPS.md` (items 1–8). Core governance + containment are verified operational; the full governed agent loop requires build/staging/tool-binding (bounded task).
