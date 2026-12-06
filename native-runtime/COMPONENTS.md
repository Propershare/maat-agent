# Ma'at Native Runtime — Component Inventory & Status

Base runtime: `621fd5642`. Status legend: **✅ verified operational** · **◐ implemented, wiring gap** · **○ planned/durability**.

| Component | Location | Status |
|---|---|---|
| **Ma'at Orchestrator** | `src/maat/orchestrator.ts`, `runtime.ts`, `prime-agent.ts` | ◐ present & runnable; needs identity/config bootstrap |
| **Ka2 Master Researcher** | `src/maat/ka2-research-engine.ts`, `researcher.ts`, `governed-research.ts`, `research-methods.ts` | ◐ present; governed-research path exists |
| **Ma'at Coding Agent** | `src/cli.ts` → `cli-main.ts` (prime-agent) | ◐ CLI runs headless (`-p --mode --provider --model --goal`); provider wiring gap |
| **Model provider interfaces** | `packages/ai/src/providers/*` (anthropic, openai-completions, openrouter, bedrock, azure, google, mistral, cloudflare) | ◐ cloud providers wired; **local ollama not wired** |
| **AgentSession integration** | `src/core/session-lease.ts` (proper-lockfile), `src/main.ts` create/session | ✅ present (needs full deps) |
| **Tehuti Guard** | `src/governance/tehuti-guard-http.ts`, `guard-http.ts`, `PolicyGuard`/`MaatPolicyEngine` (`index.ts`) | ✅ present; HTTP guard integration |
| **Ma'at Memory** | `src/maat/memory.ts` + MCP `:8022`/`:8031` | ✅ **verified live** (persist + retrieve continuity) |
| **SideEffectBroker** | `src/governance/broker.ts`, `security-broker-server.ts` | ✅ **verified 7/7** (real signing, replay/badsig/scope denials) |
| **Execution evidence** | `src/maat/evidence-ledger.ts`, `GitMaatEvidenceLog` (`governance/index.ts`) | ✅ hash-chained evidence recorded |
| **Reconciliation** | `src/governance/reconciliation.ts`, `outcome-recovery.ts` | ✅ present (reconcile-only, no auto-retry) |
| **OS containment** | `native-runtime/containment/*` | ✅ **verified IC-01..16 + AA-01 = 17/17** |
| Blood ledger | `:8020` (Ma'at organ) | ✅ healthy (7/7 organs) |

## Runtime organs (live `maat health`)
brain `:8014` · memory `:8022` · hands `:8016` · senses `:8015` · ka `:8010` · skeleton `:8017` · blood `:8020` → **7/7 HEALTHY**.

## Implemented GitMaat capabilities vs planned durability
- **Implemented & verified:** governed action authorization, signed side-effect mediation (single-execution, replay/bad-signature/scope denial), hash-chained execution evidence, OS containment (identities + namespaces + AppArmor + Landlock + seccomp), memory persist/retrieve.
- **Planned/durability (not yet guaranteed):** full agent-loop restart continuity with in-flight effect reconciliation; cross-node fencing; automatic provider failover.
