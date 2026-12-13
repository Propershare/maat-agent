# Hermes ⇄ Ma'at Governance Adapter — Architecture

**Status:** staged implementation, uncommitted-to-`main`, not deployed. Branch `feat/hermes-maat-adapter` in `Propershare/maat-agent`.
**Purpose:** make every Hermes environment's consequential execution pass through the authoritative Ma'at broker — mandatory, enforcing, fail-closed. No second engine, no router, no new repository.

---

## 1. Boundary

```
Hermes tool call (native tool / shell / delegation / cron / extension)
        │
        ├── pre_tool_call ──► hermes_maat_adapter.adapter.MaatAdapter
        │                        classify(tool) → (surface, maat_action)
        │                        GuardClient.decide(action, resource, params)
        │                          POST {TEHUTI_GUARD_URL}/decision
        │                             Authorization: Bearer <token>
        │                             body: {machine_id, actor{id,role}, action, resource, params}
        │                        allow → None            (execution proceeds)
        │                        anything else → {"action":"block","message":…}
        │                        guard unreachable → block  ← FAIL CLOSED
        │
        ├── tool executes (only if allowed)
        │
        └── post_tool_call ──► journal receipt (audit trail, not authority)
```

The adapter is a **client** of the existing guard/broker (`tehuti-guard.service` :8013 → `Tehuti Guard v1 decision API`), whose contract is already implemented in the runtime as `packages/coding-agent/src/governance/tehuti-guard-http.ts` and used by `createHttpOrchestratorGuard` (`src/maat/guard-http.ts`). Nothing about policy, receipts, journals, delegation authority or effect evidence is reimplemented here.

## 2. Why a plugin is the right seam

Hermes exposes a plugin hook surface (`hermes-agent/plugins/*`): `pre_tool_call`, `post_tool_call`, `transform_tool_result`, `on_session_end`, plus `register_tool` / `register_cli_command`. `pre_tool_call` **can block** — proven by the shipped `plugins/security-guidance` returning `{"action":"block","message":…}`; `agent/shell_hooks.py` defines `_BLOCKING_EVENTS = {"pre_tool_call"}` and a `fail_closed` option.

## 3. Mandatory, not optional — three enforcement layers

1. **Load-time assertion.** A profile that is declared governed must refuse to start if `maat-governance` is absent from `plugins.enabled`, or if `plugins.disabled` contains it, or if the guard does not answer `POST /decision` for a canary request.
2. **Fail-closed hook.** `pre_tool_call` must run with `fail_closed: true`. Today the default is **fail-open** — a blocked/erroring hook lets the tool run. That single setting is the difference between governance and decoration.
3. **Coverage assertion.** `coverage_report()` enumerates the surfaces that must be intercepted (native tools, shell, delegation, cron, extensions, direct execution). Startup fails if any classified surface is unrepresented, and any **unclassified** tool is treated as consequential (`write`) and therefore needs an explicit guard `allow`.

## 4. Coverage matrix

| Surface | Interception | Classification | Denial effect |
|---|---|---|---|
| Native tools | `pre_tool_call` | read-only allowlist / write → `write` | no tool call reaches the executor |
| Shell | `pre_tool_call` | `shell` → `shell.exec` | command never spawns |
| Delegation | `pre_tool_call` | `delegation` → `agent.delegate` | child agent not spawned |
| Cron | `pre_tool_call` + job body gate | `cron` → `job.schedule` | job body not executed |
| Extensions | `pre_tool_call` | `extensions` → `write` unless classified | extension tool blocked |
| Direct execution | subprocess spawn inside the agent | `shell.exec` | denied before `exec` |
| Unknown tool | default | `write` (consequential) | requires explicit `allow` |

## 5. Evidence produced by `selftest.py` (runs offline, 6/6)

| Case | Assertion | Result |
|---|---|---|
| allowed read | guard `allow` ⇒ proceeds | PASS |
| denied write | guard `deny` ⇒ **target file absent** | PASS |
| denied shell | guard `deny` ⇒ **shell side effect absent** | PASS |
| allowed write | guard `allow` ⇒ **target file present** | PASS |
| broker unavailable | deny + **no side effect** + `guard=unavailable` | PASS |
| unknown tool | classified consequential, not allowed | PASS |

`journal_lines: 6` — one audit line per decision (`~/.maat/hermes-adapter-journal.jsonl`).

## 6. Residual risks (declared, not hidden)

1. **Guard authentication is unresolved.** The live `tehuti-guard.service` (:8013) answers `401` to every request including `/health`, and `TEHUTI_GUARD_TOKEN` taken from the service environment does not authenticate. `TehutiGuardHttpAdapter` expects `Bearer <token>` against `{endpoint}/decision`. Until the guard's auth scheme is confirmed with its maintainer, enforcement has been proven against a **contract-faithful local guard** implementing the same `/decision` shape — real side effects verified, but the live-authority leg is pending.
2. **`fail_closed` must be set per profile.** Not yet applied to any production profile (deliberate: no production governance change before acceptance).
3. **Direct in-process Python imports** inside the agent are not intercepted by a hook; they are bounded only by the rule that no profile carries the credentials to bypass the gateway. Documented residual, not closed.
4. **Report-only mode exists** (`MAAT_ADAPTER_ENFORCE=0`) for evidence gathering; it can never be a final state.

## 7. Files

```
integrations/hermes_maat_adapter/
  __init__.py        register(ctx) — hooks + coverage command
  adapter.py         classification, enforcement, journal, coverage matrix
  guard_client.py    Tehuti Guard HTTP v1 client, fail-closed by construction
  selftest.py        offline proof harness (side-effect level)
```

## 8. Deployment (after acceptance only)

```bash
ln -s /mnt/stash/clawd/maat-agent/runtime-maat-1e580f74/integrations/hermes_maat_adapter \
      <profile>/plugins/maat-governance
# profile config
plugins:
  enabled: [maat-governance]
# hook policy
fail_closed: true        # pre_tool_call
# environment
TEHUTI_GUARD_URL=http://127.0.0.1:8013
TEHUTI_GUARD_MACHINE_ID=<machine>
# token: /etc/maat/secrets/tehuti-guard.env (root:root 0640) or ~/.maat/tehuti_guard_token (0600)
```
