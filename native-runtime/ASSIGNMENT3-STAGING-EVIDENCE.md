# ASSIGNMENT 3 — STAGING EVIDENCE + CONTINUATION (2026-12-06)

## Completed: protected runtime staging
- Path: `/opt/maat/app/{dist,package.json}` (reusing approved Milestone 1C install).
- Ownership/perms: `root:root`, dir `755`, files `755`; untrusted `maat-agent` **cannot write** (`NOT_WRITABLE(ok)`).
- Integrity (sha256):
  - `dist/cli.js`   = `626e6d9115d06e944543a71a60bf3893248fbcf9b47fdfbeabcdb688e4803b8d`
  - `dist/bundle/cli.js` = `a9fc30205a04f6bd4a23528e1502dba13477d32239659d851e5710af484eac87`
- Filesystem: ext4 family (`ext2/ext3` reported; `/opt` ext4). Size ~38M.

## Tracked reliability defect (do NOT modify lifecycle now)
`DEF-DAEMON-UNRESPONSIVE`: an *alive-but-unresponsive* daemon passes the socket liveness probe, so the supervisor correctly refuses stale cleanup, but never answers `create`; the client then times out (30 s) and SIGTERMs a freshly spawned worker while the stuck one persists. Correct future fix (client-side): on `create` timeout, read the stuck worker descriptor (`pid`+`processStartId`) from `daemon-worker-protocol.ts`, verify identity, terminate only that pid, reconnect. Never `pkill`/naive unlink. **Does not block the isolated pilot** (use targeted start; avoid leaving stale daemons).

## Dependencies installed ✅ (verified)
- Copied resolved production deps (deref symlinks) from `/mnt/stash/clawd/maat-agent-phase1/node_modules` → `/opt/maat/app/node_modules`.
- `root:root`, `u+rwX,go+rX,go-w`; size 501M. `maat-agent` **NOT_WRITABLE** (trusted deps protected).
- **Staged bundle runs as service identity:** `sudo -u maat-gov /opt/maat/node/bin/node /opt/maat/app/dist/bundle/cli.js --version` → **`0.8.0`** (exit 0). Deps resolve; service identity has read/execute, not write.
- Pinned packages reused from cache (no upgrades); no world-writable perms.

## Composition root implemented ✅ (verified 5/5)
- New module `src/maat/pilot-composition.ts` — `createPilotComposition(...)` composes the **accepted components only**: `GitMaatEvidenceLog`, `GovernedToolRuntime`+`MaatPolicyEngine`/`PolicyGuard` (Tehuti Guard), `FileExecutionIntentJournal` (durable intent + release store), `SideEffectBroker`, `GovernedActionService`. State on `/var/lib/maat` (ext4); identity secret trusted-domain only.
- **Tool operations run OS-contained** via `maat-agent-run.sh` (`contained()`); parameters & resources validated; only `tool.bash`/`tool.read` allowlisted → anything else fails closed ("operation not allowlisted").
- **`installInto(session)`** calls `session.installGovernanceComposition({service,actorId,secret},{authoritative:true})` — must run before tools are exposed.
- Integration test `/tmp/a3-pilot-test.mjs` (build exit 0): **5/5 PASS** — authorized `tool.bash` → contained `PILOT_OK`; unauthorized tool → denied; read outside workspace → denied, no leakage; evidence `valid=true`; authoritative install shape.
- Build `exit 0` with real component APIs.

## Remaining for Assignment 3 (ordered)
1. **Stage dependencies**: make `node_modules` (or a production install) readable by `maat-gov` under `/opt/maat/app` (current build tree is under a 0750 parent → not traversable by service ids). Option: `npm ci --omit=dev` into `/opt/maat/app` (needs network — check approval) OR copy the resolved deps world-readable.
2. **Pilot composition root module** (`src/maat/pilot-composition.ts`): build real `SecurityBrokerServer` unix socket (`/run/maat/broker.sock`), `GovernedActionService` (GovernedToolRuntime+PolicyGuard/Tehuti Guard), `FileExecutionIntentJournal` + release store (`/var/lib/maat/...` ext4), reservation + outcome journals, `GitMaatEvidenceLog`, identity secret from `/var/lib/maat/secrets` (maat-gov only), and an `operations` map where each tool handler runs OS-contained via `maat-agent-run.sh`.
3. **Wire before tools**: call `session.installGovernanceComposition({service,actorId,secret},{authoritative:true})` during pilot startup BEFORE `_buildRuntime` exposes tools.
4. **Agent bootstrap**: pilot registration, Ma'at Memory, Blood ledger, protected state, session config; model via trusted `models.json` (model-agnostic).
5. **First live governed turn**: authorized model tool call → broker-owned contained exec → verified effect + evidence; unauthorized → denied, zero effects. **Must exercise real AgentSession**, not fixtures.
6. Then A4 acceptance A–E + re-run GOV-EVIDENCE-001 / IC / 2B/2C.

## Uncommitted (owner acceptance pending)
`agent-session.ts` (registry replacement + locked installer + gate), `governance-gate.ts` (new); docs. Env patches reverted. No commit/push; no paid API.
