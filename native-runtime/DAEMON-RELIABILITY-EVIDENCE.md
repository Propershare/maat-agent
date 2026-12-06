# DAEMON RELIABILITY EVIDENCE (Task 2)

Verified by Hermes: build `exit 0`; evidence JSON `passed=7 total=7`; wiring present (`recoverStaleHolderBeforeStartup` x2 in daemon-supervisor.ts, `listDaemonSupervisorOwners` in daemon-supervisor-ownership.ts, `classifyDaemonHolder`/`recoverDaemonHolder` x2 in cli/daemon-launch.ts).

## Implementation
- New `src/modes/daemon/daemon-holder-recovery.ts`: `classifyDaemonHolder()` → `no-holder | stale-socket | dead | responsive | starting | active-session | unresponsive | ambiguous | unverified-holder` (durable owner registry pid+processStartId, real socket connect + `daemon_hello` handshake probe, worker descriptors). `recoverDaemonHolder()` acts only on **dead** (unlink stale socket via `acquireDaemonSocketPathLease`/`cleanupDaemonSocketPath` identity check after re-verifying nothing answers) and **live-unresponsive** (alive verified identity, connects but never greets, no active worker → SIGTERM→SIGKILL **only that pid**, re-verifying processStartId before each signal; never process-group, never by-name). Preserves responsive / starting / active-session / ambiguous / unidentifiable holders.
- `daemon-supervisor-ownership.ts`: read-only `listDaemonSupervisorOwners()`.
- `daemon-supervisor.ts` `start()`: runs `recoverStaleHolderBeforeStartup()` before taking lease/ownership (no more `Lock file is already being held`).
- `cli/daemon-launch.ts` `ensureDaemonRunning()`: classify/recover on non-current probe before spawning; protected holders raise `DaemonHolderProtectedError` (no manual pkill/rm). Concurrent starts still coordinated by existing lease+registry.

## Scenarios (all PASS, isolated HOME=/tmp/maat-daemon-test-*; real user daemon untouched)
1. 3 sequential governed turns — same supervisor pid 1190278, no cleanup.
2. SIGKILLed daemon → auto-recovered, exactly one replacement (1190278 killed → 1190441), stale socket+lock left behind and cleaned automatically.
3. Live-unresponsive holder (real proper-lockfile lease + silent socket) → terminated by verified pid 1190484 only, one new daemon 1190509, bystander 1190483 untouched.
4. Healthy daemon + active session → `responsive`, action `none`, session preserved (worker alive).
5. Active-session holder (live attached session) → `active-session`, preserved (not killed).
6. Clean restart → socket/owner removed on shutdown (liveOwnersAfterShutdown 0), new daemon 1190668 serves.
7. Concurrent two-client cold startup → both served by one daemon pid 1190724, exactly one live owner.

## Remaining
- Harness teardown race: one isolated daemon (1190731, isolated HOME) was alive at leftovers snapshot; needs `waitForNoDaemon()` after final shutdown + kill leftover registry pids before removing temp dirs. (Hermes cleaned the isolated temp dirs; harmless to the real user.)
- No production daemon touched; no commits/push; no paid API.
