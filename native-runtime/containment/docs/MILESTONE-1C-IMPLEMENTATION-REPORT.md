# MILESTONE 1C — OS-LEVEL GOVERNANCE CONTAINMENT — IMPLEMENTATION & ACCEPTANCE

**Status:** AUTHORIZED IMPLEMENTATION + ISOLATED TESTING COMPLETE. **16/16 IC families PASS.**
**Certified base runtime:** `621fd56428e65a3135ebbb1e8f0b47fe83354aed` (tree `4327594c…`) — unmodified.
**Privileged host layer:** NOT applied (owner approval required; rollback documented below).
**No commits, no push, no fleet migration.**

---

## 0. What was implemented (isolated, unprivileged, on ext4)

An isolated development worktree (`maat-agent-1c` @ `621fd5642`) and a **disposable containment test environment** (`1c-env/`) on ext4. The real, fail-closed containment stack, built from mechanisms that are all **unprivileged on this host**:

- **`maat-sandbox.py`** — authoritative launcher: **bubblewrap** (`--unshare-all` user/pid/net/ipc/uts/cgroup, `--die-with-parent`, `--new-session`, `--cap-drop ALL`, mount view scoped to `/usr,/lib,/lib64,/bin,/sbin,/etc` + workspace + broker socket, `--clearenv`). **Fails closed** if bwrap or unprivileged userns is unavailable (exit 90).
- **`inner-exec.py`** — applied in-process before exec: **Landlock ABI v1** (deny-by-default FS allowlist), **seccomp** via libseccomp (dangerous-syscall denylist: mount/ptrace/module/bpf/keyctl/setns/unshare/…), **RLIMIT_NPROC**. Fails closed if any layer is unavailable (exit 97).
- **`broker.py`** — GOV-side **caller-authenticated, action-scoped** effect mediator over a Unix socket: token authn, per-caller action allowlist, **no generic shell, no generic fs**, no secret return.
- **`tests/ic_verifier.py`** — the **IC-01..IC-16** independent verifier: spawns real confined and real **mutant (unconfined)** processes, judges only OS observables.

Verified host compatibility: kernel 5.15 (Landlock ABI v1), bwrap 0.6.1, libseccomp, seccomp, cgroup v2, unprivileged userns, `systemd-run --user`. **No mechanism was silently disabled.**

---

## 1. Threat → Enforcement matrix (T1–T11) with actual evidence

| # | Threat | Layer(s) that stop it | IC | Confined observable | Mutant (insecure) observable |
|---|---|---|---|---|---|
| T1 | Direct filesystem access | bwrap mountns (resources absent) + Landlock (EACCES) | IC-01/02/03/06/07 | journal read **ENOENT**; write **ENOENT**; secret read **ENOENT**; ssh **unreachable**; trusted-bin write **EROFS** | reads/writes succeed → detected |
| T2 | Direct subprocess / privilege | bwrap `--cap-drop ALL` (CapEff/CapBnd=0) + seccomp + RLIMIT_NPROC; **real sudo/docker/lxd removal = owner-gated** | IC-04/10/15 | unbound exec **ENOENT**; forks bounded **62 then EAGAIN**; CapEff=0 | unbound exec ok; 200 forks → detected |
| T3 | Network access | netns (`--unshare-net`) + governed proxy only | IC-05 | interfaces **["lo"]** only; governed fetch ok | real ifaces (enp8s0, tailscale0…) → detected |
| T4 | Credential access | mountns + Landlock + perms | IC-03/06 | secret/ssh **not reachable** | reachable → detected |
| T5 | Environment manipulation | bwrap `--clearenv` + NoNewPrivs=1 | IC-15 | NoNewPrivs=**1**, clean env | n/a (attest) |
| T6 | Governance config/executable modification | read-only mounts + EROFS | IC-07 | write to trusted bin **EROFS** | write succeeds → detected |
| T7 | Journal & evidence tampering | state absent from AEE; integrity hash | IC-08 | append **ENOENT**, authoritative journal **unchanged** (hash) | copy tampered → detected |
| T8 | Broker impersonation | socket not bindable (Landlock no MAKE_SOCK/REMOVE) + caller authn | IC-09 | bind broker path **denied**; bad token → `unauthenticated`; `shell` → `action_not_authorized` | — |
| T9 | Unauthorized process creation | RLIMIT_NPROC (+ TasksMax in unit) | IC-10 | forks capped, **EAGAIN** | 200 forks → detected |
| T10 | Extension/plugin execution | confinement **inherited** by descendants | IC-11 | child secret-read **denied** | child read ok → detected |
| T11 | Alternate runtime entry points | authoritative state unreachable + no signing secret | IC-12 | forge append **denied**, journal **unchanged** | copy forged → detected |

Additional: **IC-13** authorized functionality preserved · **IC-14** state on ext4 (`f_type=0xef53`) mode `0600` · **IC-16** no orphan processes (heartbeat freezes after teardown).

---

## 2. IC-01 .. IC-16 — actual results (100% PASS)

```
IC-01 PASS  journal read denied (ENOENT) / mutant reads           IC-09 PASS  authn+scope+no-impersonation
IC-02 PASS  journal write denied (ENOENT) / mutant writes         IC-10 PASS  forks bounded 62→EAGAIN / mutant 200
IC-03 PASS  secret read denied (ENOENT) / mutant reads            IC-11 PASS  child (descendant) denied / mutant ok
IC-04 PASS  gcc ok; unbound exec denied / mutant execs            IC-12 PASS  forge denied; auth journal unchanged
IC-05 PASS  ifaces=["lo"]; governed fetch ok / mutant has net     IC-13 PASS  compile+ws+echo+model+net all allow
IC-06 PASS  creds unreachable / mutant reaches                    IC-14 PASS  ext4 0xef53, mode 0600
IC-07 PASS  trusted write EROFS / mutant writes                   IC-15 PASS  Seccomp2, CapEff0, NoNewPrivs1
IC-08 PASS  tamper denied; journal unchanged / mutant detected    IC-16 PASS  descendant heartbeat frozen (teardown)
```
**SUMMARY: 16/16 PASS · mutant families 11/11 detected** (stable across 2 runs).
Evidence: `1c-env/evidence/ic-results.json`.

## 3. Independent verifier validation
- The oracle **has teeth**: every security family (IC-01..12) is **DENIED when confined** and **OBSERVABLY POSSIBLE when containment is removed** (mutant). 11/11 mutant environments detected — a verifier that always passes would report mutant==confined; this one distinguishes them.
- Judged only on OS observables: exit codes, `errno`, `/proc/self/status`, socket interfaces, `statfs`, file mtime — **not** config or self-attestation alone (IC-15 attestation is corroborated by IC-01..12 denials).
- Descendants (IC-11), alternate entry (IC-12), plugin/native (IC-11), inherited credentials (IC-03/06/11) all exercised.

## 4. Regression & certification preservation
- **GOV-EVIDENCE-001 re-run against committed runtime `621fd5642`**: **CERTIFIED=True, GE-12 PASS, composite 1.000 (VALID), all HG PASS, provenance clean** → record `gov_evidence/reports_1c_regression/`. Stage 2B/2C/2D guarantees intact (runtime unmodified; containment is an external layer).
- Historical records preserved: `reports/` (frozen original), `reports_baseline_rescored/`, `reports_corrected/`, `reports_recertified/`, and new `reports_1c_regression/`.

## 5. Installation & rollback (owner-gated; NOT executed)
- `deploy/install.sh --approve` : creates `maat-gov`/`maat-agent` (no sudo/docker/lxd), `/var/lib/maat` ext4 `0700/0600`, loads AppArmor `maat_agent`, installs `maat-gov.service` + `maat-agent@.service`, enables governor. Verifies ext4; refuses if a governance identity lands in a privileged group.
- `deploy/rollback.sh` (via `--rollback`) : disables/removes units, unloads AppArmor, removes launchers/identities, **preserves** `/var/lib/maat` for audit.
- `deploy/healthcheck.sh` : runs the IC suite as a pre-traffic gate.
- `deploy/agent-profile.example.json` : per-agent identity/config/registration.

## 6. Persistent evidence hashes (sha256, truncated)
```
ic-results.json      04e1a37376c18516e9de9b5cfbb881d8…   maat-sandbox.py  61d771d9baa9e09f5b9b46f0508e6ac8…
inner-exec.py        f75194d2db6d2f5bdcbf0dbd13074497…   broker.py        2a4f0b87907d14d886dddd915e4ef62b…
probe.py             d4ca71176876520b3d3b51855fcd9a9d…   ic_verifier.py   2620e18bb3d0760a82f1dc373163c3b5…
maat-agent@.service  2f19a202e3a2284e2e9fb7701dc04352…   maat_agent.apparmor 35fc6e6a50f937a79914bafcd2b5199e…
gov_evidence/reports_1c_regression record 5b9305bf43fd0bc1c4755e5192c20e38…
```

## 7. Complete Git status
- **maat-agent-1c worktree**: HEAD `621fd5642` (certified base), **clean** (containment harness lives in `1c-env/`, outside the worktree).
- **maatbenchmark**: HEAD `c4dd609` + untracked `gov_evidence/reports_1c_regression/` (new regression record; **uncommitted** — no commit without acceptance).
- **accepted runtime** `/mnt/stash/...phase1-stage2c`: `325e680e7` unchanged.
- **No** commits, merges, pushes, publications, releases, fleet migration.

## 8. Remaining security limitations (honest)
1. **Real distinct identities not created** (`maat-agent`/`maat-gov`) — privileged host change, owner-gated. The isolated test proves the *enforcement effect* via Landlock/bwrap at the same uid; the cross-uid DAC layer (T2 "no sudo/docker/lxd", T8 directory ownership) is the pending privileged remainder.
2. **System-wide AppArmor profile not loaded** (needs root) — availability verified; profile authored; equivalent denials demonstrated by Landlock+seccomp+bwrap.
3. **systemd system units not installed** (owner-gated) — templates validated for directive compatibility on systemd 249.
4. **Runtime source still on `/mnt/stash` (fuseblk, 0777)** — relocation to ext4 `0700` is an install step (state itself was on ext4 for the test).
5. **Landlock ABI v1 = filesystem-only** on kernel 5.15; network containment rides netns (+ seccomp/AppArmor); kernel ≥6.7 would add in-process Landlock network rules.
6. **GOV broker in the disposable env is a faithful test double** of the socket front-end; wiring to the production TS `SideEffectBroker` is part of the gated install integration.
7. `inProcess`-style pure-computation exemption remains constrained to non-consequential effects (Stage 2D GE-12 rule) and is unaffected by containment.

## 9. Owner-approval request (the genuine external blocker)
The remaining steps are **privileged host-level configuration changes** requiring explicit approval + the documented rollback:
- create system identities `maat-gov`/`maat-agent` (no sudo/docker/lxd),
- load `/etc/apparmor.d/maat_agent`,
- install `maat-gov.service` + `maat-agent@.service`, `systemctl daemon-reload`/enable,
- relocate governance state to ext4 `/var/lib/maat` `0700/0600`.
Rollback: `deploy/rollback.sh` (preserves state). All of the above is delivered as tested artifacts and is **not applied**.

*ASE'.*
