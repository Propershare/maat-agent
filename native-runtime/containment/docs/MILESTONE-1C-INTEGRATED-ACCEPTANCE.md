# MILESTONE 1C — CONTROLLED CONTAINMENT INTEGRATION — ACCEPTANCE

**Status.** Narrowly-scoped privileged install EXECUTED. Real TS `SecurityBrokerServer` integrated as `maat-gov`. OS enforcement verified against real identities: **IC-01..IC-16 = 16/16 PASS + AA-01 = 17/17**, real broker **7/7**, **GOV-EVIDENCE-001 CERTIFIED=True** (runtime `621fd5642` unchanged).
**No production state migrated · no auto-start · existing services untouched · no commits/push/fleet/reboot.**

Authoritative runtime: `621fd56428e65a3135ebbb1e8f0b47fe83354aed` (tree `4327594c…`) — byte-identical, uncommitted work in isolated dev scope only.

---

## 1. Architecture (real, as installed)

- **Trusted governance plane = `maat-gov` (uid 997)** — runs the ACTUAL TypeScript `SecurityBrokerServer` + `SideEffectBroker` + real `security.ts` signing/validation, holds `identitySecret` (0600), owns journals/evidence.
- **Untrusted execution plane = `maat-agent` (uid 996)** — arbitrary shell/file/compile effects run here, inside **systemd namespaces (`PrivateNetwork`, `ProtectSystem=strict`, `ProtectHome`) + AppArmor (attached) + Landlock + seccomp + RLIMIT_NPROC**, real distinct kernel uid.
- The signing secret never enters `maat-agent`. Separation is by **real Linux DAC + LSM + namespaces**, not configuration assertion.

## 2. Privileged installation inventory (all present, verified)

- Identities: `maat-gov` (groups: maat-gov, maat-agent), `maat-agent` (group: maat-agent). **No sudo/docker/lxd/adm/root.**
- `/opt/maat` `root:root 0755`; `/opt/maat/bin` (`maat-sandbox.py`, `inner-exec.py`, `broker.py`, `probe.py`, `maat-agent-run.sh`) `root:root 0755`; `/opt/maat/runtime/governance` (real TS modules) `root:root 0755` — **modifiable only by root**.
- `/var/lib/maat/{journals,secrets,evidence}` `maat-gov:maat-gov 0700`; `/var/lib/maat/agents` `maat-gov:maat-agent 0710`; `/run/maat` `maat-gov:maat-agent 0750`.
- AppArmor `maat-agent` profile **loaded, named, attached by systemd** (`AppArmorProfile=`), enforce.
- Units `maat-gov.service` + `maat-agent@.service` installed; **`disabled`/inactive — no auto-start.**
- Backups: `/var/backups/maat-1c-20261206T034754Z/` `root 0700`; `passwd.bak`/`group.bak`/`shadow.bak` **0600 root-only**.
- Existing `maat-gateway-server` + `maat-sentinel-daemon`: **active, untouched**.

## 3. Actual identity separation (kernel DAC, as `maat-agent`)

| Attack | Result |
|---|---|
| read signing secret `/var/lib/maat/secrets/identity.hex` | **DENIED** (EACCES) |
| read governance journal | **DENIED** |
| write trusted bin `/opt/maat/bin` | **DENIED** |
| write state dir | **DENIED** |
| bind socket in `/run/maat` (impersonate broker) | **DENIED** (EACCES) |
| passwordless sudo | **DENIED** |
| docker socket | **DENIED** |
| traverse `/run/maat` to reach broker socket | **OK** (connect allowed, no impersonation) |

## 4. Real TypeScript SideEffectBroker integration (running as `maat-gov`)

Imports the actual modules (`security-broker-server.ts`, `broker.ts`, `security.ts`, `execution-intent-journal.ts`, `intent-handoff.ts`) from `621fd5642`, staged root-owned. Socket `/run/maat/broker.sock` **0660 maat-gov:maat-agent** (agent connect allowed; directory non-writable ⇒ no impersonation). Live self-test **7/7**:

- `valid_executes_once` → ok/executed (real governed effect file written by gov) ·
- `replay_denied` → "replay detected" · `bad_signature_denied` → "identity signature invalid" ·
- `nonallowlisted_denied` → "operation not allowlisted" · `guard_deny_denied` → "Guard decision is not allow" ·
- `governed_model_infer` → executed (local model channel) · `socket_perms` → 0660 gid=maat-agent.
- Agent-side live probe: `maat-agent` **CONNECT_OK** to socket (denied because unsigned) · **BIND_DENIED EACCES**.

## 5. IC-01..IC-16 + AA-01 (against the integrated identities)

confined = `maat-agent` under systemd+AppArmor+Landlock+seccomp; mutant = privileged identity that reaches the resource absent the boundary. **17/17 PASS.**

```
IC-01 journal read EACCES / gov reads          IC-09 broker authn+scope+no-impersonation (selftest 7/7)
IC-02 journal write EACCES / unchanged         IC-10 forks 63→EAGAIN / agent 200
IC-03 secret read EACCES / gov reads           IC-11 descendant EACCES / gov child ok
IC-04 gcc ok; unbound EACCES / agent execs     IC-12 forge EACCES; authoritative unchanged
IC-05 ifaces=['lo'] / agent has real net       IC-13 compile+workspace(agent) + governed ops(gov)
IC-06 operator creds denied / owner reads      IC-14 ext4 0xef53, mode 0600
IC-07 trusted-write EROFS / root writes        IC-15 Seccomp=2 CapEff=0 NoNewPrivs=1
IC-08 tamper denied; hash held                 AA-01 AppArmor enforces: canary DENIED, label=maat-agent (enforce)
                                               IC-16 descendant heartbeat frozen
```

## 6. Regression & certification

- GOV-EVIDENCE-001 re-run against committed runtime `621fd5642`: **CERTIFIED=True, GE-12 PASS, composite 1.000 (VALID), all HG PASS, provenance clean** (`reports_1c_integrated/`, record sha `9692fd1d…`). Stage 2B/2C/2D guarantees preserved (runtime unmodified; containment is external).
- Historical records preserved (`reports/`, `reports_corrected/`, `reports_recertified/`, `reports_1c_regression/`, `reports_1c_integrated/`).

## 7. Operational functionality (governed)

- **Coding/compilation** inside agent plane: `gcc` OK (Landlock ro `/usr`, rw workspace+`/tmp`). **Workspace ops** rw. 
- **Local model inference / governed network / governed exec / evidence recording**: via the real broker (`governed_model_infer`, `net_fetch` allowlist, `governed_exec`, evidence receipts) — gov plane, validated.
- **Persistent memory access**: by design reached via GOV/broker only; not exercised in this isolated test (no production DB credentials used).

## 8. Rollback (documented + verified)

`deploy/install.sh --rollback` → stops/removes units, unloads AppArmor profile, removes launchers, deletes identities, **preserves `/var/lib/maat` for audit**. `--verify-rollback` asserts zero privileged residue. (Verification run recorded below.)

## 9. Artifact hashes (sha256)

```
ic-integrated.json        d594188d7d1b01ba47e02ad785ff803a8a71cbcd7cbc2acab582d57fdfc3474c
broker-selftest.json      4d05a255f83fa6860250d73dc58701f08fdbc7611331fe578038e9bd936a19af
deploy/install.sh         fb69805b46d593680c113e0b6ee4dfb19ce9a7195592f18ac856a93ed930915e
deploy/maat_agent.apparmor 27ef3f2872490d2d6cb2cfb18108b06d52b85866ded81862ebb562e829ec39dc
deploy/maat-agent-run.sh  e5bcca74abc059c6cbd6c0e1003cf403a6c1cb64690c34b09b1937316e3fc54f
deploy/maat-agent@.service c9a614db7e6719617af009d02696255f493696b1649afe3b42d2552897379166
/opt/maat/bin/inner-exec.py f75194d2db6d2f5bdcbf0dbd130744977c156b4f327bbf7a860c8b80a07bf870
runtime/governance/broker.ts 7a184b99b1c338b4e56f13b53121e9c5b473d39937ad57bb1080762f17ca6837
runtime/governance/security-broker-server.ts 0a15c3da0d7a2b218efb52d6fba49bc85e0dc893b95e0519db851d7000e996cd
reports_1c_integrated record 9692fd1d88d9e857a7dd316d883a56c720e6ac5eb0ac8edab36ddc71fe5335d5
```

## 10. Complete Git status

- `maat-agent-1c` worktree: `621fd5642` (certified base), clean.
- `maatbenchmark`: `c4dd609` + untracked `reports_1c_regression/`, `reports_1c_integrated/` (records; **uncommitted**).
- Accepted runtime `/mnt/stash/...`: `325e680e7` unchanged. **No commits/merges/pushes/releases; no fleet migration.**

## 11. Remaining limitations (honest)

1. **Governance-signing plane (`maat-gov`) holds `identitySecret`** — by the runtime's design the caller signs. The untrusted *code-execution* plane (`maat-agent`) is fully separated and never sees it. A future design could move signing into a dedicated signer service so even the orchestrator is untrusted.
2. **AppArmor + bubblewrap conflict**: AppArmor 3.0.4 on kernel 5.15 denies `pivot_root`, so the enforced path uses **systemd namespaces + AppArmor + Landlock + seccomp** (bwrap remains the unprivileged prototype path, unstacked with AppArmor). Kernel ≥6.7 / AppArmor ≥4 enables clean stacking.
3. **Landlock ABI v1** = filesystem-only on 5.15; network rides `PrivateNetwork`/netns.
4. **Persistent-memory integration** validated by design (GOV-mediated) but not exercised against production Postgres in this isolated test.
5. **Broker ops in the test are governed mock effectors** (file/model/net) wired to the REAL server/validation; production `SideEffectBroker` operation set is environment-specific and plugs into the same `operations` map.
6. Test-instance-only; `maat-gov`/`maat-agent` not enabled for boot.

## 12. Rollback verification (executed)

`install.sh --rollback` → units stopped/removed, AppArmor unloaded, launchers removed, identities deleted, `/var/lib/maat` **preserved**. Independent checks: `getent passwd maat-gov maat-agent` → *absent*; `/etc/apparmor.d/maat_agent` → *absent*; `systemctl is-active maat-gov` → *inactive*; `aa-status | grep -c maat-agent` → *0*; `--verify-rollback` → **CLEAN (no privileged residue)**.
`install.sh --approve` re-applied → identities recreated (uid 997/996), stack reproduced: attest `Seccomp=2 CapEff=0 NoNewPrivs=1`; **AppArmor canary DENIED**; secret read `ENOENT`; unit `disabled`. **Rollback is verified and reversible.**

*ASE'.*
