# Ma'at Native Runtime — Milestone 1C Deployment Profile (design artifact; NOT deployed)

Isolated containment for independent agents across the laboratory. All host-level
steps are **privileged and owner-gated** (`install.sh --approve`). Nothing here has
been applied to the host.

## Requirements
- Ubuntu 22.04+ / kernel ≥ 5.15 (Landlock ≥ ABI v1). Kernel ≥ 6.7 enables in-process Landlock *network* rules (extra depth).
- systemd ≥ 249, AppArmor enabled, cgroup v2, `bubblewrap` ≥ 0.6, `libseccomp2`.
- A dedicated **ext4** volume mounted at `/var/lib/maat` (never exFAT/fuseblk).
- One-time root to create `maat-gov`/`maat-agent` identities.

## Trust domains
| Domain | Identity | Holds | Cannot |
|---|---|---|---|
| AEE | `maat-agent` (DynamicUser or static) | workspace, read-only system | journals, secrets, config, net, sudo/docker/lxd |
| GOV | `maat-gov` | broker, guard, journals, evidence, secrets | (trusted) |
| RECON | `maat-recon` | reconciliationSecret | identitySecret (D5) |

## Per-agent registration
1. `install -d -m 0750 -o maat-gov -g maat-gov /var/lib/maat/agents/<id>`
2. Register `<id>` + ring + per-agent token + allowlists (paths, egress, models) in GOV.
3. `systemctl enable --now maat-agent@<id>.service`
4. Health-gate with `deploy/healthcheck.sh <id>` (runs the IC suite) before admitting traffic.

## Model configuration
Local model exposed by GOV via a governed socket/proxy; AEE has **no** raw internet.
Per-agent model allowlist enforced by GOV.

## Memory integration
Ma'at Memory reached through GOV/broker only; AEE holds no DB credentials.

## Health verification
`deploy/healthcheck.sh` runs `tests/ic_verifier.py`: every security family must be
DENIED and every authorized op must SUCCEED. Fail ⇒ do not admit traffic.

## Upgrade (transactional)
Stage new AEE image + `maat_agent.apparmor` + units; run the IC suite in a shadow
unit; flip live only on all-green; keep prior bundle pinned.

## Rollback
`install.sh --rollback` (→ `rollback.sh`): disables/removes units, unloads AppArmor,
removes launchers, removes identities, and **preserves** `/var/lib/maat` state for audit.

## What the isolated test already proved (unprivileged, this host)
16/16 IC families PASS with real OS denials; mutant (unconfined) environments
detected 11/11; authorized functionality preserved. See `../evidence/ic-results.json`.
The privileged layer (real uids, system AppArmor load, systemd units) is the
owner-gated remainder.
