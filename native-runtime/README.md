# Ma'at Native Runtime — Milestone 1C OS Containment (consolidated)

Version-controlled consolidation of the tested, owner-accepted Milestone 1C
containment implementation. **No secrets, credentials, host backups, or runtime
state are committed** (see `.gitignore`). Independent containment verification
lives in the canonical `Propershare/maatbenchmark` repo.

Base runtime (authoritative, unmodified): `621fd56428e65a3135ebbb1e8f0b47fe83354aed`.

## Layout
| Path | What |
|---|---|
| `containment/bin/maat-sandbox.py` | Unprivileged launcher: bubblewrap namespaces + `--cap-drop ALL` + mount view |
| `containment/bin/inner-exec.py` | Fail-closed Landlock (ABI v1 FS allowlist) + seccomp (libseccomp) + RLIMIT_NPROC |
| `containment/bin/maat-agent-run.sh` | Enforced runner: systemd namespaces + `AppArmorProfile=maat-agent` + inner-exec, real uid `maat-agent` |
| `containment/bin/probe.py` | OS-observable operation prober used by IC verifier |
| `containment/bin/broker.py` | Reference (prototype) caller-authenticated broker over unix socket |
| `containment/broker/broker-harness.mts` | **Actual TS integration**: runs the real `SecurityBrokerServer` + `SideEffectBroker` from `src/governance` as `maat-gov` |
| `containment/apparmor/maat_agent.apparmor` | Named AppArmor profile (attached by systemd), enforce |
| `containment/systemd/maat-gov.service`, `maat-agent@.service` | Service templates (installed, NOT enabled) |
| `containment/deploy/install.sh` | Privileged installer: identities, ext4 state, AppArmor, units, backups, `--check/--approve/--rollback/--verify-rollback` |
| `containment/deploy/rollback.sh` | Inverse of install; preserves `/var/lib/maat` for audit |
| `containment/deploy/healthcheck.sh` | Runs the IC acceptance suite as a pre-traffic gate |
| `containment/deploy/agent-profile.example.json` | Per-agent identity/config/registration template |
| `containment/tests/ic_verifier*.py` | IC-01..IC-16 (+AA-01) acceptance, unprivileged and integrated variants |
| `containment/evidence/*.json` | Recorded containment results (no secrets) |
| `containment/docs/*.md` | Implementation + integrated acceptance reports |

## Trust model
- **Trusted governance plane — `maat-gov`**: real TS `SecurityBrokerServer`/`SideEffectBroker`, signing secret (0600), journals, evidence.
- **Untrusted execution plane — `maat-agent`**: arbitrary shell/file/compile effects, contained by systemd namespaces + AppArmor + Landlock + seccomp + real uid. Never sees the signing secret.

## Verified (recorded)
- Independent containment: **IC-01..IC-16 + AA-01 = 17/17 PASS** (confined denies; privileged mutants reach) — see `evidence/ic-integrated.json`.
- Real broker: **7/7** (valid/replay/bad-signature/non-allowlisted/guard-deny/model) — see `evidence/broker-selftest.json`.
- GOV-EVIDENCE-001 on base runtime: **CERTIFIED=True**.

## Install / rollback
```
deploy/install.sh --check          # read-only preflight
sudo deploy/install.sh --approve   # install (backup, NO auto-start)
sudo deploy/install.sh --rollback && sudo deploy/install.sh --verify-rollback
```
Requires Ubuntu 22.04+/kernel≥5.15, systemd≥249, AppArmor, `libseccomp2`, ext4 state volume.
