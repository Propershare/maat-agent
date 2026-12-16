# Deploy — Hermes pilot tools (source of truth)

The installed tools under `/usr/local/sbin` and the pilot profile are **not** authoritative:
this directory is. `install.sh` re-installs from here; `parity.sh` proves the installed bytes
equal the repository bytes.

| source | installed | owner/mode |
|---|---|---|
| `sbin/maat-pilot-hermes` | `/usr/local/sbin/maat-pilot-hermes` | root:root 0755 |
| `sbin/maat-pilot-data` | `/usr/local/sbin/maat-pilot-data` | root:root 0755 |
| `sbin/maat-pilot-imhotep` | `/usr/local/sbin/maat-pilot-imhotep` | root:root 0755 |
| `sbin/maat-effector` | `/usr/local/sbin/maat-effector` | root:root 0755 |
| `sbin/maat-approve` | `/usr/local/sbin/maat-approve` | root:root 0755 |
| `sbin/maat-pilot-deliver-approval` | `/usr/local/sbin/maat-pilot-deliver-approval` | root:root 0755 |
| `profile/config.yaml` | `/var/lib/maat/agents/hermes/hermes/config.yaml` | maat-hermes 0600 |
| `systemd/maat-effector@.service` | `/etc/systemd/system/maat-effector@.service` | root:root 0644 |
| `systemd/maat-effector@<agent>.env` | `/etc/maat/effector/<agent>.env` | root:root 0600 |
| `systemd/maat-hermes-gateway.service` | `/etc/systemd/system/maat-hermes-gateway.service` | root:root 0644 |
| `systemd/maat-data-gateway.service` | `/etc/systemd/system/maat-data-gateway.service` | root:root 0644 |
| `systemd/maat-imhotep-gateway.service` | `/etc/systemd/system/maat-imhotep-gateway.service` | root:root 0644 |

One supervised effector per agent runs as `maat-effector@<agent>.service`; the pilot
launchers only assert the socket exists and never spawn or unlink it.

## Recovery (rebuild the pilot from source)

```
integrations/hermes_maat_adapter/deploy/install.sh
# identity: maat-hermes uid/gid 984, agents.tsv row `hermes 984 984 hermes-pilot outer-ring active`
# credentials: /etc/maat/secrets/guard-tokens/hermes.token -> $PILOT/creds/guard.token (0600)
#              broker token: $PILOT/creds/brokertoken (0600, broker registry)
# approval authority: /etc/maat/approvals/hermes.jsonl + hermes-signing.key (root 0600)
#                     public half -> /etc/maat/pilot/approval-signing.pub (0644)
# profile: $HERMES_HOME with plugins/maat-governance -> /opt/maat-adapter (+ plugin.yaml)
# launcher: /usr/local/sbin/maat-pilot-hermes <hermes args>
```
