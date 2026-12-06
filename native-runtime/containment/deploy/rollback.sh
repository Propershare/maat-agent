#!/usr/bin/env bash
# Rollback for Ma'at 1C install — reverses install.sh exactly. PRIVILEGED.
set -uo pipefail
MAAT_ROOT="${MAAT_ROOT:-/opt/maat}"
STATE_ROOT="${STATE_ROOT:-/var/lib/maat}"
echo "[rollback 1/5] stop + disable units"
systemctl disable --now 'maat-agent@*.service' 2>/dev/null || true
systemctl disable --now maat-gov.service 2>/dev/null || true
echo "[rollback 2/5] remove units"
rm -f /etc/systemd/system/maat-gov.service /etc/systemd/system/maat-agent@.service
systemctl daemon-reload
echo "[rollback 3/5] unload AppArmor profile"
apparmor_parser -R /etc/apparmor.d/maat_agent 2>/dev/null || true
rm -f /etc/apparmor.d/maat_agent
echo "[rollback 4/5] remove launcher binaries (state preserved)"
rm -f "$MAAT_ROOT"/bin/maat-sandbox.py "$MAAT_ROOT"/bin/inner-exec.py "$MAAT_ROOT"/bin/broker.py
echo "[rollback 5/5] identities removed; STATE ($STATE_ROOT) PRESERVED for audit"
userdel maat-gov 2>/dev/null || true
groupdel maat-gov 2>/dev/null || true
groupdel maat-agent 2>/dev/null || true
echo "ROLLBACK DONE. State volumes left intact (journals/evidence preserved)."
