#!/usr/bin/env bash
# Ma'at Native Runtime 1C — privileged installer for an ISOLATED TEST INSTANCE.
# OWNER-APPROVED NARROW SCOPE. Modes:
#   --check            read-only preflight, changes nothing
#   --approve          install (backup first, NO enable, NO auto-start)
#   --rollback         remove units/profile/launchers/identities, PRESERVE state
#   --verify-rollback  assert rollback left no privileged residue
# Every change is backed up under $BACKUP. Does NOT touch lab owner or existing services.
set -euo pipefail
MAAT_ROOT="${MAAT_ROOT:-/opt/maat}"
STATE_ROOT="${STATE_ROOT:-/var/lib/maat}"
RUN_DIR="/run/maat"
BACKUP="${BACKUP:-/var/backups/maat-1c-$(date -u +%Y%m%dT%H%M%SZ)}"
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC_BIN="$HERE/../bin"
MODE="${1:-}"

die(){ echo "FATAL: $*" >&2; exit 1; }
need_root(){ [[ "$(id -u)" -eq 0 ]] || die "must run as root (sudo)"; }

fstype_hex(){ stat -f -c %t "$1" 2>/dev/null || echo "none"; }

collision_check(){
  # Refuse if our unit names collide with existing non-maat-1c units.
  for u in maat-gov.service "maat-agent@.service"; do
    if [[ -e "/etc/systemd/system/$u" ]] && ! grep -q "Ma'at Native Runtime 1C" "/etc/systemd/system/$u" 2>/dev/null; then
      die "unit collision: /etc/systemd/system/$u exists and is not ours"
    fi
  done
  # Existing production services we must NOT disturb:
  for prod in maat-gateway-server.service maat-sentinel-daemon.service; do
    [[ -e "/etc/systemd/system/$prod" ]] && echo "  note: existing $prod present (will NOT touch)"
  done
}

do_check(){
  echo "== PREFLIGHT (read-only) =="
  echo "user: $(id -un) uid=$(id -u)"; 
  echo "state fs: $STATE_ROOT -> $(fstype_hex "$(dirname "$STATE_ROOT")") (ext4=ef53)"
  echo "apparmor: $(cat /sys/module/apparmor/parameters/enabled 2>/dev/null) parser $(apparmor_parser --version 2>/dev/null | head -1)"
  echo "systemd: $(systemctl --version 2>/dev/null | head -1)"
  echo "existing ids:"; getent passwd maat-gov maat-agent || echo "  (none)"; getent group maat-gov maat-agent || echo "  (none)"
  echo "paths:"; for p in "$MAAT_ROOT" "$STATE_ROOT" /etc/apparmor.d/maat_agent; do [[ -e "$p" ]] && echo "  EXISTS $p" || echo "  absent $p"; done
  collision_check
  echo "== preflight OK (nothing changed) =="
}

do_install(){
  need_root
  [[ "$(fstype_hex "$(dirname "$STATE_ROOT")")" == "ef53" ]] || die "state must be ext4 (0xef53)"
  collision_check
  echo "[backup] $BACKUP (root-only)"
  install -d -m 0700 -o root -g root "$BACKUP"
  for f in /etc/passwd /etc/group /etc/shadow; do install -m 0600 -o root -g root "$f" "$BACKUP/$(basename "$f").bak"; done
  ls -la /etc/apparmor.d/maat_agent /etc/systemd/system/maat-gov.service "/etc/systemd/system/maat-agent@.service" >>"$BACKUP/pre-existing.txt" 2>&1 || true
  systemctl list-units --all --no-pager >"$BACKUP/systemctl-pre.txt" 2>&1 || true

  echo "[1/6] identities (unprivileged; NO sudo/docker/lxd)"
  getent group maat-gov   >/dev/null || groupadd --system maat-gov
  getent group maat-agent >/dev/null || groupadd --system maat-agent
  getent passwd maat-gov  >/dev/null || useradd --system -g maat-gov   -d "$STATE_ROOT"          -s /usr/sbin/nologin maat-gov
  getent passwd maat-agent>/dev/null || useradd --system -g maat-agent -d "$STATE_ROOT/agents"   -s /usr/sbin/nologin maat-agent
  for u in maat-gov maat-agent; do
    if id -nG "$u" | tr ' ' '\n' | grep -qxE 'sudo|docker|lxd|adm|root'; then die "$u landed in a privileged group"; fi
  done
  # maat-gov must belong to maat-agent group so it can chgrp the broker socket to
  # the agent (connect allowed) while the directory stays non-writable (no impersonation).
  id -nG maat-gov | tr ' ' '\n' | grep -qx maat-agent || usermod -aG maat-agent maat-gov

  echo "[2/6] protected ext4 state (0700 gov; agents 0750)"
  install -d -m 0755 "$MAAT_ROOT" "$MAAT_ROOT/bin"
  install -d -m 0700 -o maat-gov -g maat-gov "$STATE_ROOT"/{journals,evidence,secrets}
  install -d -m 0710 -o maat-gov -g maat-agent "$STATE_ROOT/agents"
  install -d -m 0750 -o maat-gov -g maat-agent "$RUN_DIR"

  echo "[3/6] launcher binaries -> $MAAT_ROOT/bin (root:root 0755)"
  install -m 0755 -o root -g root "$SRC_BIN/maat-sandbox.py" "$SRC_BIN/inner-exec.py" "$SRC_BIN/broker.py" "$MAAT_ROOT/bin/"
  install -m 0755 -o root -g root "$HERE/maat-agent-run.sh" "$MAAT_ROOT/bin/maat-agent-run.sh"

  echo "[4/6] AppArmor profile (dedicated)"
  install -m 0644 "$HERE/maat_agent.apparmor" /etc/apparmor.d/maat_agent
  apparmor_parser -r /etc/apparmor.d/maat_agent

  echo "[5/6] systemd units (installed; NOT enabled, NOT started)"
  install -m 0644 "$HERE/maat-gov.service"   /etc/systemd/system/maat-gov.service
  install -m 0644 "$HERE/maat-agent@.service" /etc/systemd/system/maat-agent@.service
  systemctl daemon-reload

  echo "[6/6] done (no auto-start)"
  echo "installed. test-start manually: systemctl start maat-gov.service   (NOT enabled)"
  echo "manifest: $BACKUP"
}

do_rollback(){
  need_root
  echo "[rollback] stop any manual test units"
  systemctl stop maat-gov.service 2>/dev/null || true
  systemctl stop 'maat-agent@*.service' 2>/dev/null || true
  echo "[rollback] remove units"
  rm -f /etc/systemd/system/maat-gov.service "/etc/systemd/system/maat-agent@.service"
  systemctl daemon-reload
  echo "[rollback] unload AppArmor"
  apparmor_parser -R /etc/apparmor.d/maat_agent 2>/dev/null || true
  rm -f /etc/apparmor.d/maat_agent
  echo "[rollback] remove launchers"
  rm -f "$MAAT_ROOT"/bin/maat-sandbox.py "$MAAT_ROOT"/bin/inner-exec.py "$MAAT_ROOT"/bin/broker.py
  echo "[rollback] remove identities"
  userdel maat-gov 2>/dev/null || true; userdel maat-agent 2>/dev/null || true
  groupdel maat-gov 2>/dev/null || true; groupdel maat-agent 2>/dev/null || true
  rmdir "$RUN_DIR" 2>/dev/null || true
  echo "[rollback] STATE PRESERVED at $STATE_ROOT (for audit)"
}

do_verify_rollback(){
  local bad=0
  getent passwd maat-gov >/dev/null && { echo "RESIDUE: maat-gov user"; bad=1; }
  getent passwd maat-agent >/dev/null && { echo "RESIDUE: maat-agent user"; bad=1; }
  [[ -e /etc/apparmor.d/maat_agent ]] && { echo "RESIDUE: apparmor profile"; bad=1; }
  [[ -e /etc/systemd/system/maat-gov.service ]] && { echo "RESIDUE: gov unit"; bad=1; }
  [[ -e "/etc/systemd/system/maat-agent@.service" ]] && { echo "RESIDUE: agent unit"; bad=1; }
  apparmor_status 2>/dev/null | grep -q maat-agent && { echo "RESIDUE: loaded apparmor profile"; bad=1; }
  [[ -d "$STATE_ROOT" ]] && echo "OK: state preserved at $STATE_ROOT"
  [[ $bad -eq 0 ]] && echo "VERIFY-ROLLBACK: CLEAN (no privileged residue)" || { echo "VERIFY-ROLLBACK: FAILED"; exit 1; }
}

case "$MODE" in
  --check) do_check ;;
  --approve) do_install ;;
  --rollback) do_rollback ;;
  --verify-rollback) do_verify_rollback ;;
  *) die "usage: install.sh --check|--approve|--rollback|--verify-rollback  (privileged host change)" ;;
esac
