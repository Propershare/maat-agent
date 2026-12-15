#!/usr/bin/env bash
# Install the Hermes pilot's root-owned tools from the authoritative source.
#   deploy/sbin/*  ->  /usr/local/sbin/*
# Reproducible: the installed bytes are exactly the repository bytes (see parity.sh).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SBIN="${MAAT_SBIN:-/usr/local/sbin}"
for f in maat-pilot-hermes maat-pilot-imhotep maat-effector maat-approve maat-pilot-deliver-approval; do
  install -m 755 -o root -g root "$HERE/sbin/$f" "$SBIN/$f"
  echo "installed $SBIN/$f"
done
install -d -m 700 -o root -g root /etc/maat/approvals
"$HERE/parity.sh"
