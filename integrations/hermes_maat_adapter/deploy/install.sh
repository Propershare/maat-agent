#!/usr/bin/env bash
# Install the Hermes pilot's root-owned tools from the authoritative source.
#   deploy/sbin/*  ->  /usr/local/sbin/*
# Reproducible: the installed bytes are exactly the repository bytes (see parity.sh).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SBIN="${MAAT_SBIN:-/usr/local/sbin}"
for f in maat-pilot-hermes maat-pilot-imhotep maat-pilot-data maat-effector maat-approve maat-pilot-deliver-approval; do
  install -m 755 -o root -g root "$HERE/sbin/$f" "$SBIN/$f"
  echo "installed $SBIN/$f"
done
install -d -m 700 -o root -g root /etc/maat/approvals
install -d -m 700 -o root -g root /etc/maat/effector
install -m 644 -o root -g root "$HERE/diagnose.json" /etc/maat/diagnose.json
install -m 600 -o root -g root "$HERE/systemd/maat-effector@hermes.env" /etc/maat/effector/hermes.env
install -m 600 -o root -g root "$HERE/systemd/maat-effector@imhotep.env" /etc/maat/effector/imhotep.env
install -m 600 -o root -g root "$HERE/systemd/maat-effector@data.env" /etc/maat/effector/data.env
install -m 644 -o root -g root "$HERE/systemd/maat-effector@.service" /etc/systemd/system/maat-effector@.service
install -m 644 -o root -g root "$HERE/systemd/maat-imhotep-gateway.service" /etc/systemd/system/maat-imhotep-gateway.service
install -m 644 -o root -g root "$HERE/systemd/maat-hermes-gateway.service" /etc/systemd/system/maat-hermes-gateway.service
install -m 644 -o root -g root "$HERE/systemd/maat-data-gateway.service" /etc/systemd/system/maat-data-gateway.service
systemctl daemon-reload
systemctl enable maat-effector@hermes.service maat-effector@imhotep.service maat-effector@data.service
"$HERE/parity.sh"
