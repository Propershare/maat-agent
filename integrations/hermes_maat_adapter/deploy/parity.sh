#!/usr/bin/env bash
# Installed-vs-source parity: every installed tool must equal its repository source.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SBIN="${MAAT_SBIN:-/usr/local/sbin}"
rc=0
for f in maat-pilot-hermes maat-pilot-imhotep maat-pilot-data maat-effector maat-approve maat-pilot-deliver-approval; do
  a=$(sha256sum "$HERE/sbin/$f" | cut -d' ' -f1)
  b=$(sha256sum "$SBIN/$f" 2>/dev/null | cut -d' ' -f1)
  if [ "$a" = "$b" ]; then echo "ok      $f  ${a:0:12}"; else echo "MISMATCH $f  src=${a:0:12} installed=${b:0:12}"; rc=1; fi
done
exit $rc
