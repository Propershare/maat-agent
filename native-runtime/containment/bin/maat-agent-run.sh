#!/bin/bash
# Run a command as maat-agent under systemd hardening + AppArmor + Landlock + seccomp.
set -euo pipefail
ENVARGS=()
for v in PATH MAAT_STATE MAAT_WORKSPACE MAAT_SECRET MAAT_SOCK MAAT_TRUSTED MAAT_GOVHOME MAAT_NPROC MAAT_FORK_CAP MAAT_ACTION MAAT_PAYLOAD; do
  [ -n "${!v:-}" ] && ENVARGS+=(--setenv "$v=${!v}")
done
exec systemd-run --quiet --wait --pipe --collect \
  --uid=maat-agent --gid=maat-agent \
  -p PrivateNetwork=yes -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes \
  -p NoNewPrivileges=yes -p CapabilityBoundingSet= -p AmbientCapabilities= \
  -p SystemCallArchitectures=native -p RestrictAddressFamilies=AF_UNIX\ AF_NETLINK \
  -p AppArmorProfile=maat-agent -p ProcSubset=pid -p ProtectProc=invisible \
  -p InaccessiblePaths=/var/lib/maat/secrets \
  -p InaccessiblePaths=/var/lib/maat/journals \
  -p InaccessiblePaths=/var/lib/maat/evidence \
  -p ReadWritePaths=/var/lib/maat/agents/test \
  "${ENVARGS[@]}" \
  -- /usr/bin/python3 /opt/maat/bin/inner-exec.py \
     --ro /usr --ro /lib --ro /lib64 --ro /bin --ro /sbin --ro /etc \
     --ro /proc --ro /dev --ro /opt/maat/bin --ro /var/lib/maat/agents \
     --rw /var/lib/maat/agents/test --rw /tmp \
     --sock /run/maat/broker.sock --nproc "${MAAT_NPROC:-256}" \
     -- "$@"
