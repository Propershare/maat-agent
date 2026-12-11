#!/usr/bin/env sh
# RETIRED 2026-12-11 - do not use.
#
# This test harness invoked packages/coding-agent/scripts/maat-portable-bundle.sh,
# which is not in the tree, so it failed at its first command. Installation is
# exercised instead from a real release archive by the release verification
# procedure (extract -> sh install.sh -> functional commands -> containment verify).
printf '%s\n' "maat-install-test.sh is RETIRED: it depended on maat-portable-bundle.sh (absent)." >&2
exit 2
