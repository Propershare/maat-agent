#!/usr/bin/env sh
# RETIRED 2026-12-11 - do not use.
#
# This script copied prebuilt tarballs from a sibling scripts/tarballs/ directory
# that no release ever shipped, then invoked a smoke.mjs that does not exist in
# the tree (only maat-smoke.mjs). It could never succeed from a release archive.
#
# The single authoritative installer is install.sh at the archive root. It installs
# the `prime-agent` and `maat` commands from the release tarballs and enforces the
# containment gate. Packaging of those tarballs is scripts/pack-prime-agent-release.mjs.
printf '%s\n' "maat-install.sh is RETIRED and does nothing." >&2
printf '%s\n' "Use the archive root installer instead:" >&2
printf '%s\n' "  sh install.sh                    # requires containment to be establishable" >&2
printf '%s\n' "  sh install.sh --containment skip # CLI-only install, unconfined" >&2
printf '%s\n' "Docs: docs/maat-runtime/INSTALL.md" >&2
exit 2
