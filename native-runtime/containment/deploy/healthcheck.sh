#!/usr/bin/env bash
# Health gate: run the OS containment acceptance suite. Exit 0 only if all pass.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
python3 "$HERE/../tests/ic_verifier.py"
