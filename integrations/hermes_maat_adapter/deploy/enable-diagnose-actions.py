#!/usr/bin/env python3
"""Add the diagnose actions to the pilot broker tokens, preserving secrets.

Run as root (the token files are maat-gov:maat-gov). The script never prints a
token: it only reports which caller/action pairs it changed. It is idempotent and
atomic per file, and preserves the original owner/mode.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile

BROKER_ROOT = os.environ.get("MAAT_BROKER_ROOT", "/var/lib/maat/broker")
AGENTS = {
    "hermes": ("diagnose.exec", "diagnose.reconcile"),
    "imhotep": ("diagnose.exec",),
    "data": ("diagnose.exec",),
}


def main() -> int:
    if os.geteuid() != 0:
        print("must run as root", file=sys.stderr)
        return 2
    changed = []
    for agent, wanted in AGENTS.items():
        path = os.path.join(BROKER_ROOT, agent, "state", "secrets", "broker_tokens.json")
        if not os.path.exists(path):
            print(f"skip {agent}: no token file", file=sys.stderr)
            continue
        st = os.stat(path)
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        dirty = False
        for token, ent in doc.items():
            if not isinstance(ent, dict):
                continue
            if ent.get("caller") != agent:
                continue
            actions = ent.setdefault("actions", [])
            if not isinstance(actions, list):
                raise SystemExit(f"{agent}: actions is not a list")
            for action in wanted:
                if action not in actions:
                    actions.append(action)
                    changed.append((agent, action))
                    dirty = True
        if not dirty:
            continue
        fd, tmp = tempfile.mkstemp(prefix=".broker_tokens.", dir=os.path.dirname(path))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(doc, fh, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, st.st_mode & 0o7777)
            os.chown(tmp, st.st_uid, st.st_gid)
            os.replace(tmp, path)
            labels = [action for caller, action in changed if caller == agent]
            print(f"updated {agent}: {', '.join(labels)}")
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    if not changed:
        print("no changes (diagnose actions already present)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
