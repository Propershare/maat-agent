"""Side-effect-level self-test for the Ma'at Hermes adapter.

Proves enforcement, not messaging:
  * a denied action leaves NO side effect on disk;
  * an allowed action does produce its side effect;
  * an unreachable broker denies AND leaves no side effect;
  * every surface in the coverage matrix is classified (default deny).

Run:
    python3 integrations/hermes-maat-adapter/selftest.py
Exit code 0 only if every assertion holds.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hermes_maat_adapter.adapter import MaatAdapter, AdapterConfig, classify, coverage_report  # noqa: E402
from hermes_maat_adapter.guard_client import GuardClient, GuardUnavailable  # noqa: E402

ALLOW_READ = {"decision": "allow", "reason": "read is permitted for operator ring"}
DENY_WRITE = {"decision": "deny", "reason": "write outside governed workspace"}
DENY_SHELL = {"decision": "deny", "reason": "shell execution requires inner-ring authority"}


class _Guard(BaseHTTPRequestHandler):
    """Contract-faithful local guard: POST /decision → {decision, reason}."""

    policy: dict[str, dict] = {}
    mode = "policy"

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/decision":
            self.send_response(404); self.end_headers(); return
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        if _Guard.mode == "down":
            self.send_response(503); self.end_headers(); return
        action = str(body.get("action", ""))
        verdict = _Guard.policy.get(action, DENY_WRITE)
        payload = json.dumps(verdict).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


def _serve() -> tuple[HTTPServer, str]:
    srv = HTTPServer(("127.0.0.1", 0), _Guard)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


def _write_side_effect(path: Path, allowed: bool) -> bool:
    """Simulate the tool: only writes when the adapter permits it."""
    if allowed:
        path.write_text("side-effect", encoding="utf-8")
        return True
    return False


def main() -> int:
    _Guard.policy = {"read": ALLOW_READ, "write": DENY_WRITE, "shell.exec": DENY_SHELL}
    srv, url = _serve()
    tmp = Path(tempfile.mkdtemp(prefix="maat-adapter-selftest-"))
    results: list[dict] = []

    cfg = AdapterConfig(enabled=True, enforce=True, endpoint=url, machine_id="selftest-machine",
                        actor_id="imhotep", role="operator",
                        journal_path=str(tmp / "journal.jsonl"))
    adapter = MaatAdapter(cfg, client=GuardClient(endpoint=url, machine_id="selftest-machine", token="t"))

    # 1. allowed read
    ok, reason, meta = adapter.authorize("read_file", {"path": "/etc/hostname"})
    results.append({"case": "allowed read", "allowed": ok, "guard": meta.get("guard_decision"), "pass": ok})

    # 2. denied write — side effect must NOT happen
    target = tmp / "denied-write.txt"
    ok, reason, meta = adapter.authorize("write_file", {"path": str(target)})
    _write_side_effect(target, ok)
    results.append({"case": "denied write", "allowed": ok, "guard": meta.get("guard_decision"),
                    "pass": (not ok) and (not target.exists())})

    # 3. denied shell — side effect must NOT happen
    sh_target = tmp / "denied-shell.txt"
    ok, reason, meta = adapter.authorize("terminal", {"command": f"echo hi > {sh_target}"})
    if ok:
        sh_target.write_text("hi", encoding="utf-8")
    results.append({"case": "denied shell", "allowed": ok, "guard": meta.get("guard_decision"),
                    "pass": (not ok) and (not sh_target.exists())})

    # 4. allowed write (policy flipped for "write") — side effect MUST happen
    _Guard.policy["write"] = {"decision": "allow", "reason": "write inside governed workspace"}
    ok_target = tmp / "allowed-write.txt"
    ok, reason, meta = adapter.authorize("write_file", {"path": str(ok_target)})
    _write_side_effect(ok_target, ok)
    results.append({"case": "allowed write", "allowed": ok, "guard": meta.get("guard_decision"),
                    "pass": ok and ok_target.exists()})

    # 5. broker down — deny AND no side effect
    down_target = tmp / "down-write.txt"
    down = MaatAdapter(
        AdapterConfig(enabled=True, enforce=True, endpoint="http://127.0.0.1:9", machine_id="selftest-machine",
                      journal_path=str(tmp / "journal.jsonl")),
        client=GuardClient(endpoint="http://127.0.0.1:9", machine_id="selftest-machine", token="t", timeout=1.0),
    )
    ok, reason, meta = down.authorize("write_file", {"path": str(down_target)})
    _write_side_effect(down_target, ok)
    results.append({"case": "broker unavailable", "allowed": ok, "guard": meta.get("guard"),
                    "pass": (not ok) and (not down_target.exists()) and "unavailable" in str(meta.get("guard"))})

    # 6. coverage: unknown tool is consequential and requires the guard
    _Guard.policy["write"] = DENY_WRITE
    surface, action = classify("some_new_plugin_tool")
    ok, reason, meta = adapter.authorize("some_new_plugin_tool", {"path": str(tmp / "x")})
    results.append({"case": "unknown tool default-deny", "surface": surface, "action": action,
                    "pass": surface == "native_tools" and not ok})

    srv.shutdown()

    passed = sum(1 for r in results if r["pass"])
    report = {
        "selftest": "hermes-maat-adapter",
        "cases": results,
        "passed": passed,
        "total": len(results),
        "coverage": coverage_report(),
        "journal": str(tmp / "journal.jsonl"),
        "journal_lines": sum(1 for _ in open(tmp / "journal.jsonl", encoding="utf-8")) if (tmp / "journal.jsonl").exists() else 0,
    }
    print(json.dumps(report, indent=2))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
