"""Complete decision-matrix test for adapter v2.

Matrix: guard decision (allow | review | deny | error modes) × broker outcome
(released | refused | unavailable) ⇒ expected authorization + state + side effect.

Assertions are on FILES ON DISK, not on messages.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hermes_maat_adapter.adapter_v2 import AdapterConfig, MaatAdapterV2  # noqa: E402
from hermes_maat_adapter.broker_client import BrokerClient  # noqa: E402
from hermes_maat_adapter.guard_client_v2 import GuardClient  # noqa: E402

GUARD_MODE = {"mode": "allow", "decision": "allow", "reason": "permitted by policy"}


class _Guard(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        try:
            json.loads(body or b"{}")
        except ValueError:
            self.send_response(400); self.end_headers(); return
        mode = GUARD_MODE["mode"]
        if mode == "auth":
            self.send_response(401); self.end_headers(); self.wfile.write(b'{"error":"unauthorized"}'); return
        if mode == "malformed":
            self.send_response(200); self.send_header("Content-Length", "9"); self.end_headers()
            self.wfile.write(b"not-json!"); return
        if mode == "unknown":
            payload = json.dumps({"decision": "maybe", "reason": "?"}).encode()
        elif mode == "noreason":
            payload = json.dumps({"decision": "allow"}).encode()
        else:
            payload = json.dumps({"decision": GUARD_MODE["decision"], "reason": GUARD_MODE["reason"],
                                  "severity": "info", "correlation_id": "c-1",
                                  "explanation_id": "sha256:deadbeef", "policy_version": "1"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


def _guard_server():
    srv = HTTPServer(("127.0.0.1", 0), _Guard)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


def _broker_socket(path: Path, outcome: str):
    """Unix-socket broker stub: released | refused."""
    if path.exists():
        path.unlink()
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(path)); srv.listen(4)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                data = conn.recv(65536)
                req = json.loads(data.decode() or "{}")
                if outcome == "released":
                    resp = {"released": True, "receipt": {"receiptId": "rcpt-" + req.get("actionId", "")[:8],
                                                          "status": "effect_invoked"}}
                else:
                    resp = {"released": False, "reason": "release store has no matching claim"}
                conn.sendall((json.dumps(resp) + "\n").encode())

    threading.Thread(target=loop, daemon=True).start()
    return srv


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="maat-matrix-"))
    srv, url = _guard_server()
    sock_released = Path(tmp / "broker-ok.sock")
    sock_refused = Path(tmp / "broker-no.sock")
    _broker_socket(sock_released, "released")
    _broker_socket(sock_refused, "refused")

    def adapter(sock: Path, guard_url: str = url) -> MaatAdapterV2:
        cfg = AdapterConfig(enabled=True, journal_path=str(tmp / "j.jsonl"),
                            broker_socket=str(sock), guard_endpoint=guard_url,
                            machine_id="matrix-box", actor_id="imhotep", role="operator")
        return MaatAdapterV2(cfg, guard=GuardClient(endpoint=guard_url, machine_id="matrix-box", token="t"),
                             broker=BrokerClient(socket_path=str(sock), timeout=2.0))

    cases = []
    # (label, guard mode/decision, broker, expect_allowed, expect_state_fragment)
    plan = [
        ("allow + released",        ("mode", "allow"),  sock_released, True,  "execute_released"),
        ("allow + broker refused",  ("mode", "allow"),  sock_refused,  False, "blocked_broker_unreleased"),
        ("allow + broker missing",  ("mode", "allow"),  Path(tmp / "nope.sock"), False, "blocked_broker_unreleased"),
        ("review",                  ("mode", "review"), sock_released, False, "pending_human_approval"),
        ("deny",                    ("mode", "deny"),   sock_released, False, "denied_terminal"),
        ("guard 401",               ("mode", "auth"),   sock_released, False, "blocked_guard_unavailable"),
        ("guard malformed JSON",    ("mode", "malformed"), sock_released, False, "blocked_guard_unavailable"),
        ("guard unknown decision",  ("mode", "unknown"), sock_released, False, "blocked_guard_unavailable"),
        ("guard allow w/o reason",  ("mode", "noreason"), sock_released, False, "blocked_guard_unavailable"),
        ("guard unreachable",       ("mode", "allow"),  sock_released, False, "blocked_guard_unavailable"),
    ]

    for label, guard_cfg, sock, expect_allow, expect_state in plan:
        key, val = guard_cfg
        GUARD_MODE["mode"] = val
        if key == "decision":
            GUARD_MODE["decision"] = val
        else:
            GUARD_MODE["decision"] = {"allow": "allow", "review": "review", "deny": "deny"}.get(val, "allow")
        target = tmp / f"side-effect-{label.replace(' ', '_').replace('+', 'p')}.txt"
        use_url = "http://127.0.0.1:9" if label == "guard unreachable" else url
        a = adapter(sock, use_url)
        ok, reason, meta = a.authorize("write_file", {"path": str(target)})
        if ok:
            target.write_text("written", encoding="utf-8")
        state = str(meta.get("state"))
        cases.append({
            "case": label,
            "allowed": ok,
            "state": state,
            "side_effect": target.exists(),
            "pass": (ok == expect_allow) and (expect_state in state)
                    and ((target.exists() == expect_allow)),
        })

    srv.shutdown()
    for s in (sock_released, sock_refused):
        try:
            s.unlink()
        except OSError:
            pass

    passed = sum(1 for c in cases if c["pass"])
    report = {"suite": "adapter-v2 decision matrix", "cases": cases,
              "passed": passed, "total": len(cases),
              "journal": str(tmp / "j.jsonl")}
    print(json.dumps(report, indent=2))
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
