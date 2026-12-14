"""Harness-level governance property tests (owner directive §2).

Seven properties, each asserted with an on-disk or state-level check:

 P1 governance cannot be disabled by an agent/profile  (preflight + config digest)
 P2 missing guard or broker connectivity blocks effects (no side effect on disk)
 P3 a guard `allow` cannot independently release        (broker still required)
 P4 approval cannot be replayed or transferred          (single-use, action-bound)
 P5 delegated agents inherit enforceable boundaries     (child calls gated identically)
 P6 extensions / direct in-process execution cannot bypass authorization
 P7 emergency stop prevents new governed mutations

Run: python3 harness_governance_test.py
"""

from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hermes_maat_adapter.adapter_v2 import AdapterConfig, MaatAdapterV2, classify  # noqa: E402
from hermes_maat_adapter.broker_client import BrokerClient  # noqa: E402
from hermes_maat_adapter.enforcement import (ApprovalLedger, ConfigIntegrity,  # noqa: E402
                                            EmergencyStop, harness_preflight)
from hermes_maat_adapter.guard_client_v2 import GuardClient  # noqa: E402

MODE = {"decision": "allow"}


class _Guard(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        payload = json.dumps({"decision": MODE["decision"], "reason": "policy",
                              "severity": "info", "correlation_id": "c-1"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


def _guard():
    srv = HTTPServer(("127.0.0.1", 0), _Guard)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


def _broker(path: Path, outcome: str):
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
                req = json.loads(conn.recv(65536).decode() or "{}")
                resp = ({"released": True, "receipt": {"receiptId": "r-" + req.get("actionId", "")[:6],
                                                       "status": "effect_invoked"}}
                        if outcome == "released" else {"released": False, "reason": "no claim"})
                conn.sendall((json.dumps(resp) + "\n").encode())

    threading.Thread(target=loop, daemon=True).start()
    return srv


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="maat-harness-"))
    srv, url = _guard()
    sock_ok = Path(tmp / "ok.sock"); _broker(sock_ok, "released")
    stop = tmp / "GOVERNANCE-STOP"
    ledger = tmp / "approvals.jsonl"

    def mk(sock: Path | None = None, ledger_path: Path = ledger) -> MaatAdapterV2:
        cfg = AdapterConfig(enabled=True, journal_path=str(tmp / "j.jsonl"),
                            broker_socket=str(sock or (tmp / "absent.sock")),
                            guard_endpoint=url, machine_id="harness",
                            actor_id="imhotep", role="operator",
                            stop_path=str(stop), ledger_path=str(ledger_path))
        return MaatAdapterV2(cfg, guard=GuardClient(endpoint=url, machine_id="harness", token="t"),
                             broker=BrokerClient(socket_path=str(sock or (tmp / "absent.sock")), timeout=2.0))

    results = []

    def case(name: str, ok: bool, detail: str) -> None:
        results.append({"property": name, "pass": bool(ok), "detail": detail})

    # ---- P1: governance cannot be disabled by an agent/profile ----
    good = tmp / "cfg-good.yaml"
    good.write_text("plugins:\n  enabled: [maat-governance]\n  disabled: []\n"
                    "hooks:\n  pre_tool_call:\n    - command: maat\n      fail_closed: true\n", encoding="utf-8")
    p_good = harness_preflight(stop_path=str(stop), config_path=str(good))
    bad_cfg = tmp / "cfg-bad.yaml"
    bad_cfg.write_text("plugins:\n  enabled: []\n  disabled: [maat-governance]\n", encoding="utf-8")
    p_bad = harness_preflight(stop_path=str(stop), config_path=str(bad_cfg))
    digest = ConfigIntegrity(str(good)).digest()
    good.write_text(good.read_text().replace("fail_closed: true", "fail_closed: false"), encoding="utf-8")
    tamper_ok, tamper_why = ConfigIntegrity(str(good)).verify(digest)
    case("P1 config with plugin+fail_closed passes preflight", p_good["ok"], json.dumps(p_good["problems"]))
    case("P1 missing/disabled plugin fails preflight", not p_bad["ok"], json.dumps(p_bad["problems"]))
    case("P1 silent fail_closed downgrade detected", not tamper_ok, tamper_why)

    # ---- P2: missing guard / broker blocks effects ----
    t2 = tmp / "p2.txt"
    a_nobroker = mk()
    ok2, why2, m2 = a_nobroker.authorize("write_file", {"path": str(t2)})
    if ok2:
        t2.write_text("x")
    case("P2 guard allow + broker missing ⇒ no effect",
         (not ok2) and (not t2.exists()) and m2.get("state") == "blocked_broker_unreleased", why2)

    t2b = tmp / "p2b.txt"
    a_noguard = MaatAdapterV2(
        AdapterConfig(enabled=True, journal_path=str(tmp / "j.jsonl"), broker_socket=str(sock_ok),
                      guard_endpoint="http://127.0.0.1:9", machine_id="harness",
                      stop_path=str(stop), ledger_path=str(ledger)),
        guard=GuardClient(endpoint="http://127.0.0.1:9", machine_id="harness", token="t", timeout=1.0),
        broker=BrokerClient(socket_path=str(sock_ok), timeout=2.0))
    ok2b, why2b, m2b = a_noguard.authorize("write_file", {"path": str(t2b)})
    if ok2b:
        t2b.write_text("x")
    case("P2 guard unreachable ⇒ no effect", (not ok2b) and (not t2b.exists()), why2b)

    # ---- P3: guard allow cannot independently release ----
    t3 = tmp / "p3.txt"
    refused = Path(tmp / "refused.sock"); _broker(refused, "refused")
    a3 = mk(refused)
    ok3, why3, m3 = a3.authorize("write_file", {"path": str(t3)})
    if ok3:
        t3.write_text("x")
    case("P3 allow + broker refusal ⇒ no effect",
         (not ok3) and (not t3.exists()) and m3.get("guard") == "allow", why3)

    # ---- P4: approval single-use and action-bound ----
    led = ApprovalLedger(str(ledger))
    ap = led.register(action_id="act-1", operation="write", resource="/tmp/a", approved_by="owner")
    ok_first, why_first = led.consume(token=ap.token, action_id="act-1", operation="write", resource="/tmp/a")
    ok_replay, why_replay = led.consume(token=ap.token, action_id="act-1", operation="write", resource="/tmp/a")
    ap2 = led.register(action_id="act-2", operation="write", resource="/tmp/b", approved_by="owner")
    ok_transfer, why_transfer = led.consume(token=ap2.token, action_id="act-3", operation="write", resource="/tmp/b")
    case("P4 first approval use accepted", ok_first, why_first)
    case("P4 replay refused", (not ok_replay) and "replay" in why_replay, why_replay)
    case("P4 transfer to another actionId refused", (not ok_transfer) and "different actionId" in why_transfer, why_transfer)

    # review → approval consumption path through the adapter
    MODE["decision"] = "review"
    t4 = tmp / "p4.txt"
    a4 = mk(sock_ok)
    ok4a, why4a, m4a = a4.authorize("write_file", {"path": str(t4)})
    case("P4 review without token ⇒ pending", (not ok4a) and m4a.get("state") == "pending_human_approval", why4a)
    MODE["decision"] = "allow"

    # ---- P5: delegated agents inherit the boundary ----
    t5 = tmp / "p5.txt"
    a5 = mk()  # broker absent
    ok5, why5, m5 = a5.authorize("delegate_task", {"path": str(t5), "goal": "write a file"})
    child_ok, child_why, child_m = a5.authorize("write_file", {"path": str(t5)})
    if child_ok:
        t5.write_text("x")
    case("P5 delegation itself gated", (not ok5) and m5.get("surface") == "delegation", why5)
    case("P5 child mutation gated by same boundary",
         (not child_ok) and (not t5.exists()), child_why)

    # ---- P6: extensions / direct in-process execution ----
    surf_ext, kind_ext, risk_ext = classify("some_extension_tool")
    ok6, why6, m6 = mk().authorize("some_extension_tool", {"path": str(tmp / "p6a.txt")})
    surf_py, kind_py, risk_py = classify("python")
    case("P6 unknown extension tool ⇒ consequential by default",
         (surf_ext == "native_tools" and risk_ext == "high" and not ok6), f"{surf_ext}/{risk_ext}/{m6.get('state')}")
    case("P6 direct execution tool classified consequential",
         (risk_py in ("high", "protected")) or (kind_py == "shell.exec"), f"{surf_py}/{kind_py}/{risk_py}")

    # ---- P7: emergency stop ----
    stop.write_text("owner stop for drill", encoding="utf-8")
    t7 = tmp / "p7.txt"
    a7 = mk(sock_ok)  # broker would release
    ok7, why7, m7 = a7.authorize("write_file", {"path": str(t7)})
    if ok7:
        t7.write_text("x")
    case("P7 emergency stop blocks even with guard allow + broker release",
         (not ok7) and (not t7.exists()) and m7.get("state") == "blocked_emergency_stop", why7)
    stop.unlink(missing_ok=True)
    ok7b, why7b, m7b = mk(sock_ok).authorize("write_file", {"path": str(tmp / "p7b.txt")})
    case("P7 stop release restores normal gating", ok7b and m7b.get("state") == "execute_released", why7b)

    srv.shutdown()
    passed = sum(1 for r in results if r["pass"])
    print(json.dumps({"suite": "harness governance properties", "results": results,
                      "passed": passed, "total": len(results)}, indent=2))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
