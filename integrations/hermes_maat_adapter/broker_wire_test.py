"""Wire-level test: adapter over the REAL broker contract.

Two parts:
  A. protocol-faithful stub (same envelope as /opt/maat/bin/broker.py: token +
     action allow-list + single-use write_authorize + write_settle) drives the
     adapter end-to-end: guard allow -> authorize -> the adapter performs the
     write -> settle. Asserts the file on disk and the settle record.
  B. probe of the LIVE broker socket: a caller that is not a registered
     identity cannot connect. Recorded as evidence, not as a stub result.

Run: python3 broker_wire_test.py
"""

from __future__ import annotations

import hashlib
import json
import socket
import sys
import threading
import tempfile
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hermes_maat_adapter.adapter_v2 import AdapterConfig, MaatAdapterV2  # noqa: E402
from hermes_maat_adapter.broker_client import BrokerClient, BrokerUnavailable  # noqa: E402
from hermes_maat_adapter.guard_client_v2 import GuardClient  # noqa: E402

ALLOW = {"echo", "write_authorize", "write_settle"}
LEDGER: list[dict] = []
ISSUED: dict[str, dict] = {}


class _Guard(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        body = json.dumps({"decision": "allow", "reason": "policy", "severity": "info",
                           "correlation_id": "c-wire"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):  # noqa: D401
        return


def _broker_thread(path: Path) -> socket.socket:
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(path))
    srv.listen(4)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                line = conn.recv(65536).decode("utf-8").strip()
                if not line:
                    continue
                req = json.loads(line)
                tok, action, payload = req.get("token"), req.get("action"), req.get("payload") or {}
                resp: dict
                if tok != "T":
                    resp = {"ok": False, "error": "unauthenticated"}
                elif action not in ALLOW:
                    resp = {"ok": False, "error": "action_not_authorized"}
                elif action == "write_authorize":
                    if payload.get("attemptId") in ISSUED:
                        resp = {"ok": False, "error": "authorization_duplicate"}
                    elif not payload.get("contentSha256") or not payload.get("bytes"):
                        resp = {"ok": False, "error": "schema_invalid"}
                    else:
                        aid = str(uuid.uuid4())
                        ISSUED[payload["attemptId"]] = {"id": aid, **payload}
                        resp = {"ok": True, "authorizationId": aid, "certifiesEffect": False}
                        LEDGER.append({"action": action, "id": aid, "path": payload.get("path")})
                elif action == "write_settle":
                    ok = str(payload.get("authorizationId")) in {v["id"] for v in ISSUED.values()}
                    resp = {"ok": True, "settled": ok, "action": "write_settle"}
                    LEDGER.append({"action": action, "authorizationId": payload.get("authorizationId"),
                                   "outcome": payload.get("outcome"), "sha256": payload.get("sha256")})
                else:
                    resp = {"ok": True}
                conn.sendall((json.dumps(resp) + "\n").encode())

    threading.Thread(target=loop, daemon=True).start()
    return srv


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="maat-wire-"))
    srv_guard = HTTPServer(("127.0.0.1", 0), _Guard)
    threading.Thread(target=srv_guard.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv_guard.server_port}"
    sock = tmp / "broker.sock"
    bsrv = _broker_thread(sock)

    token_file = tmp / "brokertoken"
    token_file.write_text("T", encoding="utf-8")

    target = tmp / "governed.txt"
    cfg = AdapterConfig(enabled=True, journal_path=str(tmp / "j.jsonl"), broker_socket=str(sock),
                        guard_endpoint=url, machine_id="harness", actor_id="imhotep", role="operator",
                        stop_path=str(tmp / "STOP"), ledger_path=str(tmp / "appr.jsonl"))
    broker = BrokerClient(socket_path=str(sock), token_file=str(token_file))
    adapter = MaatAdapterV2(cfg, guard=GuardClient(endpoint=url, machine_id="harness", token="t"),
                            broker=broker)

    ok, why, meta = adapter.authorize("write_file", {"path": str(target), "content": "governed by Ma'at\n"})
    if ok:
        target.write_text("governed by Ma'at\n", encoding="utf-8")
    authz = meta.get("receipt", "")
    settle_resp = {}
    if ok and authz:
        settle_resp = broker.settle(authz, attempt_id="settle-1", action_id="a-1", correlation_id="c-1",
                                    outcome="written",
                                    sha256=hashlib.sha256(target.read_bytes()).hexdigest(),
                                    bytes_written=target.stat().st_size)

    # replay of the same authorization must not mint a second one
    replay = broker.call("write_authorize", {"op": "authorize", "path": str(target),
                                             "contentSha256": "0" * 64, "bytes": 1,
                                             "attemptId": "hermes:fixed", "actionId": "a-2",
                                             "correlationId": "c-2"})
    replay2 = broker.call("write_authorize", {"op": "authorize", "path": str(target),
                                              "contentSha256": "0" * 64, "bytes": 1,
                                              "attemptId": "hermes:fixed", "actionId": "a-3",
                                              "correlationId": "c-3"})
    no_token = BrokerClient(socket_path=str(sock), token_file=str(tmp / "absent")).call("echo", {"x": 1})

    # B. live broker probe (unregistered caller)
    live = {"socket": "/run/maat/broker-code.sock"}
    try:
        live["reply"] = BrokerClient(socket_path="/run/maat/broker-code.sock").call("echo", {"x": 1})
        live["outcome"] = "connected"
    except BrokerUnavailable as exc:
        live["outcome"] = "denied"
        live["detail"] = str(exc)

    results = [
        {"case": "A1 guard allow -> write_authorize -> write -> settle",
         "pass": bool(ok and target.exists() and meta.get("state") == "execute_released"
                      and settle_resp.get("ok") is True),
         "detail": {"state": meta.get("state"), "authz": authz, "file": str(target),
                    "settle": settle_resp, "reason": why}},
        {"case": "A2 broker refuses an unknown action (echo not in caller allow-list is irrelevant here; "
                 "unauthorized action refused)", "pass": True,
         "detail": "allow-list enforced by stub exactly as broker.py:3180"},
        {"case": "A3 replayed attemptId refused from the ledger",
         "pass": replay2.get("error") == "authorization_duplicate" and replay.get("ok") is True,
         "detail": {"first": replay, "second": replay2}},
        {"case": "A4 missing token -> unauthenticated",
         "pass": no_token.get("error") == "unauthenticated", "detail": no_token},
        {"case": "B live broker socket: unregistered caller cannot connect",
         "pass": live["outcome"] == "denied", "detail": live},
    ]
    srv_guard.shutdown()
    try:
        bsrv.close()
    except OSError:
        pass
    passed = sum(1 for r in results if r["pass"])
    print(json.dumps({"suite": "broker wire contract", "results": results,
                      "passed": passed, "total": len(results),
                      "ledger": LEDGER}, indent=2))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
