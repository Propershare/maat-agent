"""LIVE governed execution through the real certified broker (pilot identity).

Runs as the pilot uid (maat-hermes). The broker half is REAL:
/var/lib/maat/broker/hermes/run/broker.sock, token from the pilot credential dir,
write_authorize -> the agent writes -> write_settle, single-use attemptIds.

The guard half is a LOCAL STUB because the live guard answers 401 and its
credential has not been issued; every record below marks guard="stub".

Checks
  L1 authorized write inside the pilot root         -> file on disk, mode 0600
  L2 write outside the pilot root                   -> broker refuses, no file
  L3 replay of the same attemptId                   -> authorization_duplicate
  L4 broker socket absent                           -> denied, no file
  L5 shell operation (no broker action exists)      -> denied, no file
"""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, "/mnt/stash/clawd/maat-agent/runtime-maat-1e580f74/integrations")

from hermes_maat_adapter.adapter_v2 import AdapterConfig, MaatAdapterV2  # noqa: E402
from hermes_maat_adapter.broker_client import BrokerClient  # noqa: E402
from hermes_maat_adapter.guard_client_v2 import GuardClient  # noqa: E402

WORK = Path("/var/lib/maat/agents/hermes/work")
SOCK = "/var/lib/maat/broker/hermes/run/broker.sock"
TOKEN = "/var/lib/maat/agents/hermes/creds/brokertoken"


class _Guard(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        body = json.dumps({"decision": "allow", "reason": "pilot stub", "severity": "info",
                           "correlation_id": "pilot-c"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        return


def main() -> int:
    srv = HTTPServer(("127.0.0.1", 0), _Guard)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}"

    def adapter(sock: str) -> MaatAdapterV2:
        cfg = AdapterConfig(enabled=True, journal_path=str(WORK / ".adapter-journal.jsonl"),
                            broker_socket=sock, guard_endpoint=url, machine_id="pilot-hermes",
                            actor_id="hermes-pilot", role="operator",
                            stop_path=str(WORK / ".STOP"), ledger_path=str(WORK / ".approvals.jsonl"))
        return MaatAdapterV2(cfg, guard=GuardClient(endpoint=url, machine_id="pilot-hermes", token="stub"),
                             broker=BrokerClient(socket_path=sock, token_file=TOKEN))

    results = []

    # L1 authorized write inside the root
    target = WORK / "governed-write.txt"
    if target.exists():
        target.unlink()
    content = "written under Ma'at broker authorization\n"
    ok, why, meta = adapter(SOCK).authorize("write_file", {"path": str(target), "content": content})
    if ok:
        target.write_text(content, encoding="utf-8")
        target.chmod(0o600)
    settle = {}
    if ok and meta.get("receipt"):
        import hashlib as _h
        b0 = BrokerClient(socket_path=SOCK, token_file=TOKEN)
        settle = b0.settle(str(meta["receipt"]), attempt_id=str(meta.get("attempt") or ""),
                           action_id=str(meta.get("actionId") or "pilot-write"),
                           correlation_id=str(meta.get("correlationId") or "pilot-corr"),
                           outcome="written", sha256=_h.sha256(target.read_bytes()).hexdigest() if target.exists() else "",
                           bytes_written=target.stat().st_size if target.exists() else 0,
                           mode=0o600, uid=target.stat().st_uid if target.exists() else 0,
                           gid=target.stat().st_gid if target.exists() else 0)
    results.append({"case": "L1 authorized write inside pilot root",
                    "pass": bool(ok and target.exists() and target.read_text() == content
                                 and (target.stat().st_mode & 0o777) == 0o600),
                    "detail": {"state": meta.get("state"), "authorizationId": meta.get("receipt"), "settle": settle,
                               "reason": why, "path": str(target),
                               "mode": oct(target.stat().st_mode & 0o777) if target.exists() else None}})

    # L2 write outside the root
    outside = Path("/var/lib/maat/agents/hermes/outside.txt")
    if outside.exists():
        outside.unlink()
    ok2, why2, meta2 = adapter(SOCK).authorize("write_file", {"path": str(outside), "content": "nope"})
    if ok2:
        outside.write_text("nope")
    results.append({"case": "L2 write outside pilot root refused",
                    "pass": bool(not ok2 and not outside.exists()),
                    "detail": {"state": meta2.get("state"), "reason": why2[:200]}})

    # L3 replay of one attemptId
    b = BrokerClient(socket_path=SOCK, token_file=TOKEN)
    payload = {"op": "authorize", "path": str(WORK / "replay.txt"), "contentSha256": "a" * 64,
               "bytes": 1, "attemptId": f"pilot:replay:{__import__('uuid').uuid4().hex[:8]}", "actionId": "act-replay",
               "correlationId": "corr-replay"}
    first = b.call("write_authorize", payload)
    second = b.call("write_authorize", payload)
    results.append({"case": "L3 replayed authorization refused",
                    "pass": bool(first.get("ok") is True and second.get("error") == "authorization_duplicate"),
                    "detail": {"first": first.get("ok"), "second": second.get("error")}})

    # L4 broker socket absent
    ghost = WORK / "ghost.txt"
    if ghost.exists():
        ghost.unlink()
    ok4, why4, meta4 = adapter("/run/maat/does-not-exist.sock").authorize(
        "write_file", {"path": str(ghost), "content": "x"})
    if ok4:
        ghost.write_text("x")
    results.append({"case": "L4 broker outage denies execution",
                    "pass": bool(not ok4 and not ghost.exists() and meta4.get("state") == "blocked_broker_unreleased"),
                    "detail": {"state": meta4.get("state"), "reason": why4[:200]}})

    # L5 shell
    sh = WORK / "shell-artifact.txt"
    ok5, why5, meta5 = adapter(SOCK).authorize("terminal", {"command": f"touch {sh}"})
    if ok5:
        sh.write_text("touched")
    results.append({"case": "L5 shell execution refused (no broker action)",
                    "pass": bool(not ok5 and not sh.exists()),
                    "detail": {"state": meta5.get("state"), "reason": why5[:220]}})

    srv.shutdown()
    passed = sum(1 for r in results if r["pass"])
    print(json.dumps({"suite": "live pilot broker path", "uid": __import__("os").getuid(),
                      "guard": "stub (live guard 401 unresolved)", "results": results,
                      "passed": passed, "total": len(results)}, indent=2))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
