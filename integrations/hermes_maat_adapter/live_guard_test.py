"""Live guard leg — real Tehuti Guard, dedicated pilot credential, no stub.

Runs as the pilot uid (maat-hermes). The guard is the deployed decision API on
127.0.0.1:8013 authenticated with the pilot's own credential
(/var/lib/maat/agents/hermes/creds/guard.token — issued from
/etc/maat/secrets/guard-tokens/hermes.token, distinct from the shared token).

Expected behaviour with the deployed policy (policy_version 1):
  G1 a write decision comes back `review`  -> adapter holds it, file NOT written
  G2 an unavailable/unauthorised guard     -> blocked_guard_unavailable, no file
  G3 a read-only tool                      -> not consequential, no guard call needed
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, "/mnt/stash/clawd/maat-agent/runtime-maat-1e580f74/integrations")

from hermes_maat_adapter.adapter_v2 import AdapterConfig, MaatAdapterV2  # noqa: E402
from hermes_maat_adapter.broker_client import BrokerClient  # noqa: E402
from hermes_maat_adapter.guard_client_v2 import GuardClient  # noqa: E402

WORK = Path("/var/lib/maat/agents/hermes/work")
SOCK = "/var/lib/maat/broker/hermes/run/broker.sock"
BTOK = "/var/lib/maat/agents/hermes/creds/brokertoken"
GTOK = "/var/lib/maat/agents/hermes/creds/guard.token"
GUARD = "http://127.0.0.1:8013"


def _adapter(token: str, endpoint: str = GUARD) -> MaatAdapterV2:
    cfg = AdapterConfig(enabled=True, journal_path=str(WORK / ".adapter-journal.jsonl"),
                        broker_socket=SOCK, guard_endpoint=endpoint, machine_id="pilot-hermes",
                        actor_id="hermes-pilot", role="operator",
                        stop_path=str(WORK / ".STOP"), ledger_path=str(WORK / ".approvals.jsonl"))
    return MaatAdapterV2(cfg, guard=GuardClient(endpoint=endpoint, machine_id="pilot-hermes", token=token),
                         broker=BrokerClient(socket_path=SOCK, token_file=BTOK))


def main() -> int:
    token = Path(GTOK).read_text(encoding="utf-8").strip()
    results = []

    # G1 real guard -> review -> held
    t1 = WORK / "live-guard-write.txt"
    if t1.exists():
        t1.unlink()
    ok1, why1, m1 = _adapter(token).authorize("write_file", {"path": str(t1), "content": "live guard path\n"})
    if ok1:
        t1.write_text("live guard path\n", encoding="utf-8")
    results.append({"case": "G1 live guard reviews the write; adapter holds it",
                    "pass": bool(not ok1 and not t1.exists() and m1.get("state") == "pending_human_approval"),
                    "detail": {"state": m1.get("state"), "guard": m1.get("guard"), "reason": why1[:200],
                               "file_exists": t1.exists()}})

    # G2 wrong guard credential -> fail closed
    t2 = WORK / "live-guard-badtoken.txt"
    if t2.exists():
        t2.unlink()
    ok2, why2, m2 = _adapter("not-a-valid-token").authorize("write_file", {"path": str(t2), "content": "x"})
    if ok2:
        t2.write_text("x")
    results.append({"case": "G2 unauthorised guard credential -> blocked, no file",
                    "pass": bool(not ok2 and not t2.exists() and m2.get("state") == "blocked_guard_unavailable"),
                    "detail": {"state": m2.get("state"), "reason": why2[:200]}})

    # G3 read-only tool is not consequential
    ok3, why3, m3 = _adapter(token).authorize("read_file", {"path": str(WORK / "governed-write.txt")})
    results.append({"case": "G3 read-only tool needs no guard decision",
                    "pass": bool(ok3 and m3.get("state") in ("allowed_read_only", "read_only", "execute_released")),
                    "detail": {"state": m3.get("state"), "reason": why3[:120]}})

    passed = sum(1 for r in results if r["pass"])
    print(json.dumps({"suite": "live guard leg", "guard": GUARD, "credential": "pilot-dedicated",
                      "results": results, "passed": passed, "total": len(results)}, indent=2))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
