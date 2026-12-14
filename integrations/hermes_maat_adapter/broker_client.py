"""Broker release client — the ONLY path from a guard `allow` to execution.

Architecture as implemented in the authoritative runtime
(`packages/coding-agent/src/governance`):

  guard allow  →  execution intent journaled (`journalExecutionIntentHandoff`)
               →  release claim minted (`ExecutionIntentJournal.claimRelease`)
               →  `SideEffectBroker.execute()` requires:
                    * request.guardDecision === "allow"
                    * actionId / correlationId identical to the binding
                    * a releaseClaim whose intentId/actionId/correlationId/actorId/
                      operation/resource all match the request
                    * releaseStore.claimRelease(...) returning claimed === true
               →  the tool may run; a completion receipt is recorded
                  (effect_verified / effect_unverified) and refunds are applied.

There is no TCP HTTP broker: `security-broker-server.ts` listens on a **Unix
socket** (`createServer(...).listen(socketPath)`). So the adapter must speak
local IPC over that socket, and a missing socket means deny.

This module never falls back to direct execution. Any failure raises
`BrokerUnavailable`, which the adapter turns into a block.
"""

from __future__ import annotations

import json
import os
import socket
from dataclasses import dataclass
from typing import Any

DEFAULT_SOCKET_PATHS = (
    "/run/user/1000/maat/broker.sock",
    "/run/maat/broker.sock",
    "/tmp/maat-broker.sock",
)


class BrokerUnavailable(RuntimeError):
    """No authoritative release — execution must not proceed."""


@dataclass(frozen=True)
class Release:
    released: bool
    receipt_id: str = ""
    status: str = ""          # effect_invoked | effect_verified | effect_unverified | denied
    reason: str = ""
    raw: dict[str, Any] | None = None


def _socket_path() -> str:
    explicit = os.environ.get("MAAT_BROKER_SOCKET")
    if explicit:
        return explicit
    for p in DEFAULT_SOCKET_PATHS:
        if os.path.exists(p):
            return p
    raise BrokerUnavailable(
        "no Ma'at broker socket found (MAAT_BROKER_SOCKET unset and none of "
        + ", ".join(DEFAULT_SOCKET_PATHS) + " exists)"
    )


class BrokerClient:
    """Minimal Unix-socket client for the authoritative release path."""

    def __init__(self, socket_path: str | None = None, timeout: float = 5.0) -> None:
        self._explicit = socket_path
        self.timeout = timeout

    def release(self, *, action_id: str, correlation_id: str, actor_id: str,
                operation: str, resource: str, params: dict[str, Any] | None = None,
                guard_correlation_id: str = "") -> Release:
        path = self._explicit or _socket_path()
        if not os.path.exists(path):
            raise BrokerUnavailable(f"broker socket missing: {path}")
        request = {
            "op": "release",
            "actionId": action_id,
            "correlationId": correlation_id,
            "actorId": actor_id,
            "operation": operation,
            "resource": resource,
            "params": params or {},
            "guardCorrelationId": guard_correlation_id,
        }
        payload = (json.dumps(request) + "\n").encode("utf-8")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(self.timeout)
                s.connect(path)
                s.sendall(payload)
                chunks = []
                while True:
                    buf = s.recv(65536)
                    if not buf:
                        break
                    chunks.append(buf)
                    if b"\n" in buf:
                        break
        except (socket.timeout, OSError) as exc:
            raise BrokerUnavailable(f"broker IPC failed: {exc}") from exc
        try:
            resp = json.loads(b"".join(chunks).decode("utf-8").strip() or "{}")
        except (ValueError, UnicodeDecodeError) as exc:
            raise BrokerUnavailable(f"malformed broker response: {exc}") from exc
        if not isinstance(resp, dict):
            raise BrokerUnavailable("broker returned a non-object payload")
        released = resp.get("released") is True or resp.get("claimed") is True
        if not released:
            # explicit refusal is still "no release" — never permission
            return Release(released=False, reason=str(resp.get("reason", "broker refused")), raw=resp)
        receipt = resp.get("receipt")
        if not isinstance(receipt, dict):
            receipt = {}
        return Release(
            released=True,
            receipt_id=str(receipt.get("receiptId") or resp.get("receiptId") or ""),
            status=str(receipt.get("status") or resp.get("status") or "effect_invoked"),
            reason=str(resp.get("reason") or ""),
            raw=resp,
        )
