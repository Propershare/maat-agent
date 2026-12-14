"""Broker client — the REAL wire contract of the certified Ma'at broker.

Verified by reading the running implementation (`/opt/maat/bin/broker.py`,
152,900 B; repo copy `native-runtime/containment/bin/broker.py`), not the TS
`SideEffectBroker` sketch:

  framing   one JSON object per line in, one JSON object per line out
            (:3261 `line = self.rfile.readline()`; :3258 `json.dumps(resp)+"\n"`)
  envelope  {"token": <caller token>, "action": <allow-listed action>, "payload": {...}}
            (:3173 `tok = req.get("token")`; :3179 `action = req.get("action")`)
  auth      unknown/absent token   -> {"ok": false, "error": "unauthenticated"}       (:3177)
            action not allow-listed -> {"ok": false, "error": "action_not_authorized"} (:3182)

The governed write path is two steps — not a single "release":

  "write_authorize"  payload {op:"authorize"|"write", path, contentSha256, bytes,
                              overwrite, attemptId, actionId, correlationId}
                     mints ONE single-use authorization for these exact bytes and
                     performs NO write (:2728); a repeated attemptId is refused from
                     the durable ledger (:2784).
  "write_settle"     payload {op:"settle"|"commit", authorizationId, attemptId,
                              actionId, correlationId, outcome, sha256, bytes,
                              mode, uid, gid, nlink}
                     burns the authorization exactly once (:2954); `certifiesEffect`
                     is false — the broker certifies no effect, verification is a
                     separate organ.

Live facts (2026-12-14, this host):
  * brokers run as `maat-gov`: maat-broker@code|ka2|legal|orch, sockets
    /var/lib/maat/broker/<agent>/run/broker.sock mode 0660 maat-gov:maat-<agent>,
    symlinked at /run/maat/broker-<agent>.sock
  * caller allow-list for `code`: echo, model_infer, observe.exec, write_file,
    write_authorize, write_settle — there is NO generic shell / external-API action,
    so those consequence classes have no release path and are denied by construction.
  * a caller that is not a registered identity cannot even connect
    (PermissionError from the socket mode): Hermes is not registered yet.

This module never falls back to direct execution: any failure raises
`BrokerUnavailable`, which the adapter turns into a block.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import uuid
from dataclasses import dataclass
from typing import Any

DEFAULT_SOCKET = "/run/maat/broker-code.sock"
WRITE_OPERATIONS = frozenset({"write", "file_write", "write_file"})


class BrokerUnavailable(RuntimeError):
    """No authoritative release — execution must not proceed."""


@dataclass(frozen=True)
class Release:
    released: bool
    receipt_id: str = ""
    attempt_id: str = ""      # the attemptId this authorization is bound to
    status: str = ""          # write_authorized | effect_invoked | denied
    reason: str = ""
    raw: dict[str, Any] | None = None


def _socket_path(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    env = os.environ.get("MAAT_BROKER_SOCKET")
    if env:
        return env
    return DEFAULT_SOCKET


def _read_token(token_file: str | None = None) -> str:
    path = token_file or os.environ.get("MAAT_BROKER_TOKEN_FILE") or ""
    if path:
        try:
            with open(os.path.expanduser(path), encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError:
            return ""
    return os.environ.get("MAAT_BROKER_TOKEN", "").strip()


class BrokerClient:
    """Line-JSON Unix-socket client for the certified broker."""

    def __init__(self, socket_path: str | None = None, timeout: float = 5.0,
                 token_file: str | None = None) -> None:
        self._explicit = socket_path
        self.token_file = token_file
        self.timeout = timeout

    # ---- wire -------------------------------------------------------------
    def call(self, action: str, payload: Any) -> dict[str, Any]:
        path = _socket_path(self._explicit)
        request = {"token": _read_token(self.token_file), "action": action, "payload": payload}
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(self.timeout)
                s.connect(path)
                s.sendall((json.dumps(request) + "\n").encode("utf-8"))
                chunks: list[bytes] = []
                while True:
                    buf = s.recv(65536)
                    if not buf:
                        break
                    chunks.append(buf)
                    if b"\n" in buf:
                        break
        except (socket.timeout, OSError) as exc:
            raise BrokerUnavailable(f"broker IPC failed at {path}: {exc}") from exc
        try:
            resp = json.loads(b"".join(chunks).decode("utf-8").strip() or "{}")
        except (ValueError, UnicodeDecodeError) as exc:
            raise BrokerUnavailable(f"malformed broker response: {exc}") from exc
        if not isinstance(resp, dict):
            raise BrokerUnavailable("broker returned a non-object payload")
        return resp

    # ---- governed write: authorization (then settle after the write) ------
    def release(self, *, action_id: str, correlation_id: str, actor_id: str,
                operation: str, resource: str, params: dict[str, Any] | None = None,
                guard_correlation_id: str = "", attempt_id: str | None = None) -> Release:
        params = params if isinstance(params, dict) else {}
        if operation not in WRITE_OPERATIONS:
            return Release(released=False,
                           reason=f"no broker action for operation '{operation}' "
                                  f"(certified broker authorises file writes only)")
        path = str(resource or params.get("path") or "")
        if not path:
            return Release(released=False, reason="no destination path")
        content = params.get("content")
        blob = content.encode("utf-8") if isinstance(content, str) else b""
        body = {
            "op": "authorize",
            "path": path,
            "contentSha256": hashlib.sha256(blob).hexdigest(),
            "bytes": max(1, len(blob)),
            "overwrite": bool(params.get("overwrite", os.path.exists(os.path.expanduser(path)))),
            "attemptId": attempt_id or f"hermes:{action_id}:{uuid.uuid4().hex[:8]}",
            "actionId": action_id,
            "correlationId": correlation_id,
        }
        resp = self.call("write_authorize", body)
        # legacy/contract-stub shape (used by the property matrix) stays readable
        if resp.get("released") is True or resp.get("claimed") is True:
            return Release(released=True, receipt_id=str(resp.get("receiptId") or ""),
                           status=str(resp.get("status") or "effect_invoked"), raw=resp)
        # real reply shape: {"ok": true, "result": {"authorization": {...}}}
        result = resp.get("result") if isinstance(resp.get("result"), dict) else {}
        authorization = result.get("authorization") if isinstance(result.get("authorization"), dict) else {}
        authz = (authorization.get("authorizationId") or resp.get("authorizationId")
                 or resp.get("authorization_id"))
        if resp.get("ok") is True and authz:
            return Release(released=True, receipt_id=str(authz), attempt_id=str(body["attemptId"]),
                           status="write_authorized", raw=resp)
        return Release(released=False,
                       reason=str(resp.get("error") or resp.get("detail") or "broker refused"),
                       raw=resp)

    def settle(self, authorization_id: str, *, attempt_id: str, action_id: str,
               correlation_id: str, outcome: str = "written", sha256: str = "",
               bytes_written: int = 0, mode: int = 0o644, uid: int = 0, gid: int = 0,
               nlink: int = 1) -> dict[str, Any]:
        return self.call("write_settle", {
            "op": "settle", "authorizationId": authorization_id, "attemptId": attempt_id,
            "actionId": action_id, "correlationId": correlation_id, "outcome": outcome,
            "sha256": sha256, "bytes": bytes_written, "mode": mode, "uid": uid,
            "gid": gid, "nlink": nlink,
        })
