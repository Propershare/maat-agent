"""Client for the authoritative Tehuti Guard HTTP v1 decision endpoint.

This mirrors `packages/coding-agent/src/governance/tehuti-guard-http.ts`
(`TehutiGuardHttpAdapter`): POST {endpoint}/decision with a bearer token, a
machine id, and an actor/action/resource/params payload; the response must
carry a valid `decision` and a `reason`.

Fail-closed contract: every error path raises `GuardUnavailable` (or returns a
deny verdict), never an allow. A missing token, a non-200, a malformed body, a
timeout, or an unknown decision string is *not* permission to execute.
"""

from __future__ import annotations

import json
import os
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

DECISIONS = ("allow", "deny", "escalate", "require_approval", "review")
DEFAULT_ENDPOINT = "http://127.0.0.1:8013"
DEFAULT_TIMEOUT = 5.0


class GuardUnavailable(RuntimeError):
    """Raised when the authoritative guard cannot answer a decision request."""


@dataclass(frozen=True)
class Verdict:
    decision: str
    reason: str
    allowed: bool
    raw: dict[str, Any]

    @classmethod
    def from_wire(cls, payload: dict[str, Any]) -> "Verdict":
        decision = payload.get("decision")
        if not isinstance(decision, str) or decision not in DECISIONS:
            raise GuardUnavailable(f"guard returned invalid decision: {decision!r}")
        reason = payload.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise GuardUnavailable("guard returned no reason")
        return cls(decision=decision, reason=reason, allowed=decision == "allow", raw=payload)


def _read_token() -> str:
    """Token source order: explicit env, then the Ma'at key file (0600)."""
    tok = (os.environ.get("TEHUTI_GUARD_TOKEN") or "").strip()
    if tok:
        return tok
    for path in (
        os.path.expanduser("~/.maat/tehuti_guard_token"),
        "/etc/maat/secrets/tehuti-guard.env",
    ):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line.startswith("TEHUTI_GUARD_TOKEN="):
                        return line.split("=", 1)[1].strip().strip('"').strip("'")
        except OSError:
            continue
    raise GuardUnavailable("no Tehuti Guard token available")


class GuardClient:
    """Authoritative decision client. Fails closed by construction."""

    def __init__(
        self,
        endpoint: str | None = None,
        machine_id: str | None = None,
        actor_id: str = "imhotep",
        role: str = "operator",
        timeout: float = DEFAULT_TIMEOUT,
        token: str | None = None,
    ) -> None:
        self.endpoint = (endpoint or os.environ.get("TEHUTI_GUARD_URL") or DEFAULT_ENDPOINT).rstrip("/")
        self.machine_id = machine_id or os.environ.get("TEHUTI_GUARD_MACHINE_ID") or socket.gethostname()
        self.actor_id = actor_id
        self.role = role
        self.timeout = timeout
        self._token = token

    @property
    def token(self) -> str:
        if self._token is None:
            self._token = _read_token()
        return self._token

    def decide(self, action: str, resource: str, params: dict[str, Any] | None = None) -> Verdict:
        body = {
            "machine_id": self.machine_id,
            "actor": {"id": self.actor_id, "role": self.role},
            "action": action,
            "resource": resource,
            "params": params or {},
        }
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint + "/decision",
            data=data,
            method="POST",
            headers={
                "Authorization": "Bearer " + self.token,
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
        except (urllib.error.URLError, urllib.error.HTTPError, socket.timeout, OSError) as exc:
            raise GuardUnavailable(f"guard unreachable: {exc}") from exc
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise GuardUnavailable(f"guard returned non-JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise GuardUnavailable("guard returned a non-object payload")
        return Verdict.from_wire(payload)
