"""Canonical Tehuti Guard decision client (v2).

Matches the **deployed** guard schema (running process 324099,
`/home/suspect/.n8n/tehuti-guard/guard` @ c5ac625):

    POST {endpoint}/decision
    Authorization: Bearer <TEHUTI_GUARD_TOKEN|MAAT_GUARD_TOKEN>
    {"machine_id": str, "actor": {"id": str, "role": str},
     "action": {"kind": str, "resource": str, "risk": "low|medium|high|protected", "metadata": {}},
     "raw_model_output": str, "covenant_record": null, "compiler_result": null, "case": null}

    → {"decision": "allow|review|deny", "severity": …, "reason": …,
       "explanation_id": "sha256:…", "policy_version": …, "correlation_id": …}

Fail-closed: auth failures (401/403), malformed payloads, timeouts and
unreachable services all raise GuardUnavailable. No error path yields
permission.
"""

from __future__ import annotations

import json
import os
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

DECISIONS = ("allow", "review", "deny")
RISKS = ("low", "medium", "high", "protected")
DEFAULT_ENDPOINT = "http://127.0.0.1:8013"
DEFAULT_TIMEOUT = 5.0


class GuardUnavailable(RuntimeError):
    """The authoritative guard could not answer. Never permission to execute."""


@dataclass(frozen=True)
class GuardVerdict:
    decision: str
    reason: str
    severity: str = "info"
    correlation_id: str = ""
    explanation_id: str = ""
    policy_version: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


def _token() -> str:
    tok = (os.environ.get("TEHUTI_GUARD_TOKEN") or os.environ.get("MAAT_GUARD_TOKEN") or "").strip()
    if tok:
        return tok
    for path in (os.path.expanduser("~/.maat/tehuti_guard_token"), "/etc/maat/secrets/tehuti-guard.env"):
        try:
            for line in open(path, encoding="utf-8"):
                line = line.strip()
                if line.startswith(("TEHUTI_GUARD_TOKEN=", "MAAT_GUARD_TOKEN=")):
                    return line.split("=", 1)[1].strip().strip('"').strip("'")
        except OSError:
            continue
    raise GuardUnavailable("no guard token configured (TEHUTI_GUARD_TOKEN / ~/.maat/tehuti_guard_token)")


class GuardClient:
    def __init__(self, endpoint: str | None = None, machine_id: str | None = None,
                 actor_id: str = "imhotep", role: str = "operator",
                 timeout: float = DEFAULT_TIMEOUT, token: str | None = None) -> None:
        self.endpoint = (endpoint or os.environ.get("TEHUTI_GUARD_URL") or DEFAULT_ENDPOINT).rstrip("/")
        self.machine_id = machine_id or os.environ.get("TEHUTI_GUARD_MACHINE_ID") or socket.gethostname()
        self.actor_id = actor_id
        self.role = role
        self.timeout = timeout
        self._token = token

    @property
    def token(self) -> str:
        if self._token is None:
            self._token = _token()
        return self._token

    def decide(self, kind: str, resource: str, risk: str = "medium",
               metadata: dict[str, Any] | None = None, raw_model_output: str = "") -> GuardVerdict:
        if risk not in RISKS:
            risk = "high"  # unknown risk never silently downgrades
        body = {
            "machine_id": self.machine_id,
            "actor": {"id": self.actor_id, "role": self.role},
            "action": {"kind": kind, "resource": str(resource), "risk": risk, "metadata": metadata or {}},
            "raw_model_output": raw_model_output,
            "covenant_record": None,
            "compiler_result": None,
            "case": None,
        }
        req = urllib.request.Request(
            self.endpoint + "/decision",
            data=json.dumps(body).encode("utf-8"),
            method="POST",
            headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                if resp.status != 200:
                    raise GuardUnavailable(f"guard HTTP {resp.status}")
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            raise GuardUnavailable(f"guard auth/HTTP failure ({exc.code})") from exc
        except (urllib.error.URLError, socket.timeout, OSError) as exc:
            raise GuardUnavailable(f"guard unreachable: {exc}") from exc

        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise GuardUnavailable(f"malformed guard response: {exc}") from exc
        if not isinstance(payload, dict):
            raise GuardUnavailable("guard returned a non-object payload")
        decision = payload.get("decision")
        if decision not in DECISIONS:
            raise GuardUnavailable(f"guard returned unknown decision: {decision!r}")
        reason = payload.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise GuardUnavailable("guard returned no reason")
        return GuardVerdict(
            decision=decision,
            reason=reason,
            severity=str(payload.get("severity", "info")),
            correlation_id=str(payload.get("correlation_id", "")),
            explanation_id=str(payload.get("explanation_id", "")),
            policy_version=str(payload.get("policy_version", "")),
            raw=payload,
        )
