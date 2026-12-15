"""Harness-level enforcement primitives for the Ma'at adapter.

These exist because three measured facts make an in-agent check insufficient:

1. Hermes' shell-hook path is **fail-open** by default (`agent/shell_hooks.py:148`,
   `fail_closed: bool = False`), and nothing in the live profiles sets
   `fail_closed` at all.
2. A profile's `config.yaml` is **writable by the agent user** (measured: yes),
   so an agent can remove itself from `plugins.enabled` or add itself to
   `plugins.disabled`.
3. A python plugin that raises is not a block: the dispatcher collects results
   and only an explicit `{"action": "block"}` stops a tool.

So enforcement has to be anchored outside the agent's reach and checked at the
harness boundary. This module provides the three anchors:

  * EmergencyStop  — a control file owned by the operator; presence ⇒ deny all.
  * ApprovalLedger — single-use, action-bound approval tokens; no replay, no
                     transfer between actionIds.
  * ConfigIntegrity — verifies the profile's governance-relevant config against
                     an operator-held digest, so a silent edit is detected.

None of these is a governance framework: they are small checks the adapter
calls before it can ever reach the broker.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_STOP = "/run/maat/GOVERNANCE-STOP"
DEFAULT_LEDGER = "~/.maat/approvals.jsonl"


class EmergencyStop:
    """Presence of the operator's stop file denies every new governed mutation."""

    def __init__(self, path: str = DEFAULT_STOP) -> None:
        self.path = Path(path)

    def engaged(self) -> bool:
        return self.path.exists()

    def reason(self) -> str:
        if not self.engaged():
            return ""
        try:
            text = self.path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            text = ""
        return f"emergency stop engaged at {self.path}" + (f": {text}" if text else "")


@dataclass(frozen=True)
class Approval:
    token: str
    action_id: str
    operation: str
    resource: str
    approved_by: str
    expires_at: float
    consumed_at: float | None = None


class ApprovalLedger:
    """Append-only approval store.

    An approval is valid for exactly one (action_id, operation, resource) triple,
    exactly once, before its expiry. A replayed token, a token presented for a
    different actionId, or an expired token is refused.

    action_id="" or "*" is an operator *pre-approval*: it binds to the actionId
    of the first action that consumes it, so an operator can authorise a
    specific operation+resource before the agent knows its actionId. The binding
    is recorded in the consume row, so the token stays single-use and cannot be
    transferred to another action.
    """

    def __init__(self, path: str = DEFAULT_LEDGER) -> None:
        self.path = Path(os.path.expanduser(path))
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _rows(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    def register(self, *, action_id: str, operation: str, resource: str,
                 approved_by: str, ttl_seconds: int = 900) -> Approval:
        token = hashlib.sha256(f"{action_id}:{operation}:{resource}:{time.time_ns()}".encode()).hexdigest()[:32]
        row = {"record": "grant", "token": token, "action_id": action_id, "operation": operation,
               "resource": resource, "approved_by": approved_by,
               "expires_at": time.time() + ttl_seconds, "ts": time.time()}
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")
        return Approval(token=token, action_id=action_id, operation=operation,
                        resource=resource, approved_by=approved_by,
                        expires_at=row["expires_at"])

    def consume(self, *, token: str, action_id: str, operation: str, resource: str) -> tuple[bool, str]:
        """Mark a token used. Returns (ok, reason). Never mutates on failure."""
        rows = self._rows()
        grants = [r for r in rows if r.get("record") == "grant" and r.get("token") == token]
        if not grants:
            return False, "approval token unknown"
        grant = grants[0]
        if any(r.get("record") == "consume" and r.get("token") == token for r in rows):
            return False, "approval token already consumed (replay refused)"
        bound = grant.get("action_id")
        if bound not in ("", "*", None) and bound != action_id:
            return False, "approval bound to a different actionId (transfer refused)"
        if grant.get("operation") != operation or grant.get("resource") != resource:
            return False, "approval bound to different operation/resource"
        if float(grant.get("expires_at", 0)) < time.time():
            return False, "approval expired"
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"record": "consume", "token": token, "action_id": action_id,
                                 "operation": operation, "resource": resource,
                                 "ts": time.time()}) + "\n")
        return True, "approval consumed"


class ConfigIntegrity:
    """Detects silent edits to the governance-relevant parts of a profile config."""

    KEYS = ("plugins.enabled", "plugins.disabled", "hooks", "shell_hooks", "permissions", "approval")

    def __init__(self, config_path: str) -> None:
        self.config_path = Path(os.path.expanduser(config_path))

    def _digest_input(self) -> bytes:
        import yaml  # local import: PyYAML is present in every Hermes venv

        cfg = yaml.safe_load(self.config_path.read_text(encoding="utf-8")) or {}
        picked: dict[str, Any] = {}
        for key in self.KEYS:
            node: Any = cfg
            for part in key.split("."):
                node = node.get(part) if isinstance(node, dict) else None
            picked[key] = node
        return json.dumps(picked, sort_keys=True, separators=(",", ":")).encode()

    def digest(self) -> str:
        return hashlib.sha256(self._digest_input()).hexdigest()

    def verify(self, expected: str) -> tuple[bool, str]:
        actual = self.digest()
        if actual != expected:
            return False, f"governance config digest mismatch (expected {expected[:16]}…, got {actual[:16]}…)"
        return True, "governance config unchanged"


def harness_preflight(*, stop_path: str = DEFAULT_STOP, config_path: str | None = None,
                      expected_digest: str | None = None,
                      required_plugins: tuple[str, ...] = ("maat-governance",)) -> dict[str, Any]:
    """The check a launcher must run before starting an agent.

    Fails closed: any missing input is a FAIL, not a warning.
    """
    import yaml

    problems: list[str] = []
    stop = EmergencyStop(stop_path)
    if stop.engaged():
        problems.append(stop.reason())

    if not config_path:
        problems.append("no config path supplied — cannot verify governance wiring")
    else:
        try:
            cfg = yaml.safe_load(open(config_path, encoding="utf-8")) or {}
        except OSError as exc:
            problems.append(f"config unreadable: {exc}")
            cfg = {}
        plugins = cfg.get("plugins") or {}
        enabled = set(plugins.get("enabled") or [])
        disabled = set(plugins.get("disabled") or [])
        for name in required_plugins:
            if name not in enabled:
                problems.append(f"required plugin '{name}' not enabled")
            if name in disabled:
                problems.append(f"required plugin '{name}' is explicitly disabled")
        hooks = cfg.get("hooks") or cfg.get("shell_hooks") or {}
        if not hooks:
            problems.append("no hooks/shell_hooks section — pre_tool_call is not fail_closed")
        else:
            fcs = [spec.get("fail_closed") for spec in (hooks.get("pre_tool_call") or [])]
            if not fcs or not all(fcs):
                problems.append("pre_tool_call is not fail_closed (Hermes defaults to fail open)")
        if expected_digest:
            ok, why = ConfigIntegrity(config_path).verify(expected_digest)
            if not ok:
                problems.append(why)

    return {"ok": not problems, "problems": problems}
