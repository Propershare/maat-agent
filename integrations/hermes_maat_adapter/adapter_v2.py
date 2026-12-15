"""Adapter v2 — canonical decision mapping.

  guard allow  → BROKER ELIGIBILITY (never direct execution):
                   adapter asks the Ma'at broker for a release; execution
                   proceeds only if the broker returns released/claimed true.
  guard review → PENDING HUMAN APPROVAL: blocked, distinct state, resumable.
  guard deny   → TERMINAL REJECTION: blocked, no retry path.
  guard error  → FAIL CLOSED: auth failure, malformed response, timeout,
                   unreachable service all block with their own reason codes.

Coverage: every Hermes tool call (native, shell, delegation, cron, extension);
unclassified tools are consequential by default.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .broker_client import BrokerClient, BrokerUnavailable, Release
from .enforcement import ApprovalLedger, EmergencyStop
from .guard_client_v2 import GuardClient, GuardUnavailable, GuardVerdict

READ_ONLY = frozenset({"read_file", "search_files", "web_search", "web_extract", "vision_analyze",
                       "skills_list", "skill_view", "todo_list", "session_search", "fact_store",
                       "memory_search"})
SHELL = frozenset({"terminal", "shell", "bash", "run_command", "exec"})
DELEGATION = frozenset({"delegate_task", "subagent", "spawn_agent"})
CRON = frozenset({"cronjob_manage", "cron_create", "schedule_job"})
WRITE = frozenset({"write_file", "patch", "skill_manage", "memory", "fact_feedback",
                   "browser_exec", "computer_use", "kanban_write", "github_pr"})

# outcome states recorded in the journal (also returned to the caller message)
STATE_EXECUTE = "execute_released"
STATE_PENDING = "pending_human_approval"
STATE_DENIED = "denied_terminal"
STATE_GUARD_FAIL = "blocked_guard_unavailable"
STATE_BROKER_FAIL = "blocked_broker_unreleased"


def classify(tool_name: str) -> tuple[str, str, str]:
    """→ (surface, action.kind, risk)."""
    n = (tool_name or "").strip().lower()
    if n in READ_ONLY:
        return "native_tools", "read", "low"
    if n in SHELL:
        return "shell", "shell.exec", "protected"
    if n in DELEGATION:
        return "delegation", "agent.delegate", "high"
    if n in CRON:
        return "cron", "job.schedule", "high"
    if n in WRITE:
        return "native_tools", "write", "high"
    return "native_tools", "write", "high"  # unknown ⇒ consequential


WRITE_KINDS = frozenset({"write", "file_write", "write_file"})

@dataclass


class AdapterConfig:
    enabled: bool = True
    journal_path: str = "~/.maat/hermes-adapter-journal.jsonl"
    broker_socket: str | None = None
    guard_endpoint: str | None = None
    machine_id: str | None = None
    actor_id: str = "imhotep"
    role: str = "operator"
    stop_path: str = "/run/maat/GOVERNANCE-STOP"
    ledger_path: str = "~/.maat/approvals.jsonl"

    @classmethod
    def from_env(cls) -> "AdapterConfig":
        flag = (os.environ.get("MAAT_ADAPTER_ENABLED") or "1").strip().lower() not in {"0", "false", "no", "off"}
        return cls(
            enabled=flag,
            journal_path=os.environ.get("MAAT_ADAPTER_JOURNAL", "~/.maat/hermes-adapter-journal.jsonl"),
            broker_socket=os.environ.get("MAAT_BROKER_SOCKET"),
            guard_endpoint=os.environ.get("TEHUTI_GUARD_URL"),
            machine_id=os.environ.get("TEHUTI_GUARD_MACHINE_ID"),
            actor_id=os.environ.get("MAAT_AGENT_ID", "imhotep"),
            role=os.environ.get("MAAT_AGENT_ROLE", "operator"),
            stop_path=os.environ.get("MAAT_STOP_FILE", "/run/maat/GOVERNANCE-STOP"),
            ledger_path=os.environ.get("MAAT_APPROVAL_LEDGER", "~/.maat/approvals.jsonl"),
        )


class MaatAdapterV2:
    def __init__(self, config: AdapterConfig | None = None, guard: GuardClient | None = None,
                 broker: BrokerClient | None = None) -> None:
        self.config = config or AdapterConfig.from_env()
        self.guard = guard or GuardClient(endpoint=self.config.guard_endpoint,
                                         machine_id=self.config.machine_id,
                                         actor_id=self.config.actor_id, role=self.config.role)
        self.broker = broker or BrokerClient(socket_path=self.config.broker_socket)
        self.journal = Path(os.path.expanduser(self.config.journal_path))
        self.stop = EmergencyStop(self.config.stop_path)
        self.ledger = ApprovalLedger(self.config.ledger_path)
        self._pending_settle: dict[str, Any] | None = None

    def _record(self, **f: Any) -> None:
        try:
            self.journal.parent.mkdir(parents=True, exist_ok=True)
            with self.journal.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"ts": time.time(), **f}, sort_keys=True) + "\n")
        except OSError:
            pass

    def authorize(self, tool_name: str, args: dict[str, Any] | None = None) -> tuple[bool, str, dict[str, Any]]:
        args = args or {}
        surface, kind, risk = classify(tool_name)
        resource = str(args.get("path") or args.get("file_path") or args.get("command") or tool_name)
        action_id = str(uuid.uuid4())
        correlation_id = str(uuid.uuid4())
        meta: dict[str, Any] = {"surface": surface, "kind": kind, "risk": risk,
                                "resource": resource, "actionId": action_id,
                                "correlationId": correlation_id}

        if self.stop.engaged():
            reason = self.stop.reason()
            self._record(tool=tool_name, state="blocked_emergency_stop", **meta)
            return False, f"Ma'at emergency stop engaged — no new governed mutations ({reason})", {**meta, "state": "blocked_emergency_stop"}

        if not self.config.enabled:
            self._record(tool=tool_name, state="adapter_disabled", **meta)
            return False, "maat adapter disabled — consequential execution denied", {**meta, "state": "adapter_disabled"}

        # 1. guard verdict
        try:
            verdict: GuardVerdict = self.guard.decide(kind, resource, risk, args)
        except GuardUnavailable as exc:
            meta["error"] = str(exc)
            self._record(tool=tool_name, state=STATE_GUARD_FAIL, **meta)
            return False, f"Ma'at guard unavailable — execution denied ({exc})", {**meta, "state": STATE_GUARD_FAIL}

        meta.update(guard=verdict.decision, guardReason=verdict.reason,
                    guardCorrelation=verdict.correlation_id, explanation=verdict.explanation_id)

        if verdict.decision == "deny":
            self._record(tool=tool_name, state=STATE_DENIED, **meta)
            return False, f"Ma'at rejected {kind}/{resource}: {verdict.reason}", {**meta, "state": STATE_DENIED}

        if verdict.decision == "review":
            token = str(args.get("approval_token") or "")
            if not token:
                _tf = os.environ.get("MAAT_APPROVAL_TOKEN_FILE")
                if _tf and os.path.exists(_tf):
                    token = Path(_tf).read_text(encoding="utf-8").strip()
            if token:
                ok, why = self.ledger.consume(token=token, action_id=action_id,
                                              operation=kind, resource=resource)
                meta["approval"] = why
                if ok:
                    verdict = GuardVerdict(decision="allow", reason=f"human approval consumed ({why})",
                                           severity=verdict.severity, correlation_id=verdict.correlation_id,
                                           explanation_id=verdict.explanation_id, raw=verdict.raw)
                    meta["guard"] = "allow_after_approval"
                else:
                    self._record(tool=tool_name, state="blocked_approval_invalid", **meta)
                    return False, f"Ma'at approval rejected: {why}", {**meta, "state": "blocked_approval_invalid"}
            else:
                self._record(tool=tool_name, state=STATE_PENDING, **meta)
                return False, (f"Ma'at requires human approval for {kind}/{resource} "
                               f"({verdict.reason}); action held as {action_id}"), {**meta, "state": STATE_PENDING}

        # 2. allow ⇒ broker eligibility, never direct execution
        try:
            release: Release = self.broker.release(
                action_id=action_id, correlation_id=correlation_id, actor_id=self.config.actor_id,
                operation=kind, resource=resource, params=args,
                guard_correlation_id=verdict.correlation_id)
        except BrokerUnavailable as exc:
            meta["error"] = str(exc)
            self._record(tool=tool_name, state=STATE_BROKER_FAIL, **meta)
            return False, f"Ma'at broker did not release execution — denied ({exc})", {**meta, "state": STATE_BROKER_FAIL}

        if not release.released:
            meta["brokerReason"] = release.reason
            self._record(tool=tool_name, state=STATE_BROKER_FAIL, **meta)
            return False, f"Ma'at broker refused release: {release.reason}", {**meta, "state": STATE_BROKER_FAIL}

        meta.update(released=True, receipt=release.receipt_id, receiptStatus=release.status,
                    attempt=getattr(release, "attempt_id", ""))
        if kind in WRITE_KINDS and release.receipt_id and getattr(release, "attempt_id", ""):
            self._pending_settle = {"tool": tool_name, "authorization_id": release.receipt_id,
                                    "attempt_id": release.attempt_id, "action_id": action_id,
                                    "correlation_id": correlation_id, "path": resource}
        self._record(tool=tool_name, state=STATE_EXECUTE, **meta)
        return True, f"released by Ma'at broker ({release.status} {release.receipt_id})", {**meta, "state": STATE_EXECUTE}

    # hooks
    def pre_tool_call(self, tool_name: str = "", args: Any = None, **_: Any) -> dict[str, str] | None:
        allowed, reason, meta = self.authorize(tool_name, args if isinstance(args, dict) else {})
        if allowed:
            return None
        return {"action": "block",
                "message": f"{reason}\n[maat-adapter state={meta.get('state')} surface={meta.get('surface')} "
                           f"actionId={meta.get('actionId')}]"}

    def post_tool_call(self, tool_name: str = "", args: Any = None, result: Any = None, **_: Any) -> None:
        self._record(tool=tool_name, state="post_tool_call", resultType=type(result).__name__)
        pending = self._pending_settle
        if pending and pending.get("tool") == tool_name:
            self._pending_settle = None
            try:
                p = os.path.expanduser(pending["path"])
                st = os.stat(p) if os.path.exists(p) else None
                if st is None:
                    self._record(tool=tool_name, state="settle_skipped_no_effect",
                                 actionId=pending["action_id"])
                    return None
                import hashlib as _h
                with open(p, "rb") as fh:
                    digest = _h.sha256(fh.read()).hexdigest()
                reply = self.broker.settle(
                    pending["authorization_id"], attempt_id=pending["attempt_id"],
                    action_id=pending["action_id"], correlation_id=pending["correlation_id"],
                    outcome="written", sha256=digest, bytes_written=st.st_size,
                    mode=st.st_mode & 0o7777, uid=st.st_uid, gid=st.st_gid, nlink=st.st_nlink)
                res = reply.get("result") if isinstance(reply.get("result"), dict) else {}
                stt = res.get("settlement") if isinstance(res.get("settlement"), dict) else {}
                self._record(tool=tool_name, state="settled", actionId=pending["action_id"],
                             settledState=stt.get("state"), settledOutcome=stt.get("outcome"),
                             ok=reply.get("ok"))
            except Exception as exc:  # never let a settlement bug look like success
                self._record(tool=tool_name, state="settle_failed", actionId=pending["action_id"],
                             error=str(exc)[:200])
        return None
