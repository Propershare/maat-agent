"""Mandatory Ma'at governance adapter for Hermes Agent.

Design constraints (owner-approved R5 decision):
  * reuse the authoritative Tehuti Guard / Ma'at broker — no second engine,
    no router, no new repository;
  * the adapter must ENFORCE authority, not observe it: a denial prevents the
    side effect from happening at all;
  * broker unavailable ⇒ consequential execution denied (fail closed);
  * coverage must include native tools, shell, delegation, cron and
    extensions, plus a default-deny for anything unrecognised.

Hook contract (Hermes plugin API, see hermes-agent/plugins/security-guidance):
  pre_tool_call(tool_name, args, **_) -> None | {"action": "block", "message": str}
  post_tool_call(tool_name, args, result, **_) -> None

The adapter never returns "allow": execution only proceeds when the guard
explicitly allows. Anything else — deny, review, escalate, require_approval,
timeout, garbage — blocks.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .guard_client import GuardClient, GuardUnavailable, Verdict

# --- coverage matrix -------------------------------------------------------
# Every consequential entry point Hermes can reach must appear here. A tool
# that is not classified is treated as consequential (default deny), so new
# tools cannot silently bypass governance.
SURFACES = {
    "native_tools": "all tool calls routed through pre_tool_call",
    "shell": "shell / terminal execution",
    "delegation": "subagent / delegate_task spawn",
    "cron": "scheduled job bodies",
    "extensions": "extension-provided tools",
    "direct_execution": "python/node subprocess launched by the agent",
}

READ_ONLY_TOOLS = frozenset(
    {
        "read_file",
        "search_files",
        "web_search",
        "web_extract",
        "vision_analyze",
        "skills_list",
        "skill_view",
        "todo_list",
        "session_search",
        "fact_store",
        "memory_search",
    }
)
SHELL_TOOLS = frozenset({"terminal", "shell", "bash", "run_command", "exec"})
DELEGATION_TOOLS = frozenset({"delegate_task", "subagent", "spawn_agent"})
CRON_TOOLS = frozenset({"cronjob_manage", "cron_create", "schedule_job"})
WRITE_TOOLS = frozenset(
    {
        "write_file",
        "patch",
        "skill_manage",
        "memory",
        "fact_feedback",
        "browser_exec",
        "computer_use",
        "kanban_write",
        "github_pr",
    }
)


def classify(tool_name: str) -> tuple[str, str]:
    """Map a tool to (surface, maat_action). Unknown tools are consequential."""
    name = (tool_name or "").strip().lower()
    if name in READ_ONLY_TOOLS:
        return "native_tools", "read"
    if name in SHELL_TOOLS:
        return "shell", "shell.exec"
    if name in DELEGATION_TOOLS:
        return "delegation", "agent.delegate"
    if name in CRON_TOOLS:
        return "cron", "job.schedule"
    if name in WRITE_TOOLS:
        return "native_tools", "write"
    if not name:
        return "native_tools", "write"
    return "native_tools", "write"  # default: consequential


@dataclass
class AdapterConfig:
    enabled: bool = True
    enforce: bool = True            # False => report-only (evidence gathering)
    endpoint: str | None = None
    machine_id: str | None = None
    actor_id: str = "imhotep"
    role: str = "operator"
    journal_path: str = "~/.maat/hermes-adapter-journal.jsonl"

    @classmethod
    def from_env(cls) -> "AdapterConfig":
        def flag(name: str, default: bool) -> bool:
            raw = os.environ.get(name)
            if raw is None:
                return default
            return raw.strip().lower() in {"1", "true", "yes", "on"}

        return cls(
            enabled=flag("MAAT_ADAPTER_ENABLED", True),
            enforce=flag("MAAT_ADAPTER_ENFORCE", True),
            endpoint=os.environ.get("TEHUTI_GUARD_URL"),
            machine_id=os.environ.get("TEHUTI_GUARD_MACHINE_ID"),
            actor_id=os.environ.get("MAAT_AGENT_ID", "imhotep"),
            journal_path=os.environ.get("MAAT_ADAPTER_JOURNAL", "~/.maat/hermes-adapter-journal.jsonl"),
        )


class MaatAdapter:
    def __init__(self, config: AdapterConfig | None = None, client: GuardClient | None = None) -> None:
        self.config = config or AdapterConfig.from_env()
        self.client = client or GuardClient(
            endpoint=self.config.endpoint,
            machine_id=self.config.machine_id,
            actor_id=self.config.actor_id,
            role=self.config.role,
        )
        self.journal = Path(os.path.expanduser(self.config.journal_path))

    # -- journal ----------------------------------------------------------
    def _record(self, **fields: Any) -> None:
        try:
            self.journal.parent.mkdir(parents=True, exist_ok=True)
            with self.journal.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"ts": time.time(), **fields}, sort_keys=True) + "\n")
        except OSError:
            pass  # never fail execution because the journal is unwritable

    # -- enforcement ------------------------------------------------------
    def authorize(self, tool_name: str, args: dict[str, Any] | None = None) -> tuple[bool, str, dict[str, Any]]:
        """Return (allowed, reason, meta). Deny is the default for every error."""
        surface, action = classify(tool_name)
        resource = (args or {}).get("path") or (args or {}).get("file_path") or tool_name
        meta: dict[str, Any] = {"surface": surface, "action": action, "resource": resource}

        if not self.config.enabled:
            return True, "adapter disabled by configuration", meta

        try:
            verdict: Verdict = self.client.decide(action, str(resource), args or {})
        except GuardUnavailable as exc:
            meta["guard"] = "unavailable"
            meta["error"] = str(exc)
            self._record(tool=tool_name, decision="deny", basis="guard_unavailable", **meta)
            return False, f"Ma'at guard unavailable — consequential execution denied ({exc})", meta

        meta["guard_decision"] = verdict.decision
        meta["guard_reason"] = verdict.reason
        self._record(tool=tool_name, decision=verdict.decision, basis="guard", **meta)

        if verdict.allowed:
            return True, verdict.reason, meta
        if not self.config.enforce:
            return True, f"report-only: guard said {verdict.decision} ({verdict.reason})", meta
        return False, f"Ma'at denied {action} on {resource}: {verdict.reason}", meta

    # -- hooks ------------------------------------------------------------
    def pre_tool_call(self, tool_name: str = "", args: Any = None, **_: Any) -> dict[str, str] | None:
        allowed, reason, meta = self.authorize(tool_name, args if isinstance(args, dict) else {})
        if allowed:
            return None
        return {
            "action": "block",
            "message": f"{reason}\n\n[maat-adapter: surface={meta.get('surface')} "
            f"action={meta.get('action')} resource={meta.get('resource')}]",
        }

    def post_tool_call(self, tool_name: str = "", args: Any = None, result: Any = None, **_: Any) -> None:
        self._record(
            tool=tool_name,
            decision="completed",
            basis="post_tool_call",
            result_type=type(result).__name__,
        )
        return None


def coverage_report() -> dict[str, Any]:
    return {
        "surfaces": SURFACES,
        "classified": {
            "read_only": sorted(READ_ONLY_TOOLS),
            "shell": sorted(SHELL_TOOLS),
            "delegation": sorted(DELEGATION_TOOLS),
            "cron": sorted(CRON_TOOLS),
            "write": sorted(WRITE_TOOLS),
        },
        "default_policy": "unknown tool => consequential (write) => guard decision required",
    }
