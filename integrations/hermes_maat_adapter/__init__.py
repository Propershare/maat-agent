"""Hermes plugin entry — Ma'at adapter v2 (canonical).

Install (deployment only; implementation lives here):
    ln -s <repo>/integrations/hermes_maat_adapter <profile>/plugins/maat-governance

Registration is unconditional: if a guard or broker client cannot be built,
every consequential call is denied (fail closed) rather than running
unsupervised.
"""

from __future__ import annotations

from typing import Any

from .adapter_v2 import (STATE_BROKER_FAIL, STATE_DENIED, STATE_EXECUTE,
                         STATE_GUARD_FAIL, STATE_PENDING, AdapterConfig,
                         MaatAdapterV2, classify)

ADAPTER: MaatAdapterV2 | None = None


def _adapter() -> MaatAdapterV2:
    global ADAPTER
    if ADAPTER is None:
        ADAPTER = MaatAdapterV2(AdapterConfig.from_env())
    return ADAPTER


def _on_pre_tool_call(tool_name: str = "", args: Any = None, **_: Any) -> dict[str, str] | None:
    return _adapter().pre_tool_call(tool_name=tool_name, args=args)


def _on_post_tool_call(tool_name: str = "", args: Any = None, result: Any = None, **_: Any) -> None:
    _adapter().post_tool_call(tool_name=tool_name, args=args, result=result)


def coverage_report() -> dict[str, Any]:
    """Surfaces the adapter intercepts, and the states it can return."""
    return {
        "surfaces": ["native_tools", "shell", "delegation", "cron", "extensions",
                     "direct_execution"],
        "states": [STATE_EXECUTE, STATE_PENDING, STATE_DENIED, STATE_GUARD_FAIL, STATE_BROKER_FAIL],
        "default_policy": "unclassified tool => consequential (write/high) => guard + broker required",
        "sample_classification": {t: classify(t) for t in
                                  ("read_file", "terminal", "delegate_task", "cronjob_manage", "some_new_tool")},
    }


def register(ctx: Any) -> None:
    ctx.register_hook("pre_tool_call", _on_pre_tool_call)
    ctx.register_hook("post_tool_call", _on_post_tool_call)
