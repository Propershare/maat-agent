"""Hermes plugin entry point for the Ma'at governance adapter.

Install (per profile, deployment only — implementation lives in this repo):

    ln -s <repo>/integrations/hermes-maat-adapter ~/.hermes/plugins/maat-governance

Then in the profile config:

    plugins:
      enabled: [maat-governance]
    # plus fail_closed for pre_tool_call (see ARCHITECTURE.md)

Registration is deliberately unconditional: if the module cannot construct a
guard client, every consequential call is denied (fail closed) rather than
running unsupervised.
"""

from __future__ import annotations

from typing import Any

from .adapter import AdapterConfig, MaatAdapter, coverage_report

ADAPTER: MaatAdapter | None = None


def _adapter() -> MaatAdapter:
    global ADAPTER
    if ADAPTER is None:
        ADAPTER = MaatAdapter(AdapterConfig.from_env())
    return ADAPTER


def _on_pre_tool_call(tool_name: str = "", args: Any = None, **_: Any) -> dict[str, str] | None:
    return _adapter().pre_tool_call(tool_name=tool_name, args=args)


def _on_post_tool_call(tool_name: str = "", args: Any = None, result: Any = None, **_: Any) -> None:
    _adapter().post_tool_call(tool_name=tool_name, args=args, result=result)


def register(ctx: Any) -> None:
    ctx.register_hook("pre_tool_call", _on_pre_tool_call)
    ctx.register_hook("post_tool_call", _on_post_tool_call)
    # Expose coverage for the startup assertion (see ARCHITECTURE.md §mandatory).
    if hasattr(ctx, "register_cli_command"):
        try:
            ctx.register_cli_command(
                "maat-coverage",
                lambda: print(coverage_report()),  # type: ignore[arg-type]
                help="Report Ma'at adapter coverage matrix",
            )
        except Exception:
            pass
