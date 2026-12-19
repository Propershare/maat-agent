#!/usr/bin/env python3
"""Adapter-level checks for the governed diagnostic amendment.

The adapter must NOT turn a shell command into "observe" (the bypass that
allowed a command string to run outside broker authority). It carries one
structured `maat_diagnose` tool whose handler delegates to the trusted broker.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from hermes_maat_adapter import DIAGNOSE_SCHEMA, register  # noqa: E402
from hermes_maat_adapter.adapter_v2 import (AdapterConfig, MaatAdapterV2,  # noqa: E402
                                            classify)
from hermes_maat_adapter.broker_client import Release  # noqa: E402
from hermes_maat_adapter.guard_client_v2 import GuardVerdict  # noqa: E402


class FakeGuard:
    def __init__(self, decision: str = "allow") -> None:
        self.decision = decision
        self.calls = []

    def decide(self, kind, resource, risk="medium", metadata=None, raw_model_output=""):
        self.calls.append((kind, resource, risk))
        return GuardVerdict(decision=self.decision, reason="test verdict")


class FakeBroker:
    def __init__(self, response=None) -> None:
        self.response = response or {"ok": True, "result": {"diagnostic": {
            "kind": "diagnostic", "certifiesEffect": False,
            "framed": "<<<UNTRUSTED-SOURCE-DATA>>>\nstaydangerous\n<<<END-UNTRUSTED-SOURCE-DATA>>>",
            "text": "staydangerous\n",
        }}}
        self.release_calls = []
        self.call_calls = []

    def release(self, **kwargs):
        self.release_calls.append(kwargs)
        return Release(released=False, reason="no broker action for shell.exec")

    def call(self, action, payload):
        self.call_calls.append((action, payload))
        return self.response


def adapter(broker=None, guard=None) -> MaatAdapterV2:
    tmp = tempfile.mkdtemp(prefix="maat-adapter-diag-")
    cfg = AdapterConfig(journal_path=os.path.join(tmp, "journal.jsonl"),
                        broker_socket="/nonexistent", guard_endpoint="http://127.0.0.1:1",
                        actor_id="hermes", role="operator")
    return MaatAdapterV2(cfg, guard=guard or FakeGuard(), broker=broker or FakeBroker())


class AdapterDiagnoseTest(unittest.TestCase):
    def test_maat_diagnose_is_read_only_carrier(self) -> None:
        self.assertEqual(classify("maat_diagnose"), ("native_tools", "read", "low"))

    def test_terminal_diagnostic_cannot_bypass_broker(self) -> None:
        broker = FakeBroker()
        a = adapter(broker=broker)
        allowed, reason, meta = a.authorize("terminal", {"command": "hostname; whoami"})
        self.assertFalse(allowed, reason)
        self.assertEqual(meta["state"], "blocked_broker_unreleased")
        self.assertEqual(len(broker.release_calls), 1)
        self.assertEqual(broker.release_calls[0]["operation"], "shell.exec")

    def test_diagnose_rejects_authority_keys_before_broker(self) -> None:
        broker = FakeBroker()
        a = adapter(broker=broker)
        for bad in ({"op": "hostname", "command": "id"},
                    {"op": "hostname", "argv": ["id"]},
                    {"op": "hostname", "executable": "/bin/sh"},
                    {"op": "hostname; id"},
                    {"op": "ls"}):
            out = json.loads(a.diagnose(bad))
            self.assertFalse(out["ok"], (bad, out))
        self.assertEqual(broker.call_calls, [])

    def test_diagnose_returns_only_framed_result(self) -> None:
        broker = FakeBroker()
        a = adapter(broker=broker)
        out = a.diagnose({"op": "hostname"})
        self.assertIn("UNTRUSTED-SOURCE-DATA", out)
        self.assertNotIn("authorization", out)
        self.assertEqual(broker.call_calls[0][0], "diagnose.exec")

    def test_diagnose_fails_closed_on_broker_refusal(self) -> None:
        broker = FakeBroker(response={"ok": False, "error": "diagnose_scope_denied"})
        out = json.loads(adapter(broker=broker).diagnose({"op": "hostname"}))
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "diagnose_scope_denied")

    def test_plugin_registers_the_tool(self) -> None:
        class Ctx:
            hooks = []
            tools = []

            def register_hook(self, name, fn):
                self.hooks.append((name, fn))

            def register_tool(self, **kwargs):
                self.tools.append(kwargs)

        ctx = Ctx()
        register(ctx)
        self.assertEqual([h[0] for h in ctx.hooks], ["pre_tool_call", "post_tool_call"])
        self.assertEqual([t["name"] for t in ctx.tools], ["maat_diagnose"])
        self.assertEqual(ctx.tools[0]["schema"], DIAGNOSE_SCHEMA)


if __name__ == "__main__":
    unittest.main(verbosity=2)
