#!/usr/bin/env python3
"""Governed diagnostic execution — broker-level acceptance.

Runs the REAL broker source as a separate process against a throw-away state
tree, a root-owned diagnose authority, per-caller tokens, and a real AF_UNIX
socket. Nothing touches the live broker or gateways.

The cases cover the four defects the amendment must not inherit:
  * argument validation: closed schema, no command/argv/executable keys
  * path containment: roots, prefix siblings, traversal, symlinks, protected
  * executable substitution: no shell/executable field can be expressed
  * execution isolation: operations are in-process Python, never a subprocess
plus identity scopes, standing-authority expiry, durable receipts and
reconciliation.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
BROKER = os.path.abspath(os.path.join(HERE, os.pardir, "bin", "broker.py"))
TOKEN = "tok-hermes"
TOKEN_IMHOTEP = "tok-imhotep"
TOKEN_GHOST = "tok-ghost"


def root_own(path: str, mode: str = "0644") -> None:
    subprocess.run(["sudo", "-n", "chown", "root:root", path], check=True)
    subprocess.run(["sudo", "-n", "chmod", mode, path], check=True)


class Broker:
    def __init__(self, base: str) -> None:
        self.base = base
        self.env_root = os.path.join(base, "env")
        self.sock = os.path.join(self.env_root, "run", "broker.sock")
        self.state = os.path.join(self.env_root, "state")
        self.evidence = os.path.join(self.env_root, "evidence")
        self.work = os.path.join(base, "cell-hermes", "work")
        self.imhotep_work = os.path.join(base, "cell-imhotep", "work")
        self.peer_work = os.path.join(base, "cell-peer", "work")
        self.protected = os.path.join(self.work, "protected")
        for path in (os.path.join(self.env_root, "run"), self.state,
                     os.path.join(self.state, "secrets"), self.evidence,
                     self.work, self.imhotep_work, self.peer_work, self.protected):
            os.makedirs(path, exist_ok=True)
        with open(os.path.join(self.work, "notes.txt"), "w", encoding="utf-8") as fh:
            fh.write("alpha\nbeta\n")
        with open(os.path.join(self.protected, "secret.txt"), "w", encoding="utf-8") as fh:
            fh.write("do not observe\n")
        os.symlink("/etc/passwd", os.path.join(self.work, "escape"))
        self.delegation = os.path.join(base, "delegation.json")
        with open(self.delegation, "w", encoding="utf-8") as fh:
            json.dump({"caller": {"actorId": "maat-orchestrator"},
                       "recipients": [{"agentId": "peer", "inboxDir": self.peer_work}]}, fh)
        root_own(self.delegation)
        self.observe = os.path.join(base, "observe.json")
        with open(self.observe, "w", encoding="utf-8") as fh:
            json.dump({"schema": "maat-observe/1",
                       "callers": {"hermes": {"actor": "hermes-pilot", "roots": [self.work]}},
                       "protectedPrefixes": [self.protected]}, fh)
        root_own(self.observe)
        self.diagnose = os.path.join(base, "diagnose.json")
        self._write_diagnose()
        self.tokens = os.path.join(self.state, "secrets", "broker_tokens.json")
        with open(self.tokens, "w", encoding="utf-8") as fh:
            json.dump({
                TOKEN: {"caller": "hermes",
                        "actions": ["echo", "diagnose.exec", "diagnose.reconcile"]},
                TOKEN_IMHOTEP: {"caller": "imhotep",
                                "actions": ["echo", "diagnose.exec"]},
                TOKEN_GHOST: {"caller": "ghost",
                              "actions": ["echo", "diagnose.exec"]},
            }, fh)
        os.chmod(self.tokens, 0o600)
        self.proc: subprocess.Popen | None = None

    def _write_diagnose(self, expires: str | None = None, writable: bool = False) -> None:
        callers = {
            "hermes": {"actor": "hermes-pilot",
                       "ops": ["hostname", "whoami", "pwd", "date", "uname", "id",
                               "uptime", "df", "ls", "stat"],
                       "roots": [self.work], "maxOutputBytes": 65536},
            "imhotep": {"actor": "imhotep-stash", "ops": ["hostname"], "roots": []},
        }
        if expires is not None:
            callers["hermes"]["expiresAt"] = expires
        if os.path.exists(self.diagnose):
            subprocess.run(["sudo", "-n", "chown", f"{os.geteuid()}:{os.getegid()}", self.diagnose],
                           check=True)
        with open(self.diagnose, "w", encoding="utf-8") as fh:
            json.dump({"schema": "maat-diagnose/1", "callers": callers,
                       "protectedPrefixes": [self.protected],
                       "maxOutputBytes": 65536}, fh)
        root_own(self.diagnose, "0666" if writable else "0644")

    def start(self) -> None:
        if os.path.exists(self.sock):
            os.unlink(self.sock)
        env = {
            **os.environ,
            "MAAT_ENV": self.env_root,
            "MAAT_DIAGNOSE_FILE": self.diagnose,
            "MAAT_OBSERVE_FILE": self.observe,
            "MAAT_DELEGATION_FILE": self.delegation,
            "MAAT_WRITE_POLICY_FILE": "/etc/maat/write-policy.json",
        }
        self.proc = subprocess.Popen([sys.executable, BROKER], env=env,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        deadline = time.time() + 10
        while time.time() < deadline:
            if os.path.exists(self.sock):
                try:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                        s.connect(self.sock)
                    return
                except OSError:
                    pass
            if self.proc.poll() is not None:
                out, err = self.proc.communicate()
                raise RuntimeError(f"broker exited {self.proc.returncode}: {out!r} {err!r}")
            time.sleep(0.05)
        raise RuntimeError("broker socket did not appear")

    def call(self, action: str, payload: dict, token: str = TOKEN) -> dict:
        req = {"token": token, "action": action, "payload": payload}
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(10)
            s.connect(self.sock)
            s.sendall((json.dumps(req) + "\n").encode())
            line = s.makefile("rb").readline()
        return json.loads(line or b"{}")

    def rows(self) -> list[dict]:
        path = os.path.join(self.state, "diagnose-ledger.jsonl")
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


class DiagnoseBrokerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.base = tempfile.mkdtemp(prefix="maat-diagnose-")
        cls.b = Broker(cls.base)
        cls.b.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.b.stop()
        shutil.rmtree(cls.base, ignore_errors=True)

    def call(self, payload: dict, token: str = TOKEN) -> dict:
        return self.b.call("diagnose.exec", payload, token)

    def assertDenied(self, payload: dict, code: str | None = None, token: str = TOKEN) -> dict:
        out = self.call(payload, token)
        self.assertFalse(out.get("ok"), out)
        self.assertTrue(out.get("denied"), out)
        if code:
            self.assertEqual(out.get("error"), code, out)
        return out

    def test_hostname_is_a_non_effect_receipt(self) -> None:
        out = self.call({"op": "hostname", "actionId": "act-1", "correlationId": "corr-1"})
        self.assertTrue(out.get("ok"), out)
        diag = out["result"]["diagnostic"]
        self.assertEqual(diag["kind"], "diagnostic")
        self.assertIs(diag["certifiesEffect"], False)
        self.assertEqual(diag["op"], "hostname")
        self.assertTrue(diag["outputSha256"])
        self.assertTrue(diag["text"].strip())
        rows = [r for r in self.b.rows() if r.get("diagnosticId") == diag["diagnosticId"]]
        self.assertEqual([r["phase"] for r in rows], ["started", "completed"])

    def test_identity_scope_denied(self) -> None:
        self.assertDenied({"op": "whoami"}, "diagnose_scope_denied", token=TOKEN_IMHOTEP)

    def test_unregistered_caller_denied(self) -> None:
        self.assertDenied({"op": "hostname"}, "diagnose_unregistered", token=TOKEN_GHOST)

    def test_schema_rejects_command_and_executable_keys(self) -> None:
        for payload in (
            {"op": "hostname", "command": "id"},
            {"op": "hostname", "argv": ["id"]},
            {"op": "hostname", "executable": "/bin/sh"},
            {"op": "hostname; id"},
            {"op": "hostname", "path": self.b.work},
            {"op": "ls"},
            {"op": "hostname", "maxBytes": True},
        ):
            self.assertDenied(payload, "schema_invalid")

    def test_path_containment(self) -> None:
        self.assertDenied({"op": "ls", "path": self.b.work + "-evil"}, "path_not_authorized")
        self.assertDenied({"op": "ls", "path": self.b.work + "/../cell-peer/work"}, "path_not_authorized")
        self.assertDenied({"op": "ls", "path": self.b.work + "/escape"}, "path_not_authorized")
        self.assertDenied({"op": "stat", "path": self.b.protected}, "path_protected")
        self.assertDenied({"op": "stat", "path": "/etc/passwd"}, "path_not_authorized")

    def test_path_ops_work(self) -> None:
        for op in ("df", "ls", "stat"):
            out = self.call({"op": op, "path": self.b.work})
            self.assertTrue(out.get("ok"), (op, out))
            self.assertEqual(out["result"]["diagnostic"]["kind"], "diagnostic")
            self.assertIs(out["result"]["diagnostic"]["certifiesEffect"], False)
        ls = self.call({"op": "ls", "path": self.b.work})
        self.assertIn("notes.txt", ls["result"]["diagnostic"]["text"])

    def test_cap_and_truncation(self) -> None:
        out = self.call({"op": "ls", "path": self.b.work, "maxBytes": 4})
        diag = out["result"]["diagnostic"]
        self.assertTrue(diag["truncated"])
        self.assertLessEqual(diag["bytes"], 4)

    def test_standing_authority_expiry(self) -> None:
        b = Broker(tempfile.mkdtemp(prefix="maat-diagnose-exp-"))
        try:
            b._write_diagnose(expires="2000-01-01T00:00:00Z")
            b.start()
            out = b.call("diagnose.exec", {"op": "hostname"})
            self.assertEqual(out.get("error"), "diagnose_authority_expired", out)
        finally:
            b.stop()
            shutil.rmtree(b.base, ignore_errors=True)

    def test_writable_config_refused(self) -> None:
        b = Broker(tempfile.mkdtemp(prefix="maat-diagnose-mode-"))
        try:
            b._write_diagnose(writable=True)
            b.start()
            out = b.call("diagnose.exec", {"op": "hostname"})
            self.assertEqual(out.get("error"), "registry_untrusted", out)
        finally:
            b.stop()
            shutil.rmtree(b.base, ignore_errors=True)

    def test_reconciliation_marks_uncertain(self) -> None:
        did = str(uuid.uuid4())
        path = os.path.join(self.b.state, "diagnose-ledger.jsonl")
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"phase": "started", "diagnosticId": did,
                                 "kind": "diagnostic", "caller": "hermes",
                                 "actor": "hermes-pilot", "op": "hostname"}) + "\n")
        out = self.b.call("diagnose.reconcile", {})
        self.assertTrue(out.get("ok"), out)
        self.assertGreaterEqual(out["result"]["reconciled"], 1)
        rows = [r for r in self.b.rows() if r.get("diagnosticId") == did]
        self.assertIn("uncertain", [r.get("phase") for r in rows])
        self.assertIs(rows[-1].get("certifiesEffect"), False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
