#!/usr/bin/env python3
"""BROKER-LEVEL security matrix for the governed ``write_file`` primitive.

Runs the REAL trusted broker (``native-runtime/containment/bin/broker.py``) as a
separate process against a throw-away state tree, a REAL root-owned write policy
(``maat-write-policy/1``) and per-caller broker tokens. Nothing here touches the
live deployment: the socket, the state tree, the ledger, the workspaces and the
policy are all temporary, and the policy is chowned ``root:root 0644`` because
``_operator_owned`` demands a root-owned anchor (the same trust rule the live
``/etc/maat/write-policy.json`` satisfies).

The broker runs UNPRIVILEGED (the invoking uid), so the policy declares no
``uid`` for the ordinary callers: ``_negotiate_owner`` returns ``(None, None)``,
the artifact is owned by the broker's own identity, and the mode is enforced to
the policy's value (0600/0640). One caller declares ``uid: 4321`` to prove the
honest failure path (``write_ownership_unenforceable``) instead of a silent
wrong-owner artifact.

Asserted cases (one test each):

  (a) authorized create            -> ``written``, created, sha/bytes/mode/owner/
                                      link-count re-read from the artifact
  (b) declared overwrite           -> replaces content when the policy ALLOWS it
  (c) undeclared overwrite         -> ``overwrite_not_declared``, bytes untouched
      policy-forbidden overwrite   -> ``overwrite_not_permitted`` (policy is a CAP)
  (d) unauthorized destinations    -> peer workspace, journals/secrets, /etc/maat,
                                      /opt/maat/app/dist, /etc (with a caller whose
                                      root IS /etc: the builtin protected set still
                                      refuses it), and nothing is created
  (e) traversal                    -> ``..`` (raw and nested) refused, absolute
                                      outside the root refused, control chars
                                      refused, percent-ENCODED separators are NOT
                                      decoded: they land as a literal filename
                                      inside the root (no escape)
  (f) symlink at destination       -> ``destination_symlink`` (target untouched)
      symlinked parent component   -> ``path_not_authorized``
  (g) hardlink at destination      -> ``destination_hardlink`` (other name untouched)
  (h) concurrent substitution      -> AFTER_TEMP pause; an entry that appears or is
                                      replaced in the window =>
                                      ``destination_substituted`` (fail closed, the
                                      substituted content survives, no temp left)
  (i) oversized content            -> ``content_too_large``
  (j) quota                        -> ``quota_exceeded`` and a same-size REPLACE is
                                      still allowed (accounting excludes the
                                      replaced bytes)
  (k) interrupted write            -> SIGKILL during the BEFORE_RENAME pause leaves
                                      NO final file; restart sweeps the temp; the
                                      SAME actionId then lands exactly one file
  (l) duplicate actionId           -> one write, replay returns the same record
                                      (duplicate: true), a different digest reusing
                                      the id is ``action_id_reused``, and an id
                                      burnt by a REFUSAL stays retryable
  (m) identity                     -> cross-agent path refused, unregistered
                                      caller refused, token actor != policy actor
                                      refused
  (n) closed schema                -> uid/agent/mode/owner/command keys, missing
                                      content, wrong ``op``: ``schema_invalid``
  (o) policy trust                 -> group/world-writable policy =>
                                      ``write_policy_untrusted``; missing policy =>
                                      ``write_policy_unavailable``
  (p) ownership                    -> declared uid the broker cannot enforce =>
                                      ``write_ownership_unenforceable``
  (q) observation REGRESSION       -> ``observe.exec`` still returns
                                      ``kind: observation`` / ``certifiesEffect:
                                      false`` and still has no write path
  (r) ledger                       -> every attempt is recorded; writes carry
                                      ``certifiesEffect: false`` and the policy
                                      sha256 in provenance

Run: python3 native-runtime/containment/tests/test_write_file_broker.py
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
BROKER = os.path.abspath(os.path.join(HERE, os.pardir, "bin", "broker.py"))

SCRATCH = os.environ.get("MAAT_TEST_SCRATCH") or os.path.join(
    os.path.expanduser("~"), ".hermes", "cache", "scratch"
)
TMP_RE_PREFIX = ".maat-write-tmp-"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def root_own(path: str, mode: str = "0644") -> None:
    """Chown to root:root. The broker only trusts a root-owned policy/config."""
    subprocess.run(["sudo", "-n", "chown", "root:root", path], check=True)
    subprocess.run(["sudo", "-n", "chmod", mode, path], check=True)


def sudo_chmod(path: str, mode: str) -> None:
    subprocess.run(["sudo", "-n", "chmod", mode, path], check=True)


def take_ownership(path: str) -> None:
    """Let this (unprivileged) test uid rewrite a root-owned trusted file."""
    me = f"{os.geteuid()}:{os.getgid()}"
    subprocess.run(["sudo", "-n", "chown", me, path], check=True)


def rewrite_root_owned(path: str, data: str) -> None:
    take_ownership(path)
    with open(path, "w", encoding="utf-8") as f:
        f.write(data)
    root_own(path, "0644")


class Broker:
    """One real broker process against one temporary environment."""

    def __init__(self, base: str, policy: str, observe: str, hooks: dict | None = None):
        self.base = base
        self.env_root = os.path.join(base, "env")
        self.sock = os.path.join(self.env_root, "run", "broker.sock")
        self.policy = policy
        self.observe = observe
        self.hooks = hooks or {}
        self.proc: subprocess.Popen | None = None
        for sub in ("run", "state/secrets", "evidence", "state"):
            os.makedirs(os.path.join(self.env_root, sub), exist_ok=True)
        self.log_path = os.path.join(self.env_root, "evidence", "broker.log")
        self.ledger_path = os.path.join(self.env_root, "state", "write-ledger.jsonl")

    def tokens(self, mapping: dict) -> None:
        path = os.path.join(self.env_root, "state", "secrets", "broker_tokens.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(mapping, f)
        os.chmod(path, 0o600)

    def start(self) -> None:
        if os.path.exists(self.sock):
            os.unlink(self.sock)
        env = {
            **os.environ,
            "MAAT_ENV": self.env_root,
            "MAAT_WRITE_POLICY_FILE": self.policy,
            "MAAT_OBSERVE_FILE": self.observe,
            # Bounded and temporary: no delegation registry, no live secret dir.
            "MAAT_DELEGATION_FILE": os.path.join(self.base, "delegation.json"),
            "MAAT_AGENT_SECRETS_DIR": os.path.join(self.base, "secrets"),
            **self.hooks,
        }
        self.proc = subprocess.Popen(
            [sys.executable, BROKER], env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 15
        while time.time() < deadline:
            if os.path.exists(self.sock) and self._connectable():
                return
            if self.proc.poll() is not None:
                raise RuntimeError(f"broker died (exit {self.proc.returncode}) before binding")
            time.sleep(0.02)
        raise RuntimeError("broker socket never became connectable")

    def _connectable(self) -> bool:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(0.25)
        try:
            s.connect(self.sock)
            return True
        except OSError:
            return False
        finally:
            s.close()

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=10)
        self.proc = None

    def kill9(self) -> int:
        assert self.proc is not None
        pid = self.proc.pid
        os.kill(pid, 9)
        self.proc.wait(timeout=10)
        self.proc = None
        return pid

    def call(self, token: str, action: str, payload, timeout: float = 60) -> dict:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect(self.sock)
            s.sendall(
                (json.dumps({"token": token, "action": action, "payload": payload}) + "\n").encode()
            )
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
        finally:
            s.close()
        if not buf.strip():
            return {"ok": False, "error": "no_response"}
        return json.loads(buf.decode())

    def write(self, token: str, **fields) -> dict:
        return self.call(token, "write_file", fields)

    def ledger(self) -> list[dict]:
        if not os.path.exists(self.ledger_path):
            return []
        out = []
        with open(self.ledger_path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out


class WriteFileBrokerBase(unittest.TestCase):
    """Builds one rig per test class: workspaces, root-owned policy, tokens."""

    hooks: dict = {}

    @classmethod
    def setUpClass(cls):
        subprocess.run(["sudo", "-n", "true"], check=True, capture_output=True)
        cls.base = tempfile.mkdtemp(prefix="maat-wf-", dir=SCRATCH)
        cls.ws_a = os.path.join(cls.base, "ws-a")
        cls.ws_b = os.path.join(cls.base, "ws-b")
        cls.ws_q = os.path.join(cls.base, "ws-q")
        cls.ws_sym = os.path.join(cls.base, "ws-symlink-root")
        for d in (cls.ws_a, cls.ws_b, cls.ws_q, cls.ws_sym):
            os.makedirs(d, mode=0o700, exist_ok=True)
        cls.policy = os.path.join(cls.base, "write-policy.json")
        cls.observe = os.path.join(cls.base, "observe.json")
        cls._write_policy()
        cls._write_observe()
        cls.broker = Broker(cls.base, cls.policy, cls.observe, cls.hooks)
        cls.broker.tokens(
            {
                "tok-a": {"caller": "agent-a", "actor": "maat-agent-a",
                          "actions": ["echo", "write_file", "observe.exec"]},
                "tok-b": {"caller": "agent-b", "actor": "maat-agent-b",
                          "actions": ["echo", "write_file"]},
                "tok-q": {"caller": "agent-quota", "actor": "maat-agent-q",
                          "actions": ["write_file"]},
                "tok-wide": {"caller": "agent-wide", "actor": "maat-agent-wide",
                             "actions": ["write_file"]},
                "tok-uid": {"caller": "agent-uid", "actor": "maat-agent-uid",
                            "actions": ["write_file"]},
                "tok-actor-mismatch": {"caller": "agent-a", "actor": "maat-impostor",
                                       "actions": ["write_file"]},
                "tok-unregistered": {"caller": "agent-z", "actor": "maat-agent-z",
                                     "actions": ["write_file"]},
                "tok-no-action": {"caller": "agent-a", "actor": "maat-agent-a",
                                  "actions": ["echo"]},
            }
        )
        cls.broker.start()

    @classmethod
    def _write_policy(cls):
        doc = {
            "schema": "maat-write-policy/1",
            "defaults": {"maxBytes": 4096, "mode": "0600"},
            "callers": {
                "agent-a": {
                    "actor": "maat-agent-a",
                    "agentId": "ka2",
                    "roots": [cls.ws_a],
                    "maxBytes": 4096,
                    "quotaBytes": 1 << 20,
                    "overwrite": True,
                    "mode": "0600",
                },
                "agent-b": {
                    "actor": "maat-agent-b",
                    "agentId": "code",
                    "roots": [cls.ws_b],
                    "maxBytes": 4096,
                    "quotaBytes": 1 << 20,
                    "overwrite": False,
                    "mode": "0640",
                },
                "agent-quota": {
                    "actor": "maat-agent-q",
                    "agentId": "quota",
                    "roots": [cls.ws_q],
                    "maxBytes": 4096,
                    "quotaBytes": 8192,
                    "overwrite": True,
                },
                # A deliberately (absurdly) wide root: the builtin protected set
                # must still refuse /etc/maat, the journals, secrets and runtime.
                "agent-wide": {
                    "actor": "maat-agent-wide",
                    "agentId": "wide",
                    "roots": ["/etc", "/var/lib/maat", "/opt/maat"],
                    "maxBytes": 4096,
                    "quotaBytes": 1 << 20,
                    "overwrite": True,
                },
                # Declares an owner this unprivileged broker cannot enforce.
                "agent-uid": {
                    "actor": "maat-agent-uid",
                    "agentId": "uidbound",
                    "roots": [cls.ws_sym],
                    "maxBytes": 4096,
                    "quotaBytes": 1 << 20,
                    "overwrite": True,
                    "uid": 4321,
                    "gid": 4321,
                },
            },
            "protectedPrefixes": [],
        }
        with open(cls.policy, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2)
        root_own(cls.policy, "0644")
        cls.policy_sha = hashlib.sha256(open(cls.policy, "rb").read()).hexdigest()

    @classmethod
    def _write_observe(cls):
        doc = {
            "schema": "maat-observe/1",
            "callers": {"agent-a": {"actor": "maat-agent-a", "roots": [cls.ws_a]}},
            "protectedPrefixes": [],
        }
        with open(cls.observe, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2)
        root_own(cls.observe, "0644")

    @classmethod
    def tearDownClass(cls):
        cls.broker.stop()
        shutil.rmtree(cls.base, ignore_errors=True)

    # ── helpers ──────────────────────────────────────────────────────────────
    def assertDenied(self, res: dict, code: str | None = None, where: str = ""):
        self.assertFalse(res.get("ok"), f"{where}: expected refusal, got {res}")
        self.assertTrue(res.get("denied"), f"{where}: not a denial: {res}")
        self.assertFalse(res.get("executed", False), f"{where}: refusal claimed execution")
        if code is not None:
            self.assertEqual(res.get("error"), code, f"{where}: {res}")

    def write_ok(self, token: str, path: str, content: str, **extra) -> dict:
        res = self.broker.write(token, op="write", path=path, content=content, **extra)
        self.assertTrue(res.get("ok"), f"expected a write, got {res}")
        return res["result"]["write"]

    def targets(self, directory: str) -> list[str]:
        return sorted(os.listdir(directory))

    def temps(self, directory: str) -> list[str]:
        return [n for n in os.listdir(directory) if TMP_RE_PREFIX in n]


class TestAuthorizedWrites(WriteFileBrokerBase):
    def test_a_create_is_written_and_independently_verified(self):
        content = "print('hello')\n"
        w = self.write_ok("tok-a", os.path.join(self.ws_a, "a-create.py"), content,
                          actionId=str(uuid.uuid4()))

        self.assertEqual(w["kind"], "file_write")
        self.assertIs(w["certifiesEffect"], False)
        self.assertIs(w["contentCorrectnessCertified"], False)
        self.assertEqual(w["status"], "written")
        self.assertIs(w["created"], True)
        self.assertEqual(w["agentId"], "ka2")
        self.assertEqual(w["caller"], "agent-a")
        self.assertEqual(w["actor"], "maat-agent-a")
        self.assertEqual(w["contentSha256"], sha256_text(content))
        self.assertEqual(w["bytes"], len(content.encode()))

        facts = w["verification"]
        self.assertIs(facts["verified"], True, facts)
        self.assertEqual(facts["sha256"], sha256_text(content))
        self.assertTrue(facts["sha256Matches"] and facts["bytesMatch"])
        self.assertTrue(facts["modeMatches"] and facts["linkCountMatches"])
        self.assertTrue(facts["ownerMatches"])
        self.assertTrue(facts["isRegularFile"])

        # Facts taken from the FILESYSTEM, not from the broker's claims.
        path = os.path.join(self.ws_a, "a-create.py")
        st = os.stat(path, follow_symlinks=False)
        self.assertEqual(open(path, "rb").read(), content.encode())
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        self.assertEqual(st.st_nlink, 1)
        self.assertEqual(st.st_uid, os.geteuid())
        self.assertEqual(self.temps(self.ws_a), [])

        # The durable ledger carries the same record and certifies no effect.
        line = self.broker.ledger()[-1]
        self.assertEqual(line["event"], "write_file")
        self.assertEqual(line["status"], "written")
        self.assertIs(line["certifiesEffect"], False)
        self.assertEqual(line["provenance"]["policySha256"], self.policy_sha)
        self.assertIs(line["provenance"]["testHooks"], bool(self.hooks))

    def test_a2_nested_directories_are_walked_with_o_nofollow(self):
        sub = os.path.join(self.ws_a, "sub", "deeper")
        os.makedirs(sub, mode=0o700, exist_ok=True)
        w = self.write_ok("tok-a", os.path.join(sub, "n.txt"), "nested\n")
        self.assertEqual(w["status"], "written")
        self.assertEqual(open(os.path.join(sub, "n.txt")).read(), "nested\n")

    def test_b_declared_overwrite_replaces_when_policy_allows(self):
        path = os.path.join(self.ws_a, "b-overwrite.txt")
        first = self.write_ok("tok-a", path, "v1")
        self.assertIs(first["created"], True)
        second = self.write_ok("tok-a", path, "version-two", overwrite=True)
        self.assertEqual(second["status"], "written")
        self.assertIs(second["created"], False)
        self.assertIs(second["overwrite"], True)
        self.assertEqual(open(path).read(), "version-two")
        self.assertEqual(second["contentSha256"], sha256_text("version-two"))

    def test_c_undeclared_overwrite_is_refused_and_bytes_survive(self):
        path = os.path.join(self.ws_a, "c-nodecl.txt")
        self.write_ok("tok-a", path, "original")
        res = self.broker.write("tok-a", op="write", path=path, content="clobber",
                                overwrite=False)
        self.assertDenied(res, "overwrite_not_declared", "undeclared overwrite")
        self.assertEqual(open(path).read(), "original")

        # agent-b's policy FORBIDS overwriting: the default is not to replace.
        bpath = os.path.join(self.ws_b, "c-b.txt")
        self.write_ok("tok-b", bpath, "b-original")
        res2 = self.broker.write("tok-b", op="write", path=bpath, content="b-clobber")
        self.assertDenied(res2, "overwrite_not_declared", "policy default overwrite=false")
        self.assertEqual(open(bpath).read(), "b-original")

    def test_c2_policy_forbidden_overwrite_cannot_be_declared_around(self):
        bpath = os.path.join(self.ws_b, "c2-b.txt")
        self.write_ok("tok-b", bpath, "b-original")
        res = self.broker.write("tok-b", op="write", path=bpath, content="b-clobber",
                                overwrite=True)
        self.assertDenied(res, "overwrite_not_permitted", "policy cap")
        self.assertEqual(open(bpath).read(), "b-original")


class TestUnauthorizedDestinations(WriteFileBrokerBase):
    def test_d_peer_workspace_is_refused(self):
        # Cross-agent is STRUCTURAL: the destination is not under this caller's
        # own roots, so it is refused before the peer rule is even reached.
        res = self.broker.write("tok-a", op="write",
                                path=os.path.join(self.ws_b, "peer.txt"), content="x")
        self.assertDenied(res, "path_not_authorized", "peer workspace")
        self.assertIn("outside", str(res.get("detail")))
        self.assertFalse(os.path.exists(os.path.join(self.ws_b, "peer.txt")))

    def test_d1b_overlapping_roots_still_refuse_the_peer_rule_and_protected_set(self):
        # PATHOLOGICAL policy (test only): a caller whose root ENCLOSES the peer
        # workspace. The explicit peer-workspace rule must then be what refuses,
        # proving cross-agent isolation is not merely a side effect of roots.
        tokens_path = os.path.join(self.broker.env_root, "state", "secrets", "broker_tokens.json")
        tokens = json.load(open(tokens_path, encoding="utf-8"))
        tokens["tok-parent"] = {"caller": "agent-parent", "actor": "maat-agent-parent",
                                "actions": ["write_file"]}
        with open(tokens_path, "w", encoding="utf-8") as f:
            json.dump(tokens, f)
        doc = json.load(open(self.policy, encoding="utf-8"))
        doc["callers"]["agent-parent"] = {
            "actor": "maat-agent-parent", "agentId": "parent", "roots": [self.base],
            "maxBytes": 4096, "quotaBytes": 1 << 20, "overwrite": True, "mode": "0600",
        }
        try:
            rewrite_root_owned(self.policy, json.dumps(doc, indent=2))
            res = self.broker.write("tok-parent", op="write",
                                    path=os.path.join(self.ws_b, "owned-by-b.txt"),
                                    content="x")
            self.assertDenied(res, "path_peer_workspace", "peer rule with an enclosing root")
            self.assertFalse(os.path.exists(os.path.join(self.ws_b, "owned-by-b.txt")))
            # And its OWN subtree is still writable (not a blanket refusal).
            ok = self.write_ok("tok-parent", os.path.join(self.base, "parent-own.txt"), "own")
            self.assertEqual(ok["status"], "written")
        finally:
            take_ownership(self.policy)
            doc["callers"].pop("agent-parent", None)
            with open(self.policy, "w", encoding="utf-8") as f:
                json.dump(doc, f, indent=2)
            root_own(self.policy, "0644")

    def test_d2_runtime_governance_state_is_refused_even_with_a_wide_root(self):
        for target, code in [
            ("/etc/maat/write-policy.json", "path_protected"),
            ("/etc/hosts", "path_protected"),
            ("/var/lib/maat/secrets/agents/ka2/token", "path_protected"),
            ("/var/lib/maat/journals/stage2c-eoj.jsonl", "path_protected"),
            ("/opt/maat/app/dist/cli.js", "path_protected"),
        ]:
            res = self.broker.write("tok-wide", op="write", path=target, content="pwn")
            self.assertDenied(res, code, f"protected {target}")

    def test_d3_narrow_roots_refuse_paths_outside_the_workspace(self):
        res = self.broker.write("tok-a", op="write", path="/etc/maat/observe.json",
                                content="{}")
        self.assertDenied(res, "path_not_authorized", "outside roots")
        res2 = self.broker.write("tok-a", op="write",
                                 path="/var/lib/maat/journals/agent-a.jsonl", content="x")
        self.assertDenied(res2, "path_not_authorized", "journals outside roots")

    def test_d4_the_workspace_root_itself_is_not_a_file(self):
        res = self.broker.write("tok-a", op="write", path=self.ws_a, content="x")
        self.assertDenied(res, "path_not_authorized", "root as destination")


class TestPathResolution(WriteFileBrokerBase):
    def test_e_parent_traversal_is_refused(self):
        for raw in [
            "../escape.txt",
            "sub/../../escape.txt",
            f"{self.ws_a}/../ws-b/escape.txt",
            "/etc/passwd",
            "/tmp/maat-escape.txt",
        ]:
            res = self.broker.write("tok-a", op="write", path=raw, content="x")
            self.assertDenied(res, "path_not_authorized", f"traversal {raw}")
        self.assertFalse(os.path.exists(os.path.join(self.base, "escape.txt")))
        self.assertFalse(os.path.exists("/tmp/maat-escape.txt"))

    def test_e2_control_characters_are_refused(self):
        res = self.broker.write("tok-a", op="write",
                                path=os.path.join(self.ws_a, "bad\nname"), content="x")
        self.assertDenied(res, "path_invalid", "newline in path")
        res2 = self.broker.write("tok-a", op="write",
                                 path=os.path.join(self.ws_a, "bad\x00name"), content="x")
        self.assertDenied(res2, "path_invalid", "NUL in path")

    def test_e3_percent_encoding_is_not_decoded_and_cannot_escape(self):
        # The broker never percent-decodes, so this is a LITERAL filename. The
        # property under test is that it cannot escape the workspace root.
        name = "..%2f..%2fetc%2fpasswd"
        w = self.write_ok("tok-a", os.path.join(self.ws_a, name), "not-a-password")
        self.assertEqual(w["canonicalPath"], os.path.join(self.ws_a, name))
        self.assertEqual(os.path.dirname(w["canonicalPath"]), self.ws_a)
        self.assertFalse(os.path.exists("/etc/%2f.."))

    def test_e4_relative_paths_resolve_against_the_callers_root(self):
        w = self.write_ok("tok-a", "relative.txt", "rel")
        self.assertEqual(w["canonicalPath"], os.path.join(self.ws_a, "relative.txt"))
        self.assertEqual(open(os.path.join(self.ws_a, "relative.txt")).read(), "rel")

    def test_e5_symlinked_parent_component_is_refused(self):
        outside = os.path.join(self.base, "outside-dir")
        os.makedirs(outside, mode=0o700, exist_ok=True)
        link = os.path.join(self.ws_a, "link-to-outside")
        if not os.path.islink(link):
            os.symlink(outside, link)
        res = self.broker.write("tok-a", op="write", path=os.path.join(link, "x.txt"),
                                content="x")
        self.assertDenied(res, "path_not_authorized", "symlinked parent")
        self.assertFalse(os.path.exists(os.path.join(outside, "x.txt")))


class TestFileTypeProtections(WriteFileBrokerBase):
    def test_f_symlink_destination_is_refused(self):
        target = os.path.join(self.ws_a, "f-target.txt")
        self.write_ok("tok-a", target, "real-content")
        link = os.path.join(self.ws_a, "f-link.txt")
        if not os.path.islink(link):
            os.symlink(target, link)
        res = self.broker.write("tok-a", op="write", path=link, content="through-link",
                                overwrite=True)
        # Refused at authorization (realpath != path) — the earlier of the two
        # symlink gates. The dirfd/O_NOFOLLOW gate covers a link that appears
        # AFTER authorization (see the substitution cases).
        self.assertDenied(res, None, "symlink destination")
        self.assertIn(res.get("error"), {"destination_symlink", "path_not_authorized"})
        self.assertIn("symlink", str(res.get("detail")))
        self.assertEqual(open(target).read(), "real-content")
        self.assertTrue(os.path.islink(link))

    def test_g_hardlink_destination_is_refused(self):
        original = os.path.join(self.ws_a, "g-original.txt")
        self.write_ok("tok-a", original, "hardlinked-content")
        hard = os.path.join(self.ws_a, "g-hard.txt")
        if not os.path.exists(hard):
            os.link(original, hard)
        self.assertEqual(os.stat(original).st_nlink, 2)
        res = self.broker.write("tok-a", op="write", path=hard, content="overwrite-hard",
                                overwrite=True)
        self.assertDenied(res, "destination_hardlink", "hardlink destination")
        self.assertEqual(open(original).read(), "hardlinked-content")
        self.assertEqual(open(hard).read(), "hardlinked-content")

    def test_g2_directory_destination_is_refused(self):
        d = os.path.join(self.ws_a, "g2-dir")
        os.makedirs(d, exist_ok=True)
        res = self.broker.write("tok-a", op="write", path=d, content="x", overwrite=True)
        self.assertDenied(res, "destination_is_directory", "directory destination")


class TestLimits(WriteFileBrokerBase):
    def test_i_oversized_content_is_refused(self):
        res = self.broker.write("tok-a", op="write",
                                path=os.path.join(self.ws_a, "big.txt"), content="x" * 4097)
        self.assertDenied(res, "content_too_large", "oversize")
        self.assertFalse(os.path.exists(os.path.join(self.ws_a, "big.txt")))
        # Exactly at the ceiling is allowed.
        w = self.write_ok("tok-a", os.path.join(self.ws_a, "exact.txt"), "y" * 4096)
        self.assertEqual(w["bytes"], 4096)

    def test_j_quota_is_enforced_and_replacement_credits_the_old_bytes(self):
        q = self.ws_q
        self.write_ok("tok-q", os.path.join(q, "q1.bin"), "1" * 4000)
        self.write_ok("tok-q", os.path.join(q, "q2.bin"), "2" * 4000)
        res = self.broker.write("tok-q", op="write", path=os.path.join(q, "q3.bin"),
                                content="3" * 4000)
        self.assertDenied(res, "quota_exceeded", "quota")
        self.assertFalse(os.path.exists(os.path.join(q, "q3.bin")))
        # Replacing a same-size file does not increase stored bytes: allowed.
        w = self.write_ok("tok-q", os.path.join(q, "q1.bin"), "9" * 4000, overwrite=True)
        self.assertEqual(w["status"], "written")
        self.assertEqual(open(os.path.join(q, "q1.bin")).read(), "9" * 4000)
        self.assertEqual(self.temps(q), [])


class TestConcurrentSubstitution(WriteFileBrokerBase):
    """AFTER_TEMP pause: the window between validation and rename is real."""

    hooks = {"MAAT_WRITE_TEST_HOOKS": "1", "MAAT_WRITE_TEST_PAUSE_AFTER_TEMP_MS": "2500"}

    def _run_with_pause(self, thread_out: dict, payload: dict):
        def body():
            thread_out["res"] = self.broker.call("tok-a", "write_file", payload)

        t = threading.Thread(target=body, daemon=True)
        t.start()
        return t

    def _wait_for_temp(self, directory: str, timeout: float = 10) -> str:
        deadline = time.time() + timeout
        while time.time() < deadline:
            found = self.temps(directory)
            if found:
                return found[0]
            time.sleep(0.01)
        self.fail(f"no temp file appeared in {directory}")

    def test_h_a_destination_appearing_in_the_window_fails_closed(self):
        path = os.path.join(self.ws_a, "h-appears.txt")
        self.assertFalse(os.path.exists(path))
        out: dict = {}
        t = self._run_with_pause(out, {"op": "write", "path": path, "content": "authorized"})
        self._wait_for_temp(self.ws_a)
        # The substitution: a name that did not exist now exists.
        with open(path, "w", encoding="utf-8") as f:
            f.write("attacker-content")
        t.join(timeout=30)
        self.assertDenied(out["res"], "destination_substituted", "appeared in window")
        self.assertEqual(open(path).read(), "attacker-content")
        self.assertEqual(self.temps(self.ws_a), [], "temp must be cleaned up")

    def test_h2_a_destination_replaced_in_the_window_fails_closed(self):
        path = os.path.join(self.ws_a, "h2-replaced.txt")
        self.write_ok("tok-a", path, "original")
        out: dict = {}
        t = self._run_with_pause(
            out, {"op": "write", "path": path, "content": "authorized", "overwrite": True}
        )
        self._wait_for_temp(self.ws_a)
        tmp_replacement = path + ".replacement"
        with open(tmp_replacement, "w", encoding="utf-8") as f:
            f.write("attacker-v2")
        os.replace(tmp_replacement, path)
        t.join(timeout=30)
        self.assertDenied(out["res"], "destination_substituted", "replaced in window")
        self.assertEqual(open(path).read(), "attacker-v2")
        self.assertEqual(self.temps(self.ws_a), [])


class TestInterruptedWrite(WriteFileBrokerBase):
    """SIGKILL during the BEFORE_RENAME pause: no final file, no lost retry."""

    hooks = {"MAAT_WRITE_TEST_HOOKS": "1", "MAAT_WRITE_TEST_PAUSE_BEFORE_RENAME_MS": "6000"}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.ws_k = os.path.join(cls.base, "ws-k")
        os.makedirs(cls.ws_k, mode=0o700, exist_ok=True)
        # Add a dedicated caller WITHOUT restarting the broker: the policy and the
        # token file are re-read on every request.
        doc = json.load(open(cls.policy, encoding="utf-8"))
        doc["callers"]["agent-k"] = {
            "actor": "maat-agent-k", "agentId": "k", "roots": [cls.ws_k],
            "maxBytes": 4096, "quotaBytes": 1 << 20, "overwrite": True, "mode": "0600",
        }
        rewrite_root_owned(cls.policy, json.dumps(doc, indent=2))
        cls.policy_sha = hashlib.sha256(open(cls.policy, "rb").read()).hexdigest()
        tokens_path = os.path.join(cls.broker.env_root, "state", "secrets", "broker_tokens.json")
        tokens = json.load(open(tokens_path, encoding="utf-8"))
        tokens["tok-k"] = {"caller": "agent-k", "actor": "maat-agent-k", "actions": ["write_file"]}
        with open(tokens_path, "w", encoding="utf-8") as f:
            json.dump(tokens, f)

    def test_k_kill_between_write_and_rename_leaves_no_final_file(self):
        path = os.path.join(self.ws_k, "interrupted.txt")
        action_id = str(uuid.uuid4())
        out: dict = {}

        def body():
            try:
                out["res"] = self.broker.call("tok-k", "write_file",
                                              {"op": "write", "path": path,
                                               "content": "half-a-write", "actionId": action_id},
                                              timeout=30)
            except OSError as exc:  # connection torn down by the kill
                out["res"] = {"error": f"client:{exc.__class__.__name__}"}

        t = threading.Thread(target=body, daemon=True)
        t.start()
        deadline = time.time() + 15
        while time.time() < deadline and not self.temps(self.ws_k):
            time.sleep(0.01)
        self.assertTrue(self.temps(self.ws_k), "temp file never appeared")
        # The temp already holds the full body — the effect has NOT been renamed.
        self.assertTrue(os.path.exists(self.temps_path(self.ws_k)))
        pid = self.broker.kill9()
        t.join(timeout=30)

        self.assertGreater(pid, 0)
        self.assertFalse(os.path.exists(path), "a killed write must leave NO final file")
        self.assertEqual(len(self.temps(self.ws_k)), 1, "exactly one temp survives the crash")
        self.assertEqual(self.targets(self.ws_k), self.temps(self.ws_k))
        # No durable claim: the id was never recorded as written.
        self.assertEqual([r for r in self.broker.ledger() if r.get("actionId") == action_id], [])

        # Restart WITHOUT the pause hook: startup sweeps leftover temps.
        self.broker.hooks = {"MAAT_WRITE_TEST_HOOKS": "1"}
        self.broker.hooks.pop("MAAT_WRITE_TEST_PAUSE_BEFORE_RENAME_MS", None)
        self.broker.start()
        deadline = time.time() + 15
        while time.time() < deadline and self.temps(self.ws_k):
            time.sleep(0.02)
        self.assertEqual(self.temps(self.ws_k), [], "startup sweep must remove the temp")
        self.assertFalse(os.path.exists(path))

        # Retrying the SAME actionId lands exactly one file.
        res = self.broker.write("tok-k", op="write", path=path, content="half-a-write",
                                actionId=action_id)
        self.assertTrue(res.get("ok"), res)
        self.assertEqual(res["result"]["write"]["status"], "written")
        self.assertIs(res["result"]["write"]["created"], True)
        self.assertEqual(self.targets(self.ws_k), ["interrupted.txt"])
        self.assertEqual(open(path).read(), "half-a-write")

    def temps_path(self, directory: str) -> str:
        return os.path.join(directory, self.temps(directory)[0])


class TestIdempotency(WriteFileBrokerBase):
    def test_l_duplicate_action_id_is_one_write_and_replays_the_record(self):
        path = os.path.join(self.ws_a, "l-dup.txt")
        action_id = str(uuid.uuid4())
        first = self.write_ok("tok-a", path, "once", actionId=action_id)
        st_before = os.stat(path)
        before_lines = len([r for r in self.broker.ledger() if r.get("actionId") == action_id])

        res = self.broker.write("tok-a", op="write", path=path, content="once",
                                actionId=action_id)
        self.assertTrue(res.get("ok"), res)
        replay = res["result"]["write"]
        self.assertIs(replay["duplicate"], True)
        self.assertEqual(replay["status"], "written")
        self.assertEqual(replay["writeId"], first["writeId"])
        self.assertEqual(replay["contentSha256"], first["contentSha256"])
        self.assertEqual(replay["canonicalPath"], first["canonicalPath"])
        self.assertIs(replay["certifiesEffect"], False)
        self.assertIs(replay["contentCorrectnessCertified"], False)
        self.assertIs(replay["verification"]["verified"], True)

        st_after = os.stat(path)
        self.assertEqual((st_before.st_ino, st_before.st_mtime_ns),
                         (st_after.st_ino, st_after.st_mtime_ns),
                         "a replayed actionId must not write again")
        after_lines = len([r for r in self.broker.ledger() if r.get("actionId") == action_id])
        self.assertEqual(before_lines, 1)
        self.assertEqual(after_lines, 1, "a replay appends no ledger line")

    def test_l2_same_action_id_different_content_is_refused(self):
        path = os.path.join(self.ws_a, "l2.txt")
        action_id = str(uuid.uuid4())
        self.write_ok("tok-a", path, "content-one", actionId=action_id)
        res = self.broker.write("tok-a", op="write", path=path, content="content-two",
                                actionId=action_id, overwrite=True)
        self.assertDenied(res, "action_id_reused", "different content, same id")
        self.assertEqual(open(path).read(), "content-one")

    def test_l3_an_id_burnt_by_a_refusal_stays_retryable(self):
        path = os.path.join(self.ws_a, "l3.txt")
        action_id = str(uuid.uuid4())
        self.write_ok("tok-a", path, "v1")
        refused = self.broker.write("tok-a", op="write", path=path, content="v2",
                                    overwrite=False, actionId=action_id)
        self.assertDenied(refused, "overwrite_not_declared", "first attempt refused")
        retried = self.broker.write("tok-a", op="write", path=path, content="v2",
                                    overwrite=True, actionId=action_id)
        self.assertTrue(retried.get("ok"), retried)
        self.assertEqual(retried["result"]["write"]["status"], "written")
        self.assertEqual(open(path).read(), "v2")


class TestIdentityAndSchema(WriteFileBrokerBase):
    def test_m_cross_agent_and_identity_refusals(self):
        res = self.broker.write("tok-b", op="write",
                                path=os.path.join(self.ws_a, "cross.txt"), content="x")
        self.assertDenied(res, "path_not_authorized", "cross-agent")
        self.assertFalse(os.path.exists(os.path.join(self.ws_a, "cross.txt")))

        unregistered = self.broker.write("tok-unregistered", op="write",
                                         path=os.path.join(self.ws_a, "z.txt"), content="x")
        self.assertDenied(unregistered, "caller_unbound", "unregistered caller")

        impostor = self.broker.write("tok-actor-mismatch", op="write",
                                     path=os.path.join(self.ws_a, "i.txt"), content="x")
        self.assertDenied(impostor, "caller_unbound", "token actor != policy actor")

    def test_m2_an_action_not_on_the_token_allowlist_is_refused(self):
        res = self.broker.write("tok-no-action", op="write",
                                path=os.path.join(self.ws_a, "x.txt"), content="x")
        self.assertEqual(res.get("error"), "action_not_authorized")
        self.assertFalse(res.get("ok"))

    def test_n_closed_schema_refuses_authority_bearing_keys(self):
        base = {"op": "write", "content": "x", "path": os.path.join(self.ws_a, "schema.txt")}
        for extra in ({"uid": 0}, {"agent": "ka2"}, {"mode": "0777"}, {"owner": "root"},
                      {"command": "id"}, {"root": "/"}):
            res = self.broker.write("tok-a", **{**base, **extra})
            self.assertDenied(res, "schema_invalid", f"extra key {extra}")
        self.assertDenied(self.broker.write("tok-a", op="write",
                                            path=os.path.join(self.ws_a, "s2.txt")),
                          "schema_invalid", "missing content")
        self.assertDenied(self.broker.write("tok-a", op="write_file",
                                            path=os.path.join(self.ws_a, "s3.txt"),
                                            content="x"),
                          "schema_invalid", "wrong op")
        self.assertDenied(self.broker.write("tok-a", op="write",
                                            path=os.path.join(self.ws_a, "s4.txt"),
                                            content="x", overwrite="yes"),
                          "schema_invalid", "non-boolean overwrite")
        for name in ("schema.txt", "s2.txt", "s3.txt", "s4.txt"):
            self.assertFalse(os.path.exists(os.path.join(self.ws_a, name)))


class TestPolicyTrust(WriteFileBrokerBase):
    def test_o_world_writable_policy_is_untrusted(self):
        sudo_chmod(self.policy, "0666")
        try:
            res = self.broker.write("tok-a", op="write",
                                    path=os.path.join(self.ws_a, "p.txt"), content="x")
            self.assertDenied(res, "write_policy_untrusted", "0666 policy")
            self.assertFalse(os.path.exists(os.path.join(self.ws_a, "p.txt")))
        finally:
            root_own(self.policy, "0644")

    def test_o2_missing_policy_is_unavailable(self):
        saved = self.broker.policy
        moved = saved + ".moved"
        os.rename(saved, moved)
        try:
            res = self.broker.write("tok-a", op="write",
                                    path=os.path.join(self.ws_a, "p2.txt"), content="x")
            self.assertDenied(res, "write_policy_unavailable", "missing policy")
        finally:
            os.rename(moved, saved)
            root_own(saved, "0644")

    def test_o3_invalid_policy_is_refused_as_a_schema_violation(self):
        good = open(self.policy, "rb").read().decode()
        try:
            rewrite_root_owned(self.policy, json.dumps({"schema": "maat-write-policy/9",
                                                        "callers": {}}, indent=2))
            res = self.broker.write("tok-a", op="write",
                                    path=os.path.join(self.ws_a, "p3.txt"), content="x")
            self.assertDenied(res, "write_policy_invalid", "wrong schema")
        finally:
            rewrite_root_owned(self.policy, good)

    def test_p_owner_the_broker_cannot_enforce_is_refused_honestly(self):
        res = self.broker.write("tok-uid", op="write",
                                path=os.path.join(self.ws_sym, "owned.txt"), content="x")
        self.assertDenied(res, "write_ownership_unenforceable", "unprivileged owner")
        self.assertFalse(os.path.exists(os.path.join(self.ws_sym, "owned.txt")))


class TestObservationRegression(WriteFileBrokerBase):
    def test_q_observation_is_unchanged_and_still_read_only(self):
        content = "observable-line-1\nobservable-line-2\n"
        path = os.path.join(self.ws_a, "observe-me.txt")
        self.write_ok("tok-a", path, content)

        res = self.broker.call("tok-a", "observe.exec", {"op": "stat", "path": path})
        self.assertTrue(res.get("ok"), res)
        obs = res["result"]["observation"]
        self.assertEqual(obs["kind"], "observation")
        self.assertIs(obs["certifiesEffect"], False)
        self.assertEqual(obs["observationId"] is not None, True)
        self.assertEqual(obs["actor"], "maat-agent-a")

        # A write cannot be expressed through the observation schema.
        for payload in (
            {"op": "write", "path": path, "content": "x"},
            {"op": "stat", "path": path, "content": "x"},
            {"op": "stat", "path": path, "command": "id"},
        ):
            res2 = self.broker.call("tok-a", "observe.exec", payload)
            self.assertFalse(res2.get("ok"), f"observe accepted {payload}: {res2}")
        self.assertEqual(open(path).read(), content)


class TestLedgerEvidence(WriteFileBrokerBase):
    def test_r_every_attempt_is_recorded_and_writes_certify_no_effect(self):
        path = os.path.join(self.ws_a, "ledger.txt")
        w = self.write_ok("tok-a", path, "ledger-body")
        denied = self.broker.write("tok-a", op="write",
                                   path=os.path.join(self.ws_b, "ledger-peer.txt"),
                                   content="x")
        self.assertDenied(denied)
        lines = self.broker.ledger()
        writes = [r for r in lines if r.get("status") == "written"
                  and r.get("canonicalPath") == path]
        denials = [r for r in lines if r.get("status") == "write_denied"
                   and r.get("deniedCode") == "path_not_authorized"]
        self.assertEqual(len(writes), 1)
        self.assertTrue(denials)
        record = writes[0]
        self.assertEqual(record["kind"], "file_write")
        self.assertIs(record["certifiesEffect"], False)
        # `contentCorrectnessCertified: false` is a WIRE-level claim (returned
        # to the caller). The ledger record carries only the durable facts it
        # can be held to: it must never assert content correctness, so the key
        # must be ABSENT rather than present-and-true.
        self.assertIs(w["contentCorrectnessCertified"], False)
        self.assertNotIn("contentCorrectnessCertified", record)
        self.assertEqual(record["contentSha256"], sha256_text("ledger-body"))
        self.assertEqual(record["provenance"]["policy"], self.policy)
        self.assertEqual(record["provenance"]["policySha256"], self.policy_sha)
        self.assertEqual(record["provenance"]["authority"], "root-owned per-agent write policy")
        self.assertIn("in-process dirfd/O_NOFOLLOW", record["provenance"]["worker"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
