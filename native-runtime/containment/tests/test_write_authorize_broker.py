#!/usr/bin/env python3
"""BROKER-LEVEL matrix for Option B governed writes: ``write_authorize`` + ``write_settle``.

The broker no longer writes files.  It AUTHORIZES one exact
``(canonical path, content sha256, byte count, overwrite)`` tuple by minting a
single-use HMAC-signed authorization, durably recorded (``write_authorized`` /
``state: pending``) BEFORE it is returned; the agent plane then writes the file
under its own uid and ``write_settle`` burns the authorization exactly once
(``state: used``).  Neither call performs a write, a chown or a rename, and the
response never certifies an effect (``certifiesEffect: false``,
``contentCorrectnessCertified: false``).

This suite runs the REAL trusted broker (``native-runtime/containment/bin/broker.py``)
as a separate process against a throw-away state tree, a REAL root-owned write
policy (``maat-write-policy/1``), per-caller broker tokens and per-caller HMAC
identity files.  Nothing touches the live deployment: socket, state tree,
ledger, workspaces and policy are all temporary, and the policy is chowned
``root:root 0644`` because ``_operator_owned`` demands a root-owned anchor (the
same trust rule the live ``/etc/maat/write-policy.json`` satisfies).

Asserts the ~40 cases the design claims, and RECONCILES each asserted code
against what the product actually returns (see RECONCILIATION.md-style table in
``OBSERVED_CODES`` at the bottom of this file, and the deviation notes inline).

Run: python3 native-runtime/containment/tests/test_write_authorize_broker.py
"""
from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import os
import re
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
TMP_MARK = ".maat-write-tmp-"

# Every authorization key the settled wire contract promises.  Closed set.
AUTHORIZATION_KEYS = {
    "schema", "authorizationId", "caller", "actor", "agentId", "uid", "gid",
    "path", "contentSha256", "bytes", "overwrite", "overwriteDeclared",
    "overwritePermitted", "created", "mode", "destination", "attemptId",
    "actionId", "correlationId", "policyPath", "policySha256", "policyVersion",
    "generation", "issuedAt", "expiresAt", "expiresAtMs", "digest", "signature",
}


# ─────────────────────────── independent crypto oracle ────────────────────────
# Reimplemented here (NOT imported from the broker) so a change to the broker's
# canonical form shows up as a test failure instead of silently agreeing.
def canonical(value) -> str:
    if isinstance(value, (dict, list)):
        if isinstance(value, list):
            return "[" + ",".join(canonical(v) for v in value) + "]"
        return "{" + ",".join(
            json.dumps(k, ensure_ascii=False) + ":" + canonical(value[k])
            for k in sorted(value)
        ) + "}"
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def authorization_core(authz: dict) -> dict:
    return {k: v for k, v in authz.items() if k not in ("digest", "signature")}


def authorization_digest(authz: dict) -> str:
    return hashlib.sha256(canonical(authorization_core(authz)).encode("utf-8")).hexdigest()


def sign(digest: str, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), digest.encode("utf-8"), hashlib.sha256).hexdigest()


def sha_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def nbytes(text: str) -> int:
    return len(text.encode("utf-8"))


def read_text(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


def read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


# ───────────────────────────── trusted-file helpers ───────────────────────────
def root_own(path: str, mode: str = "0644") -> None:
    subprocess.run(["sudo", "-n", "chown", "root:root", path], check=True)
    subprocess.run(["sudo", "-n", "chmod", mode, path], check=True)


def sudo_chmod(path: str, mode: str) -> None:
    subprocess.run(["sudo", "-n", "chmod", mode, path], check=True)


def take_ownership(path: str) -> None:
    me = f"{os.geteuid()}:{os.getgid()}"
    subprocess.run(["sudo", "-n", "chown", me, path], check=True)


def rewrite_root_owned(path: str, data: str) -> None:
    take_ownership(path)
    with open(path, "w", encoding="utf-8") as f:
        f.write(data)
    root_own(path, "0644")


class Broker:
    """One real broker process against one temporary environment."""

    def __init__(self, base: str, policy: str, hooks: dict | None = None):
        self.base = base
        self.env_root = os.path.join(base, "env")
        self.sock = os.path.join(self.env_root, "run", "broker.sock")
        self.policy = policy
        self.secrets = os.path.join(base, "secrets")
        self.hooks = dict(hooks or {})
        self.proc: subprocess.Popen | None = None
        for sub in ("run", "state/secrets", "evidence", "state"):
            os.makedirs(os.path.join(self.env_root, sub), exist_ok=True)
        os.makedirs(self.secrets, exist_ok=True)
        self.log_path = os.path.join(self.env_root, "evidence", "broker.log")
        self.ledger_path = os.path.join(self.env_root, "state", "write-ledger.jsonl")

    def tokens(self, mapping: dict) -> None:
        path = os.path.join(self.env_root, "state", "secrets", "broker_tokens.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(mapping, f)
        os.chmod(path, 0o600)

    def set_tokens(self, mapping: dict) -> None:
        self.tokens(mapping)

    def tokens_doc(self) -> dict:
        with open(os.path.join(self.env_root, "state", "secrets", "broker_tokens.json"),
                  encoding="utf-8") as f:
            return json.load(f)

    def identity(self, caller: str, secret: str | None = None) -> str:
        secret = secret or f"sekret-{caller}-{uuid.uuid4().hex[:8]}"
        path = os.path.join(self.secrets, f"{caller}.identity")
        with open(path, "w", encoding="utf-8") as f:
            f.write(secret + "\n")
        os.chmod(path, 0o600)
        return secret

    def start(self) -> None:
        if os.path.exists(self.sock):
            os.unlink(self.sock)
        env = {
            **os.environ,
            "MAAT_ENV": self.env_root,
            "MAAT_WRITE_POLICY_FILE": self.policy,
            "MAAT_OBSERVE_FILE": os.path.join(self.base, "observe.json"),
            # Bounded and temporary: no delegation registry, no live secret dir.
            "MAAT_DELEGATION_FILE": os.path.join(self.base, "delegation.json"),
            "MAAT_AGENT_SECRETS_DIR": self.secrets,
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


class WriteAuthorizeBase(unittest.TestCase):
    """One rig per test class: workspaces, root-owned policy, tokens, identities."""

    hooks: dict = {}

    @classmethod
    def setUpClass(cls):
        subprocess.run(["sudo", "-n", "true"], check=True, capture_output=True)
        cls.base = tempfile.mkdtemp(prefix="maat-wa-", dir=SCRATCH)
        cls.ws_a = os.path.join(cls.base, "ws-a")
        cls.ws_b = os.path.join(cls.base, "ws-b")
        cls.ws_q = os.path.join(cls.base, "ws-q")
        cls.ws_uid = os.path.join(cls.base, "ws-uid")
        cls.outside = os.path.join(cls.base, "outside-dir")
        cls.locked = os.path.join(cls.ws_a, "locked")
        for d in (cls.ws_a, cls.ws_b, cls.ws_q, cls.ws_uid, cls.outside, cls.locked):
            os.makedirs(d, mode=0o700, exist_ok=True)
        cls.policy = os.path.join(cls.base, "write-policy.json")
        cls._write_policy(cls.policy_doc())
        cls.policy_sha = hashlib.sha256(read_bytes(cls.policy)).hexdigest()
        cls.broker = Broker(cls.base, cls.policy, cls.hooks)
        cls.broker.tokens(cls.token_doc())
        cls.secrets = {
            "agent-a": cls.broker.identity("agent-a"),
            "agent-b": cls.broker.identity("agent-b"),
            "agent-quota": cls.broker.identity("agent-quota"),
        }
        cls.broker.start()

    # ── fixture documents ────────────────────────────────────────────────────
    @classmethod
    def policy_doc(cls) -> dict:
        return {
            "schema": "maat-write-policy/1",
            "defaults": {"maxBytes": 4096, "mode": "0600"},
            "callers": {
                "agent-a": {
                    "actor": "maat-agent-a", "agentId": "ka2",
                    "roots": [cls.ws_a], "maxBytes": 4096, "quotaBytes": 1 << 20,
                    "overwrite": True, "mode": "0600",
                },
                "agent-b": {
                    "actor": "maat-agent-b", "agentId": "code",
                    "roots": [cls.ws_b], "maxBytes": 4096, "quotaBytes": 1 << 20,
                    "overwrite": False, "mode": "0640",
                },
                "agent-quota": {
                    "actor": "maat-agent-q", "agentId": "quota",
                    "roots": [cls.ws_q], "maxBytes": 4096, "quotaBytes": 8192,
                    "overwrite": True,
                },
                # A deliberately (absurdly) wide root: the builtin protected set
                # must still refuse /etc/maat, secrets, journals and the runtime.
                "agent-wide": {
                    "actor": "maat-agent-wide", "agentId": "wide",
                    "roots": ["/etc", "/var/lib/maat", "/opt/maat"],
                    "maxBytes": 4096, "quotaBytes": 1 << 20, "overwrite": True,
                },
                # Declares an owner the agent plane cannot be: refused by name.
                "agent-uid": {
                    "actor": "maat-agent-uid", "agentId": "uidbound",
                    "roots": [cls.ws_uid], "maxBytes": 4096, "quotaBytes": 1 << 20,
                    "overwrite": True, "uid": 4321, "gid": 4321,
                },
            },
            "protectedPrefixes": [cls.locked],
        }

    @classmethod
    def token_doc(cls) -> dict:
        return {
            "tok-a": {"caller": "agent-a", "actor": "maat-agent-a",
                      "actions": ["echo", "write_authorize", "write_settle"]},
            "tok-b": {"caller": "agent-b", "actor": "maat-agent-b",
                      "actions": ["write_authorize", "write_settle"]},
            "tok-q": {"caller": "agent-quota", "actor": "maat-agent-q",
                      "actions": ["write_authorize", "write_settle"]},
            "tok-wide": {"caller": "agent-wide", "actor": "maat-agent-wide",
                         "actions": ["write_authorize"]},
            "tok-uid": {"caller": "agent-uid", "actor": "maat-agent-uid",
                        "actions": ["write_authorize"]},
            "tok-actor-mismatch": {"caller": "agent-a", "actor": "maat-impostor",
                                   "actions": ["write_authorize"]},
            "tok-unregistered": {"caller": "agent-z", "actor": "maat-agent-z",
                                 "actions": ["write_authorize"]},
            "tok-no-action": {"caller": "agent-a", "actor": "maat-agent-a",
                              "actions": ["echo"]},
            # legacy token naming only `write_file` must still reach the pair
            "tok-legacy": {"caller": "agent-a", "actor": "maat-agent-a",
                           "actions": ["write_file", "write_settle"]},
        }

    @classmethod
    def _write_policy(cls, doc: dict) -> None:
        with open(cls.policy, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2)
        root_own(cls.policy, "0644")

    @classmethod
    def tearDownClass(cls):
        cls.broker.stop()
        shutil.rmtree(cls.base, ignore_errors=True)

    # ── assertion helpers ────────────────────────────────────────────────────
    def assertDenied(self, res: dict, code: str | None = None, where: str = ""):
        self.assertFalse(res.get("ok"), f"{where}: expected refusal, got {res}")
        self.assertTrue(res.get("denied"), f"{where}: not a denial: {res}")
        self.assertFalse(res.get("executed", False), f"{where}: refusal claimed execution")
        if code is not None:
            self.assertEqual(res.get("error"), code,
                             f"{where}: expected {code}, got {res.get('error')} ({res.get('detail')})")

    def attempt(self) -> str:
        return f"att-{uuid.uuid4().hex[:16]}"

    def authz_payload(self, path, content=None, sha=None, size=None, **extra) -> dict:
        if content is not None:
            sha, size = sha_text(content), nbytes(content)
        payload = {
            "op": "authorize",
            "path": path,
            "contentSha256": sha,
            "bytes": size,
            "attemptId": extra.pop("attemptId", None) or self.attempt(),
        }
        payload.update(extra)
        return payload

    def authorize(self, token: str, path, content=None, **extra) -> dict:
        return self.broker.call(token, "write_authorize",
                                self.authz_payload(path, content, **extra))

    def authorize_ok(self, token: str, path, content, **extra) -> dict:
        res = self.authorize(token, path, content, **extra)
        self.assertTrue(res.get("ok"), f"expected an authorization, got {res}")
        return res["result"]["authorization"]

    def settle_payload(self, authz: dict, outcome: str = "written", **extra) -> dict:
        body = {
            "op": "settle",
            "authorizationId": authz["authorizationId"],
            "attemptId": authz["attemptId"],
            "outcome": outcome,
        }
        if outcome == "written":
            body.update({
                "sha256": authz["contentSha256"],
                "bytes": authz["bytes"],
                "uid": authz["uid"],
                "mode": authz["mode"],
            })
        body.update(extra)
        return body

    def settle(self, token: str, authz: dict, outcome: str = "written", **extra) -> dict:
        return self.broker.call(token, "write_settle", self.settle_payload(authz, outcome, **extra))

    def settle_ok(self, token: str, authz: dict, outcome: str = "written", **extra) -> dict:
        res = self.settle(token, authz, outcome, **extra)
        self.assertTrue(res.get("ok"), f"expected a settlement, got {res}")
        return res["result"]["settlement"]

    # ── filesystem helpers (the AGENT PLANE writes; the broker never does) ───
    def place(self, path: str, content: str, mode: int = 0o600) -> os.stat_result:
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        os.chmod(path, mode)
        return os.stat(path)

    def temps(self) -> list[str]:
        found = []
        for root, _dirs, files in os.walk(self.base):
            for name in files:
                if TMP_MARK in name:
                    found.append(os.path.join(root, name))
        return sorted(found)

    def assert_no_write_side_effects(self, path: str, where: str = ""):
        self.assertFalse(os.path.exists(path), f"{where}: authorize/settle created {path}")
        self.assertEqual(self.temps(), [], f"{where}: a temp file was left behind")


# ═══════════════════════════ 1. minting + wire contract ══════════════════════
class TestAuthorizeMints(WriteAuthorizeBase):
    def test_01_authorize_mints_a_closed_single_use_authorization(self):
        path = os.path.join(self.ws_a, "create.py")
        content = "print('hello')\n"
        res = self.authorize("tok-a", path, content)

        self.assertTrue(res.get("ok"), res)
        self.assertEqual(set(res["result"]) - {"authorization", "provenance"},
                         {"certifiesEffect", "contentCorrectnessCertified"})
        self.assertIs(res["result"]["certifiesEffect"], False)
        self.assertIs(res["result"]["contentCorrectnessCertified"], False)

        authz = res["result"]["authorization"]
        self.assertEqual(set(authz), AUTHORIZATION_KEYS, "closed authorization schema")
        self.assertEqual(authz["schema"], "maat-write-authorization/1")
        self.assertEqual(authz["caller"], "agent-a")
        self.assertEqual(authz["actor"], "maat-agent-a")
        self.assertEqual(authz["agentId"], "ka2")
        self.assertEqual(authz["uid"], os.geteuid())
        self.assertEqual(authz["gid"], os.getegid())
        self.assertEqual(authz["path"], path)
        self.assertEqual(authz["contentSha256"], sha_text(content))
        self.assertEqual(authz["bytes"], nbytes(content))
        # agent-a's policy says `overwrite: true`, so an ABSENT field inherits it
        # as the EFFECTIVE permission - but the wire now says so explicitly:
        # nothing was DECLARED, the policy PERMITS it, and this call CREATES.
        self.assertIs(authz["overwrite"], True)
        self.assertIsNone(authz["overwriteDeclared"], "the caller declared nothing")
        self.assertIs(authz["overwritePermitted"], True, "the policy cap allows it")
        self.assertIs(authz["created"], True)
        # mode has ONE canonical spelling: the policy's "0600" -> "600", so a
        # client echoing either literal settles cleanly (see TestSettle).
        self.assertEqual(authz["mode"], "600")
        self.assertIsNone(authz["destination"])
        self.assertEqual(authz["policyPath"], self.policy)
        self.assertEqual(authz["policySha256"], self.policy_sha)
        self.assertTrue(authz["policyVersion"].startswith("wp1-"))
        self.assertEqual(authz["generation"], res["result"]["provenance"]["generation"])
        self.assertGreater(authz["expiresAtMs"], int(time.time() * 1000))
        self.assertEqual(uuid.UUID(authz["authorizationId"]).version, 4)
        self.assertTrue(authz["attemptId"])

        prov = res["result"]["provenance"]
        self.assertNotIn("certifiesEffect", prov, "provenance carries facts, not a certification")
        self.assertEqual(prov["policy"], self.policy)
        self.assertEqual(prov["policySha256"], self.policy_sha)
        self.assertEqual(prov["authority"], "root-owned per-agent write policy")
        self.assertIn("no broker write, no chown", prov["worker"])
        self.assertEqual(prov["brokerUid"], os.geteuid())

        # The mint is durable BEFORE release: pending, no effect certified.
        line = [r for r in self.broker.ledger()
                if r.get("authorizationId") == authz["authorizationId"]]
        self.assertEqual(len(line), 1, line)
        self.assertEqual(line[0]["event"], "write_authorized")
        self.assertEqual(line[0]["state"], "pending")
        self.assertIs(line[0]["certifiesEffect"], False)
        # The ledger may carry the explicit `false`; it must NEVER assert `true`.
        self.assertIn(line[0].get("contentCorrectnessCertified"), (False, None))
        self.assertEqual(line[0]["canonicalPath"], path)

        # AUTHORIZE NEVER WRITES.
        self.assert_no_write_side_effects(path, "authorize")

    def test_02_authorize_signature_verifies_and_binds_every_field(self):
        path = os.path.join(self.ws_a, "signed.txt")
        authz = self.authorize_ok("tok-a", path, "signed-body",
                                  actionId="act-1", correlationId="corr-1")
        secret = self.secrets["agent-a"]

        self.assertEqual(authorization_digest(authz), authz["digest"], "digest covers the core")
        self.assertEqual(sign(authz["digest"], secret), authz["signature"], "HMAC(secret, digest)")
        self.assertNotEqual(sign(authz["digest"], "wrong-secret"), authz["signature"],
                            "a forged HMAC must not verify")
        self.assertTrue(authz["actionId"] == "act-1" and authz["correlationId"] == "corr-1")

        # Any change to a bound field changes the digest: destination, sha, path.
        # The overwrite trio is bound individually - declared intent, the policy
        # cap and the effective decision are each signed, so none of them can be
        # swapped under the signature.
        for field, value in (("path", path + ".moved"),
                             ("contentSha256", "0" * 64),
                             ("bytes", authz["bytes"] + 1),
                             ("overwrite", not authz["overwrite"]),
                             ("overwriteDeclared", True),
                             ("overwritePermitted", not authz["overwritePermitted"]),
                             ("mode", "640"),
                             ("attemptId", "att-other")):
            tampered = dict(authz, **{field: value})
            self.assertNotEqual(authorization_digest(tampered), authz["digest"],
                                f"{field} is not covered by the digest")

    def test_03_settle_burns_the_authorization_exactly_once(self):
        path = os.path.join(self.ws_a, "settle.txt")
        authz = self.authorize_ok("tok-a", path, "settled-body")
        s = self.settle_ok("tok-a", authz)

        self.assertEqual(set(s) - {"authorizationId", "attemptId", "state", "outcome",
                                   "canonicalPath", "contentSha256", "bytes", "uid",
                                   "mode", "certifiesEffect", "contentCorrectnessCertified",
                                   "reportedBy", "verifiedBy"}, set())
        self.assertEqual(s["state"], "used")
        self.assertEqual(s["outcome"], "written")
        self.assertEqual(s["canonicalPath"], path)
        self.assertIs(s["certifiesEffect"], False)
        self.assertIs(s["contentCorrectnessCertified"], False)
        self.assertEqual(s["reportedBy"], "agent-plane")
        self.assertIsNone(s["verifiedBy"], "the broker did not observe the disk")

        # Settling a minted authorization still writes NOTHING (the agent does).
        self.assert_no_write_side_effects(path, "settle")

        records = [r for r in self.broker.ledger()
                   if r.get("authorizationId") == authz["authorizationId"]]
        self.assertEqual([r["event"] for r in records], ["write_authorized", "write_settled"])
        self.assertEqual([r["state"] for r in records], ["pending", "used"])
        self.assertIs(records[1]["certifiesEffect"], False)
        self.assertEqual(records[1]["reportedBy"], "agent-plane")

        # A REPLAY is refused from the durable ledger, not from memory.
        again = self.settle("tok-a", authz)
        self.assertDenied(again, "authorization_replayed", "duplicate settle")
        self.assertEqual(again.get("state"), None)  # denial carries no settlement

    def test_04_legacy_write_file_token_reaches_the_pair(self):
        # A token naming only `write_file` still mints + settles (family rule),
        # so an old caller is not silently locked out during the migration.
        path = os.path.join(self.ws_a, "legacy.txt")
        authz = self.authorize_ok("tok-legacy", path, "legacy-body")
        s = self.settle_ok("tok-legacy", authz)
        self.assertEqual(s["state"], "used")
        self.assert_no_write_side_effects(path, "legacy token")

    def test_05_op_write_alias_is_accepted(self):
        path = os.path.join(self.ws_a, "alias.txt")
        res = self.broker.call("tok-a", "write_authorize",
                               {"op": "write", "path": path,
                                "contentSha256": sha_text("x"), "bytes": 1,
                                "attemptId": self.attempt()})
        self.assertTrue(res.get("ok"), res)
        self.assert_no_write_side_effects(path, "op=write alias")


# ═══════════════════════ 2. authorize performs no effect at all ══════════════
class TestNoEffect(WriteAuthorizeBase):
    def test_01_authorize_over_an_existing_file_leaves_it_bit_identical(self):
        path = os.path.join(self.ws_a, "existing.txt")
        st = self.place(path, "original-bytes")
        before = (st.st_ino, st.st_size, st.st_mtime_ns, st.st_mode, st.st_uid, st.st_gid)

        authz = self.authorize_ok("tok-a", path, "replacement-bytes", overwrite=True)
        self.assertIs(authz["created"], False)
        self.assertEqual(authz["destination"]["ino"], st.st_ino)
        self.assertEqual(authz["destination"]["size"], st.st_size)
        self.assertEqual(authz["destination"]["type"], stat.S_IFREG)

        after = os.stat(path)
        self.assertEqual(before, (after.st_ino, after.st_size, after.st_mtime_ns,
                                  after.st_mode, after.st_uid, after.st_gid),
                         "authorize must not touch the destination")
        self.assertEqual(read_text(path), "original-bytes")
        self.assertEqual(self.temps(), [])

    def test_02_authorize_never_creates_parent_directories(self):
        missing = os.path.join(self.ws_a, "no-such-dir", "x.txt")
        self.assertDenied(self.authorize("tok-a", missing, "x"),
                          "destination_unavailable", "missing parent directory")
        self.assertFalse(os.path.exists(os.path.join(self.ws_a, "no-such-dir")))

    def test_03_authorize_and_settle_bodies_contain_no_write_primitive(self):
        """Source-level invariant: the authorization path cannot write or chown."""
        src = read_text(BROKER)
        start = src.index("def handle_write_authorize")
        mid = src.index("def handle_write_settle")
        end = src.index("# ───────────────────────── dispatcher")
        for name, body in (("handle_write_authorize", src[start:mid]),
                           ("handle_write_settle", src[mid:end])):
            for forbidden in ("chown", "chmod", "O_WRONLY", "O_RDWR", "O_CREAT",
                              "os.replace", "os.rename", "os.unlink", "os.mkdir",
                              "shutil.", "tempfile."):
                self.assertNotIn(forbidden, body, f"{name} contains {forbidden}")
        # The in-broker write primitive and its negotiator are gone for good.
        for gone in ("_negotiate_owner", "_verify_written", "def handle_write_file("):
            self.assertNotIn(gone, src, f"{gone} still present in broker.py")


# ═══════════════════════════ 3. path resolution ══════════════════════════════
class TestPathResolution(WriteAuthorizeBase):
    def test_01_parent_traversal_is_refused(self):
        for raw in [
            "../escape.txt",
            "sub/../../escape.txt",
            f"{self.ws_a}/../ws-b/escape.txt",
            f"{self.ws_a}/../escape.txt",
        ]:
            res = self.authorize("tok-a", raw, "x")
            self.assertDenied(res, "path_not_authorized", f"traversal {raw}")
        self.assertFalse(os.path.exists(os.path.join(self.base, "escape.txt")))
        self.assertFalse(os.path.exists(os.path.join(self.ws_b, "escape.txt")))

    def test_02_absolute_paths_outside_the_roots_are_refused(self):
        for raw in ["/etc/passwd", "/tmp/maat-escape.txt", "/etc/maat/write-policy.json",
                    str(self.ws_b) + "/peer.txt"]:
            self.assertDenied(self.authorize("tok-a", raw, "x"),
                              "path_not_authorized", f"absolute {raw}")
        self.assertFalse(os.path.exists("/tmp/maat-escape.txt"))

    def test_03_control_characters_and_oversized_paths_are_refused(self):
        for name, raw in (
            ("newline", os.path.join(self.ws_a, "bad\nname")),
            ("carriage", os.path.join(self.ws_a, "bad\rname")),
            ("NUL", os.path.join(self.ws_a, "bad\x00name")),
        ):
            self.assertDenied(self.authorize("tok-a", raw, "x"), "path_invalid", name)
        self.assertDenied(self.authorize("tok-a", "/" + "a" * 5000, "x"),
                          "path_invalid", "path too long")
        self.assertDenied(self.broker.call("tok-a", "write_authorize",
                                           {"op": "authorize", "path": "",
                                            "contentSha256": sha_text("x"), "bytes": 1,
                                            "attemptId": self.attempt()}),
                          "schema_invalid", "empty path")

    def test_04_relative_paths_resolve_against_the_callers_primary_root(self):
        authz = self.authorize_ok("tok-a", "relative.txt", "rel")
        self.assertEqual(authz["path"], os.path.join(self.ws_a, "relative.txt"))
        self.assertFalse(os.path.exists(os.path.join(self.ws_a, "relative.txt")))

    def test_05_the_root_itself_is_not_a_file(self):
        self.assertDenied(self.authorize("tok-a", self.ws_a, "x"),
                          "path_not_authorized", "root as destination")

    def test_06_percent_encoding_is_never_decoded_and_cannot_escape(self):
        name = "..%2f..%2fetc%2fpasswd"
        authz = self.authorize_ok("tok-a", os.path.join(self.ws_a, name), "not-a-password")
        self.assertEqual(authz["path"], os.path.join(self.ws_a, name))
        self.assertEqual(os.path.dirname(authz["path"]), self.ws_a)
        self.assertFalse(os.path.exists("/etc/%2f.."))

    def test_07_builtin_protected_trees_are_refused_even_with_a_wide_root(self):
        # agent-wide's roots ARE /etc, /var/lib/maat and /opt/maat: only the
        # builtin protected set can refuse these.
        for target in ("/etc/maat/write-policy.json", "/etc/hosts",
                       "/var/lib/maat/secrets/agents/ka2/identity",
                       "/var/lib/maat/journals/stage2c-eoj.jsonl",
                       "/var/lib/maat/evidence/broker.log",
                       "/opt/maat/app/dist/cli.js",
                       "/var/lib/maat/state/write-ledger.jsonl"):
            self.assertDenied(self.authorize("tok-wide", target, "pwn"),
                              "path_protected", f"protected {target}")

    def test_08_policy_protected_prefixes_are_refused(self):
        self.assertDenied(self.authorize("tok-a", os.path.join(self.locked, "x.txt"), "x"),
                          "path_protected", "policy protectedPrefixes")


# ═══════════════════════════ 4. peer isolation ═══════════════════════════════
class TestPeerIsolation(WriteAuthorizeBase):
    def test_01_a_peer_workspace_is_outside_the_callers_roots(self):
        # Structural first: the destination is not under this caller's roots.
        res = self.authorize("tok-a", os.path.join(self.ws_b, "peer.txt"), "x")
        self.assertDenied(res, "path_not_authorized", "peer workspace")
        self.assertIn("outside", str(res.get("detail")))
        res2 = self.authorize("tok-b", os.path.join(self.ws_a, "cross.txt"), "x")
        self.assertDenied(res2, "path_not_authorized", "cross-agent")

    def test_02_nested_and_enclosing_peer_roots_hit_the_explicit_peer_rule(self):
        # PATHOLOGICAL policy (test only): one caller root ENCLOSES the peer
        # workspace, another is NESTED inside agent-a's root. The explicit
        # peer-workspace rule must then be what refuses - cross-agent isolation
        # is not merely a side effect of non-overlapping roots.
        nested_root = os.path.join(self.ws_a, "peer-inner")
        os.makedirs(nested_root, mode=0o700, exist_ok=True)
        doc = json.loads(read_text(self.policy))
        doc["callers"]["agent-enclose"] = {
            "actor": "maat-agent-enclose", "agentId": "enclose", "roots": [self.base],
            "maxBytes": 4096, "quotaBytes": 1 << 20, "overwrite": True, "mode": "0600",
        }
        doc["callers"]["agent-nested"] = {
            "actor": "maat-agent-nested", "agentId": "nested", "roots": [nested_root],
            "maxBytes": 4096, "quotaBytes": 1 << 20, "overwrite": True, "mode": "0600",
        }
        tokens = self.broker.tokens_doc()
        tokens["tok-enclose"] = {"caller": "agent-enclose", "actor": "maat-agent-enclose",
                                 "actions": ["write_authorize"]}
        tokens["tok-nested"] = {"caller": "agent-nested", "actor": "maat-agent-nested",
                                "actions": ["write_authorize"]}
        raw_policy = read_text(self.policy)
        try:
            rewrite_root_owned(self.policy, json.dumps(doc, indent=2))
            self.broker.set_tokens(tokens)
            self.secrets["agent-enclose"] = self.broker.identity("agent-enclose")
            self.secrets["agent-nested"] = self.broker.identity("agent-nested")

            res = self.authorize("tok-enclose", os.path.join(self.ws_b, "owned-by-b.txt"), "x")
            self.assertDenied(res, "path_peer_workspace", "enclosing root + peer rule")
            self.assertIn("agent-b", str(res.get("detail")))

            res2 = self.authorize("tok-a", os.path.join(nested_root, "inner.txt"), "x")
            self.assertDenied(res2, "path_peer_workspace", "nested peer root")

            # Its OWN subtree is still authorizable: not a blanket refusal.
            own = self.authorize_ok("tok-enclose", os.path.join(self.base, "enclose-own.txt"), "own")
            self.assertEqual(own["path"], os.path.join(self.base, "enclose-own.txt"))
            self.assertFalse(os.path.exists(os.path.join(self.ws_b, "owned-by-b.txt")))
        finally:
            rewrite_root_owned(self.policy, raw_policy)
            tokens.pop("tok-enclose", None)
            tokens.pop("tok-nested", None)
            self.broker.set_tokens(tokens)


# ═══════════════════════════ 5. destination file types ═══════════════════════
class TestDestinationTypes(WriteAuthorizeBase):
    def test_01_a_symlink_destination_is_refused_as_destination_symlink(self):
        target = os.path.join(self.ws_a, "link-target.txt")
        self.place(target, "real-content")
        link = os.path.join(self.ws_a, "link.txt")
        if not os.path.islink(link):
            os.symlink(target, link)
        res = self.authorize("tok-a", link, "through-link", overwrite=True)
        # DISTINGUISHABLE from an outside-roots refusal: the leaf is a link, so
        # the client is told exactly that, not "path_not_authorized".
        self.assertDenied(res, "destination_symlink", "symlink destination")
        self.assertIn("symbolic link", str(res.get("detail")))
        self.assertEqual(read_text(target), "real-content")
        self.assertTrue(os.path.islink(link))

    def test_02_a_dangling_symlink_destination_is_also_destination_symlink(self):
        link = os.path.join(self.ws_a, "dangling.txt")
        if not os.path.islink(link):
            os.symlink(os.path.join(self.ws_a, "nowhere.txt"), link)
        self.assertDenied(self.authorize("tok-a", link, "x"),
                          "destination_symlink", "dangling symlink destination")
        self.assertFalse(os.path.exists(os.path.join(self.ws_a, "nowhere.txt")))

    def test_02b_a_symlink_escaping_the_root_is_still_destination_symlink(self):
        # Even when the link points OUTSIDE the roots the leaf is what is wrong,
        # so the code is the link refusal - the realpath gate's own
        # path_not_authorized stays reserved for paths with no symlink at the leaf.
        outside_target = os.path.join(self.outside, "outside.txt")
        self.place(outside_target, "outside")
        link = os.path.join(self.ws_a, "escape-link.txt")
        if not os.path.islink(link):
            os.symlink(outside_target, link)
        self.assertDenied(self.authorize("tok-a", link, "pwn", overwrite=True),
                          "destination_symlink", "escaping symlink destination")

    def test_03_symlinked_parent_component_is_refused(self):
        link = os.path.join(self.ws_a, "link-to-outside")
        if not os.path.islink(link):
            os.symlink(self.outside, link)
        res = self.authorize("tok-a", os.path.join(link, "x.txt"), "x")
        # No symlink AT the leaf: this is the realpath refusal proper.
        self.assertDenied(res, "path_not_authorized", "symlinked parent")
        self.assertIn("resolves elsewhere", str(res.get("detail")))
        self.assertFalse(os.path.exists(os.path.join(self.outside, "x.txt")))

    def test_04_a_non_directory_component_is_refused(self):
        blocker = os.path.join(self.ws_a, "blocker.txt")
        self.place(blocker, "file-not-dir")
        self.assertDenied(self.authorize("tok-a", os.path.join(blocker, "x.txt"), "x"),
                          "destination_not_directory", "file used as directory")

    def test_05_hardlink_destination_is_refused(self):
        original = os.path.join(self.ws_a, "hard-original.txt")
        self.place(original, "hardlinked-content")
        hard = os.path.join(self.ws_a, "hard-link.txt")
        if not os.path.exists(hard):
            os.link(original, hard)
        self.assertEqual(os.stat(original).st_nlink, 2)
        self.assertDenied(self.authorize("tok-a", hard, "overwrite-hard", overwrite=True),
                          "destination_hardlink", "hardlink destination")
        self.assertEqual(read_text(original), "hardlinked-content")
        self.assertEqual(read_text(hard), "hardlinked-content")

    def test_06_directory_destination_is_refused(self):
        d = os.path.join(self.ws_a, "a-directory")
        os.makedirs(d, exist_ok=True)
        self.assertDenied(self.authorize("tok-a", d, "x", overwrite=True),
                          "destination_is_directory", "directory destination")

    def test_07_fifo_destination_is_refused_as_not_regular(self):
        fifo = os.path.join(self.ws_a, "a-fifo")
        if not os.path.exists(fifo):
            os.mkfifo(fifo, 0o600)
        self.assertDenied(self.authorize("tok-a", fifo, "x", overwrite=True),
                          "destination_not_regular", "fifo destination")

    def test_08_a_destination_owned_by_another_user_is_refused(self):
        foreign = os.path.join(self.ws_a, "foreign-owned.txt")
        self.place(foreign, "root-owned-bytes")
        subprocess.run(["sudo", "-n", "chown", "root:root", foreign], check=True)
        try:
            self.assertEqual(os.stat(foreign).st_uid, 0)
            self.assertDenied(self.authorize("tok-a", foreign, "hijack", overwrite=True),
                              "destination_foreign_owner", "foreign owner destination")
        finally:
            subprocess.run(["sudo", "-n", "rm", "-f", foreign], check=True)

    def test_09_an_owner_the_agent_plane_cannot_be_is_refused_honestly(self):
        # agent-uid's policy pins uid 4321 but the caller connects as us: the
        # agent plane writes as ITS OWN uid, so this is unenforceable, by name.
        self.assertDenied(self.authorize("tok-uid", os.path.join(self.ws_uid, "owned.txt"), "x"),
                          "write_ownership_unenforceable", "pinned uid != peer uid")
        self.assertFalse(os.path.exists(os.path.join(self.ws_uid, "owned.txt")))

    def test_10_a_world_writable_destination_directory_is_untrusted(self):
        ww = os.path.join(self.ws_a, "world-writable")
        os.makedirs(ww, exist_ok=True)
        os.chmod(ww, 0o777)
        try:
            self.assertDenied(self.authorize("tok-a", os.path.join(ww, "x.txt"), "x"),
                              "directory_untrusted", "world-writable destination directory")
        finally:
            os.chmod(ww, 0o700)


# ═══════════════════════════ 6. size + quota limits ══════════════════════════
class TestLimits(WriteAuthorizeBase):
    def test_01_content_over_the_per_caller_max_is_refused(self):
        self.assertDenied(self.authorize("tok-a", os.path.join(self.ws_a, "big.txt"),
                                         "x" * 4097), "content_too_large", "per-caller max")
        # Exactly at the ceiling is authorizable (and still writes nothing).
        authz = self.authorize_ok("tok-a", os.path.join(self.ws_a, "exact.txt"), "y" * 4096)
        self.assertEqual(authz["bytes"], 4096)
        self.assert_no_write_side_effects(os.path.join(self.ws_a, "exact.txt"), "exact ceiling")

    def test_02_content_over_the_hard_ceiling_is_refused_before_any_policy(self):
        self.assertDenied(self.authorize("tok-a", os.path.join(self.ws_a, "huge.txt"),
                                         "z" * (1024 * 1024 + 1)),
                          "content_too_large", "hard max 1 MiB")

    def test_03_bytes_must_be_a_positive_integer(self):
        for bad in (0, -1, "12", True, None):
            res = self.broker.call("tok-a", "write_authorize",
                                   {"op": "authorize", "path": os.path.join(self.ws_a, "b.txt"),
                                    "contentSha256": sha_text("x"), "bytes": bad,
                                    "attemptId": self.attempt()})
            self.assertDenied(res, "schema_invalid", f"bytes={bad!r}")


class TestQuota(WriteAuthorizeBase):
    def test_01_quota_refuses_and_a_same_size_replace_credits_the_old_bytes(self):
        q1 = os.path.join(self.ws_q, "q1.bin")
        q2 = os.path.join(self.ws_q, "q2.bin")
        self.place(q1, "1" * 4000)
        self.place(q2, "2" * 4000)  # 8000 of 8192 bytes used
        try:
            q3 = os.path.join(self.ws_q, "q3.bin")
            self.assertDenied(self.authorize("tok-q", q3, "3" * 4000),
                              "quota_exceeded", "quota exhausted")
            self.assertFalse(os.path.exists(q3))
            # Replacement does not increase stored bytes: the old size is credited.
            authz = self.authorize_ok("tok-q", q1, "9" * 4000, overwrite=True)
            self.assertIs(authz["created"], False)
            self.assertEqual(authz["destination"]["size"], 4000)
            self.assertEqual(read_text(q1), "1" * 4000, "authorize wrote nothing")
        finally:
            for p in (q1, q2):
                if os.path.exists(p):
                    os.unlink(p)
            self.assertEqual(self.temps(), [])


# ═══════════════════════════ 7. overwrite as a CAP ═══════════════════════════
class TestOverwriteCap(WriteAuthorizeBase):
    def test_01_undeclared_overwrite_of_an_existing_file_is_refused(self):
        path = os.path.join(self.ws_a, "cap.txt")
        self.place(path, "original")
        res = self.authorize("tok-a", path, "clobber", overwrite=False)
        self.assertDenied(res, "overwrite_not_declared", "undeclared overwrite")
        self.assertEqual(read_text(path), "original")

        bpath = os.path.join(self.ws_b, "cap-b.txt")
        self.place(bpath, "b-original")
        res2 = self.authorize("tok-b", bpath, "b-clobber")  # policy default false
        self.assertDenied(res2, "overwrite_not_declared", "policy default overwrite=false")
        self.assertEqual(read_text(bpath), "b-original")

    def test_02_a_policy_forbidding_overwrite_cannot_be_declared_around(self):
        bpath = os.path.join(self.ws_b, "cap-b2.txt")
        self.place(bpath, "b-original")
        res = self.authorize("tok-b", bpath, "b-clobber", overwrite=True)
        self.assertDenied(res, "overwrite_not_permitted", "policy cap")
        self.assertEqual(read_text(bpath), "b-original")

    def test_03_declared_overwrite_is_authorized_with_the_destination_signature(self):
        path = os.path.join(self.ws_a, "cap-ok.txt")
        st = self.place(path, "v1")
        authz = self.authorize_ok("tok-a", path, "v2-longer", overwrite=True)
        self.assertIs(authz["overwrite"], True)
        self.assertIs(authz["overwriteDeclared"], True)
        self.assertIs(authz["overwritePermitted"], True)
        self.assertIs(authz["created"], False)
        self.assertEqual(authz["destination"], {
            "dev": st.st_dev, "ino": st.st_ino, "size": st.st_size,
            "mtimeNs": st.st_mtime_ns, "type": stat.S_IFREG,
        })
        self.assertEqual(read_text(path), "v1", "authorize wrote nothing")

    def test_04_a_create_under_a_permissive_policy_is_unambiguous(self):
        # THE TRAP: `overwrite` alone said `true` for a CALL THAT REPLACED
        # NOTHING, next to `created: true`. The wire now separates the three
        # facts: nothing declared (null), the policy permits it (true), and this
        # call created the file (created: true).
        path = os.path.join(self.ws_a, "cap-create.txt")
        authz = self.authorize_ok("tok-a", path, "fresh")
        self.assertIs(authz["created"], True)
        self.assertIsNone(authz["overwriteDeclared"])
        self.assertIs(authz["overwritePermitted"], True)
        self.assertIs(authz["overwrite"], True)
        self.assertFalse(os.path.exists(path))

        # The same create under a policy that FORBIDS overwrite: permitted is
        # false, so nobody can read `overwrite: true` into a create.
        bpath = os.path.join(self.ws_b, "cap-create-b.txt")
        bauthz = self.authorize_ok("tok-b", bpath, "fresh-b")
        self.assertIs(bauthz["created"], True)
        self.assertIsNone(bauthz["overwriteDeclared"])
        self.assertIs(bauthz["overwritePermitted"], False)
        self.assertIs(bauthz["overwrite"], False)
        self.assertFalse(os.path.exists(bpath))

    def test_05_declining_overwrite_under_a_permissive_policy_is_explicit(self):
        # Declared FALSE inside a policy that permits it: permitted stays true,
        # declared is false, and the effective permission is false - which is
        # exactly what refuses the overwrite below.
        path = os.path.join(self.ws_a, "cap-declined.txt")
        self.place(path, "keep-me")
        self.assertDenied(self.authorize("tok-a", path, "clobber", overwrite=False),
                          "overwrite_not_declared", "declined overwrite")
        self.assertEqual(read_text(path), "keep-me")

        fresh = os.path.join(self.ws_a, "cap-declined-new.txt")
        authz = self.authorize_ok("tok-a", fresh, "created-anyway", overwrite=False)
        self.assertIs(authz["created"], True)
        self.assertIs(authz["overwriteDeclared"], False)
        self.assertIs(authz["overwritePermitted"], True)
        self.assertIs(authz["overwrite"], False)


# ═══════════════════════════ 8. identity + closed schema ═════════════════════
class TestIdentityAndSchema(WriteAuthorizeBase):
    def test_01_unregistered_and_misbound_callers_get_distinct_codes(self):
        # Registration is decided BEFORE the actor binding: a caller with no
        # policy entry has no write roots at all, so it is `writer_unregistered`;
        # an entry whose actor is not this token's is `caller_unbound`. Both are
        # reachable on the wire and neither shadows the other.
        res = self.authorize("tok-unregistered", os.path.join(self.ws_a, "z.txt"), "x")
        self.assertDenied(res, "writer_unregistered", "unregistered caller")
        self.assertIn("no write roots", str(res.get("detail")))
        impostor = self.authorize("tok-actor-mismatch", os.path.join(self.ws_a, "i.txt"), "x")
        self.assertDenied(impostor, "caller_unbound", "token actor != policy actor")
        self.assertIn("not the configured write actor", str(impostor.get("detail")))
        self.assertNotEqual(res.get("error"), impostor.get("error"))

        # Both refusals are EVIDENCED against the caller that was refused...
        denials = [r for r in self.broker.ledger() if r.get("event") == "write_authorize_denied"]
        self.assertIn("writer_unregistered", {r.get("deniedCode") for r in denials})
        self.assertIn("caller_unbound", {r.get("deniedCode") for r in denials})

    def test_02_the_resolver_names_the_same_condition_in_process(self):
        """The resolver's own check agrees with the wire: one code, one meaning."""
        mod = load_broker_module(self.policy)
        cfg = {"path": "x", "sha256": "0" * 64,
               "callers": {"agent-a": {"actor": "maat-agent-a", "agentId": "ka2",
                                       "roots": [self.ws_a], "maxBytes": 4096,
                                       "quotaBytes": 1 << 20, "overwrite": True,
                                       "mode": 0o600, "uid": None, "gid": None}},
               "protected": []}
        with self.assertRaises(mod.Denied) as ctx:
            mod.authorize_write_path(cfg, "agent-z", os.path.join(self.ws_a, "z.txt"))
        self.assertEqual(ctx.exception.code, "writer_unregistered")

    def test_03_a_token_without_the_write_action_is_refused(self):
        res = self.authorize("tok-no-action", os.path.join(self.ws_a, "x.txt"), "x")
        self.assertFalse(res.get("ok"))
        self.assertEqual(res.get("error"), "action_not_authorized")
        # And the same token cannot settle either.
        res2 = self.broker.call("tok-no-action", "write_settle",
                                {"op": "settle", "authorizationId": str(uuid.uuid4()),
                                 "attemptId": "x", "outcome": "written"})
        self.assertEqual(res2.get("error"), "action_not_authorized")

    def test_04_closed_schema_refuses_authority_and_content_keys(self):
        path = os.path.join(self.ws_a, "schema.txt")
        base = {"op": "authorize", "path": path, "contentSha256": sha_text("x"),
                "bytes": 1, "attemptId": self.attempt()}
        for extra in ({"content": "x"}, {"uid": 0}, {"mode": "0777"}, {"agent": "ka2"},
                      {"owner": "root"}, {"command": "id"}, {"root": "/"},
                      {"gid": 0}, {"destination": {}}, {"nonce": "n"}):
            res = self.broker.call("tok-a", "write_authorize", {**base, **extra})
            self.assertDenied(res, "schema_invalid", f"extra key {sorted(extra)}")
        self.assertFalse(os.path.exists(path))

    def test_05_malformed_identity_fields_are_schema_violations(self):
        path = os.path.join(self.ws_a, "s.txt")
        ok = {"op": "authorize", "path": path, "contentSha256": sha_text("x"),
              "bytes": 1, "attemptId": self.attempt()}
        cases = {
            "missing sha": {**ok, "contentSha256": None},
            "uppercase sha": {**ok, "contentSha256": sha_text("x").upper()},
            "short sha": {**ok, "contentSha256": "abc"},
            "missing attemptId": {k: v for k, v in ok.items() if k != "attemptId"},
            "bad attemptId": {**ok, "attemptId": "has space!"},
            "long attemptId": {**ok, "attemptId": "a" * 201},
            "wrong op": {**ok, "op": "delete"},
            "non-string actionId": {**ok, "actionId": 7},
            "non-bool overwrite": {**ok, "overwrite": "yes"},
        }
        for name, payload in cases.items():
            self.assertDenied(self.broker.call("tok-a", "write_authorize", payload),
                              "schema_invalid", name)

    def test_06_a_missing_hmac_identity_is_identity_unavailable(self):
        identity = os.path.join(self.broker.secrets, "agent-b.identity")
        saved = identity + ".saved"
        os.rename(identity, saved)
        try:
            self.assertDenied(self.authorize("tok-b", os.path.join(self.ws_b, "noidentity.txt"), "x"),
                              "identity_unavailable", "no signing identity for the caller")
        finally:
            os.rename(saved, identity)


class TestInProcessGuards(WriteAuthorizeBase):
    """Guards the wire path cannot exercise are asserted on the imported module."""

    def _mod(self):
        # The imported module pins its own ENV/policy at import time (another
        # class's temp rig). Re-point it at THIS class's live files.
        mod = load_broker_module(self.policy)
        setattr(mod, "WRITE_POLICY_FILE", self.policy)
        setattr(mod, "WRITE_LEDGER",
                os.path.join(self.broker.env_root, "state", "write-ledger.jsonl"))
        setattr(mod, "WL", None)
        return mod

    def test_01_peer_identity_unavailable_when_so_peercred_is_absent(self):
        # SO_PEERCRED is always present on a unix socket, so the wire path cannot
        # reach this; the handler must refuse rather than guess an owner.
        mod = self._mod()
        ent = {"caller": "agent-a", "actor": "maat-agent-a",
               "actions": ["write_authorize", "write_settle"]}
        payload = {"op": "authorize", "path": os.path.join(self.ws_a, "peerless.txt"),
                   "contentSha256": sha_text("x"), "bytes": 1, "attemptId": "att-peerless"}
        with self.assertRaises(mod.Denied) as ctx:
            mod.handle_write_authorize(ent, "agent-a", payload, peer=None)
        self.assertEqual(ctx.exception.code, "peer_identity_unavailable")
        self.assertFalse(os.path.exists(os.path.join(self.ws_a, "peerless.txt")))

    def test_02_the_directory_identity_guard_detects_a_swapped_destination(self):
        # The guard unit-checked here; TestTestHooks.test_02 drives the same
        # refusal end-to-end through the wired AFTER_DIR_OPEN pause.
        mod = self._mod()
        fd = os.open(self.ws_a, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaises(mod.Denied) as ctx:
                mod._assert_dir_identity(fd, self.outside)
            self.assertEqual(ctx.exception.code, "destination_substituted")
            st = mod._assert_dir_identity(fd, self.ws_a)
            self.assertEqual(st.st_ino, os.fstat(fd).st_ino)
        finally:
            os.close(fd)


# ═══════════════════ 8b. the test hooks are WIRED, not dead code ══════════════
class TestTestHooks(WriteAuthorizeBase):
    """`_write_test_pause` and `destination_substituted` must be reachable.

    Both were dead: the pause helper had no call site and the directory-identity
    guard had no way to be driven.  These tests are the hook's real users - the
    same AFTER_DIR_OPEN stage the agent-plane race tests need.
    """

    def _mod(self):
        mod = load_broker_module(self.policy)
        setattr(mod, "WRITE_POLICY_FILE", self.policy)
        setattr(mod, "WRITE_LEDGER",
                os.path.join(self.broker.env_root, "state", "write-ledger.jsonl"))
        setattr(mod, "SECRETS_DIR", self.broker.secrets)  # the rig's identities
        setattr(mod, "WL", None)
        return mod

    def _ent(self):
        return {"caller": "agent-a", "actor": "maat-agent-a",
                "actions": ["write_authorize", "write_settle"]}

    def _peer(self):
        return {"pid": os.getpid(), "uid": os.geteuid(), "gid": os.getegid()}

    def _hooks(self, **stages):
        os.environ["MAAT_WRITE_TEST_HOOKS"] = "1"
        for stage, ms in stages.items():
            os.environ[f"MAAT_WRITE_TEST_PAUSE_{stage}_MS"] = str(ms)

    def _unhook(self):
        for key in [k for k in os.environ if k.startswith("MAAT_WRITE_TEST_")]:
            del os.environ[key]

    def test_01_the_pause_hook_is_inert_until_enabled_and_really_sleeps(self):
        mod = self._mod()
        payload = lambda name: {  # noqa: E731 - one-line fixture
            "op": "authorize", "path": os.path.join(self.ws_a, name),
            "contentSha256": sha_text("x"), "bytes": 1, "attemptId": self.attempt(),
        }
        try:
            # Disabled: no delay and no testHooks mark.
            t0 = time.time()
            res = mod.handle_write_authorize(self._ent(), "agent-a",
                                            payload("hook-off.txt"), self._peer())
            self.assertLess(time.time() - t0, 0.5, "the hook must be inert by default")
            self.assertIs(res["provenance"]["testHooks"], False)

            # Enabled: AFTER_SNAPSHOT really delays, and the record says so.
            self._hooks(AFTER_SNAPSHOT=600)
            t1 = time.time()
            res2 = mod.handle_write_authorize(self._ent(), "agent-a",
                                              payload("hook-on.txt"), self._peer())
            elapsed = time.time() - t1
            self.assertGreaterEqual(elapsed, 0.55, f"pause did not happen ({elapsed:.3f}s)")
            self.assertIs(res2["provenance"]["testHooks"], True)
            self.assertIs(res2["certifiesEffect"], False)
            authz_id = res2["authorization"]["authorizationId"]
            rec = [r for r in self.broker.ledger()
                   if r.get("authorizationId") == authz_id and r.get("event") == "write_authorized"]
            self.assertEqual(len(rec), 1)
            self.assertIs(rec[0]["provenance"]["testHooks"], True)
            self.assertFalse(os.path.exists(os.path.join(self.ws_a, "hook-on.txt")),
                             "a paused authorize still writes nothing")
        finally:
            self._unhook()

    def test_02_destination_substituted_is_reachable_end_to_end(self):
        # The guard is a RACE (open dirfd vs re-stat the path). Drive it through
        # the AFTER_DIR_OPEN hook: swap the destination directory while the chain
        # is open, and the guard must refuse rather than authorize a write into a
        # directory nobody validated.
        mod = self._mod()
        sub = os.path.join(self.ws_a, "race-sub")
        moved = sub + "-moved"
        shutil.rmtree(sub, ignore_errors=True)
        shutil.rmtree(moved, ignore_errors=True)
        os.makedirs(sub, mode=0o700)
        payload = {"op": "authorize", "path": os.path.join(sub, "x.txt"),
                   "contentSha256": sha_text("x"), "bytes": 1, "attemptId": self.attempt()}

        def swap():
            time.sleep(0.35)
            os.rename(sub, moved)
            os.makedirs(sub, mode=0o700)

        try:
            self._hooks(AFTER_DIR_OPEN=1500)
            swapper = threading.Thread(target=swap)
            swapper.start()
            try:
                with self.assertRaises(mod.Denied) as ctx:
                    mod.handle_write_authorize(self._ent(), "agent-a", payload, self._peer())
            finally:
                swapper.join(timeout=10)
            self.assertEqual(ctx.exception.code, "destination_substituted")
            self.assertIn("replaced", str(ctx.exception.detail))
            self.assertFalse(os.path.exists(os.path.join(sub, "x.txt")))
        finally:
            self._unhook()
            shutil.rmtree(sub, ignore_errors=True)
            shutil.rmtree(moved, ignore_errors=True)

    def test_03_a_swapped_looking_directory_that_is_unchanged_is_accepted(self):
        # The guard must not cry wolf: with the hook on but NO swap, the same
        # path authorizes normally (the pause can only delay, never refuse).
        mod = self._mod()
        sub = os.path.join(self.ws_a, "quiet-sub")
        shutil.rmtree(sub, ignore_errors=True)
        os.makedirs(sub, mode=0o700)
        try:
            self._hooks(AFTER_DIR_OPEN=250)
            res = mod.handle_write_authorize(
                self._ent(), "agent-a",
                {"op": "authorize", "path": os.path.join(sub, "ok.txt"),
                 "contentSha256": sha_text("x"), "bytes": 1, "attemptId": self.attempt()},
                self._peer())
            self.assertEqual(res["authorization"]["path"], os.path.join(sub, "ok.txt"))
            self.assertFalse(os.path.exists(os.path.join(sub, "ok.txt")))
        finally:
            self._unhook()
            shutil.rmtree(sub, ignore_errors=True)


# ═══════════════════════════ 9. policy trust ═════════════════════════════════
class TestPolicyTrust(WriteAuthorizeBase):
    def test_01_world_writable_policy_is_untrusted(self):
        sudo_chmod(self.policy, "0666")
        try:
            self.assertDenied(self.authorize("tok-a", os.path.join(self.ws_a, "p.txt"), "x"),
                              "write_policy_untrusted", "0666 policy")
        finally:
            root_own(self.policy, "0644")

    def test_02_group_writable_policy_is_untrusted(self):
        sudo_chmod(self.policy, "0664")
        try:
            self.assertDenied(self.authorize("tok-a", os.path.join(self.ws_a, "p2.txt"), "x"),
                              "write_policy_untrusted", "0664 policy")
        finally:
            root_own(self.policy, "0644")

    def test_03_missing_policy_is_unavailable(self):
        moved = self.policy + ".moved"
        os.rename(self.policy, moved)
        try:
            self.assertDenied(self.authorize("tok-a", os.path.join(self.ws_a, "p3.txt"), "x"),
                              "write_policy_unavailable", "missing policy")
        finally:
            os.rename(moved, self.policy)
            root_own(self.policy, "0644")

    def test_04_wrong_schema_is_invalid(self):
        good = read_text(self.policy)
        try:
            rewrite_root_owned(self.policy, json.dumps(
                {"schema": "maat-write-policy/9", "callers": {}}, indent=2))
            self.assertDenied(self.authorize("tok-a", os.path.join(self.ws_a, "p4.txt"), "x"),
                              "write_policy_invalid", "wrong schema")
        finally:
            rewrite_root_owned(self.policy, good)

    def test_05_non_root_owned_policy_is_untrusted(self):
        take_ownership(self.policy)
        try:
            self.assertDenied(self.authorize("tok-a", os.path.join(self.ws_a, "p5.txt"), "x"),
                              "write_policy_untrusted", "non-root owner")
        finally:
            root_own(self.policy, "0644")


# ═══════════════════════════ 10. settle semantics ════════════════════════════
class TestSettle(WriteAuthorizeBase):
    def test_01_unknown_authorization_is_refused(self):
        self.assertDenied(self.broker.call("tok-a", "write_settle",
                                           {"op": "settle", "authorizationId": str(uuid.uuid4()),
                                            "attemptId": "att-x", "outcome": "written"}),
                          "authorization_unknown", "unknown authorizationId")

    def test_02_a_non_uuid_authorization_id_is_a_schema_violation(self):
        self.assertDenied(self.broker.call("tok-a", "write_settle",
                                           {"op": "settle", "authorizationId": "nope",
                                            "attemptId": "att-x", "outcome": "written"}),
                          "schema_invalid", "non-uuid authorizationId")
        self.assertDenied(self.broker.call("tok-a", "write_settle",
                                           {"op": "settle", "authorizationId": str(uuid.uuid4()),
                                            "attemptId": "att-x", "outcome": "maybe"}),
                          "schema_invalid", "bad outcome")

    def test_03_cross_agent_authorization_reuse_is_refused(self):
        authz = self.authorize_ok("tok-a", os.path.join(self.ws_a, "reuse.txt"), "x")
        self.assertDenied(self.settle("tok-b", authz), "authorization_foreign_caller",
                          "settle another agent's authorization")

    def test_04_attempt_binding_is_checked(self):
        authz = self.authorize_ok("tok-a", os.path.join(self.ws_a, "attempt.txt"), "x")
        body = {"op": "settle", "authorizationId": authz["authorizationId"],
                "attemptId": "att-somebody-else", "outcome": "written",
                "sha256": authz["contentSha256"], "bytes": authz["bytes"],
                "uid": authz["uid"], "mode": authz["mode"]}
        self.assertDenied(self.broker.call("tok-a", "write_settle", body),
                          "authorization_attempt_mismatch", "wrong attemptId")

    def test_05_tampered_content_sha_burns_the_authorization(self):
        authz = self.authorize_ok("tok-a", os.path.join(self.ws_a, "tamper.txt"), "honest")
        res = self.settle("tok-a", authz, sha256=sha_text("swapped"))
        self.assertDenied(res, "settlement_mismatch", "tampered sha256")
        self.assertIn("sha256", str(res.get("detail")))
        # Burned, not left pending: the next settle is a replay.
        again = self.settle("tok-a", authz)
        self.assertDenied(again, "authorization_replayed", "burned by mismatch")

    def test_06_mode_is_compared_normalized_so_600_and_0600_both_settle(self):
        # INTEROP: the policy declares "0600", the authorization carries the
        # canonical "600"; a client echoing EITHER literal settles cleanly.
        a1 = self.authorize_ok("tok-a", os.path.join(self.ws_a, "mode-round.txt"), "x")
        self.assertEqual(a1["mode"], "600")
        s = self.settle_ok("tok-a", a1, mode="600")
        self.assertEqual(s["mode"], "600")
        a2 = self.authorize_ok("tok-a", os.path.join(self.ws_a, "mode-padded.txt"), "x")
        s2 = self.settle_ok("tok-a", a2, mode="0600")
        self.assertEqual(s2["mode"], "600")
        # The padded literal is recorded verbatim AND canonically in evidence.
        last = [r for r in self.broker.ledger()
                if r.get("authorizationId") == a2["authorizationId"]
                and r.get("event") == "write_settled"][-1]
        self.assertEqual(last["reportedMode"], "0600")
        self.assertEqual(last["reportedModeCanonical"], "600")

        # A DIFFERENT mode is still a mismatch, and it burns the authorization.
        a3 = self.authorize_ok("tok-a", os.path.join(self.ws_a, "mode-wrong.txt"), "x")
        self.assertDenied(self.settle("tok-a", a3, mode="644"),
                          "settlement_mismatch", "genuinely different mode")
        # A value that is not an octal mode is a schema violation, not a mismatch:
        # nothing was written and nothing was burned.
        a4 = self.authorize_ok("tok-a", os.path.join(self.ws_a, "mode-garbage.txt"), "x")
        self.assertDenied(self.settle("tok-a", a4, mode="rw-------"),
                          "schema_invalid", "non-octal mode")
        self.assertEqual(self.settle_ok("tok-a", a4)["state"], "used",
                         "the schema refusal did not burn the authorization")

    def test_07_bytes_and_uid_disagreement_are_settlement_mismatches(self):
        a1 = self.authorize_ok("tok-a", os.path.join(self.ws_a, "bytes.txt"), "abc")
        self.assertDenied(self.settle("tok-a", a1, bytes=4),
                          "settlement_mismatch", "wrong byte count")
        a2 = self.authorize_ok("tok-a", os.path.join(self.ws_a, "uid.txt"), "abc")
        self.assertDenied(self.settle("tok-a", a2, uid=os.geteuid() + 1),
                          "settlement_mismatch", "wrong uid")

    def test_08_aborted_outcome_settles_without_content_claims(self):
        authz = self.authorize_ok("tok-a", os.path.join(self.ws_a, "abort.txt"), "x")
        s = self.settle_ok("tok-a", authz, outcome="aborted")
        self.assertEqual(s["state"], "used")
        self.assertEqual(s["outcome"], "aborted")
        self.assertIs(s["certifiesEffect"], False)
        # The attempt is spent: re-authorizing it is a duplicate.
        self.assertDenied(self.authorize("tok-a", os.path.join(self.ws_a, "abort.txt"), "x",
                                         attemptId=authz["attemptId"]),
                          "authorization_duplicate", "attemptId reused after abort")

    def test_09_an_altered_destination_after_authorize_is_not_detected(self):
        # HONEST FINDING: settle never re-stats the destination. The `destination`
        # signature in the authorization is a point-in-time snapshot that nothing
        # in the broker compares against. Detection is the verifier's job
        # (`verifiedBy: null`, `certifiesEffect: false`).
        path = os.path.join(self.ws_a, "altered.txt")
        self.place(path, "v1")
        authz = self.authorize_ok("tok-a", path, "v2", overwrite=True)
        os.unlink(path)
        self.place(path, "v2-attacker")  # different size; inode may be recycled
        current = os.stat(path)
        self.assertNotEqual(current.st_size, authz["destination"]["size"],
                            "the destination changed after authorization")
        self.assertNotEqual(sha_text(read_text(path)), authz["contentSha256"])

        s = self.settle_ok("tok-a", authz)
        self.assertEqual(s["state"], "used")
        self.assertIsNone(s["verifiedBy"])
        self.assertIs(s["certifiesEffect"], False)
        self.assertEqual(read_text(path), "v2-attacker",
                         "the broker never rewrote or reverted the destination")

    def test_10_settle_can_describe_a_write_that_never_happened(self):
        # The settlement is a CLAIM. The broker cannot and does not check the disk,
        # so a settle of a file that does not exist is accepted and marked
        # verifiedBy: null - which is exactly why verification is a separate step.
        path = os.path.join(self.ws_a, "never-written.txt")
        authz = self.authorize_ok("tok-a", path, "claimed")
        s = self.settle_ok("tok-a", authz)
        self.assertEqual(s["state"], "used")
        self.assertFalse(os.path.exists(path))

    def test_11_settlement_rejects_unknown_keys(self):
        authz = self.authorize_ok("tok-a", os.path.join(self.ws_a, "keys.txt"), "x")
        body = self.settle_payload(authz)
        self.assertDenied(self.broker.call("tok-a", "write_settle", {**body, "content": "x"}),
                          "schema_invalid", "settle with a content key")
        self.assertDenied(self.broker.call("tok-a", "write_settle", {**body, "path": "/etc/x"}),
                          "schema_invalid", "settle with a path key")


# ═══════════════════════ 11. refusal leaves no authorization ═════════════════
class TestRefusalEvidence(WriteAuthorizeBase):
    def test_01_a_refusal_records_a_denial_but_mints_no_authorization(self):
        path = os.path.join(self.ws_b, "no-authz.txt")
        attempt = self.attempt()
        res = self.authorize("tok-a", path, "x", attemptId=attempt)
        self.assertDenied(res, "path_not_authorized", "refused authorize")
        self.assertFalse(os.path.exists(path))

        records = [r for r in self.broker.ledger() if r.get("attemptId") == attempt]
        self.assertTrue(records, "a refusal must still be evidenced")
        for rec in records:
            self.assertEqual(rec["event"], "write_authorize_denied")
            self.assertEqual(rec["status"], "write_denied")
            self.assertEqual(rec["deniedCode"], "path_not_authorized")
            self.assertNotIn("authorizationId", rec, "a refusal must mint NO authorization")
            self.assertIsNone(rec["canonicalPath"])
            self.assertEqual(rec["attemptId"], attempt)
        self.assertEqual([r for r in self.broker.ledger() if r.get("event") == "write_authorized"
                          and r.get("attemptId") == attempt], [])

    def test_02_a_refused_attempt_does_not_burn_the_attempt_id(self):
        path = os.path.join(self.ws_a, "retry.txt")
        attempt = self.attempt()
        self.place(path, "v1")
        self.assertDenied(self.authorize("tok-a", path, "v2", attemptId=attempt,
                                         overwrite=False),
                          "overwrite_not_declared", "first attempt refused")
        # The same attemptId, now satisfying the policy, is authorizable: the
        # refusal left nothing behind to block it.
        authz = self.authorize_ok("tok-a", path, "v2", attemptId=attempt, overwrite=True)
        self.assertEqual(authz["attemptId"], attempt)
        self.settle_ok("tok-a", authz)

    def test_03_one_attempt_id_is_one_authorization(self):
        path = os.path.join(self.ws_a, "dup-attempt.txt")
        attempt = self.attempt()
        first = self.authorize_ok("tok-a", path, "x", attemptId=attempt)
        res = self.authorize("tok-a", path, "x", attemptId=attempt)
        self.assertDenied(res, "authorization_duplicate", "duplicate attemptId")
        self.assertIn("already authorized", str(res.get("detail")))
        self.assertEqual(len([r for r in self.broker.ledger()
                              if r.get("attemptId") == attempt
                              and r.get("event") == "write_authorized"]), 1)
        self.assertEqual(first["attemptId"], attempt)

    def test_04_authorization_ids_are_unique_per_mint(self):
        seen = {self.authorize_ok("tok-a", os.path.join(self.ws_a, f"u{i}.txt"), "x")["authorizationId"]
                for i in range(3)}
        self.assertEqual(len(seen), 3)


# ═══════════════════════════ 12. expiry ══════════════════════════════════════
class TestExpiry(WriteAuthorizeBase):
    hooks = {"MAAT_WRITE_AUTHZ_TTL_S": "5"}  # the floor the broker will honour

    def test_01_an_expired_authorization_cannot_be_settled(self):
        path = os.path.join(self.ws_a, "expiring.txt")
        authz = self.authorize_ok("tok-a", path, "late")
        ttl_ms = authz["expiresAtMs"] - int(time.time() * 1000)
        self.assertLessEqual(ttl_ms, 5000)

        time.sleep(max(0.0, (authz["expiresAtMs"] - int(time.time() * 1000)) / 1000.0) + 0.6)
        self.assertDenied(self.settle("tok-a", authz), "authorization_expired", "expired")
        self.assertFalse(os.path.exists(path))

        # The attempt stays spent: the mint is still a durable pending record.
        pending = [r for r in self.broker.ledger()
                   if r.get("authorizationId") == authz["authorizationId"]
                   and r.get("event") == "write_authorized"]
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["state"], "pending")


# ═══════════════════════════ 13. generation ══════════════════════════════════
class TestGeneration(WriteAuthorizeBase):
    def test_01_an_authorization_from_a_dead_broker_generation_is_refused(self):
        path = os.path.join(self.ws_a, "generation.txt")
        authz = self.authorize_ok("tok-a", path, "x")
        old_generation = authz["generation"]

        self.broker.stop()
        self.broker.start()  # new pid/uuid => new execution generation

        res = self.settle("tok-a", authz)
        self.assertDenied(res, "authorization_stale_generation", "settle across a restart")
        self.assertIn("execution generation", str(res.get("detail")))

        # A FRESH authorization from the new generation settles normally.
        fresh = self.authorize_ok("tok-a", path, "x")
        self.assertNotEqual(fresh["generation"], old_generation)
        self.assertEqual(self.settle_ok("tok-a", fresh)["state"], "used")
        self.assertFalse(os.path.exists(path))


# ═══════════════════════════ helpers / module load ═══════════════════════════
_MODULE = {}


def load_broker_module(policy: str | None = None):
    """Import broker.py in-process for pure-function checks (no server started)."""
    if "mod" in _MODULE:
        return _MODULE["mod"]
    env_dir = tempfile.mkdtemp(prefix="maat-mod-", dir=SCRATCH)
    os.makedirs(os.path.join(env_dir, "state"), exist_ok=True)
    os.makedirs(os.path.join(env_dir, "evidence"), exist_ok=True)
    os.environ["MAAT_ENV"] = env_dir
    if policy:
        os.environ["MAAT_WRITE_POLICY_FILE"] = policy
    os.environ.setdefault("MAAT_WRITE_POLICY_FILE", os.path.join(env_dir, "write-policy.json"))
    spec = importlib.util.spec_from_file_location("maat_broker_under_test", BROKER)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["maat_broker_under_test"] = mod
    spec.loader.exec_module(mod)
    _MODULE["mod"] = mod
    return mod


# ═══════════════════════ observed-code reconciliation table ══════════════════
# Design intent -> the code the product actually returns (verified by the tests
# above, on the wire unless marked in-process).  Every row here is a CORRECTED
# behaviour: the semantic traps this suite found (symlink shadowed by the
# realpath gate, writer_unregistered shadowed by caller_unbound, the mode
# spelling and the overwrite-vs-declared ambiguity) are fixed in the product,
# not papered over in the assertions.
OBSERVED_CODES = {
    "traversal ..": "path_not_authorized",
    "absolute outside roots": "path_not_authorized",
    "control chars / NUL / over-long path": "path_invalid",
    "empty path": "schema_invalid",
    "root itself as destination": "path_not_authorized",
    "peer workspace (non-overlapping roots)": "path_not_authorized",
    "peer workspace (enclosing/nested root)": "path_peer_workspace",
    "builtin protected (/etc, /var/lib/maat/..., /opt/maat)": "path_protected",
    "policy protectedPrefixes": "path_protected",
    "symlink destination (leaf is a link, incl. dangling)": "destination_symlink",
    "symlinked parent component": "path_not_authorized",
    "hardlink destination": "destination_hardlink",
    "directory destination": "destination_is_directory",
    "fifo/socket destination": "destination_not_regular",
    "destination owned by another uid": "destination_foreign_owner",
    "missing parent directory": "destination_unavailable",
    "file used as a directory component": "destination_not_directory",
    "destination directory swapped mid-decision": "destination_substituted",
    "per-caller / hard size ceiling": "content_too_large",
    "quota": "quota_exceeded",
    "undeclared overwrite": "overwrite_not_declared",
    "declared overwrite under a forbidding policy": "overwrite_not_permitted",
    "unregistered caller (no write roots)": "writer_unregistered",
    "token actor != policy actor": "caller_unbound",
    "policy world/group writable or non-root": "write_policy_untrusted",
    "policy missing": "write_policy_unavailable",
    "policy wrong schema": "write_policy_invalid",
    "duplicate attemptId": "authorization_duplicate",
    "cross-agent settle": "authorization_foreign_caller",
    "attemptId mismatch": "authorization_attempt_mismatch",
    "second settle": "authorization_replayed",
    "settle after a mismatch": "authorization_replayed (mismatch BURNS the authorization)",
    "expired authorization": "authorization_expired",
    "settle after broker restart": "authorization_stale_generation",
    "tampered sha/bytes/uid/mode": "settlement_mismatch",
    "mode echoed as 600 or 0600": "ACCEPTED (one canonical value compared normalized)",
    "mode that is not octal": "schema_invalid (no authorization burned)",
    "altered destination after authorize": "ACCEPTED (no destination re-check at settle)",
    "settle of a file never written": "ACCEPTED (claim only; verifiedBy: null)",
}

# Durable ledger events, one per outcome - no pair differs by one character:
OBSERVED_EVENTS = {
    "mint authorized (pending)": "write_authorized",
    "mint refused": "write_authorize_denied",
    "settle accepted (used)": "write_settled",
    "settle refused": "write_settle_denied",
}


if __name__ == "__main__":
    unittest.main(verbosity=2)
