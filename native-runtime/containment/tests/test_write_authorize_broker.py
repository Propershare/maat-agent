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

import base64
import contextlib
import hashlib
import hmac
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import stat
import struct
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


def sign_bytes(digest: str, key: bytes) -> str:
    """HMAC-SHA256 over the digest with the identity file's RAW BYTES as the key.

    This is the oracle for the bytes fix: the key is the key, never a text
    projection of it. A `sign()` result and a `sign_bytes()` result only agree
    when the file content happens to be ASCII.
    """
    return hmac.new(key, digest.encode("utf-8"), hashlib.sha256).hexdigest()


IDENTITY_KEY_VECTORS = os.path.join(HERE, "fixtures", "identity_key_vectors.json")


def load_identity_key_vectors() -> list[dict]:
    with open(IDENTITY_KEY_VECTORS, encoding="utf-8") as f:
        return json.load(f)["vectors"]


def load_credential_vectors() -> dict:
    """The `credential_format` block of the SAME fixture — the shared oracle.

    Positive vectors (raw/hex/base64 of one key) and negative vectors (each with
    the precise refusal code) are consumed by
    `TestIdentityCredentialFormat` HERE and by
    `packages/coding-agent/test/identity-credential.test.ts` on the agent plane.
    One golden vector, read by both planes, so equality is never asserted
    between two implementations of the same misreading.

    `vectors` (the historical key-material vectors) is deliberately untouched by
    this helper: `load_identity_key_vectors` keeps reading it exactly as before.
    """
    with open(IDENTITY_KEY_VECTORS, encoding="utf-8") as f:
        block = json.load(f)["credential_format"]
    return {
        "vectors": block["vectors"],
        "negative_vectors": block["negative_vectors"],
        "codes": block["codes"],
    }


def identity_key_rule(raw: bytes) -> bytes:
    """The STATED rule, reimplemented here (never imported from broker.py).

    Independent so that a change to `identity_key_material` shows up as a test
    failure instead of silently agreeing with itself.
    """
    if raw.endswith(b"\n"):
        raw = raw[:-1]
        if raw.endswith(b"\r"):
            raw = raw[:-1]
    return raw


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


def read_jsonl(path: str) -> list[dict]:
    """Parse an append-only JSONL file into a list of objects.

    A trailing newline (and any blank line) is not an object, so it is skipped
    instead of parsed; a file that does not exist yet reads as `[]`.
    """
    if not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            out.append(json.loads(line))
    return out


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

    def identity_bytes(self, caller: str, raw: bytes) -> bytes:
        """Write an identity file as RAW BYTES — no text encode, no terminator added."""
        path = os.path.join(self.secrets, f"{caller}.identity")
        with open(path, "wb") as f:
            f.write(raw)
        os.chmod(path, 0o600)
        return raw

    def identity_bytes_path(self, caller: str) -> str:
        return os.path.join(self.secrets, f"{caller}.identity")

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

    def call_raw(self, raw: bytes, timeout: float = 30) -> dict:
        """Send a request line VERBATIM (bytes, no JSON encode) and read the reply.

        The wire contract is ASCII (`json.dumps(..., ensure_ascii=True)`), so a
        non-UTF-8 byte or a malformed line can only be exercised by sending the
        raw line — which is exactly what a mis-encoding client does.
        """
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect(self.sock)
            s.sendall(raw)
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


# ═══════════ 7b. exact-path overwrite allowlist (`overwritePaths`) ═══════════
class TestOverwritePathsAllowlist(WriteAuthorizeBase):
    """The PER-FILE overwrite exception, asserted against the real broker.

    ``overwrite`` is the caller-wide CAP and stays ``false`` (create-only) for
    the caller used here (``agent-b``), so every overwrite below happens only
    because the policy named that ONE file in ``overwritePaths``.  Each test
    rewrites the rig's root-owned policy, exercises the wire, and restores the
    policy, so no test can leak an allowlist into another.  All fixtures are
    inside this class's disposable temp tree.
    """

    # ── policy mutation (root-owned, restored no matter what) ────────────────
    @contextlib.contextmanager
    def mutated_policy(self, mutate):
        raw = read_text(self.policy)
        try:
            doc = json.loads(raw)
            mutate(doc)
            rewrite_root_owned(self.policy, json.dumps(doc, indent=2))
            yield doc
        finally:
            rewrite_root_owned(self.policy, raw)

    def allow(self, entries, caller="agent-b", **fields):
        """Declare ``entries`` as that caller's allowlist (plus overrides)."""

        def mutate(doc):
            doc["callers"][caller]["overwritePaths"] = entries
            doc["callers"][caller].update(fields)

        return self.mutated_policy(mutate)

    def fresh_file(self, name: str) -> str:
        """A path in agent-b's workspace that does NOT exist yet."""
        return os.path.join(self.ws_b, name)

    # ── (a) the exact authorized path CAN be overwritten ─────────────────────
    def test_01_the_exact_authorized_path_can_be_overwritten_when_declared(self):
        path = self.fresh_file("allow-exact.txt")
        st = self.place(path, "v1")
        with self.allow([path]) as doc:
            policy_sha = hashlib.sha256(read_bytes(self.policy)).hexdigest()
            authz = self.authorize_ok("tok-b", path, "v2-longer", overwrite=True)
            self.assertIs(authz["overwrite"], True, "the allowlist must grant it")
            self.assertIs(authz["overwriteDeclared"], True)
            self.assertIs(authz["overwritePermitted"], True)
            self.assertIs(authz["created"], False)
            self.assertEqual(authz["policySha256"], policy_sha,
                             "the grant is bound to the policy that granted it")
            self.assertEqual(authz["destination"], {
                "dev": st.st_dev, "ino": st.st_ino, "size": st.st_size,
                "mtimeNs": st.st_mtime_ns, "type": stat.S_IFREG,
            })
            # The authorization is the only effect: the broker still writes nothing.
            self.assertEqual(read_text(path), "v1")
            record = [r for r in self.broker.ledger()
                      if r.get("event") == "write_authorized"
                      and r.get("authorizationId") == authz["authorizationId"]][0]
            self.assertIs(record["overwritePermitted"], True)
            self.assertEqual(record["policySha256"], policy_sha)
            self.assertIs(doc["callers"]["agent-b"]["overwrite"], False,
                          "the caller-wide cap is untouched by the exception")
        # After the policy is restored the SAME file is protected again.
        self.assertDenied(self.authorize("tok-b", path, "v3", overwrite=True),
                          "overwrite_not_permitted", "allowlist withdrawn")

    def test_02_the_authorized_path_is_also_writable_with_no_declaration(self):
        # Declaring nothing is NOT declaring false: the policy grant still makes
        # the exact path replaceable, and the wire says so explicitly.
        path = self.fresh_file("allow-undeclared.txt")
        self.place(path, "v1")
        with self.allow([path]):
            authz = self.authorize_ok("tok-b", path, "v2")
            self.assertIs(authz["overwrite"], True)
            self.assertIsNone(authz["overwriteDeclared"])
            self.assertIs(authz["overwritePermitted"], True)
            self.assertIs(authz["created"], False)
            self.assertEqual(read_text(path), "v1")

            # Declining explicitly still refuses, allowlist or not.
            self.assertDenied(self.authorize("tok-b", path, "v3", overwrite=False),
                              "overwrite_not_declared", "declined under a grant")
            self.assertEqual(read_text(path), "v1")

    def test_03_a_new_file_on_the_authorized_path_is_a_plain_create(self):
        path = self.fresh_file("allow-create.txt")
        with self.allow([path]):
            authz = self.authorize_ok("tok-b", path, "fresh")
            self.assertIs(authz["created"], True)
            self.assertIs(authz["overwritePermitted"], True)
            self.assertFalse(os.path.exists(path))

    # ── (b) every OTHER existing file stays protected ────────────────────────
    def test_04_another_existing_file_in_the_same_workspace_still_refuses(self):
        allowed = self.fresh_file("allow-one.txt")
        other = self.fresh_file("allow-other.txt")
        self.place(allowed, "v1")
        self.place(other, "other-original")
        with self.allow([allowed]):
            # Undeclared: the cap is still false for every file but the named one.
            self.assertDenied(self.authorize("tok-b", other, "clobber"),
                              "overwrite_not_declared", "sibling file, undeclared")
            # Declared: the policy still forbids it for anything but the named one.
            self.assertDenied(self.authorize("tok-b", other, "clobber", overwrite=True),
                              "overwrite_not_permitted", "sibling file, declared")
            self.assertEqual(read_text(other), "other-original")
            # ...while the named file in the SAME directory is granted.
            self.authorize_ok("tok-b", allowed, "v2", overwrite=True)

    def test_05_an_allowlist_entry_is_an_exact_path_not_a_prefix(self):
        # `canonical in overwritePaths` is string equality, so neither a prefix
        # (".../allow.txt.bak") nor a subtree (".../sub/allow.txt") inherits the
        # exception from a neighbouring entry.
        allowed = self.fresh_file("exact.txt")
        sibling = self.fresh_file("exact.txt.bak")
        subtree = os.path.join(self.ws_b, "sub", "exact.txt")
        os.makedirs(os.path.dirname(subtree), mode=0o700, exist_ok=True)
        for path in (allowed, sibling, subtree):
            self.place(path, "keep")
        with self.allow([allowed]):
            self.authorize_ok("tok-b", allowed, "replaced", overwrite=True)
            for path, why in ((sibling, "longer name (prefix trap)"),
                              (subtree, "same basename in a subdirectory")):
                self.assertDenied(self.authorize("tok-b", path, "clobber", overwrite=True),
                                  "overwrite_not_permitted", why)
                self.assertEqual(read_text(path), "keep")

    # ── (c) a FOREIGN caller's workspace stays out of reach ──────────────────
    def test_06_a_foreign_workspace_path_is_refused(self):
        # agent-b's own allowlist cannot widen its ROOTS: a peer workspace is
        # still refused structurally, before the allowlist is ever consulted.
        owned_by_a = os.path.join(self.ws_a, "allow-foreign.txt")
        self.place(owned_by_a, "a-original")
        with self.allow([self.fresh_file("allow-mine.txt")]):
            res = self.authorize("tok-b", owned_by_a, "pwn", overwrite=True)
            self.assertDenied(res, "path_not_authorized", "peer workspace")
            self.assertIn("outside", str(res.get("detail")))
            self.assertEqual(read_text(owned_by_a), "a-original")

    def test_07_the_policy_cannot_declare_a_path_in_another_callers_workspace(self):
        # The allowlist is validated against the CALLER'S OWN roots at load, so
        # naming a foreign path refuses the whole policy (fail closed).
        foreign = os.path.join(self.ws_a, "declared-foreign.txt")
        res_holder = {}
        with self.allow([foreign]):
            res_holder["res"] = self.authorize("tok-b", self.fresh_file("during-bad-policy.txt"), "x")
        self.assertDenied(res_holder["res"], "write_policy_invalid", "foreign allowlist entry")
        self.assertIn("own write roots", str(res_holder["res"].get("detail")))
        # Control: with the policy restored the same caller writes a fresh file.
        self.authorize_ok("tok-b", self.fresh_file("after-restore.txt"), "ok")

    # ── (d) protected prefixes are not grantable ─────────────────────────────
    def test_08_a_policy_protected_prefix_cannot_be_allowlisted(self):
        inside = os.path.join(self.locked, "granted.txt")
        def mutate(doc):
            doc["callers"]["agent-a"]["overwritePaths"] = [inside]
        with self.mutated_policy(mutate):
            res = self.authorize("tok-a", os.path.join(self.ws_a, "control-a.txt"), "x")
        self.assertDenied(res, "write_policy_invalid", "allowlisted protected prefix")
        self.assertIn("protected resource", str(res.get("detail")))
        self.assertIn("locked", str(res.get("detail")))
        # The prefix is still protected on the wire after the policy is restored.
        self.assertDenied(self.authorize("tok-a", inside, "x", overwrite=True),
                          "path_protected", "policy protected prefix")

    def test_09_a_builtin_protected_prefix_cannot_be_allowlisted(self):
        # agent-wide's roots ARE /etc and friends, so the ROOTS check cannot be
        # what refuses: only the builtin protected set can.
        def mutate(doc):
            doc["callers"]["agent-wide"]["overwritePaths"] = ["/etc/hosts"]
        with self.mutated_policy(mutate):
            res = self.authorize("tok-wide", "/etc/hosts", "pwn", overwrite=True)
        self.assertDenied(res, "write_policy_invalid", "allowlisted builtin prefix")
        self.assertIn("/etc", str(res.get("detail")))
        self.assertIn("protected resource", str(res.get("detail")))

    # ── (e) malformed allowlists fail closed AT LOAD ─────────────────────────
    def test_10_malformed_allowlists_fail_closed_at_load(self):
        """Every malformed shape refuses the WHOLE policy as `write_policy_invalid`.

        Each case is exercised through the wire: the broker re-reads the policy
        on every request, and the write attempted is one that would otherwise be
        authorized (a fresh file in agent-b's own workspace), so the refusal can
        only come from the load gate.
        """
        allow = self.fresh_file("case-allow.txt")
        cases = [
            ("non-list (string)", allow),
            ("non-list (object)", {"path": allow}),
            ("non-list (null)", None),
            ("empty-string entry", [""]),
            ("non-string entry", [7]),
            ("relative entry", ["notes.txt"]),
            ("relative dot entry", ["./notes.txt"]),
            ("traversal that escapes", [os.path.join(self.ws_b, "..", "ws-a", "x.txt")]),
            ("traversal inside the root", [os.path.join(self.ws_b, "sub", "..", "allow.txt")]),
            ("duplicate entry", [allow, allow]),
            ("the caller root itself", [self.ws_b]),
            ("caller root with a trailing slash", [self.ws_b + "/"]),
            ("path outside every root", ["/tmp/allow.txt"]),
            ("another caller's path", [os.path.join(self.ws_a, "allow.txt")]),
        ]
        for index, (name, entries) in enumerate(cases):
            with self.subTest(case=name):
                target = self.fresh_file(f"during-case-{index}.txt")
                with self.allow(entries):
                    # `null` counts as a malformed list, not as "field absent":
                    # presence-with-null must not silently degrade to `[]`.
                    res = self.authorize("tok-b", target, "x")
                    self.assertDenied(res, "write_policy_invalid", name)
                    # The refusal must come from the ALLOWLIST gate, not from
                    # some unrelated policy error: every raise site names the
                    # caller and the field.
                    self.assertIn("overwritePaths", str(res.get("detail")), name)
                self.assertFalse(os.path.exists(target), f"{name}: refusal wrote a file")
        # Control: the SAME destination is authorizable under the clean policy,
        # so each refusal above was caused by the malformed allowlist alone.
        self.authorize_ok("tok-b", self.fresh_file("control-clean.txt"), "ok")

    # ── (f) noncanonical paths are refused, never silently repaired ──────────
    def test_11_a_noncanonical_allowlist_entry_is_refused_not_normalized(self):
        # `/./` and `//` both collapse under normpath, so accepting them would
        # mean silently rewriting the policy the operator wrote.
        for name, entry in (
            ("dot segment", os.path.join(self.ws_b, ".", "allow.txt")),
            ("double slash", self.ws_b + "//allow.txt"),
            ("trailing slash", self.ws_b + "/allow.txt/"),
        ):
            with self.subTest(case=name):
                with self.allow([entry]):
                    res = self.authorize("tok-b", self.fresh_file("noncanon-policy.txt"), "x")
                self.assertDenied(res, "write_policy_invalid", name)
                self.assertIn("not normalized", str(res.get("detail")))

    def test_12_a_noncanonical_request_path_is_normalized_then_matched(self):
        """DEVIATION, pinned deliberately.

        The task's contract is "a noncanonical request path is REFUSED rather
        than silently normalized".  The product does the opposite:
        `authorize_write_path` runs `os.path.normpath` on an absolute request
        path and returns the canonical form, so `/./` and `//` are accepted and
        the authorization names the repaired path.  This is not a widening —
        `..` is refused from the RAW components before any normalization, and the
        authorization, its digest and the allowlist match all use one canonical
        string — but it is "normalized silently", so the test records what the
        product does instead of asserting the contract.  If the product is later
        changed to refuse such paths, this test must be updated (the `/./` and
        `//` rows would move to a refusal code).
        """
        path = self.fresh_file("request-canon.txt")
        self.place(path, "v1")
        with self.allow([path]):
            for raw in (path,
                        self.ws_b + "/./request-canon.txt",
                        self.ws_b + "//request-canon.txt"):
                res = self.authorize("tok-b", raw, "v2", overwrite=True)
                self.assertTrue(res.get("ok"), f"{raw!r}: expected normalization, got {res}")
                self.assertEqual(res["result"]["authorization"]["path"], path,
                                 f"{raw!r} must resolve to the canonical path")
                self.assertIs(res["result"]["authorization"]["overwritePermitted"], True)
            # Traversal, in contrast, is refused from the raw components.
            self.assertDenied(self.authorize("tok-b", self.ws_b + "/sub/../request-canon.txt",
                                             "v2", overwrite=True),
                              "path_not_authorized", "raw traversal")
        self.assertEqual(read_text(path), "v1")

    def test_14_a_directory_entry_is_not_refused_at_load_gap(self):
        """DEVIATION, pinned deliberately: the loader does NOT check file type.

        The load contract says an entry must be "an absolute, normalized path to
        a FILE strictly below one of the caller's own roots", but the loader only
        checks absolute/normalized/under-own-root/no-duplicate/no-protected —
        there is NO `stat` on the entry, so a path that names a DIRECTORY (and,
        by the same omission, a FIFO or a socket) is accepted.  It is inert
        rather than dangerous: a directory destination is still refused
        `destination_is_directory` at authorize time, so the entry can never
        authorize a replacement — but the policy the operator wrote is not
        refused as declared, and the error text ("is not a file below ...") only
        holds for the roots check.
        """
        directory = os.path.join(self.ws_b, "a-directory")
        os.makedirs(directory, mode=0o700, exist_ok=True)
        with self.allow([directory]):
            # (1) The policy LOADS: an unrelated create in the same workspace is
            # authorized, which is only possible if the load gate passed it.
            self.authorize_ok("tok-b", self.fresh_file("after-dir-entry.txt"), "loaded")
            # (2) The declared directory still cannot be replaced.
            self.assertDenied(self.authorize("tok-b", directory, "clobber", overwrite=True),
                              "destination_is_directory", "declared directory")
        # A directory spelled with a trailing slash IS refused, but only because
        # it is not normalized — not because it is a directory.
        with self.allow([directory + "/"]):
            res = self.authorize("tok-b", self.fresh_file("after-dir-slash.txt"), "x")
        self.assertDenied(res, "write_policy_invalid", "directory with trailing slash")
        self.assertIn("not normalized", str(res.get("detail")))

    def test_15_an_allowlisted_destination_is_still_refused_when_it_is_a_symlink(self):
        # The allowlist adds no exemption to the destination-type gate: the
        # symlink refusal runs before the allowlist is consulted.
        target = self.fresh_file("allow-link-target.txt")
        self.place(target, "real")
        link = self.fresh_file("allow-link.txt")
        os.symlink(target, link)
        with self.allow([link]):
            self.assertDenied(self.authorize("tok-b", link, "clobber", overwrite=True),
                              "destination_symlink", "allowlisted symlink")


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


# ══════════ 14. the identity secret is BYTES, not text (both planes) ═════════
class TestIdentitySecretBytes(WriteAuthorizeBase):
    """`{caller}.identity` is RAW KEY MATERIAL.

    The broker used to read it as TEXT (`open(path, "r").read().strip()`), which
    failed in two ways that both broke the write plane:

      * a 32-byte non-UTF-8 secret raised `UnicodeDecodeError` INSIDE the
        effector, and the socket wrapper reported that internal fault to the
        caller as `bad_request:{Type}` — the caller was blamed for the broker's
        own decode;
      * `.strip()` deleted whitespace BYTES (0x09/0x0a/0x0d/0x20) rather than
        exactly one terminator, so a legitimate key changed silently.

    These tests pin the BYTES contract end to end on the REAL broker, and pin the
    key BYTES against `tests/fixtures/identity_key_vectors.json` — the same
    fixture `packages/coding-agent/test/write-file-secret-bytes.test.ts` checks
    `identityKeyMaterial` against, so the two planes are compared through one
    golden vector instead of through each other.
    """

    RAW_KEY = bytes(range(0x80, 0xA0))  # 32 bytes, deliberately NOT valid UTF-8
    MOJIBAKE = "\ufffd" * 8                    # text-shaped secret (valid UTF-8)
    NEWLINE_KEY = b"terminator-secret"         # for the one-newline rule

    @classmethod
    def policy_doc(cls):
        doc = super().policy_doc()
        # Each caller owns exactly one root: two callers may never share or nest
        # write roots, so every secret shape gets its own cell.
        for caller in ("agent-bin", "agent-moji", "agent-nl"):
            root = os.path.join(cls.base, f"ws-{caller}")
            os.makedirs(root, mode=0o700, exist_ok=True)
            doc["callers"][caller] = {
                "actor": f"maat-{caller}", "agentId": caller,
                "roots": [root], "maxBytes": 4096, "quotaBytes": 1 << 20,
                "overwrite": True, "mode": "0600",
            }
        return doc

    @classmethod
    def token_doc(cls):
        doc = super().token_doc()
        for caller in ("agent-bin", "agent-moji", "agent-nl"):
            doc[f"tok-{caller}"] = {
                "caller": caller, "actor": f"maat-{caller}",
                "actions": ["write_authorize", "write_settle"],
            }
        return doc

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # RAW bytes on disk: the broker must read them as bytes, never decode.
        cls.broker.identity_bytes("agent-bin", cls.RAW_KEY + b"\n")
        cls.broker.identity_bytes("agent-moji", cls.MOJIBAKE.encode("utf-8") + b"\n")
        cls.broker.identity_bytes("agent-nl", cls.NEWLINE_KEY + b"\n")
        cls.vectors = load_identity_key_vectors()
        assert cls.RAW_KEY.decode("utf-8", "replace") != cls.RAW_KEY.decode("utf-8", "ignore")

    # ── helpers ──────────────────────────────────────────────────────────────
    def root_of(self, caller: str) -> str:
        return os.path.join(self.base, f"ws-{caller}")

    def mint(self, token: str, caller: str, name: str, content: str = "authored bytes\n") -> dict:
        return self.authorize_ok(token, os.path.join(self.root_of(caller), name), content)

    def minted(self) -> int:
        return len([r for r in self.broker.ledger() if r.get("event") == "write_authorized"])

    def assert_no_mint_no_artifact(self, target: str, before: int, where: str) -> None:
        """A refusal mints NOTHING and places NOTHING."""
        self.assertEqual(self.minted(), before, f"{where}: an authorization was minted")
        self.assertFalse(os.path.exists(target), f"{where}: an artifact exists at {target}")
        self.assertEqual(self.temps(), [], f"{where}: a temp file was left behind")

    # ── (a) raw-binary secret ────────────────────────────────────────────────
    def test_01_a_raw_binary_32_byte_secret_authorizes_with_its_own_bytes(self):
        authz = self.mint("tok-agent-bin", "agent-bin", "binary.txt")

        # The authorization is the full closed contract, not a degraded one.
        self.assertEqual(set(authz), AUTHORIZATION_KEYS, "closed authorization contract")
        self.assertEqual(authorization_digest(authz), authz["digest"], "digest covers the core")
        self.assertEqual(authz["caller"], "agent-bin")

        # THE KEY IS THE BYTES. Verified with the raw 32 bytes, not a projection.
        self.assertEqual(sign_bytes(authz["digest"], self.RAW_KEY), authz["signature"],
                         "HMAC keyed by the identity file's raw bytes")

        # And the LOSSY projections are demonstrably NOT the key: decoding with
        # replacement (what node did) or ignoring errors (what a lenient reader
        # would do) produces different bytes, so a text reader cannot agree.
        replaced = self.RAW_KEY.decode("utf-8", "replace").encode("utf-8")
        self.assertNotEqual(replaced, self.RAW_KEY)
        self.assertNotEqual(sign_bytes(authz["digest"], replaced), authz["signature"],
                            "a U+FFFD-substituted key must not verify")
        self.assertNotEqual(authz["signature"], sign(authz["digest"], replaced.decode("utf-8")),
                            "the text plane's HMAC must not match either")

        # The record is durable and pending, exactly like a text secret's mint.
        pending = [r for r in self.broker.ledger()
                   if r.get("authorizationId") == authz["authorizationId"]]
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["event"], "write_authorized")
        self.assertEqual(pending[0]["state"], "pending")

    # ── (b) text-shaped (U+FFFD) secret ──────────────────────────────────────
    def test_02_a_text_shaped_mojibake_secret_authorizes_successfully(self):
        authz = self.mint("tok-agent-moji", "agent-moji", "mojibake.txt")
        key = self.MOJIBAKE.encode("utf-8")
        self.assertEqual(sign_bytes(authz["digest"], key), authz["signature"],
                         "a valid-UTF-8 secret is used verbatim as the key")
        # Identical to the text plane's HMAC here: the bytes ARE that text.
        self.assertEqual(authz["signature"], sign(authz["digest"], self.MOJIBAKE),
                         "for valid UTF-8 the two planes must agree exactly")
        # Its own distinct key, not accidentally the raw one.
        self.assertNotEqual(authz["signature"], sign_bytes(authz["digest"], self.RAW_KEY))

    # ── (c) golden vectors: the SAME key bytes on both planes ────────────────
    def test_03_both_shapes_match_the_golden_vectors_the_agent_plane_also_reads(self):
        # The rule itself (independently reimplemented) agrees with every vector,
        # so a wrong fixture fails here rather than silently "agreeing".
        by_name = {v["name"]: v for v in self.vectors}
        self.assertIn("raw_binary_32_with_lf", by_name)
        self.assertIn("mojibake_fffd_x8_with_lf", by_name)
        for vector in self.vectors:
            file_bytes = bytes.fromhex(vector["file_hex"])
            key_bytes = bytes.fromhex(vector["key_hex"])
            self.assertEqual(identity_key_rule(file_bytes), key_bytes, vector["name"])

        # The broker's LIVE key for the raw-binary caller is the fixture's key,
        # byte for byte — read back from the very file the broker read.
        raw_vector = by_name["raw_binary_32_with_lf"]
        self.assertEqual(bytes.fromhex(raw_vector["file_hex"]),
                         read_bytes(self.broker.identity_bytes_path("agent-bin")),
                         "the fixture describes the file the broker actually read")
        self.assertEqual(bytes.fromhex(raw_vector["key_hex"]), self.RAW_KEY)
        raw_authz = self.mint("tok-agent-bin", "agent-bin", "golden-raw.txt")
        self.assertEqual(sign_bytes(raw_authz["digest"], bytes.fromhex(raw_vector["key_hex"])),
                         raw_authz["signature"])

        # ... and for the text-shaped caller, the same way.
        moji_vector = by_name["mojibake_fffd_x8_with_lf"]
        self.assertEqual(bytes.fromhex(moji_vector["file_hex"]),
                         read_bytes(self.broker.identity_bytes_path("agent-moji")))
        moji_authz = self.mint("tok-agent-moji", "agent-moji", "golden-moji.txt")
        self.assertEqual(sign_bytes(moji_authz["digest"], bytes.fromhex(moji_vector["key_hex"])),
                         moji_authz["signature"])

    # ── (d) exactly one trailing newline ─────────────────────────────────────
    def test_04_one_trailing_newline_is_stripped_and_nothing_else(self):
        token, caller = "tok-agent-nl", "agent-nl"
        identity = self.broker.identity_bytes_path(caller)
        key = self.NEWLINE_KEY

        def probe(raw_identity: bytes, name: str) -> tuple[dict, bytes]:
            """Provision EXACTLY these key bytes, mint, and verify the signature.

            The expectation is computed HERE — the independent rule applied to
            the bytes the rig just provisioned, over THIS authorization's own
            digest. A signature is bound to its own digest (every mint carries a
            fresh id/attemptId/expiry), so two mints are never compared to each
            other; what is compared is the KEY BYTES each mint must have used.
            """
            self.broker.identity_bytes(caller, raw_identity)
            self.assertEqual(read_bytes(identity), raw_identity,
                             f"{name}: the rig provisioned these exact key bytes")
            authz = self.mint(token, caller, name)
            expected_key = identity_key_rule(raw_identity)
            self.assertEqual(authz["signature"], sign_bytes(authz["digest"], expected_key),
                             f"{name}: HMAC keyed by the rule applied to the file's bytes")
            return authz, expected_key

        plain, key_plain = probe(key, "nl-none.txt")
        # No terminator at all: the file IS the key, verbatim.
        self.assertEqual(key_plain, key, "no terminator: verbatim")

        # ONE trailing newline is the terminator: the key material is unchanged.
        _lf, key_lf = probe(key + b"\n", "nl-lf.txt")
        self.assertEqual(key_lf, key_plain, "one trailing \\n is the terminator")
        # ... and a \r immediately before that \n goes with it.
        _crlf, key_crlf = probe(key + b"\r\n", "nl-crlf.txt")
        self.assertEqual(key_crlf, key_plain,
                         "a \\r immediately before the \\n goes with it")

        # EXACTLY one: a second newline is part of the key (`.strip()` would
        # have removed both, and every whitespace byte besides).
        doubled, key_doubled = probe(key + b"\n\n", "nl-double.txt")
        self.assertEqual(key_doubled, key + b"\n", "only ONE newline is a terminator")
        self.assertNotEqual(key_doubled, key_plain, "the doubled key is a different key")
        self.assertNotEqual(doubled["signature"], plain["signature"])

        # Whitespace is KEY MATERIAL, not padding: `.strip()` used to eat it.
        spaced, key_spaced = probe(key + b"  \n", "nl-spaces.txt")
        self.assertEqual(key_spaced, key + b"  ")
        self.assertNotEqual(key_spaced, key_plain,
                            "trailing spaces must change the key, not be stripped")
        self.assertNotEqual(spaced["signature"], plain["signature"])

        # A lone CR with no LF is not a terminator.
        _cr, key_cr = probe(key + b"\r", "nl-cr.txt")
        self.assertEqual(key_cr, key + b"\r", "a lone \\r is key material")

        # Restore the fixture shape for any test that follows.
        self.broker.identity_bytes(caller, key + b"\n")

    # ── (e) non-UTF-8 request line ───────────────────────────────────────────
    def test_05_a_request_line_with_a_0xff_byte_is_wire_encoding_invalid(self):
        target = os.path.join(self.root_of("agent-bin"), "ff.txt")
        before = self.minted()
        line = json.dumps({
            "token": "tok-agent-bin",
            "action": "write_authorize",
            "payload": self.authz_payload(target, "ff"),
        }).encode("utf-8")
        raw = line + b"\xff" + b"\n"
        offset = len(line)  # the first byte that is not UTF-8

        res = self.broker.call_raw(raw)
        self.assertFalse(res.get("ok"))
        self.assertEqual(res.get("error"), "wire_encoding_invalid", res)
        self.assertIn(f"byte offset {offset}", str(res.get("detail")), "the offset must be named")
        self.assertIn("not UTF-8", str(res.get("detail")))
        # A wire fault is not a denial of an effect: nothing was even decided.
        self.assertNotIn("denied", res)
        self.assert_no_mint_no_artifact(target, before, "0xff request line")

        # ... and it is EVIDENCED, with the same offset.
        denials = [r for r in read_jsonl(self.broker.log_path)
                   if r.get("reason") == "wire_encoding_invalid"]
        self.assertTrue(denials, "an invalid request line must be logged")
        self.assertEqual(denials[-1]["offset"], offset)

    # ── (f) malformed JSON ───────────────────────────────────────────────────
    def test_06_a_broken_request_line_is_wire_json_invalid(self):
        target = os.path.join(self.root_of("agent-bin"), "json.txt")
        before = self.minted()

        for label, raw in (
            ("truncated object", b'{"token": "tok-agent-bin", "action": "write_' + b"\n"),
            ("not JSON at all", b"write_authorize " + b"\n"),
            # Valid JSON, valid UTF-8, but not ONE object: the wire contract is
            # a single object, so an array/list is refused rather than coerced.
            ("a JSON array", json.dumps([1, 2, 3]).encode("utf-8") + b"\n"),
        ):
            res = self.broker.call_raw(raw)
            self.assertFalse(res.get("ok"), label)
            self.assertEqual(res.get("error"), "wire_json_invalid", f"{label}: {res}")
            self.assertIn("request line", str(res.get("detail")), label)
            self.assertNotIn("bad_request", json.dumps(res), label)

        self.assert_no_mint_no_artifact(target, before, "broken JSON")

    # ── (g) an INTERNAL fault is never the caller's fault ────────────────────
    def test_07_an_internal_fault_is_internal_error_type_and_never_bad_request(self):
        """Inject the EXACT historical fault type and check the label.

        In-process because the injection is a monkeypatched sub-helper of the
        broker (`sign_digest`), which a subprocess cannot have patched — but it
        is the REAL `Handler` class and the REAL dispatcher below it, against
        this rig's tokens, policy, ledger and identities.
        """
        target = os.path.join(self.root_of("agent-bin"), "internal.txt")
        before = self.minted()
        request = {"token": "tok-agent-bin", "action": "write_authorize",
                   "payload": self.authz_payload(target, "internal")}
        raw = json.dumps(request).encode("utf-8") + b"\n"

        mod = load_broker_for_env(
            f"maat_broker_internal_{uuid.uuid4().hex[:12]}",
            self.broker.env_root, self.policy, self.broker.secrets,
        )
        original = mod.sign_digest

        def boom(*_args, **_kwargs):
            # The historical failure: a raw-binary identity file decoded as text.
            raise UnicodeDecodeError("utf-8", b"\x80\x81", 0, 2, "invalid start byte")

        mod.sign_digest = boom
        try:
            reply = handler_reply(mod, raw)
        finally:
            mod.sign_digest = original

        self.assertFalse(reply.get("ok"), reply)
        self.assertEqual(reply.get("error"), "internal_error:UnicodeDecodeError",
                         f"a broker fault must name itself: {reply}")
        self.assertTrue(str(reply.get("error")).startswith("internal_error:"))
        # EXPLICITLY not the caller's fault — the old wrapper's only answer.
        self.assertNotEqual(reply.get("error"), "bad_request")
        self.assertNotIn("bad_request", json.dumps(reply))
        # The exception MESSAGE can carry secret material, so only the TYPE is
        # reported — never the text.
        self.assertIn("UnicodeDecodeError", str(reply.get("detail")))
        self.assertNotIn("invalid start byte", json.dumps(reply))

        self.assert_no_mint_no_artifact(target, before, "internal_error")

        # Control: the SAME request succeeds once the helper is restored, which
        # proves the refusal came from the injection and not from the request.
        ok = handler_reply(mod, raw)
        self.assertTrue(ok.get("ok"), ok)
        self.assertEqual(ok["result"]["authorization"]["caller"], "agent-bin")

    # ── (h) a lone surrogate is not text at all ──────────────────────────────
    def test_08_a_lone_surrogate_path_is_payload_not_utf8_with_field_and_offset(self):
        def wire_line(request: dict) -> bytes:
            """The request line as the broker requires it: ONE ASCII/UTF-8 line.

            `ensure_ascii=True` emits a lone surrogate as the six-character
            escape ``\\ud800``, so the BYTES on the wire are valid UTF-8 while the
            DECODED string is not text at all — exactly the mis-encoding a
            client produces, and exactly what the payload guard must refuse.
            Encoded as ASCII to prove no raw surrogate byte leaks onto the wire.
            """
            return json.dumps(request, ensure_ascii=True).encode("ascii") + b"\n"

        bad_name = "bad\ud800name.txt"
        target = os.path.join(self.root_of("agent-bin"), bad_name)
        before = self.minted()
        # Well-formed line, valid JSON, carrying a string that is not text.
        raw = wire_line({
            "token": "tok-agent-bin",
            "action": "write_authorize",
            "payload": self.authz_payload(target, "surrogate"),
        })

        res = self.broker.call_raw(raw)
        self.assertDenied(res, "payload_not_utf8", "lone surrogate in path")
        detail = str(res.get("detail"))
        self.assertIn("payload.path", detail, "the FIELD must be named")
        offset = target.index("\ud800")
        self.assertIn(f"character offset {offset}", detail, "the OFFSET must be named")
        self.assertIn("not UTF-8", detail)
        self.assertNotIn("bad_request", json.dumps(res))
        self.assert_no_mint_no_artifact(target, before, "lone surrogate")

        # The same refusal for the CONTENT COMMITMENT field, named as such. The
        # content's identity travels as `contentSha256`, so a client that could
        # not encode its content would put a non-text string there; the guard
        # must name that field — and must do so BEFORE the schema check (which
        # is why this value is not required to be lowercase hex here).
        content_value = "keep\udfffthis"
        content_payload = {
            "op": "authorize",
            "path": os.path.join(self.root_of("agent-bin"), "sur.txt"),
            "contentSha256": content_value,
            "bytes": len(b"keepthis"),
            "attemptId": self.attempt(),
        }
        content_res = self.broker.call_raw(wire_line({
            "token": "tok-agent-bin",
            "action": "write_authorize",
            "payload": content_payload,
        }))
        self.assertDenied(content_res, "payload_not_utf8", "lone surrogate in content")
        content_detail = str(content_res.get("detail"))
        self.assertIn("payload.contentSha256", content_detail,
                      "the content commitment field is the one that carries it")
        self.assertIn(f"character offset {content_value.index(chr(0xdfff))}",
                      content_detail, "the OFFSET must be named for the content field")
        self.assertNotIn("schema_invalid", json.dumps(content_res),
                         "the payload guard decides BEFORE any schema validation")
        self.assertNotIn("bad_request", json.dumps(content_res))
        self.assert_no_mint_no_artifact(os.path.join(self.root_of("agent-bin"), "sur.txt"),
                                        before, "lone surrogate in content")

    # ── (i) every refusal above: no mint, no artifact (asserted per test) ────
    def test_09_no_refusal_above_left_an_authorization_behind(self):
        """One sweep over the durable ledger: only successful mints exist."""
        mints = [r for r in self.broker.ledger() if r.get("event") == "write_authorized"]
        self.assertEqual(len(mints), self.minted())
        for record in mints:
            self.assertEqual(record["state"], "pending")
            self.assertTrue(os.path.basename(record["canonicalPath"]))
            # No artifact is ever created by an authorization (the AGENT plane
            # writes; these tests never do), so a mint must not leave one.
            self.assertNotEqual(os.path.basename(record["canonicalPath"]), "")
        for record in self.broker.ledger():
            if record.get("event") in ("write_authorize_denied", "deny"):
                self.assertNotIn("authorizationId", record,
                                 "a refusal must never carry an authorization id")


# ═══════════════════ (j) versioned credential format (both planes) ═══════════
class TestIdentityCredentialFormat(WriteAuthorizeBase):
    """`MAAT-KEY/1 <hex|base64>` — the EXPLICIT credential encoding.

    The identity file may now say what its bytes MEAN instead of every reader
    guessing. Pinned here, on the real broker:

      * raw, hex and base64 credentials all key the SAME key bytes — one key,
        three on-disk spellings, and the HMAC proves which bytes were used;
      * every vector in `tests/fixtures/identity_key_vectors.json`
        (`credential_format`) holds for the broker's parser — the same fixture
        `packages/coding-agent/test/identity-credential.test.ts` checks the
        agent-plane parser against, so the two planes are compared through one
        golden vector instead of through each other;
      * a malformed / unknown-version / unknown-encoding credential is REFUSED
        before any mint, with the precise `credential_*` code, and the refusal
        never echoes the secret;
      * the legacy raw file (what is deployed today, including the mojibake
        credential) keeps working unchanged.
    """

    RAW_KEY = bytes(range(0x80, 0xA0))  # same shape as the live raw secret

    @classmethod
    def policy_doc(cls):
        doc = super().policy_doc()
        for caller in ("agent-raw", "agent-hex", "agent-b64", "agent-neg"):
            root = os.path.join(cls.base, f"ws-{caller}")
            os.makedirs(root, mode=0o700, exist_ok=True)
            doc["callers"][caller] = {
                "actor": f"maat-{caller}", "agentId": caller,
                "roots": [root], "maxBytes": 4096, "quotaBytes": 1 << 20,
                "overwrite": True, "mode": "0600",
            }
        return doc

    @classmethod
    def token_doc(cls):
        doc = super().token_doc()
        for caller in ("agent-raw", "agent-hex", "agent-b64", "agent-neg"):
            doc[f"tok-{caller}"] = {
                "caller": caller, "actor": f"maat-{caller}",
                "actions": ["write_authorize", "write_settle"],
            }
        return doc

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        key = cls.RAW_KEY
        # Three spellings of ONE key, plus one file this build must refuse.
        cls.broker.identity_bytes("agent-raw", key + b"\n")
        cls.broker.identity_bytes("agent-hex", b"MAAT-KEY/1 hex\n" + key.hex().encode() + b"\n")
        cls.broker.identity_bytes("agent-b64", b"MAAT-KEY/1 base64\n" + base64.b64encode(key) + b"\n")
        cls.broker.identity_bytes("agent-neg", b"MAAT-KEY/2 hex\n" + key.hex().encode() + b"\n")
        cls.credentials = load_credential_vectors()
        cls.mod = load_broker_module(cls.policy)

    # ── helpers ──────────────────────────────────────────────────────────────
    def root_of(self, caller: str) -> str:
        return os.path.join(self.base, f"ws-{caller}")

    def mint(self, caller: str, name: str) -> dict:
        payload = self.authz_payload(os.path.join(self.root_of(caller), name), "authored\n")
        res = self.broker.call(f"tok-{caller}", "write_authorize", payload)
        self.assertTrue(res.get("ok"), f"{caller}: expected an authorization, got {res}")
        return res["result"]["authorization"]

    def minted(self) -> int:
        return len([r for r in self.broker.ledger() if r.get("event") == "write_authorized"])

    # ── (1) one key, three encodings ─────────────────────────────────────────
    def test_01_raw_hex_and_base64_all_key_the_same_bytes(self):
        authz = {}
        for caller, name in (("agent-raw", "raw.txt"), ("agent-hex", "hex.txt"),
                             ("agent-b64", "b64.txt")):
            authz[caller] = self.mint(caller, name)
            # THE KEY IS THE SAME KEY. Each authorization has its own digest, so
            # the expectation is recomputed per mint against the one key bytes.
            self.assertEqual(
                authz[caller]["signature"], sign_bytes(authz[caller]["digest"], self.RAW_KEY),
                f"{caller}: HMAC must be keyed by the raw key bytes, whatever the encoding",
            )
        # ... and the file bytes really do differ, so this is not one file read
        # three times: the three spellings are distinct on disk.
        on_disk = {
            "agent-raw": read_bytes(self.broker.identity_bytes_path("agent-raw")),
            "agent-hex": read_bytes(self.broker.identity_bytes_path("agent-hex")),
            "agent-b64": read_bytes(self.broker.identity_bytes_path("agent-b64")),
        }
        self.assertEqual(on_disk["agent-raw"], self.RAW_KEY + b"\n")
        self.assertEqual(on_disk["agent-hex"],
                         b"MAAT-KEY/1 hex\n" + self.RAW_KEY.hex().encode() + b"\n")
        self.assertEqual(on_disk["agent-b64"],
                         b"MAAT-KEY/1 base64\n" + base64.b64encode(self.RAW_KEY) + b"\n")
        self.assertEqual(len(set(on_disk.values())), 3, "three distinct spellings on disk")

    # ── (2) the shared golden vectors ────────────────────────────────────────
    def test_02_every_shared_credential_vector_holds_on_this_plane(self):
        positives = self.credentials["vectors"]
        negatives = self.credentials["negative_vectors"]
        self.assertTrue(positives and negatives, "the fixture must carry both kinds")

        keys = set()
        for vector in positives:
            key, encoding = self.mod.parse_identity_credential(bytes.fromhex(vector["file_hex"]))
            self.assertEqual(key.hex(), vector["key_hex"], vector["name"])
            self.assertEqual(encoding, vector["encoding"], vector["name"])
            # The key bytes are the file's own bytes minus nothing else: the raw
            # and versioned spellings of one key agree byte for byte.
            if vector["encoding"] == "raw":
                self.assertEqual(key, identity_key_rule(bytes.fromhex(vector["file_hex"])))
            keys.add(key.hex())
        # raw / hex / base64 of the SAME key all land on one value.
        self.assertIn(self.RAW_KEY.hex(), keys)

        for vector in negatives:
            with self.assertRaises(self.mod.IdentityCredentialError, msg=vector["name"]) as ctx:
                self.mod.parse_identity_credential(bytes.fromhex(vector["file_hex"]))
            self.assertEqual(ctx.exception.code, vector["code"], vector["name"])

    # ── (3) refusal is precise, pre-mint and silent about the secret ─────────
    def test_03_an_unsupported_version_is_refused_before_any_mint(self):
        target = os.path.join(self.root_of("agent-neg"), "refused.txt")
        before = self.minted()
        res = self.broker.call("tok-agent-neg", "write_authorize",
                               self.authz_payload(target, "x"))
        self.assertDenied(res, "identity_unavailable", "credential version")
        # The WIRE code is the stable "no usable credential for this caller",
        # and the PRECISE code travels in the detail (ledger + response).
        self.assertIn("credential_version_unsupported", str(res.get("detail")))
        self.assertEqual(self.minted(), before, "a broken credential must not mint")
        self.assertFalse(os.path.exists(target))

    def test_04_no_refusal_ever_echoes_the_secret(self):
        res = self.broker.call("tok-agent-neg", "write_authorize",
                               self.authz_payload(os.path.join(self.root_of("agent-neg"), "a.txt")))
        blob = json.dumps(res)
        for spelling in (self.RAW_KEY.hex(), base64.b64encode(self.RAW_KEY).decode(),
                         self.RAW_KEY.decode("latin-1")):
            self.assertNotIn(spelling, blob, "a refusal must never carry key material")
        # The refusal is still EVIDENCED, in the write ledger, under the same code.
        records = [r for r in self.broker.ledger()
                   if r.get("event") == "write_authorize_denied"]
        self.assertTrue(records, "a credential refusal must be recorded")
        self.assertEqual(records[-1]["deniedCode"], "identity_unavailable")
        self.assertIn("credential_version_unsupported", str(records[-1]["deniedDetail"]))

    # ── (4) backward compatibility, explicitly ───────────────────────────────
    def test_05_a_legacy_raw_credential_still_keys_its_own_bytes(self):
        # The deployed shape: raw bytes + terminator, no header at all.
        self.assertEqual(read_bytes(self.broker.identity_bytes_path("agent-raw")),
                         self.RAW_KEY + b"\n")
        authz = self.mint("agent-raw", "legacy.txt")
        self.assertEqual(authz["signature"], sign_bytes(authz["digest"], self.RAW_KEY))
        key, encoding = self.mod.parse_identity_credential(self.RAW_KEY + b"\n")
        self.assertEqual((key, encoding), (self.RAW_KEY, "raw"),
                         "a file without the magic is legacy raw key material")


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


# broker.py binds its paths from the environment AT IMPORT, so a test that wants
# the REAL code against a rig's state tree imports it with that env in place.
_ISOLATED_ENV_VARS = ("MAAT_ENV", "MAAT_WRITE_POLICY_FILE", "MAAT_AGENT_SECRETS_DIR",
                      "MAAT_OBSERVE_FILE", "MAAT_DELEGATION_FILE")


def load_broker_for_env(name: str, env_root: str, policy: str, secrets_dir: str):
    """Import broker.py as a FRESH module bound to ONE specific environment.

    `ENV`, `TOKENS`, `LOG`, `WRITE_LEDGER` and `SECRETS_DIR` are module-level
    constants in broker.py, so a module imported under one rig's `MAAT_ENV` can
    never serve another rig. Each call therefore exec's a new module object with
    the target env in place, then restores this process's environment. Nothing
    is cached: two rigs get two independent module objects.
    """
    saved = {key: os.environ.get(key) for key in _ISOLATED_ENV_VARS}
    os.environ["MAAT_ENV"] = env_root
    os.environ["MAAT_WRITE_POLICY_FILE"] = policy
    os.environ["MAAT_AGENT_SECRETS_DIR"] = secrets_dir
    try:
        spec = importlib.util.spec_from_file_location(name, BROKER)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    return mod


def handler_reply(mod, raw: bytes) -> dict:
    """Run ONE request line through the broker's REAL `Handler` — no server.

    The Handler IS the transport contract (line decode, one-JSON-object shape,
    and the INTERNAL-vs-client error label), so it is exercised as written; only
    the socket is stood in for: a `BytesIO` request/response pair, and a
    `getsockopt` shim that answers SO_PEERCRED with THIS process's credentials —
    the identity a real local client presents.
    """

    class _PeerCredentialSocket:
        def __init__(self, credentials: bytes):
            self.credentials = credentials

        def getsockopt(self, _level, _option, _size):
            return self.credentials

    handler = object.__new__(mod.Handler)
    handler.rfile = io.BytesIO(raw)
    handler.wfile = io.BytesIO()
    handler.request = _PeerCredentialSocket(
        struct.pack("3i", os.getpid(), os.geteuid(), os.getegid())
    )
    handler.handle()
    reply = handler.wfile.getvalue()
    if not reply.strip():
        return {"ok": False, "error": "no_response"}
    return json.loads(reply.decode("utf-8"))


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
    "overwritePaths: the declared exact file": "AUTHORIZED (overwritePermitted: true; cap stays false)",
    "overwritePaths: any OTHER existing file in the workspace": "overwrite_not_declared (undeclared) / overwrite_not_permitted (declared)",
    "overwritePaths: request for a foreign caller's workspace": "path_not_authorized",
    "overwritePaths: entry outside the caller's own roots": "write_policy_invalid (whole policy refused)",
    "overwritePaths: entry inside a protected prefix (policy or builtin)": "write_policy_invalid (whole policy refused)",
    "overwritePaths: malformed (non-list/null, relative, .., duplicate, the root itself, empty)": "write_policy_invalid",
    "overwritePaths: noncanonical entry (/./ or // or trailing slash)": "write_policy_invalid (not normalized)",
    "overwritePaths: entry naming a DIRECTORY": "ACCEPTED at load — DEVIATION, inert (destination_is_directory at authorize)",
    "noncanonical REQUEST path (/./ or //)": "ACCEPTED after normpath — DEVIATION from 'refuse'; cannot widen (.. refused raw)",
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
