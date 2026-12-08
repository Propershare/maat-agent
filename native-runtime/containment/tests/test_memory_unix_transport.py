#!/usr/bin/env python3
"""Wire-level proof of the governed-memory UDS boundary (stdlib only).

Runs the REAL trusted broker (``native-runtime/containment/bin/broker.py``) as a
separate process, pointed at a FAKE memory bridge: a Unix-domain-socket server
bound inside a throw-away tmpdir that speaks the mediator's HTTP/1.1 contract.
Nothing here touches the live deployment: the bridge socket, the broker socket,
the state tree and the credentials are all temporary, and the only TCP listener
is a loopback counting stub (which must never be contacted).

Asserted invariants (one test each):

  (a) unix://<path> is the DEFAULT endpoint — with no MAAT_MEMORY_WRITE_URL the
      broker resolves ``unix:///run/maat-memory/bridge.sock``; http:// is only
      reachable with an explicit URL *and* MAAT_MEMORY_ALLOW_TCP=1.
  (b) http:// without MAAT_MEMORY_ALLOW_TCP is REFUSED (``memory_tcp_not_allowed``)
      and the loopback TCP stub receives zero connections — no silent downgrade.
  (c) every request on the wire carries ``X-Maat-Agent`` (the broker's identity
      claim) and ``X-Maat-Memory-Token`` (the broker-side credential), on the
      whoami call and on the store call.
  (d) a 403 from the bridge maps to ``memory_unauthorized`` and writes NOTHING to
      the memory ledger.
  (e) a 200 whose body is not ``{"ok": true}`` is refused as
      ``memory_upstream_invalid`` and writes nothing.
  (f) a successful store returns the mediator's id and appends exactly ONE
      fsync'd ledger line, whose provenance names the transport and endpoint and
      never the token.
  (g) ``/v1/whoami`` is called BEFORE the token is spent on ``/v1/store/<kind>``.

Run: python3 native-runtime/containment/tests/test_memory_unix_transport.py
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BROKER = os.path.abspath(os.path.join(HERE, os.pardir, "bin", "broker.py"))

TOKEN = "memtok-unix-test-0123456789abcdef"
CALLER = "orch"
ACTOR = "maat-orchestrator"
AGENT = "maat-orch"  # _memory_agent() derives maat-<basename(MAAT_ENV)>


# ─────────────────────────────── fake memory bridge ──────────────────────────
class _BridgeServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, path, respond):
        self.path = path
        self.respond = respond  # (method, path, headers, body) -> (status, doc)
        self.requests = []  # wire-visible order, for the whoami-before-store proof
        self.lock = threading.Lock()
        super().__init__(path, _BridgeHandler)


class _BridgeHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = self.request.recv(65536)
            if not chunk:
                return
            data += chunk
        head, _, rest = data.partition(b"\r\n\r\n")
        lines = head.decode("utf-8", "replace").split("\r\n")
        parts = lines[0].split(" ")
        method, path = parts[0], parts[1]
        headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
        want = int(headers.get("content-length") or 0)
        body = rest
        while len(body) < want:
            chunk = self.request.recv(65536)
            if not chunk:
                break
            body += chunk
        body = body[:want]

        with self.server.lock:
            self.server.requests.append(
                {"method": method, "path": path, "headers": headers, "body": body}
            )
        status, doc = self.server.respond(method, path, headers, body)
        payload = doc if isinstance(doc, bytes) else json.dumps(doc).encode("utf-8")
        self.request.sendall(
            b"HTTP/1.1 %d STATUS\r\nContent-Type: application/json\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n" % (status, len(payload)) + payload
        )


def _ok_whoami(method, path, headers, body):  # pragma: no cover - helper
    return 200, {"ok": True, "agent_id": AGENT, "scope": "token_identity"}


class _TcpCounter(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self):
        self.connections = 0
        super().__init__(("127.0.0.1", 0), _TcpHandler)


class _TcpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.connections += 1
        try:
            self.request.recv(65536)
        except OSError:
            pass


# ──────────────────────────────── broker harness ─────────────────────────────
class Harness:
    """One isolated broker process + one fake bridge, all under a tmpdir."""

    def __init__(self, respond, write_url=None, extra_env=None):
        self.respond = respond
        self.write_url = write_url
        self.extra_env = extra_env or {}
        self.tmp = tempfile.mkdtemp(prefix="maat-uds-mem-")
        self.bridge_path = os.path.join(self.tmp, "bridge.sock")
        self.env_root = os.path.join(self.tmp, CALLER)
        self.sock_path = os.path.join(self.env_root, "run", "broker.sock")
        self.ledger_path = os.path.join(self.env_root, "state", "memory-ledger.jsonl")
        self.token_file = os.path.join(self.tmp, "memory.token")
        self.log_path = os.path.join(self.tmp, "broker.stderr")
        self.bridge = None
        self.proc = None
        self._stderr = None

    # -- lifecycle ---------------------------------------------------------
    def __enter__(self):
        for sub in ("run", "state/secrets", "evidence"):
            os.makedirs(os.path.join(self.env_root, sub), exist_ok=True)
        with open(self.token_file, "w", encoding="utf-8") as fh:
            fh.write(TOKEN + "\n")
        os.chmod(self.token_file, 0o600)
        with open(os.path.join(self.env_root, "state", "secrets", "broker_tokens.json"), "w") as fh:
            json.dump(
                {
                    TOKEN_BROKER: {
                        "caller": CALLER,
                        "actor": ACTOR,
                        "actions": ["echo", "memory.write", "memory.recall"],
                    }
                },
                fh,
            )

        self.bridge = _BridgeServer(self.bridge_path, self.respond)
        threading.Thread(target=self.bridge.serve_forever, daemon=True).start()

        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": self.tmp,
            "MAAT_ENV": self.env_root,
            "MAAT_MEMORY_TOKEN_FILE": self.token_file,
            "MAAT_DELEGATION_FILE": os.path.join(self.tmp, "no-registry.json"),
            "MAAT_AGENT_SECRETS_DIR": os.path.join(self.tmp, "secrets"),
            "MAAT_MEMORY_TIMEOUT_S": "5",
        }
        if self.write_url is None:
            # Default harness: the REAL default transport (unix://), pointed at the
            # temporary fake bridge instead of the live one.
            self.write_url = "unix://" + self.bridge_path
        if self.write_url:
            env["MAAT_MEMORY_WRITE_URL"] = self.write_url
        env.update(self.extra_env)

        self._stderr = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [sys.executable, BROKER], env=env, stdout=subprocess.DEVNULL, stderr=self._stderr
        )
        deadline = time.time() + 15
        while time.time() < deadline:
            if os.path.exists(self.sock_path) and self._connectable(self.sock_path):
                break
            if self.proc.poll() is not None:
                raise RuntimeError("broker exited: " + self.stderr_text())
            time.sleep(0.02)
        if not self._connectable(self.sock_path):
            raise RuntimeError("broker socket never became connectable: " + self.stderr_text())
        return self

    def __exit__(self, *exc):
        try:
            if self.proc and self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait(timeout=5)
        finally:
            if self._stderr:
                self._stderr.close()
            if self.bridge:
                self.bridge.shutdown()
                self.bridge.server_close()
            shutil.rmtree(self.tmp, ignore_errors=True)

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _connectable(path):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(0.25)
        try:
            s.connect(path)
            return True
        except OSError:
            return False
        finally:
            s.close()

    def stderr_text(self):
        try:
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()[-4000:]
        except OSError:
            return "<no stderr>"

    def call(self, action, payload):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(10)
        try:
            s.connect(self.sock_path)
            req = {"token": TOKEN_BROKER, "action": action, "payload": payload}
            s.sendall((json.dumps(req) + "\n").encode("utf-8"))
            buf = b""
            while b"\n" not in buf:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
        finally:
            s.close()
        return json.loads(buf.decode("utf-8").split("\n")[0])

    def ledger(self):
        if not os.path.exists(self.ledger_path):
            return []
        with open(self.ledger_path, "r", encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def ledger_text(self):
        if not os.path.exists(self.ledger_path):
            return ""
        with open(self.ledger_path, "r", encoding="utf-8") as fh:
            return fh.read()


TOKEN_BROKER = "tok-orch-broker"


def _success_responder(state):
    """whoami -> this identity; store -> one id. Records nothing else."""

    def respond(method, path, headers, body):
        if method == "GET" and path == "/v1/whoami":
            return 200, {"ok": True, "agent_id": state.get("whoami_agent", AGENT), "scope": "token_identity"}
        if method == "POST" and path.startswith("/v1/store/"):
            kind = path[len("/v1/store/"):]
            field = {"task": "task_id", "decision": "decision_id", "learning": "learning_id"}[kind]
            return 200, {
                "ok": True,
                field: "mem-task-1",
                "content_origin": "model_runtime_consolidation",
                "bridge_receipt_id": "bridge-1",
            }
        return 404, {"ok": False, "error": "not_found"}

    return respond


def _import_broker_with_env(**env):
    """Import broker.py fresh (module constants are read at import time)."""
    import importlib.util

    os.environ.update(env)
    spec = importlib.util.spec_from_file_location("maat_broker_probe_%d" % time.time_ns(), BROKER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


WRITE_PAYLOAD = {
    "op": "write",
    "kind": "task",
    "content": {"title": "unix transport proof"},
}


class MemoryUnixTransportTest(unittest.TestCase):
    # ---------------------------------------------------------------- (a)
    def test_a_unix_is_the_default_endpoint(self):
        with tempfile.TemporaryDirectory(prefix="maat-uds-import-") as env_root:
            base = {
                "MAAT_ENV": env_root,
                "MAAT_DELEGATION_FILE": os.path.join(env_root, "none.json"),
                "MAAT_MEMORY_TOKEN_FILE": os.path.join(env_root, "token"),
            }
            saved = {k: os.environ.pop(k, None) for k in ("MAAT_MEMORY_WRITE_URL", "MAAT_MEMORY_ALLOW_TCP")}
            try:
                mod = _import_broker_with_env(**base)
                self.assertEqual(mod.MEMORY_URL, "unix://" + mod.MEMORY_DEFAULT_UDS)
                endpoint = mod._memory_endpoint()
                self.assertEqual(endpoint["scheme"], "unix")
                self.assertEqual(endpoint["path"], "/run/maat-memory/bridge.sock")
                self.assertFalse(mod.MEMORY_ALLOW_TCP)

                # http:// needs the explicit opt-in — and is refused without it.
                mod = _import_broker_with_env(**base, MAAT_MEMORY_WRITE_URL="http://127.0.0.1:9")
                with self.assertRaises(getattr(mod, "Denied")) as ctx:
                    mod._memory_endpoint()
                self.assertEqual(ctx.exception.code, "memory_tcp_not_allowed")

                # ... and is loopback-only even with the opt-in.
                mod = _import_broker_with_env(
                    **base, MAAT_MEMORY_WRITE_URL="http://127.0.0.1:9", MAAT_MEMORY_ALLOW_TCP="1"
                )
                self.assertEqual(mod._memory_endpoint()["scheme"], "http")
                mod = _import_broker_with_env(
                    **base, MAAT_MEMORY_WRITE_URL="http://10.0.0.5:80", MAAT_MEMORY_ALLOW_TCP="1"
                )
                with self.assertRaises(getattr(mod, "Denied")) as ctx:
                    mod._memory_endpoint()
                self.assertEqual(ctx.exception.code, "memory_url_invalid")
            finally:
                for key, value in saved.items():
                    os.environ.pop(key, None)
                    if value is not None:
                        os.environ[key] = value

    # ---------------------------------------------------------------- (b)
    def test_b_http_without_opt_in_is_refused_and_never_connects(self):
        tcp = _TcpCounter()
        threading.Thread(target=tcp.serve_forever, daemon=True).start()
        try:
            url = "http://127.0.0.1:%d" % tcp.server_address[1]
            with Harness(_success_responder({}), write_url=url) as h:
                # drop the credential check out of the way: the transport refusal
                # must come first because the endpoint is resolved before use.
                out = h.call("memory.write", WRITE_PAYLOAD)
                self.assertFalse(out["ok"], out)
                self.assertEqual(out["error"], "memory_tcp_not_allowed")
                self.assertEqual(h.ledger(), [])
            self.assertEqual(tcp.connections, 0, "refused transport must not dial TCP")
        finally:
            tcp.shutdown()
            tcp.server_close()

    # ---------------------------------------------------------------- (c)
    def test_c_agent_claim_and_token_header_on_the_wire(self):
        with Harness(_success_responder({})) as h:
            out = h.call("memory.write", WRITE_PAYLOAD)
            self.assertTrue(out["ok"], out)
            wire = h.bridge.requests
            self.assertEqual([r["path"] for r in wire], ["/v1/whoami", "/v1/store/task"])
            for req in wire:
                self.assertEqual(req["headers"].get("x-maat-agent"), AGENT, req)
                self.assertEqual(req["headers"].get("x-maat-memory-token"), TOKEN, req)
                self.assertTrue(req["path"].startswith("/"))

    # ---------------------------------------------------------------- (d)
    def test_d_403_maps_to_memory_unauthorized_with_no_ledger_write(self):
        def respond(method, path, headers, body):
            if method == "GET" and path == "/v1/whoami":
                return 200, {"ok": True, "agent_id": AGENT}
            return 403, {"ok": False, "error": "forbidden"}

        with Harness(respond) as h:
            out = h.call("memory.write", WRITE_PAYLOAD)
            self.assertFalse(out["ok"], out)
            self.assertEqual(out["error"], "memory_unauthorized")
            # whoami was spent first, so both requests were seen — but nothing landed.
            self.assertEqual([r["path"] for r in h.bridge.requests], ["/v1/whoami", "/v1/store/task"])
            self.assertEqual(h.ledger(), [])
            self.assertFalse(os.path.exists(h.ledger_path))
            self.assertNotIn(TOKEN, h.ledger_text())

    def test_d2_401_on_whoami_maps_to_memory_unauthorized(self):
        def respond(method, path, headers, body):
            return 401, {"ok": False, "error": "unauthorized"}

        with Harness(respond) as h:
            out = h.call("memory.recall", {"op": "recall", "kind": "task"})
            self.assertFalse(out["ok"], out)
            self.assertEqual(out["error"], "memory_unauthorized")
            self.assertEqual([r["path"] for r in h.bridge.requests], ["/v1/whoami"])
            self.assertEqual(h.ledger(), [])

    # ---------------------------------------------------------------- (e)
    def test_e_non_ok_json_is_refused(self):
        def respond(method, path, headers, body):
            if method == "GET" and path == "/v1/whoami":
                return 200, {"ok": True, "agent_id": AGENT}
            return 200, {"ok": False, "error": "bridge_says_no"}

        with Harness(respond) as h:
            out = h.call("memory.write", WRITE_PAYLOAD)
            self.assertFalse(out["ok"], out)
            self.assertEqual(out["error"], "memory_upstream_invalid")
            self.assertEqual(h.ledger(), [])

    def test_e2_non_json_body_is_refused(self):
        def respond(method, path, headers, body):
            if method == "GET" and path == "/v1/whoami":
                return 200, {"ok": True, "agent_id": AGENT}
            return 200, b"not-json-at-all"

        with Harness(respond) as h:
            out = h.call("memory.write", WRITE_PAYLOAD)
            self.assertFalse(out["ok"], out)
            self.assertEqual(out["error"], "memory_upstream_invalid")
            self.assertEqual(h.ledger(), [])

    # ---------------------------------------------------------------- (f)
    def test_f_success_returns_id_and_ledgers_exactly_once(self):
        with Harness(_success_responder({})) as h:
            out = h.call("memory.write", WRITE_PAYLOAD)
            self.assertTrue(out["ok"], out)
            memory = out["result"]["memory"]
            self.assertEqual(memory["kind"], "memory_write")
            self.assertEqual(memory["memoryId"], "mem-task-1")
            self.assertEqual(memory["agentId"], AGENT)
            self.assertFalse(memory["certifiesEffect"])
            self.assertEqual(memory["scope"], "token_identity")

            lines = h.ledger()
            self.assertEqual(len(lines), 1, lines)
            record = lines[0]
            self.assertEqual(record["event"], "memory_write")
            self.assertEqual(record["memoryId"], "mem-task-1")
            self.assertEqual(record["agentId"], AGENT)
            self.assertEqual(record["caller"], CALLER)
            self.assertFalse(record["certifiesEffect"])
            provenance = record["provenance"]
            self.assertEqual(provenance["transport"], "unix")
            self.assertEqual(provenance["mediator"], "unix://" + h.bridge_path)
            # The ledger records the transport and endpoint, never the token.
            self.assertNotIn(TOKEN, h.ledger_text())
            self.assertNotIn(TOKEN, json.dumps(provenance))

    # ---------------------------------------------------------------- (g)
    def test_g_whoami_is_called_before_the_token_is_spent(self):
        seen = []

        def respond(method, path, headers, body):
            seen.append((method, path))
            if method == "GET" and path == "/v1/whoami":
                # Deliberately reports a DIFFERENT identity: the broker must stop
                # here and never reach the write mint.
                return 200, {"ok": True, "agent_id": "maat-ka2"}
            return 200, {"ok": True, "task_id": "should-not-happen"}

        with Harness(respond) as h:
            out = h.call("memory.write", WRITE_PAYLOAD)
            self.assertFalse(out["ok"], out)
            self.assertEqual(out["error"], "memory_identity_mismatch")
            self.assertEqual(seen, [("GET", "/v1/whoami")])
            self.assertEqual(h.ledger(), [])

    def test_g2_recall_also_whoami_first(self):
        def respond(method, path, headers, body):
            if method == "GET" and path == "/v1/whoami":
                return 200, {"ok": True, "agent_id": AGENT}
            return 200, {"ok": True, "results": [], "bridge_receipt_id": "r-1"}

        with Harness(respond) as h:
            out = h.call("memory.recall", {"op": "recall", "kind": "all", "limit": 5})
            self.assertTrue(out["ok"], out)
            self.assertEqual([r["path"] for r in h.bridge.requests], ["/v1/whoami", "/v1/recall"])
            self.assertEqual(len(h.ledger()), 1)
            self.assertEqual(h.ledger()[0]["event"], "memory_recall")


if __name__ == "__main__":
    unittest.main(verbosity=2)
