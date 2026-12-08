#!/usr/bin/env python3
"""maat memory bridge (DRAFT) — the uid-attested front door to Ma'at Memory.

DRAFT ONLY. This file is not installed, not unit-owned and not referenced by any
running service. It is the source for `/opt/maat/bin/bridge_peercred.py` once the
certification items in docs are closed.

WHY THIS EXISTS
---------------
The broker reaches the memory mediator over a Unix-domain socket and sends two
independent things: the bearer credential (`X-Maat-Memory-Token`, read from the
broker's own systemd LoadCredential) and its identity *claim* (`X-Maat-Agent`).
The token decides the write identity server-side. The *claim* is not authority:
it is an assertion the bridge must be able to contradict. This bridge contradicts
it from the kernel: `SO_PEERCRED` on the accepted AF_UNIX connection yields the
peer's uid/gid/pid as recorded by the kernel at connect(2) time, which the peer
cannot forge. The bridge maps uid -> agent and refuses unless the claim matches.

The measured enrolment on this host (distinct uids per agent) is what makes that
mapping meaningful:

    orch 989 · ka2 988 · code 987 · gov 997      (uid -> agent enforceable)

Measured socket behaviour that the draft depends on:

    0660 root:maat-agents  -> connect() EACCES for uid 997   (wrong group)
    0660 root:maat-gov     -> connect() OK, SO_PEERCRED peer_uid=997 peer_gid=999

So the socket group is the *gate* and SO_PEERCRED is the *identity*. Neither is a
substitute for the other: the group says "may knock", the uid says "who you are".

WHAT uid-ONLY ENFORCEMENT CAN AND CANNOT GUARANTEE
--------------------------------------------------
It CAN guarantee:
  * only processes whose effective uid appears in the root-owned agent map can
    get a request past this bridge (the map is the allowlist; an unmapped uid is
    refused even if it somehow reached the socket);
  * the `X-Maat-Agent` header on a forwarded request is the kernel-attested uid's
    agent, never a value the caller chose — a mismatch is refused before any byte
    reaches the mediator, so agent A cannot speak as agent B;
  * a request with no claim at all is refused rather than defaulted;
  * the credential is untouched: this bridge never reads, logs or rewrites the
    token, and it adds no ciphertext that could later be replayed as identity.

It CANNOT guarantee (these are structural limits of a uid check, not bugs):
  * any distinction between two processes sharing one uid. Same uid => same
    principal. A compromise of *any* process of agent A's uid can speak for A;
    the granularity of authority here is exactly the uid, no finer;
  * protection from a compromised *but correctly mapped* agent acting for
    itself — that is the intended authority, not an escalation;
  * anything about root. A root process can connect as itself, chown the socket,
    rewrite the map, or ptrace the bridge. Root is outside this trust boundary
    by construction (as it is for every in-kernel DAC check);
  * attestation of the *binary*. uid identity is not code identity: no signature,
    no IMA, no AppArmor label is checked here. If the mapped uid's account can be
    made to run attacker code, the bridge will attest that code as the agent;
  * replay or freshness of a captured request — there is no nonce or timestamp
    check in the socket path (the mediator's token policy owns that);
  * confidentiality of memory contents against another process of the same uid;
  * liveness/DoS isolation: a mapped agent that floods the socket is bounded only
    by the timeouts and size caps below and by systemd's limits on the unit;
  * that the *token in the request* belongs to the attested agent. The bridge
    checks claim vs uid; binding the credential to the identity is /v1/whoami,
    which the broker performs before spending it. Both checks are needed.
"""

from __future__ import annotations

import errno
import json
import os
import socket
import struct
import sys
import time

# ───────────────────────────── configuration ────────────────────────────────
# All three are operator-owned; none of them is readable or writable by an
# agent uid (the map is group/world-write-checked at load time, below).
MAP_FILE = os.environ.get("MAAT_MEMORY_BRIDGE_MAP", "/etc/maat/memory-bridge-agents.json")
UPSTREAM = os.environ.get("MAAT_MEMORY_BRIDGE_UPSTREAM", "unix:///run/maat-memory/mediator.sock")
SOCKET_PATH = os.environ.get("MAAT_MEMORY_BRIDGE_SOCKET", "/run/maat-memory/bridge.sock")

MAX_HEADER_BYTES = 16 * 1024
MAX_BODY_BYTES = 1024 * 1024
IO_TIMEOUT_S = float(os.environ.get("MAAT_MEMORY_BRIDGE_TIMEOUT_S", "20"))

# Linux SO_PEERCRED. getattr keeps the module importable on non-Linux hosts so
# the mapping logic can still be unit-tested; serving refuses without it.
SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)
_UCRED = struct.Struct("3i")  # struct ucred { pid_t pid; uid_t uid; gid_t gid; }


def log(event, **fields):
    """Journald-friendly one-line record. NEVER includes header values."""
    rec = {"t": time.time(), "event": event}
    rec.update(fields)
    sys.stderr.write(json.dumps(rec, sort_keys=True) + "\n")
    sys.stderr.flush()


class Refused(Exception):
    """A refusal: nothing was forwarded, so nothing can have occurred."""

    def __init__(self, code, detail=""):
        super().__init__(code)
        self.code = code
        self.detail = detail


# ───────────────────────────── agent map ────────────────────────────────────
def _operator_owned(path):
    """The map is authority: it must be root-owned and not group/world writable.

    Same rule as the broker's delegation registry — a map an agent could edit
    would turn the uid check into a formality.
    """
    if not os.path.isabs(path) or os.path.realpath(path) != path:
        raise RuntimeError("agent map must be an absolute, non-symlinked path")
    st = os.stat(path)
    if st.st_uid != 0:
        raise RuntimeError("agent map owner uid %d is not root" % st.st_uid)
    if st.st_mode & 0o022:
        raise RuntimeError("agent map is group/world writable")


def load_agent_map(path=MAP_FILE):
    """Load {uid: agent} from the root-owned map.

    Expected document:

        {"schema": "maat-memory-bridge-agents/1",
         "agents": {"989": "maat-orch", "988": "maat-ka2", "987": "maat-code"}}

    Duplicate agent ids for different uids, or duplicate uids, are a config
    error and refuse the whole map (fail-closed: a half-loaded allowlist is
    worse than none).
    """
    _operator_owned(path)
    with open(path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    if not isinstance(doc, dict) or doc.get("schema") != "maat-memory-bridge-agents/1":
        raise RuntimeError("agent map schema mismatch")
    agents = doc.get("agents")
    if not isinstance(agents, dict) or not agents:
        raise RuntimeError("agent map has no agents")
    out = {}
    seen = {}
    for raw_uid, agent in agents.items():
        try:
            uid = int(raw_uid)
        except (TypeError, ValueError):
            raise RuntimeError("agent map key %r is not a uid" % (raw_uid,))
        if uid < 0 or not isinstance(agent, str) or not agent.strip():
            raise RuntimeError("agent map entry %r is malformed" % (raw_uid,))
        agent = agent.strip()
        if uid in out:
            raise RuntimeError("uid %d mapped twice" % uid)
        if agent in seen:
            raise RuntimeError("agent %s mapped to uids %d and %d" % (agent, seen[agent], uid))
        out[uid] = agent
        seen[agent] = uid
    return out


# ───────────────────────────── peer identity ────────────────────────────────
def peer_credentials(conn):
    """(pid, uid, gid) as the KERNEL saw them at connect time.

    SO_PEERCRED returns the credentials captured when the connection was
    established, so a later setuid() by the peer cannot rewrite history.
    """
    raw = conn.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, _UCRED.size)
    pid, uid, gid = _UCRED.unpack(raw)
    return pid, uid, gid


def resolve_agent(uid, agent_map):
    """Map an attested uid to an agent, or refuse."""
    agent = agent_map.get(uid)
    if not agent:
        raise Refused("peer_unmapped", "uid %d is not a memory agent" % uid)
    return agent


# ───────────────────────────── request parsing ──────────────────────────────
def read_request(conn):
    """Read exactly one HTTP/1.1 request off the wire, bounded.

    Returns (method, path, headers, body, raw_request). The raw bytes are
    forwarded verbatim: this bridge inspects, it does not rewrite, so what the
    mediator sees is what the broker sent.
    """
    buf = b""
    deadline = time.time() + IO_TIMEOUT_S
    while b"\r\n\r\n" not in buf:
        if time.time() > deadline:
            raise Refused("bridge_timeout", "headers")
        chunk = conn.recv(65536)
        if not chunk:
            raise Refused("bridge_closed", "no request")
        buf += chunk
        if len(buf) > MAX_HEADER_BYTES:
            raise Refused("bridge_request_too_large", "headers")
    head, _, body = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    try:
        method, path, _version = lines[0].split(" ")
    except ValueError:
        raise Refused("bridge_malformed", "request line")
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        key = name.strip().lower()
        if not key:
            continue
        if key in headers:
            raise Refused("bridge_malformed", "duplicate header %s" % key)
        headers[key] = value.strip()

    want = headers.get("content-length")
    if want is not None:
        try:
            want_n = int(want)
        except ValueError:
            raise Refused("bridge_malformed", "content-length")
        if want_n < 0 or want_n > MAX_BODY_BYTES:
            raise Refused("bridge_request_too_large", "content-length")
        while len(body) < want_n:
            if time.time() > deadline:
                raise Refused("bridge_timeout", "body")
            chunk = conn.recv(65536)
            if not chunk:
                raise Refused("bridge_closed", "truncated body")
            body += chunk
        body = body[:want_n]
    elif body:
        raise Refused("bridge_malformed", "body without content-length")

    return method, path, headers, body, head + b"\r\n\r\n" + body


# ───────────────────────────── enforcement ──────────────────────────────────
def authorize(headers, agent):
    """Refuse a missing claim and a claim that is not the attested agent."""
    claim = headers.get("x-maat-agent")
    if not claim:
        raise Refused("claim_missing", "X-Maat-Agent is required")
    if claim != agent:
        raise Refused("claim_mismatch", "claim %r is not attested agent %r" % (claim, agent))
    return claim


def refusal(conn, code, detail=""):
    """Answer in the mediator's own dialect so the broker maps it normally.

    403 => broker `memory_unauthorized`; a body is included for the journal only
    (it never echoes the token or the claim the caller sent).
    """
    doc = json.dumps({"ok": False, "error": code}).encode("utf-8")
    frame = (
        b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n"
        b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(doc)
    ) + doc
    try:
        conn.sendall(frame)
    except OSError:
        pass
    log("refuse", code=code, detail=detail)


def upstream_socket():
    url = UPSTREAM
    if not url.startswith("unix://"):
        raise Refused("bridge_upstream_invalid", "upstream must be unix://")
    path = url[len("unix://"):]
    if not os.path.isabs(path):
        raise Refused("bridge_upstream_invalid", "upstream path must be absolute")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(IO_TIMEOUT_S)
    sock.connect(path)
    return sock


def relay(conn, raw_request):
    """Forward the exact request and stream the response back, bounded."""
    up = upstream_socket()
    try:
        up.sendall(raw_request)
        total = 0
        while True:
            chunk = up.recv(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_BODY_BYTES:
                raise Refused("bridge_response_too_large", "upstream")
            conn.sendall(chunk)
    finally:
        try:
            up.close()
        except OSError:
            pass


def handle(conn, agent_map):
    pid, uid, gid = peer_credentials(conn)
    method, path, headers, _body, raw = read_request(conn)
    agent = resolve_agent(uid, agent_map)
    authorize(headers, agent)
    # Logged AFTER enforcement, so a refused caller cannot pollute the record.
    log("allow", uid=uid, gid=gid, pid=pid, agent=agent, method=method, path=path)
    relay(conn, raw)


def serve(listener, agent_map):
    """Accept loop. One request per connection (the broker sends Connection: close)."""
    while True:
        try:
            conn, _addr = listener.accept()
        except OSError as e:
            if e.errno in (errno.EINTR, errno.EAGAIN):
                continue
            raise
        try:
            conn.settimeout(IO_TIMEOUT_S)
            handle(conn, agent_map)
        except Refused as r:
            refusal(conn, r.code, r.detail)
        except (socket.timeout, TimeoutError):
            refusal(conn, "bridge_timeout", "io")
        except Exception as e:  # noqa: BLE001 — one bad peer never kills the bridge
            log("error", kind=type(e).__name__)
            refusal(conn, "bridge_error", type(e).__name__)
        finally:
            try:
                conn.close()
            except OSError:
                pass


def listening_socket():
    """Adopt systemd's passed socket (fd 3) when socket-activated.

    With `Accept=no` systemd owns the listening socket and applies
    SocketMode/SocketUser/SocketGroup/RemoveOnStop. Binding here only happens in
    standalone/dev mode; in that mode this process must create and chown the
    socket itself, which the unit's ReadWritePaths=/run/maat-memory allows.
    """
    import_systemd = os.environ.get("LISTEN_FDS") == "1" and os.environ.get("LISTEN_PID") == str(os.getpid())
    if import_systemd:
        sock = socket.socket(fileno=3)
        log("listening", mode="systemd", fd=3)
        return sock
    if os.path.exists(SOCKET_PATH):
        os.unlink(SOCKET_PATH)
    os.makedirs(os.path.dirname(SOCKET_PATH), exist_ok=True)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(SOCKET_PATH)
    os.chmod(SOCKET_PATH, 0o660)
    if os.environ.get("MAAT_MEMORY_BRIDGE_SOCKET_GID"):
        os.chown(SOCKET_PATH, 0, int(os.environ["MAAT_MEMORY_BRIDGE_SOCKET_GID"]))
    sock.listen(64)
    log("listening", mode="standalone", path=SOCKET_PATH)
    return sock


def main():
    if not hasattr(socket, "SO_PEERCRED"):
        log("fatal", reason="SO_PEERCRED unavailable (not Linux)")
        return 2
    agent_map = load_agent_map()
    log("config", agents=sorted(agent_map.values()), upstream=UPSTREAM)
    serve(listening_socket(), agent_map)
    return 0


if __name__ == "__main__":
    sys.exit(main())
