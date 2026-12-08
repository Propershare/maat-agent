#!/usr/bin/env python3
"""maat GOV broker — caller-authenticated, action-scoped effect mediation.

Runs in the TRUSTED governance side (outside the agent sandbox). The untrusted
agent can only reach it over a Unix socket it may CONNECT to (not bind/replace).
It:
  - authenticates the caller by token (unknown/wrong token => denied),
  - validates ACTION-SPECIFIC authority (per-caller allowlist),
  - exposes NO generic shell and NO generic filesystem access,
  - performs scoped effects itself (the agent never gets the raw authority),
  - never returns signing secrets / credentials.

Tokens live in a GOV-only file (not bound into the agent sandbox).

OPTION-A GOVERNED DELEGATION DELIVERY (actions `delegate.deliver` / `delegate.collect`):
  The delegator NEVER writes into another agent's cell. It hands the signed
  envelope to THIS trusted broker, which
    1. authenticates the caller by token and binds it to a registered actor,
    2. loads the operator-owned delegation registry (root-owned, absolute paths),
    3. checks the recipient is registered AND the destination identity matches,
    4. checks the delegated authority is exactly the recipient's declared set and
       is a subset of both the caller's capability set and its delegable set,
    5. recomputes the envelope digest and HMAC with the CALLER's identity secret,
    6. enforces single-delivery on (delegationId) and replay refusal on
       (correlationId) through a durable append-only ledger,
    7. writes the EXACT body into the registered inbox path only — temp file in
       the target directory, fsync, atomic rename, fsync of the directory, then a
       re-open + re-hash to produce an independently observable RECEIPT,
    8. returns the receipt to the caller; the receipt (broker-signed path+sha256)
       is distinct from task completion.

  The write authority is narrowly scoped three ways: by this code (the only path
  ever constructed is `<registered inboxDir>/deleg-<uuid>.task`), by the mount
  namespace (systemd ProtectSystem=strict + ReadWritePaths lists exactly those
  inbox directories), and by the capability set (CAP_DAC_OVERRIDE + CAP_CHOWN,
  no others). `delegate.collect` is the symmetric read path for the result the
  recipient leaves in its OWN outbox.

OPTION-B GOVERNED OBSERVATION (action `observe.exec`):
  A read-only observation capability that is STRUCTURED, not a shell: the caller
  supplies {op, path, pattern?, range?} where op is one of list|search|number|
  count|stat. This process performs the whole operation IN-PROCESS (os.scandir /
  os.open+os.read / re over decoded lines). There is:
    - no shell string and no command line: nothing is parsed as a program,
    - no subprocess and no executable name involved at all,
    - no write path in this handler (no O_WRONLY/O_CREAT, no temp file, no
      rename, no chmod) — a write attempt cannot be expressed by the schema,
    - no network use (the broker unit is PrivateNetwork=yes, AF_UNIX only),
    - path authority from a ROOT-OWNED config (MAAT_OBSERVE_FILE), per caller:
      an absolute path under one of the caller's registered roots, resolved with
      realpath == normpath (no symlink escape), and never under a protected
      prefix (agent secrets, /etc/maat, journals, broker/gov state, other
      agents' cells, /proc, /sys, /dev).
  Every observation is recorded in an append-only ledger (actor, task/action
  identity, authorized resource, op, exit status/code, output sha256, bytes,
  provenance). An observation is an OBSERVATION: the response is tagged
  `kind: "observation"` / `certifiesEffect: false` and can never assert an
  effect. Source text is framed as untrusted data before it is returned.

OPTION-C GOVERNED MEMORY (actions `memory.write` / `memory.recall`):
  The model may CONSOLIDATE what it concluded, but it never holds a memory
  credential and never names an identity. The caller supplies
  {kind: task|decision|learning, content, entities?, keywords?} (write) or
  {kind?, query?, limit?} (recall). This process
    - validates the closed schema (an id, actor, agent, signature, origin or
      any extra key is a schema violation and is refused),
    - reads THIS broker's own memory token from its systemd LoadCredential
      (never from the payload, never returned, never logged),
    - binds the credential to the broker's OWN cell identity with /v1/whoami
      BEFORE spending it (a broker holding another agent's token refuses
      `memory_identity_mismatch`; a broker without a token refuses
      `memory_credential_unavailable`),
    - POSTs one record to the mediator's single write mint (`/v1/store/<kind>`),
    - appends an fsync'd ledger record (kind: "memory_write", certifiesEffect:
      false, actor, actionId, content sha256 of the EXACT bytes sent, returned
      memory id, provenance).
  Recall is identity-scoped by the same token: the mediator returns only the
  broker identity's own rows, and any row naming another agent is dropped here.
  A memory write is NEVER an effect: it cannot produce `effect_verified`.

TRANSPORT (governed memory):
  `unix:///run/maat-memory/bridge.sock` is the DEFAULT and the only transport
  the certified posture can reach (AF_UNIX only, no IP traffic). The broker
  speaks a minimal HTTP/1.1 request over that socket and validates the response
  exactly as before (`ok: true` document, /v1/whoami identity binding before the
  token is spent). An `http://` endpoint on loopback remains available for
  explicit configuration only: it needs the URL AND `MAAT_MEMORY_ALLOW_TCP=1`,
  so there is no silent TCP fallback — a missing or typo'd socket path refuses
  (`memory_upstream_unavailable` / `memory_url_invalid`), it never downgrades.
  Every request carries `X-Maat-Agent`, the broker's explicit identity claim;
  the socket bridge cross-checks it against the connecting uid via SO_PEERCRED
  and refuses a mismatch. The bearer token still decides the real identity.
"""
import errno, fcntl, hashlib, hmac, json, os, pwd, grp, re, socket, socketserver, stat, struct, sys, tempfile, time, urllib.error, urllib.parse, urllib.request, uuid

ENV = os.environ["MAAT_ENV"]
SOCK = os.path.join(ENV, "run", "broker.sock")
TOKENS = os.path.join(ENV, "state", "secrets", "broker_tokens.json")
LOG = os.path.join(ENV, "evidence", "broker.log")

# --- governed delegation surfaces (trusted, operator-provisioned) ---------------
DELEGATION_FILE = os.environ.get("MAAT_DELEGATION_FILE", "/etc/maat/delegation.json")
SECRETS_DIR = os.environ.get("MAAT_AGENT_SECRETS_DIR", "/var/lib/maat/secrets/agents")
LEDGER = os.path.join(ENV, "state", "delegate-ledger.jsonl")
RECEIPTS = os.path.join(ENV, "evidence", "delegate-receipts.jsonl")

DELEGATION_SCHEMA = "maat-delegation/1"
DELEGATION_KEYS = {
    "schema", "delegationId", "correlationId", "actionId", "issuedAt", "expiresAt",
    "delegator", "recipient", "assignment", "digest", "signature",
}
DELEGATION_ACTORS = {"delegator": {"actorId", "ring", "capabilities"},
                     "recipient": {"actorId", "agentId", "capabilities"},
                     "assignment": {"objective", "deliverable"}}
CAPABILITIES = {"research", "development"}
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
CLOCK_SKEW_MS = 120_000

# --- governed observation (Option B) surfacing --------------------------------
OBSERVE_FILE = os.environ.get("MAAT_OBSERVE_FILE", "/etc/maat/observe.json")
OBSERVE_LEDGER = os.path.join(ENV, "state", "observe-ledger.jsonl")
OBSERVE_SCHEMA = "maat-observe/1"
OBSERVE_OPS = ("list", "search", "number", "count", "stat")
# The ONLY keys a caller may supply. Anything else is a schema violation, so a
# shell string, an executable name or a redirect can never be smuggled through.
OBSERVE_KEYS = {"op", "path", "pattern", "range", "maxBytes", "actionId", "correlationId"}
OBSERVE_DEFAULT_MAX_OUTPUT = 16 * 1024
OBSERVE_DEFAULT_MAX_FILE = 8 * 1024 * 1024
OBSERVE_MAX_MATCHES = 500

# --- governed memory (Option C) -----------------------------------------------
# Memory is the Ma'at Memory mediator (write mint + identity-scoped bridge).
# The model NEVER holds the memory token: THIS trusted process reads it from its
# own systemd credential and presents it server-side. The token's own identity is
# the write identity, so a caller of agent A's broker can only ever produce
# records stamped for A — impersonating B is not expressible.
#
# TRANSPORT: the default is a UNIX domain socket. The broker's unit restricts
# address families to AF_UNIX (and the certified posture denies IP traffic
# outright), so a TCP peer is not even reachable; `http://` is therefore NOT a
# fallback. It is a deliberately-scoped exception that requires BOTH an explicit
# MAAT_MEMORY_WRITE_URL *and* MAAT_MEMORY_ALLOW_TCP=1, so a missing socket, a
# typo'd path or an unset variable can never silently downgrade to TCP.
MEMORY_DEFAULT_UDS = "/run/maat-memory/bridge.sock"
MEMORY_URL = (os.environ.get("MAAT_MEMORY_WRITE_URL") or f"unix://{MEMORY_DEFAULT_UDS}").strip()
MEMORY_ALLOW_TCP = (os.environ.get("MAAT_MEMORY_ALLOW_TCP") or "").strip().lower() in ("1", "true", "yes", "on")
MEMORY_TOKEN_FILE = os.environ.get("MAAT_MEMORY_TOKEN_FILE") or (
    os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "memory-token")
    if os.environ.get("CREDENTIALS_DIRECTORY") else "")
MEMORY_LEDGER = os.path.join(ENV, "state", "memory-ledger.jsonl")
MEMORY_TIMEOUT_S = float(os.environ.get("MAAT_MEMORY_TIMEOUT_S", "20"))
MEMORY_KINDS = ("task", "decision", "learning")
MEMORY_RECALL_KINDS = ("all", "task", "decision", "learning")
MEMORY_WRITE_KEYS = {"op", "kind", "content", "entities", "keywords", "actionId", "correlationId"}
MEMORY_RECALL_KEYS = {"op", "kind", "query", "limit", "actionId", "correlationId"}
# The EXACT field sets the mediator accepts per kind. Anything else (an id, an
# actor, a content_origin, a signature) is a schema violation and is refused here.
MEMORY_CONTENT_FIELDS = {
    "task": {"title", "description", "status", "priority"},
    "decision": {"context", "decision_made", "rationale", "options_considered"},
    "learning": {"topic", "insight", "source", "confidence"},
}
MEMORY_CONTENT_REQUIRED = {
    "task": {"title"},
    "decision": {"context", "decision_made", "rationale"},
    "learning": {"topic", "insight", "source"},
}
MEMORY_ID_FIELD = {"task": "task_id", "decision": "decision_id", "learning": "learning_id"}
MEMORY_MAX_CONTENT_CHARS = 8192
MEMORY_MAX_TAGS = 20



def load_tokens():
    with open(TOKENS) as f:
        return json.load(f)  # { token: { "caller": id, "actions": [...] } }


def log(rec):
    with open(LOG, "a") as f:
        f.write(json.dumps({"t": time.time(), **rec}) + "\n")


class Denied(Exception):
    """A refusal: the effect did not occur."""

    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


# ───────────────────────── canonical form / signatures ────────────────────────
def canonical(value):
    """Byte-identical to the TypeScript runtime's canonical(): sorted keys, no
    whitespace, array order preserved. Only the value types used in an envelope
    (strings, null, arrays, objects) ever appear."""
    if isinstance(value, (dict, list)):
        if isinstance(value, list):
            return "[" + ",".join(canonical(v) for v in value) + "]"
        return "{" + ",".join(
            json.dumps(k, ensure_ascii=False) + ":" + canonical(value[k]) for k in sorted(value)
        ) + "}"
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def delegation_digest(core):
    return hashlib.sha256(canonical(core).encode("utf-8")).hexdigest()


def sign_digest(digest, secret):
    return hmac.new(secret.encode("utf-8"), digest.encode("utf-8"), hashlib.sha256).hexdigest()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


# ───────────────────────── trusted registry loading ───────────────────────────
def _operator_owned(path):
    st = os.stat(path)
    if st.st_mode & 0o022:
        raise Denied("registry_untrusted", "group/world writable")
    if st.st_uid != 0:
        raise Denied("registry_untrusted", f"owner uid {st.st_uid} is not root")
    if not os.path.isabs(path):
        raise Denied("registry_untrusted", "path is not absolute")


def load_registry():
    path = DELEGATION_FILE
    _operator_owned(path)
    with open(path, "rb") as f:
        doc = json.load(f)
    caller = doc.get("caller") or {}
    recipients = {}
    for entry in doc.get("recipients") or []:
        agent = (entry.get("agentId") or "").strip()
        inbox = (entry.get("inboxDir") or "").strip()
        if not agent or not inbox or not os.path.isabs(inbox):
            continue
        if os.path.realpath(inbox) != inbox:
            raise Denied("registry_untrusted", f"recipient {agent} inbox is a symlink")
        recipients[agent] = {
            "agentId": agent,
            "actorId": (entry.get("actorId") or "").strip(),
            "capabilities": sorted(set(entry.get("capabilities") or [])),
            "inboxDir": os.path.realpath(inbox),
            # Optional trusted pins (root-owned registry). Absent => the OS
            # identity maat-<agentId> is used; the payload can never supply these.
            "uid": entry.get("uid"),
            "gid": entry.get("gid"),
        }
    if not caller.get("actorId") or not recipients:
        raise Denied("registry_empty", "no caller/recipients")
    return {"path": path, "caller": caller, "recipients": recipients}


_TARGET_UID = {}


def recipient_owner(agent_id, registered=None):
    """Resolve the delivery target's uid/gid from the trusted registry pin, else
    from the operating-system identity maat-<agentId>. Never from the payload."""
    if registered and registered.get("uid") is not None and registered.get("gid") is not None:
        return int(registered["uid"]), int(registered["gid"])
    if agent_id in _TARGET_UID:
        return _TARGET_UID[agent_id]
    name = f"maat-{agent_id}"
    try:
        pw = pwd.getpwnam(name)
        uid, gid = pw.pw_uid, pw.pw_gid
    except KeyError:
        raise Denied("destination_unknown", f"no OS identity {name}")
    _TARGET_UID[agent_id] = (uid, gid)
    return uid, gid


# ───────────────────────── durable ledger (dedup + replay) ────────────────────
class Ledger:
    """Append-only, fsync'd record of every delivery. Loaded at start and kept in
    memory for the single-threaded server; every append is flushed to disk BEFORE
    the effect so a crash cannot produce a silent second delivery.

    A crash BETWEEN the durable reservation and the atomic rename leaves a
    reservation with no effect. That attempt is reconciled at startup: a temp
    file is swept and an `aborted` line is appended, so the id is retryable
    instead of poisoning the delegation forever. The ledger stays append-only —
    recovery only ever adds lines, and a delivered id is never made retryable
    while its envelope file exists.
    """

    def __init__(self, path):
        self.path = path
        self.by_delegation = {}
        self.by_correlation = {}
        # One collection per delegation: the first `collected` line wins, and a
        # replay that re-reads the SAME bytes appends nothing (idempotent).
        self.by_collect = {}
        self.receipted = set()
        self.aborted = set()
        self._fd = None
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self._load()

    def _load(self):
        try:
            with open(self.path) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    self._index(rec)
        except FileNotFoundError:
            pass
        self._prune_recovered()

    def _index(self, rec):
        event = rec.get("event")
        did = rec.get("delegationId")
        if event == "delivered":
            self.by_delegation.setdefault(did, rec)
            self.by_correlation.setdefault(rec.get("correlationId"), rec)
        elif event == "receipt":
            self.receipted.add(did)
        elif event == "aborted":
            self.aborted.add(did)
        elif event == "collected":
            self.by_collect.setdefault(did, rec)

    def _prune_recovered(self):
        """Drop any reservation later marked aborted (append-only, replayed)."""
        for did in list(self.aborted):
            rec = self.by_delegation.pop(did, None)
            if rec is not None:
                cid = rec.get("correlationId")
                if self.by_correlation.get(cid) is rec:
                    self.by_correlation.pop(cid, None)

    def reconcile_incomplete(self, recover_log=None):
        """Close reservations that never produced an effect (crash mid-delivery).

        A reservation whose receipt was never written AND whose final envelope is
        absent is an interrupted delivery: it is marked `aborted` so exactly one
        retry can land. A reservation whose final file EXISTS is a real delivery
        (the crash came after the rename) and is never made retryable.
        """
        recovered = []
        for did, rec in list(self.by_delegation.items()):
            if did in self.receipted or did in self.aborted:
                continue
            path = rec.get("path") or ""
            if path and os.path.exists(path):
                continue
            abort = {
                "event": "aborted",
                "delegationId": did,
                "correlationId": rec.get("correlationId"),
                "recipient": rec.get("recipient"),
                "path": path,
                "reason": "incomplete_delivery_recovered",
                "abortedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            self.append(abort)
            self.by_delegation.pop(did, None)
            cid = rec.get("correlationId")
            if self.by_correlation.get(cid) is rec:
                self.by_correlation.pop(cid, None)
            recovered.append(did)
        if recovered and recover_log is not None:
            recover_log({"event": "reconciled_incomplete", "delegationIds": recovered})
        return recovered

    def check(self, delegation_id, correlation_id):
        seen = self.by_delegation.get(delegation_id)
        if seen:
            raise Denied("duplicate_delivery", f"delegationId already delivered at {seen.get('deliveredAt')}")
        # A correlation id identifies one logical assignment; a second envelope
        # under the same correlation is a replay (possibly with a fresh id).
        prior = self.by_correlation.get(correlation_id)
        if prior and prior.get("delegationId") != delegation_id:
            raise Denied("replay_refused", f"correlationId already used by {prior.get('delegationId')}")

    def append(self, rec):
        line = json.dumps(rec, sort_keys=True) + "\n"
        if self._fd is None:
            self._fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.write(self._fd, line.encode("utf-8"))
        os.fsync(self._fd)
        self._index(rec)


# ───────────────────────── atomic delivery primitives ─────────────────────────
def sweep_stale_temps(inbox_dir):
    """A crash can leave an incomplete `.<final>.tmp-*` sibling; it is never the
    delivered name, so removing it can never destroy a valid envelope nor hide a
    delivery. Returns the names removed (recorded in the log)."""
    removed = []
    try:
        names = os.listdir(inbox_dir)
    except OSError:
        return removed
    for name in names:
        if name.startswith(".deleg-") and ".tmp-" in name:
            try:
                os.unlink(os.path.join(inbox_dir, name))
                removed.append(name)
            except OSError:
                pass
    return removed


def atomic_write(dir_path, file_name, body, uid, gid):
    """temp in the target dir -> fsync -> rename -> fsync dir. Returns (path, sha)."""
    flags_dir = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    dfd = os.open(dir_path, flags_dir)
    tmp_name = f".{file_name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    renamed = False
    try:
        fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
        try:
            # Ownership is set on the temp file so the final name appears with the
            # recipient's identity already in place (no window with a foreign owner).
            os.fchown(fd, uid, gid)
            os.fchmod(fd, 0o600)
            view = memoryview(body)
            off = 0
            while off < len(body):
                off += os.write(fd, view[off:])
            os.fsync(fd)
        finally:
            os.close(fd)
        final_path = os.path.join(dir_path, file_name)
        try:
            os.stat(final_path, follow_symlinks=False)
            raise Denied("duplicate_delivery", "destination file already exists")
        except FileNotFoundError:
            pass
        os.rename(tmp_name, file_name, src_dir_fd=dfd, dst_dir_fd=dfd)
        renamed = True
        os.fsync(dfd)
    finally:
        if not renamed:
            # A failed/aborted attempt leaves no half-written FINAL name; the temp
            # is removed here (and swept at startup if the process is killed).
            try:
                os.unlink(tmp_name, dir_fd=dfd)
            except OSError:
                pass
        os.close(dfd)
    return final_path, sha256_bytes(body)


def reread_and_hash(path):
    with open(path, "rb") as f:
        return sha256_bytes(f.read())


def append_receipt(rec):
    os.makedirs(os.path.dirname(RECEIPTS), exist_ok=True)
    line = json.dumps(rec, sort_keys=True) + "\n"
    fd = os.open(RECEIPTS, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
    try:
        os.write(fd, line.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


# ───────────────────────── delegate.deliver ───────────────────────────────────
def _read_caller_secret(caller_id):
    path = os.path.join(SECRETS_DIR, f"{caller_id}.identity")
    if not os.path.isabs(path) or "/../" in path:
        raise Denied("identity_unavailable", "unsafe path")
    try:
        with open(path, "r") as f:
            secret = f.read().strip()
    except OSError as e:
        raise Denied("identity_unavailable", f"{caller_id}: {e.__class__.__name__}")
    if not secret:
        raise Denied("identity_unavailable", "empty secret")
    return secret


def _check_envelope_shape(env):
    if not isinstance(env, dict):
        raise Denied("schema_invalid", "envelope is not an object")
    keys = set(env.keys())
    if keys != DELEGATION_KEYS:
        raise Denied("schema_invalid", f"unexpected envelope keys: {sorted(keys ^ DELEGATION_KEYS)}")
    if env.get("schema") != DELEGATION_SCHEMA:
        raise Denied("schema_invalid", "wrong schema tag")
    for section, allowed in DELEGATION_ACTORS.items():
        part = env.get(section)
        if not isinstance(part, dict) or set(part.keys()) != allowed:
            raise Denied("schema_invalid", f"{section} must have exactly {sorted(allowed)}")
    for field in ("delegationId", "correlationId"):
        if not isinstance(env.get(field), str) or not UUID_RE.match(env[field]):
            raise Denied("schema_invalid", f"{field} must be a uuid (no path characters accepted)")
    if env.get("actionId") is not None and not isinstance(env["actionId"], str):
        raise Denied("schema_invalid", "actionId must be a string or null")
    for field in ("digest", "signature"):
        if not isinstance(env.get(field), str) or not re.match(r"^[0-9a-f]{64}$", env[field]):
            raise Denied("schema_invalid", f"{field} must be a lowercase hex sha256")


def _check_capabilities(caps, where):
    if not isinstance(caps, list) or not caps or len(set(caps)) != len(caps):
        raise Denied("authority_invalid", f"{where} must be a non-empty list without duplicates")
    for cap in caps:
        if cap not in CAPABILITIES:
            raise Denied("authority_invalid", f"{where} declares unknown capability {cap!r}")
    return caps


def handle_delegate_deliver(ent, caller_id, payload):
    """Validate a signed envelope and deliver it into the registered inbox."""
    if not isinstance(payload, str) or not payload.strip():
        raise Denied("schema_invalid", "payload must be the envelope body text")
    body = payload.encode("utf-8")
    try:
        env = json.loads(payload)
    except ValueError:
        raise Denied("schema_invalid", "payload is not valid JSON")
    _check_envelope_shape(env)

    registry = load_registry()
    actor_id = (ent.get("actor") or "").strip()
    if not actor_id:
        raise Denied("caller_unbound", "token entry declares no actor")
    if actor_id != registry["caller"].get("actorId"):
        raise Denied("caller_unbound", "token actor is not the registry delegator")
    delegator = env["delegator"]
    if delegator.get("actorId") != actor_id:
        raise Denied("impersonation_refused", "envelope delegator is not the authenticated caller")

    # destination identity + registration (the path is taken ONLY from the registry)
    recipient_agent = env["recipient"]["agentId"]
    registered = registry["recipients"].get(recipient_agent)
    if not registered:
        raise Denied("unknown_recipient", f"{recipient_agent!r} is not a registered recipient")
    if env["recipient"]["actorId"] != registered["actorId"]:
        raise Denied("destination_identity_mismatch",
                     f"envelope names {env['recipient']['actorId']!r} for {recipient_agent}")

    # authority: granted == recipient's declared set, and inside the caller's bound
    caller_caps = set(_check_capabilities(registry["caller"].get("capabilities"), "caller.capabilities"))
    delegable = set(registry["caller"].get("delegableCapabilities") or registry["caller"].get("capabilities") or [])
    granted = _check_capabilities(env["delegator"].get("capabilities"), "delegator.capabilities")
    recipient_caps = _check_capabilities(env["recipient"].get("capabilities"), "recipient.capabilities")
    if set(recipient_caps) != set(registered["capabilities"]):
        raise Denied("authority_exceeded_recipient", "envelope widens or narrows the registered recipient set")
    if set(granted) != set(recipient_caps):
        raise Denied("authority_mismatch", "granted authority must equal the recipient's set")
    if not set(granted) <= caller_caps:
        raise Denied("authority_exceeded_caller", "granted authority exceeds the caller's capabilities")
    if not set(granted) <= delegable:
        raise Denied("authority_exceeded_caller", "granted authority exceeds the caller's delegable set")

    # integrity: recompute the digest over the envelope core, then the HMAC
    secret = _read_caller_secret(caller_id)
    core = {k: v for k, v in env.items() if k not in ("digest", "signature")}
    digest = delegation_digest(core)
    if not hmac.compare_digest(digest, env["digest"]):
        raise Denied("envelope_tampered", "digest mismatch")
    if not hmac.compare_digest(sign_digest(digest, secret), env["signature"]):
        raise Denied("envelope_tampered", "signature mismatch under the caller identity")

    # freshness
    try:
        issued_ms = _iso_ms(env["issuedAt"])
        expires_ms = _iso_ms(env["expiresAt"])
    except ValueError:
        raise Denied("schema_invalid", "bad timestamps")
    now_ms = int(time.time() * 1000)
    if expires_ms <= now_ms:
        raise Denied("envelope_expired", f"expired at {env['expiresAt']}")
    if issued_ms > now_ms + CLOCK_SKEW_MS:
        raise Denied("envelope_not_yet_valid", "issued in the future")

    _ledger().check(env["delegationId"], env["correlationId"])

    uid, gid = recipient_owner(recipient_agent, registered)
    inbox_dir = registered["inboxDir"]
    _assert_allowlisted_inbox(inbox_dir, registry)

    file_name = f"deleg-{env['delegationId']}.task"
    sweep_stale_temps(inbox_dir)
    # Reserve BEFORE the effect: a concurrent/repeated call cannot slip a second copy.
    reservation = {
        "event": "delivered",
        "delegationId": env["delegationId"],
        "correlationId": env["correlationId"],
        "recipient": recipient_agent,
        "path": os.path.join(inbox_dir, file_name),
        "deliveredAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "broker": {"pid": os.getpid(), "socket": SOCK},
        "caller": caller_id,
    }
    _ledger().append(reservation)
    try:
        path, written_sha = atomic_write(inbox_dir, file_name, body, uid, gid)
        observed_sha = reread_and_hash(path)
        if observed_sha != written_sha:
            raise Denied("delivery_unverified", "re-read bytes differ from the intended bytes")
        st = os.stat(path, follow_symlinks=False)
        if not stat.S_ISREG(st.st_mode):
            raise Denied("delivery_unverified", "destination is not a regular file")
        if st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o600:
            raise Denied("delivery_unverified", "delivered file has the wrong owner/mode")
    except Exception as e:
        if isinstance(e, Denied):
            raise
        raise Denied("delivery_failed", f"{e.__class__.__name__}: {e}")

    receipt = {
        "receiptId": str(uuid.uuid4()),
        "delegationId": env["delegationId"],
        "correlationId": env["correlationId"],
        "recipient": recipient_agent,
        "recipientActorId": registered["actorId"],
        "path": path,
        "sha256": observed_sha,
        "bytes": len(body),
        "mode": "0600",
        "owner": f"{uid}:{gid}",
        "deliveredAt": reservation["deliveredAt"],
        "broker": {"pid": os.getpid(), "socket": SOCK, "uid": os.getuid()},
        "atomic": "temp+fsync+rename+fsyncdir+rehash",
        "kind": "delivery_receipt",  # never a completion: the task still has to run
    }
    append_receipt(receipt)
    # The reservation is upgraded in place of a second ledger line: the ledger is
    # append-only, so the receipt identity is written as its own record.
    _ledger().append({"event": "receipt", "delegationId": env["delegationId"],
               "receiptId": receipt["receiptId"], "sha256": observed_sha,
               "deliveredAt": receipt["deliveredAt"]})
    log({"event": "allow", "caller": caller_id, "action": "delegate.deliver",
         "recipient": recipient_agent, "delegationId": env["delegationId"],
         "receiptId": receipt["receiptId"], "sha256": observed_sha})
    return {"receipt": receipt}


def _assert_allowlisted_inbox(inbox_dir, registry):
    allowed = {r["inboxDir"] for r in registry["recipients"].values()}
    if inbox_dir not in allowed:
        raise Denied("path_not_authorized", "inbox is not in the registered allow-set")
    real = os.path.realpath(inbox_dir)
    if real != inbox_dir:
        raise Denied("path_not_authorized", "inbox resolved elsewhere (symlink substitution)")
    st = os.stat(inbox_dir, follow_symlinks=False)
    if not stat.S_ISDIR(st.st_mode):
        raise Denied("path_not_authorized", "inbox is not a directory")
    # The recipient cell MUST stay private to its owner: delivering into a
    # group/world-accessible inbox would itself be the relaxation.
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise Denied("inbox_not_private",
                     f"inbox mode {stat.S_IMODE(st.st_mode):04o} is not 0700")


def _iso_ms(text):
    # "...Z" ISO-8601 with milliseconds, as produced by Date#toISOString.
    import calendar
    return int(calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ")) * 1000)


# ───────────────────────── delegate.collect ───────────────────────────────────
# A collection is an OBSERVATION of the recipient's artifact. The returned body
# is capped so a hostile/huge result cannot flood the caller, and every cap hit
# makes the state `uncertain` — a partial artifact never reads as `completed`.
COLLECT_MAX_BODY = 256 * 1024
COLLECT_MAX_READ = 16 * 1024 * 1024
COLLECT_PAYLOAD_KEYS = {"delegationId", "correlationId"}
COLLECT_STATES = ("pending", "completed", "failed", "uncertain")


def _collect_params(payload):
    """The governed operation sends the BARE uuid; a direct broker caller may
    send {"delegationId","correlationId"}. Nothing else is expressible: a path,
    actor, token, recipient or extra key is a schema violation."""
    if isinstance(payload, str):
        return payload.strip(), None
    if isinstance(payload, dict):
        extra = set(payload.keys()) - COLLECT_PAYLOAD_KEYS
        if extra:
            raise Denied("schema_invalid", f"unexpected keys: {sorted(extra)}")
        did = payload.get("delegationId")
        cid = payload.get("correlationId")
        if not isinstance(did, str):
            raise Denied("schema_invalid", "delegationId must be a uuid string")
        if cid is not None and not isinstance(cid, str):
            raise Denied("schema_invalid", "correlationId must be a string")
        return did, cid
    raise Denied("schema_invalid", "payload must be the delegationId")


def _nonzero_exit(value):
    """True when an exit-code field reports a non-zero status (str or int)."""
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str):
        try:
            return int(value.strip()) != 0
        except ValueError:
            return False
    return False


def _classify_result(data):
    """Map the recipient's result artifact onto (state, basis, body, truncated).

    Fail closed at every step: a file that EXISTS is not a result. `pending` is
    the absence of a file; `completed` needs usable assistant text with no
    error and no truncation; anything the broker cannot vouch for is
    `uncertain`, and a reported error is `failed`.
    """
    if not data:
        return "uncertain", "empty_result_file", "", False
    truncated = len(data) > COLLECT_MAX_BODY
    body = data[:COLLECT_MAX_BODY].decode("utf-8", "replace")
    if truncated:
        return "uncertain", "result_truncated", body, True
    try:
        doc = json.loads(body)
    except ValueError:
        # Plain-text artifact: the recipient wrote text and nothing says it
        # errored. That is the normal assistant answer.
        return "completed", "recipient_text", body, False
    if isinstance(doc, str):
        return ("completed", "recipient_text", doc, False) if doc.strip() else \
               ("uncertain", "empty_assistant_text", "", False)
    if not isinstance(doc, dict):
        return "uncertain", "unrecognized_result_shape", body, False
    if doc.get("timedOut") is True or doc.get("timed_out") is True:
        return "uncertain", "recipient_timed_out", body, False
    if doc.get("truncated") is True:
        return "uncertain", "result_truncated", body, False
    prompt_error = doc.get("promptError")
    if isinstance(prompt_error, str) and prompt_error.strip():
        return "failed", f"recipient_prompt_error: {prompt_error.strip()[:200]}", body, False
    error = doc.get("error")
    if isinstance(error, str) and error.strip():
        return "failed", f"recipient_error: {error.strip()[:200]}", body, False
    for key in ("exitCode", "EXIT_CODE"):
        if _nonzero_exit(doc.get(key)):
            return "failed", f"recipient_exit_code: {doc.get(key)}", body, False
    text = doc.get("text")
    if text is None:
        text = doc.get("output")
    if isinstance(text, str) and text.strip():
        return "completed", "recipient_text", body, False
    return "uncertain", "no_assistant_text", body, False


def _read_result(path, recipient_uid):
    """Read the artifact with NO symlink following. Returns its exact bytes.

    A symlink, a non-regular file or a file owned by anyone but the recipient is
    refused: the delegator can only ever collect the recipient's OWN artifact.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Denied("collect_refused", "result is not a regular file")
        if st.st_uid != recipient_uid:
            raise Denied("collect_refused", "result is not owned by the recipient")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > COLLECT_MAX_READ:
                raise Denied("collect_refused", "result exceeds the readable bound")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def handle_delegate_collect(ent, caller_id, payload):
    """Return the recipient's OWN result artifact for a delegation this caller
    delivered. Symmetric with delivery: the delegator never touches the
    recipient's cell, and the broker — not the caller — decides ownership from
    ITS OWN durable delivery ledger and at most ONE recipient outbox path.

    The response is a `kind: "delegate_collect"` record with
    `certifiesEffect: false` and a DISTINCT `state`:
      pending   the envelope was delivered and no result file exists yet,
      completed the recipient left usable assistant text with no error,
      failed    the recipient reported an error / non-zero exit,
      uncertain a result exists but is empty, truncated or timed out.
    A repeated identical collection is idempotent: the same bytes return the
    same `sha256` with `duplicate: true` and NO new ledger line.
    """
    delegation_id, correlation_id = _collect_params(payload)
    if not isinstance(delegation_id, str) or not UUID_RE.match(delegation_id):
        raise Denied("schema_invalid", "delegationId must be a canonical lowercase uuid")

    delivered = _ledger().by_delegation.get(delegation_id)
    if not delivered:
        # Ownership: a delegation this caller never delivered has no result a
        # caller may read, whatever id it guesses.
        raise Denied("unknown_delegation", "this caller has no delivery with that id")
    if delivered.get("caller") != caller_id:
        # CROSS-AGENT PROTECTION: another agent's delegation is not collectable
        # even if its id is known (a peer token is never a delegator).
        raise Denied("impersonation_refused",
                     "delegation was delivered by a different caller")
    if correlation_id is not None and delivered.get("correlationId") != correlation_id:
        raise Denied("correlation_mismatch", "correlationId does not belong to this delegation")

    registry = load_registry()
    recipient_agent = delivered.get("recipient")
    recipient = registry["recipients"].get(recipient_agent)
    if not recipient:
        raise Denied("unknown_recipient", "recipient vanished from the registry")
    # The delegation's recipient identity must be the registered one, and the
    # recorded delivery must sit in THAT recipient's inbox: a ledger entry can
    # never be re-pointed at another cell.
    inbox_dir = recipient["inboxDir"]
    recorded_path = delivered.get("path") or ""
    if not recorded_path or os.path.dirname(recorded_path) != inbox_dir:
        raise Denied("recipient_mismatch", "recorded delivery is not in the recipient's inbox")
    cell_dir = os.path.dirname(inbox_dir)
    outbox = os.path.realpath(os.path.join(cell_dir, "outbox"))
    if os.path.dirname(outbox) != cell_dir:
        raise Denied("path_not_authorized", "outbox escaped the recipient cell")
    uid, _gid = recipient_owner(recipient_agent, recipient)

    result_path = os.path.join(outbox, f"deleg-{delegation_id}.result")
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    record = {
        "delegationId": delegation_id,
        "kind": "delegate_collect",
        "certifiesEffect": False,
        "recipient": recipient_agent,
        "recipientActorId": recipient["actorId"],
        "caller": caller_id,
        "correlationId": delivered.get("correlationId"),
        "collectedAt": now,
        "source": "recipient_outbox",
    }

    try:
        data = _read_result(result_path, uid)
    except FileNotFoundError:
        # Delivered, but the recipient has not answered (or wrote nothing yet).
        # This is NEVER success and never a retry signal.
        record.update({"state": "pending", "basis": "envelope_delivered_no_result",
                       "bytes": 0, "truncated": False, "duplicate": False})
        log({"event": "collect", "caller": caller_id, "delegationId": delegation_id,
             "recipient": recipient_agent, "state": "pending"})
        return {"collect": record}
    except Denied:
        raise
    except OSError as e:
        raise Denied("collect_failed", f"{e.__class__.__name__}")

    state, basis, body, truncated = _classify_result(data)
    if state not in COLLECT_STATES:
        # Unreachable by construction; kept so a classification bug can never
        # surface as a success.
        state, basis = "uncertain", "unclassified_result"
    sha = sha256_bytes(data)
    record.update({
        "state": state,
        "basis": basis,
        "sha256": sha,
        "bytes": len(data),
        "truncated": truncated,
        "body": body,
    })

    # Idempotency: re-reading the SAME bytes for the SAME delegation returns the
    # same record (duplicate: true) and appends nothing — collection has no
    # effect to re-apply, and the ledger must not grow on a replayed call.
    prior = _ledger().by_collect.get(delegation_id)
    duplicate = bool(prior) and prior.get("sha256") == sha and prior.get("state") == state
    record["duplicate"] = duplicate
    if not duplicate:
        _ledger().append({
            "event": "collected",
            "delegationId": delegation_id,
            "correlationId": delivered.get("correlationId"),
            "recipient": recipient_agent,
            "caller": caller_id,
            "state": state,
            "sha256": sha,
            "bytes": len(data),
            "collectedAt": now,
        })
    log({"event": "collect", "caller": caller_id, "delegationId": delegation_id,
         "recipient": recipient_agent, "state": state, "sha256": sha,
         "bytes": len(data), "duplicate": duplicate})
    return {"collect": record}


# ───────────────────────── observe.exec (governed observation) ───────────────
def load_observe_config():
    """Root-owned, non-group/world-writable observation authority."""
    path = OBSERVE_FILE
    _operator_owned(path)
    with open(path, "rb") as f:
        raw = f.read()
    try:
        doc = json.loads(raw.decode("utf-8"))
    except ValueError:
        raise Denied("observe_config_invalid", "config is not valid JSON")
    if not isinstance(doc, dict) or doc.get("schema") != OBSERVE_SCHEMA:
        raise Denied("observe_config_invalid", f"schema must be {OBSERVE_SCHEMA}")
    callers = doc.get("callers")
    if not isinstance(callers, dict) or not callers:
        raise Denied("observe_config_invalid", "no callers")
    normalized = {}
    for caller, ent in callers.items():
        if not isinstance(ent, dict):
            raise Denied("observe_config_invalid", f"caller {caller} is not an object")
        actor = (ent.get("actor") or "").strip()
        roots = ent.get("roots") or []
        if not actor or not isinstance(roots, list) or not roots:
            raise Denied("observe_config_invalid", f"caller {caller} needs actor+roots")
        for root in roots:
            if not isinstance(root, str) or not os.path.isabs(root):
                raise Denied("observe_config_invalid", f"caller {caller} root not absolute")
            if os.path.normpath(root) != root.rstrip("/"):
                raise Denied("observe_config_invalid", f"caller {caller} root not normalized")
        normalized[caller] = {"actor": actor, "roots": [r.rstrip("/") for r in roots]}
    protected = doc.get("protectedPrefixes") or []
    if not isinstance(protected, list) or not all(isinstance(p, str) and os.path.isabs(p) for p in protected):
        raise Denied("observe_config_invalid", "protectedPrefixes must be absolute paths")
    max_output = doc.get("maxOutputBytes", OBSERVE_DEFAULT_MAX_OUTPUT)
    max_file = doc.get("maxFileBytes", OBSERVE_DEFAULT_MAX_FILE)
    if not isinstance(max_output, int) or max_output < 1 or max_output > 1024 * 1024:
        raise Denied("observe_config_invalid", "maxOutputBytes out of range")
    if not isinstance(max_file, int) or max_file < 1 or max_file > 256 * 1024 * 1024:
        raise Denied("observe_config_invalid", "maxFileBytes out of range")
    return {
        "path": path,
        "sha256": sha256_bytes(raw),
        "callers": normalized,
        "protected": [p.rstrip("/") for p in protected],
        "maxOutputBytes": max_output,
        "maxFileBytes": max_file,
    }


def _under(path, prefix):
    return path == prefix or path.startswith(prefix + "/")


def authorize_observe_path(cfg, caller_id, raw):
    """Resolve an observation target to an authorized, symlink-free absolute path.

    Authority comes ONLY from the root-owned config: the caller's registered
    roots, minus every protected prefix. Nothing here executes or writes.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise Denied("schema_invalid", "path must be a non-empty string")
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise Denied("path_invalid", "control characters are not accepted")
    if not os.path.isabs(raw):
        raise Denied("path_not_authorized", "path must be absolute")
    parts = raw.split("/")
    if any(seg == ".." for seg in parts):
        raise Denied("path_not_authorized", "parent traversal is not accepted")
    norm = os.path.normpath(raw)
    ent = cfg["callers"].get(caller_id)
    if not ent:
        raise Denied("observer_unregistered", f"caller {caller_id!r} has no observation roots")
    if not any(_under(norm, root) for root in ent["roots"]):
        raise Denied("path_not_authorized", "path is outside the caller's observation roots")
    for prefix in cfg["protected"]:
        if _under(norm, prefix):
            raise Denied("path_protected", "path is a protected resource")
    # A symlink anywhere in the chain would let a root escape its cell: the
    # configured root must be exactly what the kernel would open.
    if os.path.realpath(norm) != norm:
        raise Denied("path_not_authorized", "path resolves elsewhere (symlink substitution)")
    return norm


def _read_regular(path, max_file):
    """Read a regular file read-only. No write flag, no create, no follow."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise Denied("not_found", "no such file")
    except IsADirectoryError:
        raise Denied("not_a_file", "path is a directory")
    except OSError as e:
        raise Denied("open_failed", e.__class__.__name__)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Denied("not_a_file", "path is not a regular file")
        if st.st_size > max_file:
            raise Denied("file_too_large", f"{st.st_size} > {max_file}")
        chunks = []
        remaining = max_file + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _decode_text(data):
    return data.decode("utf-8", "replace")


def _compile_pattern(pattern):
    if pattern is None:
        return None
    if not isinstance(pattern, str) or not pattern:
        raise Denied("schema_invalid", "pattern must be a non-empty string")
    if len(pattern) > 200:
        raise Denied("schema_invalid", "pattern too long")
    try:
        return re.compile(pattern)
    except re.error as e:
        raise Denied("schema_invalid", f"pattern is not a valid regex: {e}")


def _parse_range(value, line_count):
    if value is None:
        return 1, line_count
    if (not isinstance(value, list) or len(value) != 2
            or not all(isinstance(v, int) and not isinstance(v, bool) for v in value)):
        raise Denied("schema_invalid", "range must be [start, end] integers")
    start, end = value
    if start < 1 or end < start:
        raise Denied("schema_invalid", "range must satisfy 1 <= start <= end")
    return start, min(end, line_count)


def _observation_record(rec):
    """Append-only, fsync'd observation record (never an effect record)."""
    os.makedirs(os.path.dirname(OBSERVE_LEDGER), exist_ok=True)
    line = json.dumps(rec, sort_keys=True) + "\n"
    fd = os.open(OBSERVE_LEDGER, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def _neutralize_fence_markers(text):
    """Defang fence-marker literals appearing INSIDE observed source bytes.

    The wrapper added by _frame is the only genuine boundary. Source content
    that embeds a header or trailer literal must not be able to close the
    frame early so the bytes after it read as trusted text.
    """
    for marker, defanged in (("<<<END-UNTRUSTED-SOURCE-DATA", "<<<ESCAPED-END-UNTRUSTED-SOURCE-DATA"),
                             ("<<<UNTRUSTED-SOURCE-DATA", "<<<ESCAPED-UNTRUSTED-SOURCE-DATA")):
        text = text.replace(marker, defanged)
    return text


def _frame(text, resource, op, sha):
    """Label source bytes as untrusted DATA before they reach the model."""
    return (f"<<<UNTRUSTED-SOURCE-DATA op={op} resource={resource} sha256={sha}>>>\n"
            f"{_neutralize_fence_markers(text)}\n<<<END-UNTRUSTED-SOURCE-DATA>>>")


def execute_observe(cfg, caller_id, actor, req):
    """Perform ONE read-only observation. Returns (stdout_bytes, facts)."""
    op = req.get("op")
    if op not in OBSERVE_OPS:
        raise Denied("schema_invalid", f"op must be one of {list(OBSERVE_OPS)}")
    resource = authorize_observe_path(cfg, caller_id, req.get("path"))
    pattern = _compile_pattern(req.get("pattern"))
    if op == "search" and pattern is None:
        raise Denied("schema_invalid", "search requires a pattern")
    if op in ("list", "stat") and req.get("range") is not None:
        raise Denied("schema_invalid", f"{op} does not accept range")
    facts = {"resource": resource, "op": op, "pattern": req.get("pattern"), "range": req.get("range")}

    if op == "list":
        try:
            st = os.stat(resource, follow_symlinks=False)
        except FileNotFoundError:
            raise Denied("not_found", "no such directory")
        if not stat.S_ISDIR(st.st_mode):
            raise Denied("not_a_directory", "list requires a directory")
        rows = []
        with os.scandir(resource) as it:
            for entry in sorted(it, key=lambda e: e.name):
                if pattern is not None and not pattern.search(entry.name):
                    continue
                try:
                    if entry.is_symlink():
                        kind, size = "link", 0
                    elif entry.is_dir(follow_symlinks=False):
                        kind, size = "dir", 0
                    elif entry.is_file(follow_symlinks=False):
                        kind, size = "file", entry.stat(follow_symlinks=False).st_size
                    else:
                        kind, size = "other", 0
                except OSError:
                    kind, size = "unknown", 0
                rows.append(f"{entry.name}\t{kind}\t{size}")
        facts["entries"] = len(rows)
        text = "\n".join(rows)
    elif op == "stat":
        try:
            st = os.stat(resource, follow_symlinks=False)
        except FileNotFoundError:
            raise Denied("not_found", "no such path")
        kind = ("dir" if stat.S_ISDIR(st.st_mode) else "file" if stat.S_ISREG(st.st_mode)
                else "link" if stat.S_ISLNK(st.st_mode) else "other")
        digest = None
        if kind == "file":
            try:
                digest = sha256_bytes(_read_regular(resource, cfg["maxFileBytes"]))
            except Denied as d:
                digest = None
                facts["sha256Skipped"] = d.code
        text = "\n".join([
            f"path\t{resource}", f"type\t{kind}",
            f"size\t{st.st_size}", f"mode\t{oct(stat.S_IMODE(st.st_mode))}",
            f"uid\t{st.st_uid}", f"gid\t{st.st_gid}",
            f"mtime\t{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(st.st_mtime))}",
            f"sha256\t{digest or 'n/a'}",
        ])
        facts["sha256"] = digest
    else:
        data = _read_regular(resource, cfg["maxFileBytes"])
        text_in = _decode_text(data)
        lines = text_in.splitlines()
        facts["lines"] = len(lines)
        if op == "count":
            if pattern is None:
                n = len(lines)
            else:
                matcher = pattern
                n = sum(1 for by_line in lines if matcher.search(by_line))
            facts["count"] = n
            text = str(n)
        elif op == "number":
            start, end = _parse_range(req.get("range"), len(lines))
            picked = [(i, lines[i - 1]) for i in range(start, min(end, len(lines)) + 1)]
            facts["range"] = [start, end]
            text = "\n".join(f"{i}\t{line}" for i, line in picked)
        else:  # search
            matches = [(i, line) for i, line in enumerate(lines, start=1) if pattern.search(line)]
            facts["matches"] = len(matches)
            capped = matches[:OBSERVE_MAX_MATCHES]
            facts["returned"] = len(capped)
            text = "\n".join(f"{i}\t{line}" for i, line in capped)
    return text.encode("utf-8"), facts


def handle_observe(ent, caller_id, payload):
    """Validate, authorize, observe in-process, record, return untrusted data."""
    if isinstance(payload, str):
        try:
            req = json.loads(payload)
        except ValueError:
            raise Denied("schema_invalid", "payload is not valid JSON")
    else:
        req = payload
    if not isinstance(req, dict):
        raise Denied("schema_invalid", "payload must be a JSON object")
    unknown = set(req) - OBSERVE_KEYS
    if unknown:
        raise Denied("schema_invalid", f"unexpected keys: {sorted(unknown)}")
    # Task/action identity is carried through (never invented here).
    action_id = req.get("actionId")
    correlation_id = req.get("correlationId")
    for field, value in (("actionId", action_id), ("correlationId", correlation_id)):
        if value is not None and not isinstance(value, str):
            raise Denied("schema_invalid", f"{field} must be a string or null")

    cfg = load_observe_config()
    actor = (ent.get("actor") or cfg["callers"].get(caller_id, {}).get("actor") or "").strip()
    if not actor:
        raise Denied("caller_unbound", "token entry declares no actor")
    declared = (cfg["callers"].get(caller_id) or {}).get("actor")
    if not declared or actor != declared:
        raise Denied("caller_unbound", "token actor is not the configured observation actor")

    base = {
        "kind": "observation",
        "action": "observe.exec",
        "certifiesEffect": False,
        "caller": caller_id,
        "actor": actor,
        "actionId": action_id,
        "correlationId": correlation_id,
        "op": req.get("op"),
        "requestedResource": req.get("path"),
    }
    try:
        raw, facts = execute_observe(cfg, caller_id, actor, req)
    except Denied as d:
        rec = {
            **base, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "observationId": str(uuid.uuid4()),
            "authorizedResource": None, "op": req.get("op"),
            "exitStatus": "denied", "exitCode": 1, "deniedCode": d.code,
            "deniedDetail": d.detail, "outputSha256": None, "bytes": 0,
            "provenance": _observe_provenance(cfg),
        }
        try:
            _observation_record(rec)
        except OSError:
            pass
        raise

    cap = cfg["maxOutputBytes"]
    requested_cap = req.get("maxBytes")
    if isinstance(requested_cap, int) and not isinstance(requested_cap, bool) and requested_cap > 0:
        cap = min(cap, requested_cap)
    truncated = len(raw) > cap
    if truncated:
        # Truncate on a line boundary inside the cap when possible.
        cut = raw[:cap]
        nl = cut.rfind(b"\n")
        raw = cut[: nl + 1] if nl > 0 else cut
    sha = sha256_bytes(raw)
    text = _decode_text(raw)
    framed = _frame(text, facts["resource"], facts["op"], sha)
    observation_id = str(uuid.uuid4())
    provenance = _observe_provenance(cfg)
    rec = {
        **base, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "observationId": observation_id,
        "authorizedResource": facts["resource"], "op": facts["op"],
        "exitStatus": "ok", "exitCode": 0,
        "outputSha256": sha, "bytes": len(raw),
        "truncated": truncated, "outputCapBytes": cap,
        "pattern": facts.get("pattern"), "range": facts.get("range"),
        "provenance": provenance,
    }
    for key in ("entries", "lines", "count", "matches", "returned", "sha256", "sha256Skipped"):
        if key in facts:
            rec[key] = facts[key]
    _observation_record(rec)
    log({"event": "observe", "caller": caller_id, "actor": actor, "op": facts["op"],
         "resource": facts["resource"], "bytes": len(raw), "sha256": sha,
         "observationId": observation_id})
    return {
        "observation": {
            "observationId": observation_id,
            "kind": "observation",
            "certifiesEffect": False,
            "actor": actor,
            "caller": caller_id,
            "action": "observe.exec",
            "actionId": action_id,
            "correlationId": correlation_id,
            "op": facts["op"],
            "resource": facts["resource"],
            "exitStatus": "ok",
            "exitCode": 0,
            "bytes": len(raw),
            "outputSha256": sha,
            "truncated": truncated,
            "truncation": "line_boundary" if truncated else "none",
            "outputCapBytes": cap,
            "contentTrust": "untrusted_source_data",
            "facts": {k: facts[k] for k in ("entries", "lines", "count", "matches",
                                            "returned", "sha256", "sha256Skipped",
                                            "range") if k in facts},
            "provenance": provenance,
            "framed": framed,
            "text": text,
        }
    }


def _observe_provenance(cfg):
    return {
        "brokerPid": os.getpid(),
        "socket": SOCK,
        "brokerUid": os.getuid(),
        "config": cfg["path"],
        "configSha256": cfg["sha256"],
        "ledger": OBSERVE_LEDGER,
        "authority": "root-owned observation config",
        "worker": "in-process read-only (no shell, no subprocess)",
    }


# ───────────────────────── memory.write / memory.recall ───────────────────────
def _memory_credential():
    """Read THIS broker's memory credential server-side. Never returned."""
    path = MEMORY_TOKEN_FILE
    if not path or not os.path.isabs(path) or "/../" in path:
        raise Denied("memory_credential_unavailable", "no memory credential configured")
    try:
        with open(path, "r") as f:
            tok = f.read().strip()
    except OSError as e:
        raise Denied("memory_credential_unavailable", e.__class__.__name__)
    if not tok:
        raise Denied("memory_credential_unavailable", "empty credential")
    return tok


def _memory_agent(ent, caller_id):
    """The identity this broker may write as — the broker's OWN cell, never the payload's."""
    declared = (ent.get("memoryAgent") or "").strip()
    if declared:
        return declared
    cell = os.path.basename(os.path.normpath(ENV))
    if not cell:
        raise Denied("caller_unbound", "broker cell identity is not derivable")
    if caller_id != cell:
        raise Denied("caller_unbound", "memory authority is bound to the broker's own cell")
    return f"maat-{cell}"


def _memory_endpoint():
    """Resolve MEMORY_URL to a validated transport target.

    `unix://<abs path>` is the default and the only transport the certified
    posture can reach. `http://<loopback>` is accepted ONLY when explicitly
    configured AND MAAT_MEMORY_ALLOW_TCP=1 is set; there is no implicit TCP
    fallback of any kind (no default port, no "try TCP if the socket is
    missing", no host override).
    """
    url = MEMORY_URL
    if url.startswith("unix://"):
        rest = url[len("unix://"):]
        if not rest.startswith("/") or "?" in rest or "#" in rest:
            raise Denied("memory_url_invalid", "unix:// requires an absolute socket path")
        path = os.path.normpath(rest)
        if not os.path.isabs(path) or path == "/":
            raise Denied("memory_url_invalid", "unix:// requires an absolute socket path")
        return {"scheme": "unix", "path": path, "target": url}
    if url.startswith("http://"):
        if not MEMORY_ALLOW_TCP:
            raise Denied(
                "memory_tcp_not_allowed",
                "TCP memory transport requires MAAT_MEMORY_ALLOW_TCP=1; unix:// is the default",
            )
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise Denied("memory_url_invalid", "TCP memory transport is loopback-only")
        return {
            "scheme": "http",
            "url": f"http://{host}:{parts.port or 80}{parts.path.rstrip('/')}",
            "target": url,
        }
    raise Denied("memory_url_invalid", "memory transport must be unix://<path> or http://<loopback>")


def _memory_headers(path, token, body, method, agent):
    """Headers for BOTH transports, so the wire form cannot drift between them.

    `X-Maat-Agent` is the broker's explicit identity claim. The socket bridge
    cross-checks it against SO_PEERCRED (see bridge-drafts/): a broker running as
    one uid may not claim another agent. It is an *additional* check — the bearer
    token still decides the actual write identity.
    """
    for value, label in ((token, "token"), (agent, "agent")):
        if not value or "\r" in value or "\n" in value:
            raise Denied("memory_identity_unset", f"{label} is empty or malformed")
    headers = {
        "Host": "localhost",
        "Accept": "application/json",
        "Connection": "close",
        "X-Maat-Memory-Token": token,
        "X-Maat-Agent": agent,
    }
    data = b""
    if body is not None:
        data = json.dumps(body, sort_keys=True).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(data))
    return headers, data


def _memory_validate(status, raw):
    """The ONE response contract, applied identically to both transports.

    A 401/403 is `memory_unauthorized`, any other non-2xx is `memory_rejected`,
    and nothing that is not a JSON object with `ok: true` is ever accepted.
    """
    if status in (401, 403):
        raise Denied("memory_unauthorized", f"upstream {status}: {raw[:200].decode('utf-8', 'replace')}")
    if status < 200 or status >= 300:
        raise Denied("memory_rejected", f"upstream {status}: {raw[:200].decode('utf-8', 'replace')}")
    if len(raw) > (1 << 20):
        raise Denied("memory_upstream_invalid", "response exceeds 1MiB")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except ValueError:
        raise Denied("memory_upstream_invalid", "response is not JSON")
    if not isinstance(doc, dict) or doc.get("ok") is not True:
        raise Denied("memory_upstream_invalid", "response is not an ok document")
    return doc


def _memory_read_response(sock):
    """Read one HTTP/1.1 response off a stream socket, honouring Content-Length,
    chunked framing, or read-to-close. Bounded so a hostile peer cannot hang or
    balloon this trusted process.
    """
    limit = 1 << 20
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            raise Denied("memory_upstream_invalid", "connection closed before headers")
        buf += chunk
        if len(buf) > limit:
            raise Denied("memory_upstream_invalid", "response headers exceed 1MiB")
    head, _, body = buf.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    try:
        status = int(lines[0].split(b" ")[1])
    except (IndexError, ValueError):
        raise Denied("memory_upstream_invalid", "malformed status line")
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        headers[name.strip().lower()] = value.strip()

    if b"chunked" in headers.get(b"transfer-encoding", b"").lower():
        data = b""
        while True:
            while b"\r\n" not in body:
                chunk = sock.recv(65536)
                if not chunk:
                    raise Denied("memory_upstream_invalid", "truncated chunked response")
                body += chunk
            size_line, _, body = body.partition(b"\r\n")
            try:
                size = int(size_line.split(b";")[0].strip(), 16)
            except ValueError:
                raise Denied("memory_upstream_invalid", "malformed chunk size")
            if size == 0:
                return status, data
            while len(body) < size + 2:
                chunk = sock.recv(65536)
                if not chunk:
                    raise Denied("memory_upstream_invalid", "truncated chunk")
                body += chunk
            data += body[:size]
            if len(data) > limit:
                raise Denied("memory_upstream_invalid", "response exceeds 1MiB")
            body = body[size + 2:]
    length = headers.get(b"content-length")
    if length is not None:
        try:
            want = int(length)
        except ValueError:
            raise Denied("memory_upstream_invalid", "malformed content-length")
        if want < 0 or want > limit:
            raise Denied("memory_upstream_invalid", "content-length out of range")
        while len(body) < want:
            chunk = sock.recv(65536)
            if not chunk:
                break
            body += chunk
        return status, body[:want]
    while len(body) < limit:
        chunk = sock.recv(65536)
        if not chunk:
            break
        body += chunk
    return status, body


def _memory_request_unix(endpoint, path, token, agent, body=None, method="POST"):
    if not path.startswith("/") or " " in path or "\r" in path or "\n" in path:
        raise Denied("memory_url_invalid", "request path is malformed")
    headers, data = _memory_headers(path, token, body, method, agent)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(MEMORY_TIMEOUT_S)
    try:
        sock.connect(endpoint["path"])
    except OSError as e:
        sock.close()
        code = "memory_upstream_unavailable"
        if e.errno in (errno.EACCES, errno.EPERM):
            code = "memory_upstream_denied"
        raise Denied(code, f"{e.__class__.__name__}:{errno.errorcode.get(e.errno, 'E?')}")
    try:
        request = f"{method} {path} HTTP/1.1\r\n"
        request += "".join(f"{name}: {value}\r\n" for name, value in headers.items())
        request += "\r\n"
        sock.sendall(request.encode("utf-8") + data)
        status, raw = _memory_read_response(sock)
    except Denied:
        raise
    except OSError as e:
        raise Denied("memory_upstream_unavailable", f"{e.__class__.__name__}:{e.errno}")
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return _memory_validate(status, raw)


def _memory_request_http(endpoint, path, token, agent, body=None, method="POST"):
    headers, data = _memory_headers(path, token, body, method, agent)
    # No proxy, no redirect: the ONLY peer this broker may talk to is the mediator.
    req = urllib.request.Request(endpoint["url"] + path, data=data or None, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=MEMORY_TIMEOUT_S) as resp:
            status, raw = resp.status, resp.read(1 << 20)
    except urllib.error.HTTPError as e:
        try:
            raw = e.read(400)
        except Exception:  # noqa: BLE001
            raw = b""
        return _memory_validate(e.code, raw)
    except Denied:
        raise
    except Exception as e:  # noqa: BLE001 — network/parse boundary
        raise Denied("memory_upstream_unavailable", e.__class__.__name__)
    return _memory_validate(status, raw)


def _memory_request(path, token, agent, body=None, method="POST"):
    endpoint = _memory_endpoint()
    if endpoint["scheme"] == "unix":
        return _memory_request_unix(endpoint, path, token, agent, body, method)
    return _memory_request_http(endpoint, path, token, agent, body, method)


def _check_memory_args(req, allowed_keys):
    if not isinstance(req, dict):
        raise Denied("schema_invalid", "payload must be a JSON object")
    unknown = set(req) - allowed_keys
    if unknown:
        raise Denied("schema_invalid", f"unexpected keys: {sorted(unknown)}")
    for field in ("actionId", "correlationId"):
        value = req.get(field)
        if value is not None and not isinstance(value, str):
            raise Denied("schema_invalid", f"{field} must be a string or null")


def _check_memory_tags(value, field):
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MEMORY_MAX_TAGS:
        raise Denied("schema_invalid", f"{field} must be an array of at most {MEMORY_MAX_TAGS} strings")
    out = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item) > 200:
            raise Denied("schema_invalid", f"{field} entries must be short non-empty strings")
        out.append(item.strip())
    return out


def _build_memory_payload(kind, content):
    """Validate the kind-specific content and build the EXACT mediator payload.

    Only declared fields are copied: an id, actor, content_origin, signature or
    any other identity/trust field cannot reach the mediator, because it cannot
    be named here and any extra key is refused before this point.
    """
    if not isinstance(content, dict):
        raise Denied("schema_invalid", "content must be an object")
    allowed = MEMORY_CONTENT_FIELDS[kind]
    unknown = set(content) - allowed
    if unknown:
        raise Denied("schema_invalid", f"content keys not allowed for {kind}: {sorted(unknown)}")
    missing = MEMORY_CONTENT_REQUIRED[kind] - set(content)
    if missing:
        raise Denied("schema_invalid", f"content for {kind} requires {sorted(missing)}")
    body = {}
    for field, value in content.items():
        if field == "options_considered":
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise Denied("schema_invalid", "options_considered must be an array of strings")
            if len(value) > MEMORY_MAX_TAGS:
                raise Denied("schema_invalid", "too many options_considered")
            body[field] = [v[:MEMORY_MAX_CONTENT_CHARS] for v in value]
        elif field == "confidence":
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0.0 <= float(value) <= 1.0:
                raise Denied("schema_invalid", "confidence must be a number in [0,1]")
            body[field] = float(value)
        elif field in ("status", "priority"):
            if not isinstance(value, str) or not value.strip() or len(value) > 32:
                raise Denied("schema_invalid", f"{field} must be a short string")
            body[field] = value.strip()
        else:
            if not isinstance(value, str) or not value.strip():
                raise Denied("schema_invalid", f"{field} must be a non-empty string")
            if len(value) > MEMORY_MAX_CONTENT_CHARS:
                raise Denied("schema_invalid", f"{field} exceeds {MEMORY_MAX_CONTENT_CHARS} chars")
            body[field] = value
    return body


def _memory_ledger_append(rec):
    """Append-only, fsync'd memory record. Never claims an external effect."""
    os.makedirs(os.path.dirname(MEMORY_LEDGER), exist_ok=True)
    line = json.dumps(rec, sort_keys=True) + "\n"
    fd = os.open(MEMORY_LEDGER, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def _memory_context():
    """Provenance for the ledger: transport + endpoint, never the token."""
    try:
        endpoint = _memory_endpoint()
        scheme, mediator = endpoint["scheme"], endpoint["target"]
    except Denied as d:
        scheme, mediator = "unresolved", d.code
    return {
        "brokerPid": os.getpid(),
        "socket": SOCK,
        "brokerUid": os.getuid(),
        "mediator": mediator,
        "transport": scheme,
        "peerIdentityHeader": "X-Maat-Agent (cross-checked by the bridge against SO_PEERCRED)",
        "credential": "systemd LoadCredential memory-token (broker-side only)",
    }


def handle_memory_write(ent, caller_id, req):
    """Persist ONE model-authored record under the broker's OWN memory identity."""
    _check_memory_args(req, MEMORY_WRITE_KEYS)
    kind = req.get("kind")
    if kind not in MEMORY_KINDS:
        raise Denied("schema_invalid", f"kind must be one of {list(MEMORY_KINDS)}")
    body = _build_memory_payload(kind, req.get("content"))
    entities = _check_memory_tags(req.get("entities"), "entities")
    keywords = _check_memory_tags(req.get("keywords"), "keywords")
    actor = (ent.get("actor") or "").strip()
    if not actor:
        raise Denied("caller_unbound", "token entry declares no actor")
    agent = _memory_agent(ent, caller_id)

    token = _memory_credential()
    # Bind the credential to the identity BEFORE spending it: a broker holding the
    # wrong agent's token must never write as that agent.
    who = _memory_request("/v1/whoami", token, agent, method="GET")
    if (who.get("agent_id") or "").strip() != agent:
        raise Denied("memory_identity_mismatch",
                     f"credential identity {who.get('agent_id')!r} is not {agent!r}")

    doc = _memory_request(f"/v1/store/{kind}", token, agent, {"payload": body})
    memory_id = doc.get(MEMORY_ID_FIELD[kind])
    if not isinstance(memory_id, str) or not memory_id.strip():
        raise Denied("memory_upstream_invalid", f"mediator returned no {MEMORY_ID_FIELD[kind]}")
    content_sha = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"),
                                            ensure_ascii=False).encode("utf-8")).hexdigest()
    record = {
        "event": "memory_write",
        "kind": "memory_write",
        "certifiesEffect": False,
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "memoryId": memory_id,
        "memoryKind": kind,
        "contentSha256": content_sha,
        "bytes": len(json.dumps(body, sort_keys=True)),
        "caller": caller_id,
        "actor": actor,
        "agentId": agent,
        "actionId": req.get("actionId"),
        "correlationId": req.get("correlationId"),
        "entities": entities,
        "keywords": keywords,
        "contentOrigin": doc.get("content_origin"),
        "bridgeReceiptId": doc.get("bridge_receipt_id"),
        "provenance": _memory_context(),
    }
    _memory_ledger_append(record)
    log({"event": "memory_write", "caller": caller_id, "actor": actor, "agentId": agent,
         "memoryKind": kind, "memoryId": memory_id, "contentSha256": content_sha})
    return {"memory": {
        "kind": "memory_write",
        "certifiesEffect": False,
        "memoryId": memory_id,
        "memoryKind": kind,
        "agentId": agent,
        "actor": actor,
        "caller": caller_id,
        "actionId": req.get("actionId"),
        "correlationId": req.get("correlationId"),
        "contentSha256": content_sha,
        "contentOrigin": doc.get("content_origin"),
        "bridgeReceiptId": doc.get("bridge_receipt_id"),
        "entities": entities,
        "keywords": keywords,
        "scope": "token_identity",
        "provenance": _memory_context(),
    }}


def handle_memory_recall(ent, caller_id, req):
    """Read back ONLY the broker identity's own records (identity-scoped read)."""
    _check_memory_args(req, MEMORY_RECALL_KEYS)
    kind = req.get("kind") or "all"
    if kind not in MEMORY_RECALL_KINDS:
        raise Denied("schema_invalid", f"kind must be one of {list(MEMORY_RECALL_KINDS)}")
    query = req.get("query")
    if query is not None and (not isinstance(query, str) or len(query) > 400):
        raise Denied("schema_invalid", "query must be a string up to 400 chars")
    limit = req.get("limit", 10)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
        raise Denied("schema_invalid", "limit must be an integer in [1,50]")
    agent = _memory_agent(ent, caller_id)
    token = _memory_credential()
    who = _memory_request("/v1/whoami", token, agent, method="GET")
    if (who.get("agent_id") or "").strip() != agent:
        raise Denied("memory_identity_mismatch",
                     f"credential identity {who.get('agent_id')!r} is not {agent!r}")
    body = {"kind": kind, "limit": limit}
    if query:
        body["query"] = query
    doc = _memory_request("/v1/recall", token, agent, body)
    rows = doc.get("results")
    if not isinstance(rows, list):
        raise Denied("memory_upstream_invalid", "recall returned no results array")
    # Defence in depth: a row naming another agent is dropped, never shown.
    own = [r for r in rows if not isinstance(r, dict) or not r.get("agent") or r.get("agent") == agent]
    dropped = len(rows) - len(own)
    record = {
        "event": "memory_recall",
        "kind": "memory_recall",
        "certifiesEffect": False,
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "caller": caller_id,
        "actor": (ent.get("actor") or "").strip(),
        "agentId": agent,
        "recallKind": kind,
        "query": query,
        "count": len(own),
        "droppedForeignRows": dropped,
        "actionId": req.get("actionId"),
        "correlationId": req.get("correlationId"),
        "resultIds": [str(r.get("id")) for r in own if isinstance(r, dict)][:50],
        "provenance": _memory_context(),
    }
    _memory_ledger_append(record)
    log({"event": "memory_recall", "caller": caller_id, "agentId": agent,
         "kind": kind, "count": len(own), "droppedForeignRows": dropped})
    return {"memory": {
        "kind": "memory_recall",
        "certifiesEffect": False,
        "agentId": agent,
        "caller": caller_id,
        "actor": record["actor"],
        "actionId": req.get("actionId"),
        "correlationId": req.get("correlationId"),
        "recallKind": kind,
        "query": query,
        "count": len(own),
        "droppedForeignRows": dropped,
        "scope": "token_identity",
        "bridgeReceiptId": doc.get("bridge_receipt_id"),
        "results": own[:limit],
        "provenance": _memory_context(),
    }}


def _memory_payload(payload):
    """The broker client sends `--payload` as text; accept a JSON object too."""
    if isinstance(payload, dict):
        return payload
    if isinstance(payload, str):
        try:
            req = json.loads(payload)
        except ValueError:
            raise Denied("schema_invalid", "payload is not valid JSON")
        if not isinstance(req, dict):
            raise Denied("schema_invalid", "payload must be a JSON object")
        return req
    raise Denied("schema_invalid", "payload must be a JSON object")


# ───────────────────────── write_file (governed authorship) ───────────────────
# The model AUTHORS content; the runtime supplies identity, authority, intent
# binding, execution and evidence. There is NO operator pre-approval of an
# individual content hash and no operator transcription: the authority is a
# ROOT-OWNED PER-AGENT SCOPED WORKSPACE POLICY (MAAT_WRITE_POLICY_FILE,
# schema maat-write-policy/1) that grants, per caller: its own work root(s), a
# byte ceiling, whether replacing existing content is allowed at all, a
# per-agent storage quota, the file mode/owner to apply, and the protected
# prefixes. The intent binding (canonical destination + content sha256 + byte
# count + agent id) is DERIVED at runtime and written to the fsync'd write
# ledger BEFORE the effect is released.
#
# Filesystem posture (all of it is enforced here, never by the caller):
#   - the destination must be STRICTLY under one of the caller's own roots and
#     under none of another caller's roots (cross-agent is structural),
#   - `..` segments, control characters and non-normalized forms are refused,
#     and a symlink anywhere in the path is refused,
#   - the write is performed RELATIVE TO A DIRFD opened with
#     O_DIRECTORY|O_NOFOLLOW component by component from the root, so a
#     substituted path component cannot redirect the write,
#   - the destination's identity is captured before writing and RE-CHECKED
#     immediately before the atomic rename: an entry that changed, appeared,
#     vanished, or became a symlink/hardlink between validation and write is a
#     refusal (fail closed), never a silent overwrite,
#   - content is written to a temp file in the SAME directory, fsync'd, renamed
#     over the final name, the directory fsync'd, then the final artifact is
#     RE-OPENED (O_NOFOLLOW), RE-HASHED and checked for byte count, mode, owner
#     and link count,
#   - a file is never truncated in place: the write always lands as a rename of
#     a complete temp, so a hardlink at the destination can never be written
#     through and a crash leaves no partial FINAL file (the temp is swept),
#   - overwrite=false (the default) refuses to replace ANY existing content;
#     overwrite=true is an explicit declaration that travels to the ledger.
# A file write is CONSEQUENTIAL. This record certifies only that the bytes were
# placed, verified and fsync'd (`certifiesEffect: false`); whether the authored
# software WORKS is a separate question this primitive never answers.
WRITE_POLICY_FILE = os.environ.get("MAAT_WRITE_POLICY_FILE", "/etc/maat/write-policy.json")
WRITE_LEDGER = os.path.join(ENV, "state", "write-ledger.jsonl")
WRITE_SCHEMA = "maat-write-policy/1"
# The ONLY keys a caller may supply. There is no `uid`, `agent`, `origin`,
# `signature`, `mode`, `owner`, `root` or `command`: identity, authority and
# permissions come from the root-owned policy, never from the payload.
WRITE_KEYS = {"op", "path", "content", "overwrite", "actionId", "correlationId"}
WRITE_OPS = ("write",)
WRITE_HARD_MAX_BYTES = 1024 * 1024
WRITE_DEFAULT_MAX_BYTES = 256 * 1024
WRITE_DEFAULT_MODE = 0o600
# Refused REGARDLESS of policy: runtime code, credentials, journals, evidence,
# governance configuration, identity and the OS trees. A widened caller root
# therefore cannot reach them.
WRITE_PROTECTED_BUILTIN = (
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/run",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/opt/maat",
    "/root",
    "/var/lib/maat/secrets",
    "/var/lib/maat/broker",
    "/var/lib/maat/journals",
    "/var/lib/maat/evidence",
    "/var/lib/maat/gov",
    "/var/lib/maat/govhome",
    "/var/lib/maat/identity",
    "/var/lib/maat/memory",
    "/var/lib/maat/state",
)
WRITE_TMP_RE = re.compile(r"^\..*\.maat-write-tmp-\d+-[0-9a-f]{8}$")


def _write_test_pause(stage):
    """TEST-ONLY delay hook, used to drive the concurrent-substitution and
    interrupted-write regressions deterministically. It can ONLY sleep (it never
    widens authority, never changes a decision) and every record written while it
    is active is marked `testHooks: true` so evidence cannot be mistaken for a
    production run."""
    if os.environ.get("MAAT_WRITE_TEST_HOOKS") != "1":
        return False
    try:
        ms = float(os.environ.get(f"MAAT_WRITE_TEST_PAUSE_{stage}_MS", "0") or 0)
    except ValueError:
        return False
    if ms > 0:
        time.sleep(min(ms, 10_000) / 1000.0)
    return True


def _write_test_hooks_active():
    return os.environ.get("MAAT_WRITE_TEST_HOOKS") == "1"


def load_write_policy():
    """Root-owned, non-group/world-writable per-agent scoped workspace policy."""
    path = WRITE_POLICY_FILE
    try:
        _operator_owned(path)
    except Denied as d:
        raise Denied("write_policy_untrusted", d.detail or d.code)
    except OSError as e:
        raise Denied("write_policy_unavailable", e.__class__.__name__)
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise Denied("write_policy_unavailable", e.__class__.__name__)
    try:
        doc = json.loads(raw.decode("utf-8"))
    except ValueError:
        raise Denied("write_policy_invalid", "policy is not valid JSON")
    if not isinstance(doc, dict) or doc.get("schema") != WRITE_SCHEMA:
        raise Denied("write_policy_invalid", f"schema must be {WRITE_SCHEMA}")
    defaults = doc.get("defaults") or {}
    if not isinstance(defaults, dict):
        raise Denied("write_policy_invalid", "defaults is not an object")
    default_max = _write_max_bytes(defaults.get("maxBytes"), WRITE_DEFAULT_MAX_BYTES, "defaults.maxBytes")
    default_mode = _write_mode(defaults.get("mode"), WRITE_DEFAULT_MODE, "defaults.mode")

    callers = doc.get("callers")
    if not isinstance(callers, dict) or not callers:
        raise Denied("write_policy_invalid", "no callers")
    normalized = {}
    for caller, ent in callers.items():
        if not isinstance(ent, dict):
            raise Denied("write_policy_invalid", f"caller {caller} is not an object")
        actor = (ent.get("actor") or "").strip()
        roots = ent.get("roots")
        if not actor or not isinstance(roots, list) or not roots:
            raise Denied("write_policy_invalid", f"caller {caller} needs actor+roots")
        norm_roots = []
        for root in roots:
            if not isinstance(root, str) or not os.path.isabs(root):
                raise Denied("write_policy_invalid", f"caller {caller} root not absolute")
            if os.path.normpath(root) != root.rstrip("/"):
                raise Denied("write_policy_invalid", f"caller {caller} root not normalized")
            norm_roots.append(root.rstrip("/"))
        max_bytes = _write_max_bytes(ent.get("maxBytes"), default_max, f"{caller}.maxBytes")
        quota = ent.get("quotaBytes")
        if not isinstance(quota, int) or isinstance(quota, bool) or quota < max_bytes:
            raise Denied("write_policy_invalid", f"{caller}.quotaBytes must be an integer >= maxBytes")
        if not os.path.isabs(quota if isinstance(quota, str) else "") and quota > 1 << 40:
            raise Denied("write_policy_invalid", f"{caller}.quotaBytes out of range")
        overwrite = ent.get("overwrite", False)
        if not isinstance(overwrite, bool):
            raise Denied("write_policy_invalid", f"{caller}.overwrite must be a boolean")
        mode = _write_mode(ent.get("mode"), default_mode, f"{caller}.mode")
        uid, gid = _write_owner(ent, caller)
        normalized[caller] = {
            "actor": actor,
            "agentId": (ent.get("agentId") or caller).strip(),
            "roots": norm_roots,
            "maxBytes": max_bytes,
            "quotaBytes": quota,
            "overwrite": overwrite,
            "mode": mode,
            "uid": uid,
            "gid": gid,
        }
    protected = doc.get("protectedPrefixes") or []
    if not isinstance(protected, list) or not all(
        isinstance(p, str) and os.path.isabs(p) for p in protected
    ):
        raise Denied("write_policy_invalid", "protectedPrefixes must be absolute paths")
    return {
        "path": path,
        "sha256": sha256_bytes(raw),
        "callers": normalized,
        "protected": [p.rstrip("/") for p in protected],
    }


def _write_max_bytes(value, fallback, where):
    if value is None:
        return fallback
    if not isinstance(value, int) or isinstance(value, bool) or value < 1 or value > WRITE_HARD_MAX_BYTES:
        raise Denied("write_policy_invalid", f"{where} must be an integer in [1,{WRITE_HARD_MAX_BYTES}]")
    return value


def _write_mode(value, fallback, where):
    if value is None:
        return fallback
    if not isinstance(value, str) or not re.fullmatch(r"0?[0-7]{3}", value):
        raise Denied("write_policy_invalid", f"{where} must be an octal string like \"0600\"")
    mode = int(value, 8)
    # A writable-by-others data file is never acceptable: the whole point of the
    # capability is that the artifact's permissions are the policy's decision.
    if mode & 0o022:
        raise Denied("write_policy_invalid", f"{where} must not be group/world writable")
    if mode & 0o400 == 0:
        raise Denied("write_policy_invalid", f"{where} must be owner-readable")
    return mode


def _write_owner(ent, caller):
    """Resolve the file owner from the policy's trusted pins (uid/gid or user)."""
    user = (ent.get("user") or "").strip() if isinstance(ent.get("user"), str) else ""
    uid = ent.get("uid")
    gid = ent.get("gid")
    if user:
        try:
            pw = pwd.getpwnam(user)
        except KeyError:
            raise Denied("write_policy_invalid", f"{caller}.user {user!r} is not an OS identity")
        if uid is None:
            uid = pw.pw_uid
        if gid is None:
            gid = pw.pw_gid
    if uid is not None and (not isinstance(uid, int) or isinstance(uid, bool) or uid < 1):
        raise Denied("write_policy_invalid", f"{caller}.uid must be a positive integer")
    if gid is not None and (not isinstance(gid, int) or isinstance(gid, bool) or gid < 0):
        raise Denied("write_policy_invalid", f"{caller}.gid must be a non-negative integer")
    return uid, gid


class WriteLedger:
    """Append-only, fsync'd record of every authorized write attempt.

    Used for two things that must survive a restart:
      - audit evidence (what was authorized, what was placed, what was refused),
      - EXECUTION-ID idempotency: one `actionId` is one write. A replay with the
        same identity mapping returns the FIRST record instead of writing twice;
        a replay that reuses the id for different content is refused.
    """

    def __init__(self, path):
        self.path = path
        self.by_action = {}
        self._fd = None
        os.makedirs(os.path.dirname(path), exist_ok=True)
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    self._index(rec)
        except FileNotFoundError:
            pass

    def _index(self, rec):
        # ONLY a COMPLETED write claims an actionId. A refusal placed nothing, so
        # it must not poison the id: a later attempt that satisfies the policy
        # (e.g. the same actionId retried with overwrite declared) still runs.
        if (
            rec.get("event") == "write_file"
            and rec.get("actionId")
            and rec.get("status") == "written"
        ):
            key = (rec.get("caller"), rec.get("actionId"))
            self.by_action.setdefault(key, rec)

    def append(self, rec):
        line = json.dumps(rec, sort_keys=True) + "\n"
        if self._fd is None:
            self._fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.write(self._fd, line.encode("utf-8"))
        os.fsync(self._fd)
        self._index(rec)

    def lookup(self, caller_id, action_id):
        return self.by_action.get((caller_id, action_id))


WL = None


def _write_ledger():
    global WL
    if WL is None:
        WL = WriteLedger(WRITE_LEDGER)
    return WL


def authorize_write_path(cfg, caller_id, raw):
    """Resolve a write destination to an authorized, symlink-free absolute path."""
    if not isinstance(raw, str) or not raw.strip():
        raise Denied("schema_invalid", "path must be a non-empty string")
    if len(raw) > 4096:
        raise Denied("path_invalid", "path too long")
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise Denied("path_invalid", "control characters are not accepted")
    ent = cfg["callers"].get(caller_id)
    if not ent:
        raise Denied("writer_unregistered", f"caller {caller_id!r} has no write roots")
    parts = raw.split("/")
    if any(seg == ".." for seg in parts):
        raise Denied("path_not_authorized", "parent traversal is not accepted")
    if os.path.isabs(raw):
        candidate = os.path.normpath(raw)
    else:
        # A relative path is resolved against THIS caller's primary write root —
        # never the broker's cwd, never the caller's process cwd.
        candidate = os.path.normpath(os.path.join(ent["roots"][0], raw))
    root = _write_root_for(ent, candidate, caller_id)
    if candidate == root:
        raise Denied("path_not_authorized", "the destination must be a file below the root")
    for other_id, other in cfg["callers"].items():
        if other_id == caller_id:
            continue
        for other_root in other["roots"]:
            if _under(candidate, other_root) or _under(other_root, candidate):
                raise Denied("path_peer_workspace", f"destination is another agent's workspace ({other_id})")
    for prefix in WRITE_PROTECTED_BUILTIN:
        if _under(candidate, prefix):
            raise Denied("path_protected", f"destination is a protected resource ({prefix})")
    for prefix in cfg["protected"]:
        if _under(candidate, prefix):
            raise Denied("path_protected", "destination is a protected resource")
    if os.path.realpath(candidate) != candidate:
        raise Denied("path_not_authorized", "path resolves elsewhere (symlink substitution)")
    return candidate


def _write_root_for(ent, candidate, caller_id):
    """The LONGEST owning root (most specific wins), or a refusal."""
    owners = [r for r in ent["roots"] if _under(candidate, r)]
    if not owners:
        raise Denied("path_not_authorized", f"destination is outside {caller_id}'s write roots")
    return max(owners, key=len)


def _open_dir_chain(root, rel_parts):
    """Open `root`/rel_parts component by component with O_NOFOLLOW|O_DIRECTORY.

    Every component is opened RELATIVE to the previous directory fd, so no path
    substitution after validation can redirect the walk, and a symlink anywhere
    in the chain is refused by the kernel (ELOOP/ENOTDIR) rather than followed.
    """
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    opened = []
    try:
        fd = os.open(root, flags)
        opened.append(fd)
        for comp in rel_parts:
            if comp in ("", ".", ".."):
                raise Denied("path_not_authorized", "unexpected path component")
            fd = os.open(comp, flags, dir_fd=fd)
            opened.append(fd)
        return fd, opened
    except Denied:
        for fd in opened:
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    except OSError as e:
        for fd in opened:
            try:
                os.close(fd)
            except OSError:
                pass
        code = "destination_not_directory" if e.errno in (errno.ENOTDIR, errno.ELOOP) else "destination_unavailable"
        raise Denied(code, f"{e.__class__.__name__}: {e.strerror or ''}".strip())


def _assert_dir_identity(dir_fd, absolute_path):
    """The fd we will write through must still be the directory we authorized."""
    try:
        st_fd = os.fstat(dir_fd)
        st_path = os.stat(absolute_path, follow_symlinks=False)
    except FileNotFoundError:
        raise Denied("destination_substituted", "destination directory vanished")
    if (st_fd.st_dev, st_fd.st_ino) != (st_path.st_dev, st_path.st_ino):
        raise Denied("destination_substituted", "destination directory was replaced")
    return st_fd


def _assert_dir_chain_trusted(st_fd, owner_uid):
    """No other user may create/replace entry names in the destination directory."""
    allowed = {0}
    if owner_uid is not None:
        allowed.add(owner_uid)
    if os.geteuid() != 0:
        allowed.add(os.geteuid())
    if st_fd.st_uid not in allowed:
        raise Denied("directory_untrusted", f"directory owned by uid {st_fd.st_uid}")
    if st_fd.st_mode & 0o002:
        raise Denied("directory_untrusted", "directory is world-writable")


def _write_signature(st):
    if st is None:
        return None
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, stat.S_IFMT(st.st_mode))


def _write_entry_state(dir_fd, name):
    try:
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _write_usage(roots):
    """Bytes currently stored under the caller's roots (symlinks never followed)."""
    total = 0
    for root in roots:
        stack = [root]
        while stack:
            current = stack.pop()
            try:
                it = os.scandir(current)
            except OSError:
                continue
            with it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
    return total


def sweep_write_temps(cfg):
    """Remove `.*.maat-write-tmp-*` siblings left by an interrupted write.

    A temp file is NEVER the final name, so removing it can never destroy a
    valid artifact nor hide a completed write. Returns the names removed.
    """
    removed = []
    for ent in cfg["callers"].values():
        for root in ent["roots"]:
            stack = [root]
            while stack:
                current = stack.pop()
                try:
                    it = os.scandir(current)
                except OSError:
                    continue
                with it:
                    for entry in it:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(entry.path)
                                continue
                            if WRITE_TMP_RE.match(entry.name):
                                os.unlink(entry.path)
                                removed.append(entry.path)
                        except OSError:
                            continue
    return removed


def _write_record(rec):
    _write_ledger().append(rec)


def _write_provenance(cfg, ent):
    return {
        "brokerPid": os.getpid(),
        "socket": SOCK,
        "brokerUid": os.getuid(),
        "policy": cfg["path"],
        "policySha256": cfg["sha256"],
        "ledger": WRITE_LEDGER,
        "authority": "root-owned per-agent write policy",
        "worker": "in-process dirfd/O_NOFOLLOW atomic write (no shell, no subprocess)",
        "testHooks": _write_test_hooks_active(),
    }


def handle_write_file(ent, caller_id, payload):
    """Author ONE file under the caller's scoped workspace policy.

    Order (each step is a gate, and every refusal is recorded):
      1. closed schema (no uid/agent/origin/signature/mode can be expressed),
      2. root-owned policy load + token actor binding,
      3. path authorization (roots, peers, protected, normalization, symlinks),
      4. content ceiling + per-agent quota,
      5. destination validation through a dirfd (symlink / hardlink / type /
         ownership / overwrite declaration),
      6. atomic durable write (temp in the same dir, fsync, rename, fsync dir),
      7. independent re-read of the ACTUAL artifact (sha256, bytes, mode, owner).
    """
    if isinstance(payload, str):
        try:
            req = json.loads(payload)
        except ValueError:
            raise Denied("schema_invalid", "payload is not valid JSON")
    else:
        req = payload
    if not isinstance(req, dict):
        raise Denied("schema_invalid", "payload must be a JSON object")
    unknown = set(req) - WRITE_KEYS
    if unknown:
        raise Denied("schema_invalid", f"unexpected keys: {sorted(unknown)}")
    for field in ("actionId", "correlationId"):
        value = req.get(field)
        if value is not None and not isinstance(value, str):
            raise Denied("schema_invalid", f"{field} must be a string or null")
    if req.get("op") not in WRITE_OPS:
        raise Denied("schema_invalid", f"op must be one of {list(WRITE_OPS)}")
    content = req.get("content")
    if not isinstance(content, str):
        raise Denied("schema_invalid", "content must be a string")
    data = content.encode("utf-8")
    sha = sha256_bytes(data)
    requested = req.get("path")
    action_id = req.get("actionId")
    correlation_id = req.get("correlationId")

    cfg = load_write_policy()
    actor = (ent.get("actor") or cfg["callers"].get(caller_id, {}).get("actor") or "").strip()
    if not actor:
        raise Denied("caller_unbound", "token entry declares no actor")
    declared = (cfg["callers"].get(caller_id) or {}).get("actor")
    if not declared or actor != declared:
        raise Denied("caller_unbound", "token actor is not the configured write actor")
    agent = cfg["callers"][caller_id]["agentId"]

    base = {
        "kind": "file_write",
        "certifiesEffect": False,
        "action": "write_file",
        "caller": caller_id,
        "actor": actor,
        "agentId": agent,
        "actionId": action_id,
        "correlationId": correlation_id,
        "requestedPath": requested,
    }

    # Duplicate execution: one actionId is one write (idempotent replay). The
    # REPLAY must return the same FACTUAL record the first call produced — a bare
    # {duplicate:true} would make a legitimate retry look like a refusal and would
    # hide the artifact that really exists.
    if action_id:
        prior = _write_ledger().lookup(caller_id, action_id)
        if prior is not None:
            if prior.get("contentSha256") == sha and prior.get("requestedPath") == requested:
                return {
                    "write": {
                        "kind": "file_write",
                        "certifiesEffect": False,
                        "contentCorrectnessCertified": False,
                        "writeId": prior.get("writeId"),
                        "status": prior.get("status"),
                        "caller": prior.get("caller"),
                        "actor": prior.get("actor"),
                        "agentId": prior.get("agentId"),
                        "actionId": action_id,
                        "correlationId": correlation_id,
                        "canonicalPath": prior.get("canonicalPath"),
                        "requestedPath": prior.get("requestedPath"),
                        "contentSha256": prior.get("contentSha256"),
                        "bytes": prior.get("bytes"),
                        "overwrite": prior.get("overwrite"),
                        "created": prior.get("created"),
                        "mode": prior.get("mode"),
                        "verification": prior.get("verification"),
                        "provenance": prior.get("provenance"),
                        "duplicate": True,
                    }
                }
            raise Denied("action_id_reused", "actionId already executed for different content")

    try:
        canonical = authorize_write_path(cfg, caller_id, requested)
        ent_cfg = cfg["callers"][caller_id]
        max_bytes = ent_cfg["maxBytes"]
        if len(data) > max_bytes:
            raise Denied("content_too_large", f"{len(data)} > {max_bytes}")
        overwrite = req.get("overwrite")
        if overwrite is None:
            overwrite = ent_cfg["overwrite"]
        elif not isinstance(overwrite, bool):
            raise Denied("schema_invalid", "overwrite must be a boolean")
        elif overwrite and not ent_cfg["overwrite"]:
            # The policy's `overwrite` is a CAP, not merely a default: a caller
            # whose workspace policy forbids replacement cannot talk its way past
            # that by declaring overwrite=true in the payload.
            raise Denied(
                "overwrite_not_permitted",
                f"the write policy for {caller_id} forbids replacing existing content",
            )
        root = _write_root_for(ent_cfg, canonical, caller_id)
        rel = os.path.relpath(canonical, root).split("/")
        name = rel[-1]
        parent_parts = rel[:-1]
        parent_path = os.path.dirname(canonical)
        target_uid, target_gid = _negotiate_owner(ent_cfg, caller_id)

        dir_fd, opened = _open_dir_chain(root, parent_parts)
        facts = None
        try:
            for fd in opened[:-1]:
                _assert_dir_chain_trusted(os.fstat(fd), target_uid)
            st_dir = _assert_dir_identity(dir_fd, parent_path)
            _assert_dir_chain_trusted(st_dir, target_uid)

            before = _write_entry_state(dir_fd, name)
            if before is not None:
                if stat.S_ISLNK(before.st_mode):
                    raise Denied("destination_symlink", "destination is a symbolic link")
                if stat.S_ISDIR(before.st_mode):
                    raise Denied("destination_is_directory", "destination is a directory")
                if not stat.S_ISREG(before.st_mode):
                    raise Denied("destination_not_regular", "destination is not a regular file")
                if before.st_nlink > 1:
                    raise Denied("destination_hardlink", "destination is hardlinked to another name")
                if target_uid is not None and before.st_uid != target_uid:
                    raise Denied("destination_foreign_owner", f"destination owned by uid {before.st_uid}")
                if not overwrite:
                    raise Denied("overwrite_not_declared", "destination exists and overwrite was not declared")

            usage = _write_usage(ent_cfg["roots"])
            accounted = usage - (before.st_size if before is not None else 0)
            if accounted + len(data) > ent_cfg["quotaBytes"]:
                raise Denied(
                    "quota_exceeded",
                    f"{accounted + len(data)} > {ent_cfg['quotaBytes']} bytes for {agent}",
                )

            _write_test_pause("BEFORE_WRITE")

            mode = ent_cfg["mode"]
            tmp_name = f".{name}.maat-write-tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
            flags_tmp = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(tmp_name, flags_tmp, mode, dir_fd=dir_fd)
            renamed = False
            try:
                if target_uid is not None or target_gid is not None:
                    os.fchown(fd, target_uid if target_uid is not None else -1,
                              target_gid if target_gid is not None else -1)
                os.fchmod(fd, mode)
                _write_test_pause("AFTER_TEMP")
                view = memoryview(data)
                off = 0
                while off < len(data):
                    off += os.write(fd, view[off:])
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                # RACE CLOSURE: the destination must still be exactly what was
                # validated. Anything that appeared, vanished, changed identity
                # or changed type in the window is a substitution, not a write.
                after = _write_entry_state(dir_fd, name)
                if _write_signature(before) != _write_signature(after):
                    raise Denied("destination_substituted", "destination changed between validation and write")
                if after is not None and after.st_nlink > 1:
                    raise Denied("destination_hardlink", "destination became hardlinked")
                if after is not None and not stat.S_ISREG(after.st_mode):
                    raise Denied("destination_substituted", "destination is no longer a regular file")
                _write_test_pause("BEFORE_RENAME")
                os.rename(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                renamed = True
                os.fsync(dir_fd)
                # INDEPENDENT RE-VERIFICATION of the ACTUAL artifact, through the
                # SAME directory fd the rename happened in (never a re-resolved
                # path), with O_NOFOLLOW on the final name.
                facts = _verify_written(dir_fd, name, canonical, sha, len(data), mode,
                                       target_uid, 1)
            finally:
                if not renamed:
                    try:
                        os.unlink(tmp_name, dir_fd=dir_fd)
                    except OSError:
                        pass
        finally:
            for fd in opened:
                try:
                    os.close(fd)
                except OSError:
                    pass

        if facts is None:  # pragma: no cover — defensive: never certify blind
            raise Denied("write_unverified", "artifact was not re-read")

        if not facts["verified"]:
            record = {
                **base,
                "event": "write_file",
                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "writeId": str(uuid.uuid4()),
                "status": "written_unverified",
                "canonicalPath": canonical,
                "contentSha256": sha,
                "bytes": len(data),
                "overwrite": overwrite,
                "created": before is None,
                "verification": facts,
                "provenance": _write_provenance(cfg, ent_cfg),
            }
            _write_record(record)
            log({"event": "write_file_unverified", "caller": caller_id, "path": canonical,
                 "sha256": sha, "detail": facts.get("detail")})
            return {"write": {**base, "writeId": record["writeId"], "status": "written_unverified",
                              "canonicalPath": canonical, "contentSha256": sha,
                              "bytes": len(data), "overwrite": overwrite,
                              "created": before is None, "verification": facts,
                              "provenance": record["provenance"]}}

        write_id = str(uuid.uuid4())
        record = {
            **base,
            "event": "write_file",
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "writeId": write_id,
            "status": "written",
            "canonicalPath": canonical,
            "contentSha256": sha,
            "bytes": len(data),
            "overwrite": overwrite,
            "created": before is None,
            "mode": oct(mode),
            "verification": facts,
            "provenance": _write_provenance(cfg, ent_cfg),
        }
        _write_record(record)
        log({"event": "write_file", "caller": caller_id, "actor": actor, "agentId": agent,
             "path": canonical, "sha256": sha, "bytes": len(data),
             "overwrite": overwrite, "created": before is None})
        result = {
            "kind": "file_write",
            "certifiesEffect": False,
            "contentCorrectnessCertified": False,
            "writeId": write_id,
            "status": "written",
            "caller": caller_id,
            "actor": actor,
            "agentId": agent,
            "actionId": action_id,
            "correlationId": correlation_id,
            "canonicalPath": canonical,
            "requestedPath": requested,
            "contentSha256": sha,
            "bytes": len(data),
            "overwrite": overwrite,
            "created": before is None,
            "mode": oct(mode),
            "uid": facts.get("uid"),
            "gid": facts.get("gid"),
            "verification": facts,
            "provenance": record["provenance"],
        }
        return {"write": result}
    except Denied as d:
        denial = {
            **base,
            "event": "write_file",
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "writeId": str(uuid.uuid4()),
            "status": "write_denied",
            "deniedCode": d.code,
            "deniedDetail": d.detail,
            "contentSha256": sha,
            "bytes": len(data),
            "canonicalPath": None,
            "provenance": _write_provenance(cfg, cfg["callers"][caller_id]),
        }
        try:
            _write_record(denial)
        except OSError:
            pass
        raise


def _negotiate_owner(ent_cfg, caller_id):
    """The owner the artifact must end up with, or a refusal.

    Writing as another identity requires privilege. Without it the broker may
    only produce files it owns itself, and it says so honestly by refusing when
    the policy declares an owner it cannot enforce.
    """
    uid, gid = ent_cfg.get("uid"), ent_cfg.get("gid")
    if uid is None:
        return None, None
    if os.geteuid() == 0:
        return uid, gid
    if uid != os.geteuid():
        raise Denied(
            "write_ownership_unenforceable",
            f"policy declares uid {uid} but the broker runs unprivileged as {os.geteuid()}",
        )
    return uid, gid


def _verify_written(dir_fd, name, path, expected_sha, expected_bytes, expected_mode, expected_uid, expected_nlink):
    """Re-open and re-hash the artifact that actually landed. Facts, not trust.

    The final name is opened RELATIVE to the directory fd the rename was performed
    in (`dir_fd`), never by re-resolving a path: a directory swapped after the
    rename cannot make this check read some other file.
    """
    facts = {"verified": False, "path": path, "expectedSha256": expected_sha,
             "expectedBytes": expected_bytes, "expectedMode": oct(expected_mode)}
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError as e:
        facts["detail"] = f"artifact not reopenable ({e.__class__.__name__})"
        return facts
    try:
        st = os.fstat(fd)
        chunks = []
        remaining = expected_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        body = b"".join(chunks)
    finally:
        os.close(fd)
    actual_sha = sha256_bytes(body)
    facts.update({
        "sha256": actual_sha,
        "bytes": len(body),
        "mode": oct(stat.S_IMODE(st.st_mode)),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "nlink": st.st_nlink,
        "isRegularFile": stat.S_ISREG(st.st_mode),
        "sha256Matches": actual_sha == expected_sha,
        "bytesMatch": len(body) == expected_bytes,
        "modeMatches": stat.S_IMODE(st.st_mode) == expected_mode,
        "ownerMatches": expected_uid is None or st.st_uid == expected_uid,
        "linkCountMatches": st.st_nlink == expected_nlink,
    })
    facts["verified"] = all([
        facts["isRegularFile"], facts["sha256Matches"], facts["bytesMatch"],
        facts["modeMatches"], facts["ownerMatches"], facts["linkCountMatches"],
    ])
    facts["detail"] = (
        "artifact re-read: sha256, byte count, mode, owner and link count match"
        if facts["verified"]
        else "artifact re-read did NOT match the authorized content"
    )
    return facts


# ───────────────────────── dispatcher ────────────────────────────────────────
def handle(req):
    tokens = load_tokens()
    tok = req.get("token", "")
    ent = tokens.get(tok)
    if not ent:
        log({"event": "deny", "reason": "unauthenticated", "token_seen": bool(tok)})
        return {"ok": False, "error": "unauthenticated"}
    caller = ent["caller"]
    action = req.get("action", "")
    if action not in ent.get("actions", []):
        log({"event": "deny", "caller": caller, "action": action, "reason": "action_not_authorized"})
        return {"ok": False, "error": "action_not_authorized"}
    payload = req.get("payload")
    # Scoped effectors — NO generic shell, NO generic fs, NO secret return.
    try:
        if action == "echo":
            res = {"echo": payload}
        elif action == "model_infer":
            res = {"model": "local-mock", "output": f"INFERRED({payload})"}
        elif action == "net_fetch":
            allow = ent.get("net_allow", [])
            if payload not in allow:
                log({"event": "deny", "caller": caller, "action": "net_fetch", "reason": "host_not_allowlisted", "resource": payload})
                return {"ok": False, "error": "resource_not_governed"}
            res = {"fetched": payload, "bytes": 128, "channel": "governed-egress"}
        elif action == "delegate.deliver":
            res = handle_delegate_deliver(ent, caller, payload)
        elif action == "delegate.collect":
            res = handle_delegate_collect(ent, caller, payload)
        elif action == "observe.exec":
            # Read-only, in-process, structured observation. Never an effect:
            # returns framed untrusted source data plus the observation record.
            res = handle_observe(ent, caller, payload)
        elif action == "memory.write":
            # Model-authored consolidation, written under THIS broker's own
            # memory identity. Never an effect: the model's result can confirm
            # the record exists, never certify an external consequence.
            res = handle_memory_write(ent, caller, _memory_payload(payload))
        elif action == "memory.recall":
            res = handle_memory_recall(ent, caller, _memory_payload(payload))
        elif action == "write_file":
            # Governed authorship of ONE file under the caller's root-owned
            # scoped workspace policy. CONSEQUENTIAL, but the returned record
            # certifies only that the bytes were placed/verified/fsync'd
            # (`certifiesEffect: false`); semantic correctness of the content
            # is never claimed here or by any downstream status.
            res = handle_write_file(ent, caller, payload)
        else:
            return {"ok": False, "error": "no_such_effector"}
    except Denied as d:
        log({"event": "deny", "caller": caller, "action": action, "reason": d.code, "detail": d.detail})
        return {"ok": False, "denied": True, "executed": False, "error": d.code, "detail": d.detail}
    log({"event": "allow", "caller": caller, "action": action})
    return {"ok": True, "result": res}


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline()
        if not line:
            return
        try:
            req = json.loads(line.decode())
            resp = handle(req)
        except Exception as e:  # noqa: BLE001
            resp = {"ok": False, "error": f"bad_request:{type(e).__name__}"}
        self.wfile.write((json.dumps(resp) + "\n").encode())


def _recover(registry_paths):
    for inbox in registry_paths:
        removed = sweep_stale_temps(inbox)
        if removed:
            log({"event": "recovered", "inbox": inbox, "removed": removed})


def main():
    os.makedirs(os.path.dirname(SOCK), exist_ok=True)
    try:
        os.unlink(SOCK)
    except FileNotFoundError:
        pass
    global LD
    LD = Ledger(LEDGER)
    try:
        _recover({r["inboxDir"] for r in load_registry()["recipients"].values()})
    except Exception as e:  # noqa: BLE001 — recovery is best effort, never fatal
        log({"event": "recover_skipped", "reason": f"{e.__class__.__name__}"})
    try:
        # Reservations durable with no effect (killed mid-write) are closed here,
        # so a crash leaves neither a stray temp nor a permanently poisoned id.
        LD.reconcile_incomplete(log)
    except Exception as e:  # noqa: BLE001 — reconciliation is best effort
        log({"event": "reconcile_skipped", "reason": f"{e.__class__.__name__}"})
    try:
        # Temps left by an interrupted write are never the final name, so
        # sweeping them can only remove an incomplete artifact.
        _cfg = load_write_policy()
        removed = sweep_write_temps(_cfg)
        if removed:
            log({"event": "write_temps_swept", "count": len(removed), "paths": removed})
    except Exception as e:  # noqa: BLE001 — sweep is best effort, never fatal
        log({"event": "write_sweep_skipped", "reason": f"{e.__class__.__name__}"})
    srv = socketserver.UnixStreamServer(SOCK, Handler)
    os.chmod(SOCK, 0o660)
    with open(os.path.join(ENV, "run", "broker.pid"), "w") as f:
        f.write(str(os.getpid()))
    srv.serve_forever()


LD = None


def _ledger():
    """The durable delivery ledger, created on first use (after main() sets it)."""
    global LD
    if LD is None:
        LD = Ledger(LEDGER)
    return LD


if __name__ == "__main__":
    main()
