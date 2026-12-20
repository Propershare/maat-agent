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

OPTION-D GOVERNED DIAGNOSTICS (action `diagnose.exec`):
  A STRUCTURED, read-only diagnostic capability. The caller names one op from
  hostname|whoami|pwd|date|uname|id|uptime|df|ls|stat and, only for
  df|ls|stat, one absolute path. The broker performs the whole operation
  IN-PROCESS with Python stdlib: no shell, no subprocess, no executable lookup,
  no environment/cwd/uid field, and no network. Authority is a ROOT-OWNED
  per-caller standing config (`MAAT_DIAGNOSE_FILE`) with explicit ops, roots,
  optional UTC expiry and output caps. Path ops reuse the observation path
  authority (registered root, protected-prefix denial, realpath == normpath);
  every attempt gets a `started` receipt and a terminal completed/denied/failed
  receipt in an fsync'd ledger. Startup reconciliation marks an interrupted
  attempt `uncertain`; it never promotes it to success. A diagnostic is never
  an effect (`certifiesEffect: false`).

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
import base64, binascii, datetime, errno, fcntl, glob, hashlib, hmac, json, os, pwd, grp, re, socket, socketserver, stat, struct, sys, tempfile, time, urllib.error, urllib.parse, urllib.request, uuid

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

# --- governed diagnostic execution (Option D) ---------------------------------
# A STRUCTURED, read-only diagnostic capability. The caller never supplies a
# shell string, argv, executable name, environment, cwd, user, or network
# target: it names one op from a closed vocabulary and, for path ops only, an
# authorized absolute path. Every op is implemented IN-PROCESS with Python
# stdlib. There is no subprocess, no shell, no executable substitution, and no
# way to express a write/redirect. Authority is a ROOT-OWNED standing config
# scoped per caller; every attempt is receipted in an fsync'd ledger.
DIAGNOSE_FILE = os.environ.get("MAAT_DIAGNOSE_FILE", "/etc/maat/diagnose.json")
DIAGNOSE_LEDGER = os.path.join(ENV, "state", "diagnose-ledger.jsonl")
DIAGNOSE_SCHEMA = "maat-diagnose/1"
DIAGNOSE_OPS = (
    "hostname", "whoami", "pwd", "date", "uname", "id", "uptime",
    "df", "ls", "stat",
    # hardware / storage facts for model-install decisions (no path input)
    "memory", "storage", "gpu", "cpu", "load",
)
# Path-bearing ops: the path is mandatory and must resolve under the caller's
# registered roots. `pwd` needs a root for its value but accepts no path.
DIAGNOSE_PATH_OPS = ("df", "ls", "stat")
DIAGNOSE_ROOT_OPS = ("pwd",)
# Fixed mounts are inspected only by the structured `storage` op; the caller
# cannot name a path and therefore cannot widen this list.
DIAGNOSE_STORAGE_MOUNTS = (
    "/", "/mnt/data_drive", "/mnt/ai_models", "/mnt/ai_backup", "/mnt/stash",
)
DIAGNOSE_KEYS = {"op", "path", "maxBytes", "actionId", "correlationId"}
DIAGNOSE_DEFAULT_MAX_OUTPUT = 64 * 1024
DIAGNOSE_MAX_OUTPUT = 256 * 1024
DIAGNOSE_FACT_KEYS = (
    "entries", "total", "free", "available", "type", "size", "mode", "uid", "gid",
    "memTotalBytes", "memAvailableBytes", "swapTotalBytes", "swapFreeBytes",
    "mounts", "cards", "nvidia", "model", "logicalCpus", "load1", "load5", "load15",
)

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
    """HMAC-SHA256 over the digest, keyed by the caller's RAW identity bytes.

    `secret` is BYTES on both planes (broker.py and the agent plane read the same
    `{caller}.identity` file with no text decode). A `str` is accepted only for
    callers that already hold text, and is encoded once, never round-tripped.
    """
    key = digest.encode("utf-8")
    material = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    return hmac.new(material, key, hashlib.sha256).hexdigest()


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
IDENTITY_TERMINATOR = b"\n"


def identity_key_material(raw):
    """The HMAC key, verbatim: raw bytes minus ONE trailing newline.

    An identity file is RAW KEY MATERIAL, not text. Stripping it as text is
    lossy in two ways that both broke the write plane:
      * a non-UTF-8 secret (32 arbitrary bytes) raises UnicodeDecodeError, an
        INTERNAL fault that used to be mislabelled `bad_request`;
      * `.strip()` removes leading/trailing whitespace BYTES, so a secret that
        legitimately begins or ends with 0x09/0x20/0x0d would silently change.
    Only a single trailing newline terminator is removed, and BOTH planes apply
    exactly this rule (the agent plane: `identityKeyMaterial` in
    write-authorization.ts), so the bytes used as the HMAC key are identical.
    """
    if raw.endswith(IDENTITY_TERMINATOR):
        raw = raw[: -len(IDENTITY_TERMINATOR)]
        if raw.endswith(b"\r"):
            raw = raw[:-1]
    return raw


# ─────────────────────── identity credential (versioned) ──────────────────────
# THE SAME FORMAT AND THE SAME CODES AS THE AGENT PLANE.
# TypeScript twin: packages/coding-agent/src/governance/identity-credential.ts
# (parseIdentityCredential / IdentityCredentialCode). If one side gains a code,
# the other gains it in the same commit or the planes disagree about what a
# malformed credential IS.
#
#   MAAT-KEY/1 <hex|base64>\n<payload>[\n]
#
# BACKWARD COMPATIBILITY IS EXPLICIT, NOT ACCIDENTAL:
#   * a file that does NOT begin with the ASCII magic is LEGACY RAW BYTES and the
#     key is `identity_key_material(file)` — this covers the live 32-byte random
#     files AND the mojibake credential (8 × U+FFFD, i.e. bytes EF BF BD × 8).
#     Neither is text-shaped to us: U+FFFD bytes read from disk are used
#     verbatim, never re-minted.
#   * a unicode-encoded `MAAT-KEY/1` header is not recognised (only ASCII bytes
#     match) and such a file is legacy raw bytes too.
#   * a raw key that happens to begin with `MAAT-KEY/` is REFUSED
#     (credential_version_unsupported / credential_header_invalid) rather than
#     silently keyed: fail-closed.
#
# NO SECRET IS EVER LOGGED OR RAISED. Messages carry a code, a path and
# structural facts (payload byte length) only — never bytes, never the decoded
# key, never the header token.
IDENTITY_CREDENTIAL_MAGIC = b"MAAT-KEY/"
IDENTITY_CREDENTIAL_VERSION = b"1"
IDENTITY_CREDENTIAL_ENCODINGS = ("hex", "base64")
_CREDENTIAL_HEX_RE = re.compile(rb"^(?:[0-9a-fA-F]{2})+$")
_CREDENTIAL_B64_RE = re.compile(rb"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$")


class IdentityCredentialError(Exception):
    """A credential was refused. `code` is one of the seven documented codes."""

    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def parse_identity_credential(raw):
    """Parse credential bytes into (key_bytes, encoding).

    Returns ``(key, "raw" | "hex" | "base64")``. Raises
    ``IdentityCredentialError`` (never returns a guess): the seven codes are
    credential_read_failed / credential_empty / credential_version_unsupported /
    credential_header_invalid / credential_encoding_unknown /
    credential_payload_invalid / credential_payload_empty.
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise IdentityCredentialError("credential_read_failed", "credential is not bytes")
    raw = bytes(raw)

    if not raw.startswith(IDENTITY_CREDENTIAL_MAGIC):
        # LEGACY: raw key material. Backward compatible by design and by test.
        key = identity_key_material(raw)
        if not key:
            raise IdentityCredentialError(
                "credential_empty",
                "legacy raw credential holds no key material after the terminator",
            )
        return key, "raw"

    # Versioned header. The header line MUST be ASCII text ending in LF.
    newline = raw.find(b"\n")
    if newline < 0:
        raise IdentityCredentialError(
            "credential_header_invalid",
            "credential begins with the magic but has no header line terminator",
        )
    header_bytes = raw[:newline]
    try:
        header = header_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise IdentityCredentialError(
            "credential_header_invalid",
            "credential begins with the magic but the header line is not ASCII",
        ) from None
    if any(byte < 0x20 or byte > 0x7E for byte in header_bytes):
        raise IdentityCredentialError(
            "credential_header_invalid",
            "header line has leading/trailing whitespace or non-printable bytes",
        )

    fields = header.split(" ")
    if len(fields) != 2:
        raise IdentityCredentialError(
            "credential_header_invalid",
            "header must be exactly 'MAAT-KEY/<version> <encoding>' with one space",
        )
    encoding_token = fields[1]
    if header_bytes.split(b" ")[0] != IDENTITY_CREDENTIAL_MAGIC + IDENTITY_CREDENTIAL_VERSION:
        # Do NOT echo the tag: it could carry key material from a raw file that
        # merely happens to start with the magic.
        raise IdentityCredentialError(
            "credential_version_unsupported",
            "this build reads MAAT-KEY/1; the credential declares another version",
        )
    if encoding_token not in IDENTITY_CREDENTIAL_ENCODINGS:
        raise IdentityCredentialError(
            "credential_encoding_unknown",
            "declared encoding is not one of hex, base64 "
            f"(token length {len(encoding_token)})",
        )
    encoding = encoding_token

    # Body: everything after the header LF, with at most one trailing newline
    # (the same terminator rule as the raw form). Nothing else is stripped.
    body = identity_key_material(raw[newline + 1:])
    if not body:
        raise IdentityCredentialError(
            "credential_payload_empty", f"credential declares {encoding} but carries no payload"
        )
    if any(byte > 0x7F for byte in body):
        raise IdentityCredentialError(
            "credential_payload_invalid", f"{encoding} payload contains a non-ASCII byte"
        )

    if encoding == "hex":
        if not _CREDENTIAL_HEX_RE.match(body):
            raise IdentityCredentialError(
                "credential_payload_invalid", "hex payload must be an even number of hex digits"
            )
        key = bytes.fromhex(body.decode("ascii"))
    else:
        # Strict canonical base64: `b64decode` is lenient about stray characters,
        # so re-encode the decoded bytes and compare before trusting them.
        if not _CREDENTIAL_B64_RE.match(body):
            raise IdentityCredentialError(
                "credential_payload_invalid", "base64 payload is not canonical RFC 4648 text"
            )
        try:
            key = base64.b64decode(body, validate=True)
        except (binascii.Error, ValueError):
            raise IdentityCredentialError(
                "credential_payload_invalid", "base64 payload is not canonical RFC 4648 text"
            ) from None
        if base64.b64encode(key) != body:
            raise IdentityCredentialError(
                "credential_payload_invalid", "base64 payload is not canonical RFC 4648 text"
            )
    if not key:
        raise IdentityCredentialError(
            "credential_payload_empty", f"{encoding} payload decodes to zero bytes"
        )
    return key, encoding


def _read_caller_secret(caller_id):
    """Read the caller's identity secret as BYTES for use as the HMAC key.

    THE ONLY READER of `{caller}.identity` on this plane. Bytes in, bytes out:
    a versioned `MAAT-KEY/1 ...` credential is validated and decoded, and every
    other file is legacy raw key material (what exists in production today).

    The wire refusal code stays `identity_unavailable` for "there is no usable
    credential for this caller" — the same code the missing-file case has always
    produced — while the PRECISE reason travels in the detail (the ledger and the
    response both carry it), so an operator can tell a wrong version from a typo
    in the encoding without the two planes drifting apart.
    """
    path = os.path.join(SECRETS_DIR, f"{caller_id}.identity")
    if not os.path.isabs(path) or "/../" in path:
        raise Denied("identity_unavailable", "unsafe path")
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise Denied("identity_unavailable", f"{caller_id}: {e.__class__.__name__}")
    try:
        secret, _encoding = parse_identity_credential(raw)
    except IdentityCredentialError as e:
        raise Denied("identity_unavailable", f"{caller_id}: {e.code}") from None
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


# ───────────────────────── diagnose.exec (governed diagnostics) ───────────────
def _diagnose_expiry(value):
    """Parse an optional root-owned standing-authority expiry (UTC ISO-8601)."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise Denied("diagnose_config_invalid", "expiresAt must be an ISO-8601 string")
    try:
        parsed = datetime.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        raise Denied("diagnose_config_invalid", "expiresAt is not valid ISO-8601")
    if parsed.tzinfo is None:
        raise Denied("diagnose_config_invalid", "expiresAt must include a timezone")
    return parsed.timestamp()


def load_diagnose_config():
    """Root-owned standing authority for structured, read-only diagnostics.

    Every caller gets an explicit op set and, where needed, explicit roots. A
    missing/expired entry, an unknown op, or a writable config is refused. No
    payload value can add authority: the actor always comes from the token and
    the op/path rules always come from this file.
    """
    path = DIAGNOSE_FILE
    _operator_owned(path)
    with open(path, "rb") as f:
        raw = f.read()
    try:
        doc = json.loads(raw.decode("utf-8"))
    except ValueError:
        raise Denied("diagnose_config_invalid", "config is not valid JSON")
    if not isinstance(doc, dict) or doc.get("schema") != DIAGNOSE_SCHEMA:
        raise Denied("diagnose_config_invalid", f"schema must be {DIAGNOSE_SCHEMA}")
    callers = doc.get("callers")
    if not isinstance(callers, dict) or not callers:
        raise Denied("diagnose_config_invalid", "no callers")

    normalized = {}
    for caller, ent in callers.items():
        if not isinstance(caller, str) or not caller.strip() or caller != caller.strip():
            raise Denied("diagnose_config_invalid", "caller names must be non-empty strings")
        if not isinstance(ent, dict):
            raise Denied("diagnose_config_invalid", f"caller {caller} is not an object")
        unknown = set(ent) - {"actor", "ops", "roots", "expiresAt", "maxOutputBytes"}
        if unknown:
            raise Denied("diagnose_config_invalid", f"caller {caller} has unknown keys: {sorted(unknown)}")
        actor = (ent.get("actor") or "").strip()
        if not actor:
            raise Denied("diagnose_config_invalid", f"caller {caller} needs an actor")
        ops = ent.get("ops")
        if not isinstance(ops, list) or not ops or not all(isinstance(op, str) for op in ops):
            raise Denied("diagnose_config_invalid", f"caller {caller} needs a non-empty ops list")
        if len(set(ops)) != len(ops) or not set(ops) <= set(DIAGNOSE_OPS):
            raise Denied("diagnose_config_invalid", f"caller {caller} has an unknown or duplicate op")
        roots = ent.get("roots") or []
        if not isinstance(roots, list) or not all(isinstance(root, str) for root in roots):
            raise Denied("diagnose_config_invalid", f"caller {caller} roots must be strings")
        if roots and (any(not os.path.isabs(root) for root in roots)
                      or any(os.path.normpath(root) != root.rstrip("/") for root in roots)):
            raise Denied("diagnose_config_invalid", f"caller {caller} roots must be normalized absolute paths")
        if (any(op in DIAGNOSE_PATH_OPS for op in ops) or any(op in DIAGNOSE_ROOT_OPS for op in ops)) and not roots:
            raise Denied("diagnose_config_invalid", f"caller {caller} needs roots for path/pwd ops")
        max_output = ent.get("maxOutputBytes", doc.get("maxOutputBytes", DIAGNOSE_DEFAULT_MAX_OUTPUT))
        if not isinstance(max_output, int) or isinstance(max_output, bool) or not 1 <= max_output <= DIAGNOSE_MAX_OUTPUT:
            raise Denied("diagnose_config_invalid", f"caller {caller} maxOutputBytes out of range")
        expires = _diagnose_expiry(ent.get("expiresAt"))
        if expires is not None and time.time() > expires:
            raise Denied("diagnose_authority_expired", f"caller {caller} standing authority has expired")
        normalized[caller] = {
            "actor": actor,
            "ops": tuple(ops),
            "roots": [root.rstrip("/") for root in roots],
            "maxOutputBytes": max_output,
            "expiresAt": expires,
        }

    protected = doc.get("protectedPrefixes") or []
    if (not isinstance(protected, list)
            or not all(isinstance(prefix, str) and os.path.isabs(prefix) for prefix in protected)):
        raise Denied("diagnose_config_invalid", "protectedPrefixes must be absolute paths")
    max_output = doc.get("maxOutputBytes", DIAGNOSE_DEFAULT_MAX_OUTPUT)
    if not isinstance(max_output, int) or isinstance(max_output, bool) or not 1 <= max_output <= DIAGNOSE_MAX_OUTPUT:
        raise Denied("diagnose_config_invalid", "maxOutputBytes out of range")
    return {
        "path": path,
        "sha256": sha256_bytes(raw),
        "callers": normalized,
        "protected": [prefix.rstrip("/") for prefix in protected],
        "maxOutputBytes": max_output,
    }


def _diagnose_payload(payload):
    """Closed schema for one diagnostic request.

    This deliberately has NO command, argv, executable, env, cwd, uid, or
    redirect field. Those names are rejected as unknown keys before any handler
    runs, so executable substitution cannot be expressed at all.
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
    unknown = set(req) - DIAGNOSE_KEYS
    if unknown:
        raise Denied("schema_invalid", f"unexpected keys: {sorted(unknown)}")
    op = req.get("op")
    if not isinstance(op, str) or op not in DIAGNOSE_OPS:
        raise Denied("schema_invalid", f"op must be one of {list(DIAGNOSE_OPS)}")
    for field in ("actionId", "correlationId"):
        value = req.get(field)
        if value is not None and (not isinstance(value, str) or len(value) > 256 or "\x00" in value):
            raise Denied("schema_invalid", f"{field} must be a bounded string or null")
    max_bytes = req.get("maxBytes")
    if max_bytes is not None and (not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1):
        raise Denied("schema_invalid", "maxBytes must be a positive integer")
    path = req.get("path")
    if op in DIAGNOSE_PATH_OPS:
        if not isinstance(path, str) or not path.strip():
            raise Denied("schema_invalid", f"{op} requires a path")
        if len(path) > 4096 or any(ch in path for ch in ("\x00", "\n", "\r")):
            raise Denied("path_invalid", "path is not a bounded single-line string")
    elif path is not None:
        raise Denied("schema_invalid", f"{op} does not accept a path")
    return req


def _diagnose_path(cfg, caller_id, raw):
    """Reuse the observation path authority with the diagnostic caller's scope."""
    ent = cfg["callers"].get(caller_id)
    if not ent:
        raise Denied("diagnose_unregistered", f"caller {caller_id!r} has no diagnostic authority")
    return authorize_observe_path(
        {"callers": {caller_id: ent}, "protected": cfg["protected"]},
        caller_id,
        raw,
    )


def _diagnose_read_text(path, cap=64 * 1024):
    """Read a fixed kernel/proc file for a structured diagnostic.

    The path is never caller-supplied. O_NOFOLLOW and a regular-file check keep
    a symlink or device node from redirecting the read; the cap is enforced
    before decode.
    """
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise Denied("diagnose_unavailable", f"{path}: {exc.__class__.__name__}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Denied("diagnose_unavailable", f"{path}: not a regular file")
        chunks = []
        remaining = cap + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _diagnose_memory():
    # /proc/meminfo is hidden by ProcSubset=pid in the broker namespace; NUMA
    # sysfs is available read-only and does not widen the process-inspection
    # surface. Page counts from sysconf provide the availability figure.
    values = {}
    for path in sorted(glob.glob("/sys/devices/system/node/node*/meminfo")):
        try:
            content = _diagnose_read_text(path, 64 * 1024).decode("utf-8", "replace")
        except Denied:
            continue
        for line in content.splitlines():
            # Example: "Node 0 MemTotal:       131662532 kB"
            parts = line.replace(":", " ").split()
            if len(parts) < 4:
                continue
            key = parts[2]
            try:
                number = int(parts[3]) * 1024
            except ValueError:
                continue
            values[key] = values.get(key, 0) + number
    try:
        page = os.sysconf("SC_PAGE_SIZE")
        total = os.sysconf("SC_PHYS_PAGES") * page
        available = os.sysconf("SC_AVPHYS_PAGES") * page
    except (OSError, ValueError):
        total = values.get("MemTotal")
        available = None
    selected = ("MemTotal", "MemFree", "MemUsed", "SwapTotal", "SwapFree")
    rows = [f"{key}\t{values[key]}" for key in selected if key in values]
    if total is not None:
        rows.append(f"SystemTotal\t{total}")
    if available is not None:
        rows.append(f"SystemAvailable\t{available}")
    facts = {
        "memTotalBytes": total if total is not None else values.get("MemTotal"),
        "memAvailableBytes": available,
        "swapTotalBytes": values.get("SwapTotal"),
        "swapFreeBytes": values.get("SwapFree"),
    }
    return "\n".join(rows) + ("\n" if rows else ""), facts


def _diagnose_storage():
    rows = []
    mounts = []
    for mount in DIAGNOSE_STORAGE_MOUNTS:
        try:
            st = os.statvfs(mount)
        except OSError as exc:
            rows.append(f"{mount}\tunavailable\t{exc.__class__.__name__}")
            mounts.append({"mount": mount, "available": False, "error": exc.__class__.__name__})
            continue
        total = st.f_blocks * st.f_frsize
        free = st.f_bfree * st.f_frsize
        avail = st.f_bavail * st.f_frsize
        used = total - free
        pct = (used * 100.0 / total) if total else 0.0
        rows.append(f"{mount}\ttotal={total}\tused={used}\tfree={free}\tavailable={avail}\tusedPct={pct:.1f}")
        mounts.append({"mount": mount, "available": True, "totalBytes": total,
                       "usedBytes": used, "freeBytes": free, "availableBytes": avail,
                       "usedPercent": round(pct, 1)})
    return "\n".join(rows) + ("\n" if rows else ""), {"mounts": mounts}


def _diagnose_gpu():
    rows = []
    cards = []
    drm = "/sys/class/drm"
    try:
        names = sorted(name for name in os.listdir(drm) if re.fullmatch(r"card\d+", name))
    except OSError:
        names = []
    for name in names:
        base = os.path.join(drm, name, "device")
        item = {"card": name}
        for attr in ("vendor", "device", "class", "mem_info_vram_total", "mem_info_vram_used"):
            try:
                value = _diagnose_read_text(os.path.join(base, attr), 256).decode("ascii", "replace").strip()
            except Denied:
                continue
            if value:
                item[attr] = value
        cards.append(item)
        rows.append(f"{name}\t" + "\t".join(f"{k}={v}" for k, v in item.items() if k != "card"))
    return "\n".join(rows) + ("\n" if rows else ""), {"cards": cards}


def _diagnose_cpu():
    # /proc/cpuinfo is hidden by ProcSubset=pid; these syscalls are the same
    # facts without exposing the process table.
    try:
        logical = os.cpu_count() or 0
    except Exception:
        logical = 0
    machine = os.uname().machine
    try:
        import platform
        model = platform.processor() or machine
    except Exception:
        model = machine
    return (f"model\t{model}\nlogicalCpus\t{logical}\nmachine\t{machine}\n",
            {"model": model, "logicalCpus": logical, "machine": machine})


def _diagnose_load():
    try:
        one, five, fifteen = os.getloadavg()
    except OSError as exc:
        raise Denied("diagnose_unavailable", f"getloadavg: {exc.__class__.__name__}")
    return (f"load1\t{one:.2f}\nload5\t{five:.2f}\nload15\t{fifteen:.2f}\n",
            {"load1": round(one, 2), "load5": round(five, 2), "load15": round(fifteen, 2)})


def execute_diagnose(cfg, caller_id, req):
    """Perform ONE read-only diagnostic IN-PROCESS. Returns (bytes, facts).

    No shell, no subprocess, no executable lookup, no network. Path-bearing ops
    are bounded by the caller's root-owned roots; system ops read only process /
    kernel facts available to the broker.
    """
    op = req["op"]
    ent = cfg["callers"].get(caller_id)
    if not ent:
        raise Denied("diagnose_unregistered", f"caller {caller_id!r} has no diagnostic authority")
    if op not in ent["ops"]:
        raise Denied("diagnose_scope_denied", f"op {op!r} is outside this caller's standing scope")

    if op in DIAGNOSE_PATH_OPS:
        resource = _diagnose_path(cfg, caller_id, req.get("path"))
    elif op in DIAGNOSE_ROOT_OPS:
        resource = ent["roots"][0]
    else:
        resource = f"system:{op}"

    # Report the caller's OS identity, not the broker's. The broker runs as
    # maat-gov; saying "maat-gov" to a pilot would be a false identity claim.
    try:
        subject = pwd.getpwnam(f"maat-{caller_id}")
    except KeyError:
        subject = None
    subject_name = subject.pw_name if subject else caller_id

    facts = {"op": op, "resource": resource, "actor": ent["actor"],
             "subject": subject_name}
    if op == "hostname":
        text = socket.gethostname() + "\n"
    elif op == "whoami":
        text = subject_name + "\n"
    elif op == "pwd":
        text = resource + "\n"
    elif op == "date":
        text = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") + "\n"
    elif op == "uname":
        u = os.uname()
        text = "\t".join((u.sysname, u.nodename, u.release, u.version, u.machine)) + "\n"
    elif op == "id":
        if subject is None:
            raise Denied("diagnose_unavailable", "caller OS identity is absent")
        groups = []
        for gid in os.getgrouplist(subject.pw_name, subject.pw_gid):
            try:
                groups.append(grp.getgrgid(gid).gr_name)
            except KeyError:
                groups.append(str(gid))
        text = f"uid={subject.pw_uid}({subject.pw_name}) gid={subject.pw_gid} groups={','.join(groups)}\n"
    elif op == "uptime":
        try:
            seconds = float(time.clock_gettime(time.CLOCK_BOOTTIME))
        except (AttributeError, OSError):
            try:
                with open("/proc/uptime", "r", encoding="ascii") as fh:
                    seconds = float(fh.read().split()[0])
            except (OSError, ValueError, IndexError):
                raise Denied("diagnose_unavailable", "system uptime is not readable")
        text = f"{seconds:.2f}\n"
    elif op == "df":
        try:
            st = os.statvfs(resource)
        except OSError as exc:
            raise Denied("diagnose_unavailable", exc.__class__.__name__)
        total = st.f_blocks * st.f_frsize
        free = st.f_bfree * st.f_frsize
        avail = st.f_bavail * st.f_frsize
        text = f"path\t{resource}\ntotal\t{total}\nfree\t{free}\navailable\t{avail}\n"
        facts.update(total=total, free=free, available=avail)
    elif op == "ls":
        try:
            st = os.stat(resource, follow_symlinks=False)
        except FileNotFoundError:
            raise Denied("not_found", "no such directory")
        if not stat.S_ISDIR(st.st_mode):
            raise Denied("not_a_directory", "ls requires a directory")
        rows = []
        with os.scandir(resource) as entries:
            for entry in sorted(entries, key=lambda item: item.name):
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
        text = "\n".join(rows) + ("\n" if rows else "")
    elif op == "stat":
        try:
            st = os.stat(resource, follow_symlinks=False)
        except FileNotFoundError:
            raise Denied("not_found", "no such path")
        kind = ("dir" if stat.S_ISDIR(st.st_mode) else "file" if stat.S_ISREG(st.st_mode)
                else "link" if stat.S_ISLNK(st.st_mode) else "other")
        text = "\n".join([
            f"path\t{resource}",
            f"type\t{kind}",
            f"size\t{st.st_size}",
            f"mode\t{oct(stat.S_IMODE(st.st_mode))}",
            f"uid\t{st.st_uid}",
            f"gid\t{st.st_gid}",
            f"mtime\t{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(st.st_mtime))}",
        ]) + "\n"
        facts.update(type=kind, size=st.st_size, mode=stat.S_IMODE(st.st_mode),
                     uid=st.st_uid, gid=st.st_gid)
    elif op == "memory":
        text, facts = _diagnose_memory()
        facts = {**facts, "op": op, "resource": resource, "actor": ent["actor"],
                 "subject": subject_name}
    elif op == "storage":
        text, facts = _diagnose_storage()
        facts = {**facts, "op": op, "resource": resource, "actor": ent["actor"],
                 "subject": subject_name}
    elif op == "gpu":
        text, facts = _diagnose_gpu()
        facts = {**facts, "op": op, "resource": resource, "actor": ent["actor"],
                 "subject": subject_name}
    elif op == "cpu":
        text, facts = _diagnose_cpu()
        facts = {**facts, "op": op, "resource": resource, "actor": ent["actor"],
                 "subject": subject_name}
    elif op == "load":
        text, facts = _diagnose_load()
        facts = {**facts, "op": op, "resource": resource, "actor": ent["actor"],
                 "subject": subject_name}
    else:  # unreachable after schema validation
        raise Denied("schema_invalid", "unsupported diagnostic op")
    return text.encode("utf-8"), facts


def _diagnose_record(rec):
    """Append-only, fsync'd diagnostic receipt (never an effect receipt)."""
    os.makedirs(os.path.dirname(DIAGNOSE_LEDGER), exist_ok=True)
    line = json.dumps(rec, sort_keys=True) + "\n"
    fd = os.open(DIAGNOSE_LEDGER, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        os.write(fd, line.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def _diagnose_rows():
    if not os.path.exists(DIAGNOSE_LEDGER):
        return []
    rows = []
    try:
        with open(DIAGNOSE_LEDGER, "r", encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if isinstance(row, dict):
                    rows.append(row)
    except OSError:
        return []
    return rows


def reconcile_diagnose():
    """Close diagnostic attempts whose broker died between start and completion.

    A diagnostic is read-only, so an interrupted attempt has no external effect
    to retry or undo. It is still marked `uncertain` with no output claim; never
    silently rewritten as success.
    """
    starts, closed = {}, set()
    for row in _diagnose_rows():
        did = row.get("diagnosticId")
        if not isinstance(did, str):
            continue
        phase = row.get("phase")
        if phase == "started":
            starts[did] = row
        elif phase in ("completed", "denied", "failed", "uncertain"):
            closed.add(did)
    missing = [(did, row) for did, row in starts.items() if did not in closed]
    for did, row in missing:
        try:
            _diagnose_record({
                "phase": "uncertain",
                "diagnosticId": did,
                "kind": "diagnostic",
                "certifiesEffect": False,
                "caller": row.get("caller"),
                "actor": row.get("actor"),
                "op": row.get("op"),
                "actionId": row.get("actionId"),
                "correlationId": row.get("correlationId"),
                "outcome": "no_completion",
                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "provenance": {"ledger": DIAGNOSE_LEDGER, "authority": "root-owned diagnose config"},
            })
        except OSError:
            pass
    return len(missing)


def _diagnose_provenance(cfg):
    return {
        "brokerPid": os.getpid(),
        "socket": SOCK,
        "brokerUid": os.getuid(),
        "config": cfg["path"],
        "configSha256": cfg["sha256"],
        "ledger": DIAGNOSE_LEDGER,
        "authority": "root-owned standing diagnostic config",
        "worker": "in-process read-only diagnostics (no shell, no subprocess, no executable)",
    }


def handle_diagnose(ent, caller_id, payload):
    """Authorize one structured diagnostic, execute it in-process, and receipt it."""
    diagnostic_id = str(uuid.uuid4())
    base = {
        "kind": "diagnostic",
        "action": "diagnose.exec",
        "certifiesEffect": False,
        "caller": caller_id,
        "actor": (ent.get("actor") or "").strip(),
        "diagnosticId": diagnostic_id,
    }
    try:
        req = _diagnose_payload(payload)
    except Denied:
        try:
            _diagnose_record({
                **base,
                "phase": "denied",
                "op": None,
                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "outcome": "schema_invalid",
                "provenance": {"ledger": DIAGNOSE_LEDGER, "authority": "root-owned diagnose config"},
            })
        except OSError:
            pass
        raise

    cfg = load_diagnose_config()
    declared = cfg["callers"].get(caller_id)
    if not declared:
        raise Denied("diagnose_unregistered", f"caller {caller_id!r} has no diagnostic authority")
    actor = (ent.get("actor") or declared["actor"]).strip()
    if not actor or actor != declared["actor"]:
        raise Denied("caller_unbound", "token actor is not the configured diagnostic actor")
    op = req["op"]
    if op not in declared["ops"]:
        raise Denied("diagnose_scope_denied", f"op {op!r} is outside this caller's standing scope")
    base.update({
        "actor": actor,
        "actionId": req.get("actionId"),
        "correlationId": req.get("correlationId"),
        "op": op,
        "requestedResource": req.get("path") or f"system:{op}",
    })

    started = {
        **base,
        "phase": "started",
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    try:
        _diagnose_record(started)
    except OSError as exc:
        raise Denied("diagnose_ledger_unavailable", exc.__class__.__name__)

    try:
        raw, facts = execute_diagnose(cfg, caller_id, req)
    except Denied as d:
        try:
            _diagnose_record({
                **base,
                "phase": "denied",
                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "outcome": d.code,
                "detail": d.detail,
                "authorizedResource": None,
                "provenance": _diagnose_provenance(cfg),
            })
        except OSError:
            pass
        raise
    except Exception as exc:  # noqa: BLE001 — never turn an internal fault into success
        try:
            _diagnose_record({
                **base,
                "phase": "failed",
                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "outcome": type(exc).__name__,
                "authorizedResource": None,
                "provenance": _diagnose_provenance(cfg),
            })
        except OSError:
            pass
        raise Denied("diagnose_failed", type(exc).__name__)

    cap = min(cfg["maxOutputBytes"], declared["maxOutputBytes"])
    requested_cap = req.get("maxBytes")
    if isinstance(requested_cap, int) and not isinstance(requested_cap, bool):
        cap = min(cap, requested_cap)
    truncated = len(raw) > cap
    if truncated:
        cut = raw[:cap]
        nl = cut.rfind(b"\n")
        raw = cut[: nl + 1] if nl > 0 else cut
    sha = sha256_bytes(raw)
    text = _decode_text(raw)
    framed = _frame(text, facts["resource"], facts["op"], sha)
    provenance = _diagnose_provenance(cfg)
    completed = {
        **base,
        "phase": "completed",
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "authorizedResource": facts["resource"],
        "exitStatus": "ok",
        "exitCode": 0,
        "outputSha256": sha,
        "bytes": len(raw),
        "truncated": truncated,
        "outputCapBytes": cap,
        "provenance": provenance,
    }
    for key in DIAGNOSE_FACT_KEYS:
        if key in facts:
            completed[key] = facts[key]
    try:
        _diagnose_record(completed)
    except OSError as exc:
        raise Denied("diagnose_ledger_unavailable", exc.__class__.__name__)
    log({"event": "diagnose", "caller": caller_id, "actor": actor, "op": facts["op"],
         "resource": facts["resource"], "bytes": len(raw), "sha256": sha,
         "diagnosticId": diagnostic_id})
    return {
        "diagnostic": {
            "diagnosticId": diagnostic_id,
            "kind": "diagnostic",
            "certifiesEffect": False,
            "actor": actor,
            "caller": caller_id,
            "action": "diagnose.exec",
            "actionId": req.get("actionId"),
            "correlationId": req.get("correlationId"),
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
            "facts": {key: facts[key] for key in DIAGNOSE_FACT_KEYS
                      if key in facts},
            "provenance": provenance,
            "framed": framed,
            "text": text,
        }
    }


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
# prefixes.
#
# OPTION B — AUTHORIZE-THEN-WRITE-LOCALLY. This process does NOT write the file.
# It decides whether the policy permits one exact (path, content sha256, bytes,
# overwrite) tuple and mints a single-use signed authorization for it
# (action `write_authorize`); the AGENT's confined process then performs the
# write under its OWN uid (dirfd/O_NOFOLLOW chain, temp -> fsync -> re-hash ->
# rename -> fsync(dir)), and the runtime re-observes the artifact from disk
# before anything is called verified. The authorization is durable (state
# pending) before it is returned, and `write_settle` burns it exactly once.
# The path/authority rules below are enforced at AUTHORIZATION time, where the
# decision is made:
#   - the destination must be STRICTLY under one of the caller's own roots and
#     under none of another caller's roots (cross-agent is structural),
#   - `..` segments, control characters and non-normalized forms are refused,
#     and a symlink anywhere in the path is refused,
#   - the destination is opened RELATIVE TO A DIRFD with
#     O_DIRECTORY|O_NOFOLLOW component by component from the root, so a
#     substituted path component cannot redirect the check,
#   - an existing destination that is a symlink, a directory, a hardlink or
#     owned by another uid is a refusal (fail closed), and replacing it requires
#     the policy's overwrite CAP to be set AND the caller to declare it,
#   - the destination's identity is captured at authorization time and travels
#     INSIDE the signed authorization, so the agent plane can refuse a
#     destination that changed between authorization and write.
# A file write is CONSEQUENTIAL. The record certifies only that an AUTHORIZATION
# existed for these exact bytes (`certifiesEffect: false`); whether the authored
# software WORKS is a separate question this primitive never answers.
WRITE_POLICY_FILE = os.environ.get("MAAT_WRITE_POLICY_FILE", "/etc/maat/write-policy.json")
WRITE_LEDGER = os.path.join(ENV, "state", "write-ledger.jsonl")
WRITE_SCHEMA = "maat-write-policy/1"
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
    production run.

    Live call sites in this broker (each `MAAT_WRITE_TEST_HOOKS=1` guarded):
      - `AFTER_DIR_OPEN`: the destination directory chain is open but its
        identity has not been re-asserted yet, so a race test can swap the
        directory and prove `destination_substituted` fires.
      - `AFTER_SNAPSHOT`: the destination signature has been taken and the
        authorization is not minted yet, so a race test can change the
        destination between the observation and the decision.
    Stage names are free-form (`MAAT_WRITE_TEST_PAUSE_<STAGE>_MS`), so the agent
    plane that actually writes may honour its own stages (`AFTER_TEMP`,
    `BEFORE_RENAME`) with the same contract instead of inventing a second hook.
    """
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
        # PER-FILE overwrite exception. `overwrite` above is the caller-wide CAP and
        # stays False (create-only) for everything; `overwritePaths` names the exact
        # existing files this caller may replace. Every entry is validated HERE, at
        # load, and fails closed: it must be an absolute, normalized path to a FILE
        # strictly below one of the caller's OWN roots, with no traversal component,
        # no duplicate, and never inside a protected prefix (checked below, once the
        # protected list is known). Nothing about `overwrite: false` is relaxed.
        raw_overwrite_paths = ent.get("overwritePaths", [])
        if not isinstance(raw_overwrite_paths, list):
            raise Denied("write_policy_invalid", f"{caller}.overwritePaths must be a list")
        overwrite_paths = []
        for entry in raw_overwrite_paths:
            if not isinstance(entry, str) or not entry:
                raise Denied("write_policy_invalid", f"{caller}.overwritePaths entries must be non-empty strings")
            if not os.path.isabs(entry):
                raise Denied("write_policy_invalid", f"{caller}.overwritePaths entry {entry!r} is not absolute")
            if ".." in entry.split("/") or os.path.normpath(entry) != entry:
                raise Denied("write_policy_invalid", f"{caller}.overwritePaths entry {entry!r} is not normalized")
            if not any(_under(entry, root) and entry != root for root in norm_roots):
                raise Denied(
                    "write_policy_invalid",
                    f"{caller}.overwritePaths entry {entry!r} is not a file below {caller}'s own write roots",
                )
            if entry in overwrite_paths:
                raise Denied("write_policy_invalid", f"{caller}.overwritePaths has a duplicate entry: {entry}")
            overwrite_paths.append(entry)
        mode = _write_mode(ent.get("mode"), default_mode, f"{caller}.mode")
        uid, gid = _write_owner(ent, caller)
        normalized[caller] = {
            "actor": actor,
            "agentId": (ent.get("agentId") or caller).strip(),
            "roots": norm_roots,
            "maxBytes": max_bytes,
            "quotaBytes": quota,
            "overwrite": overwrite,
            "overwritePaths": overwrite_paths,
            "mode": mode,
            "uid": uid,
            "gid": gid,
        }
    protected = doc.get("protectedPrefixes") or []
    if not isinstance(protected, list) or not all(
        isinstance(p, str) and os.path.isabs(p) for p in protected
    ):
        raise Denied("write_policy_invalid", "protectedPrefixes must be absolute paths")
    # An overwrite exception inside a protected prefix would be a privilege the
    # policy is not allowed to grant at all — refuse the whole policy, by name.
    for caller, ent_norm in normalized.items():
        for entry in ent_norm["overwritePaths"]:
            for prefix in tuple(WRITE_PROTECTED_BUILTIN) + tuple(p.rstrip("/") for p in protected):
                if _under(entry, prefix):
                    raise Denied(
                        "write_policy_invalid",
                        f"{caller}.overwritePaths entry {entry!r} is a protected resource ({prefix})",
                    )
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


def _write_mode_wire(mode):
    """The ONE canonical spelling of a mode on the wire: unpadded octal ("600").

    A policy may declare ``"0600"`` or ``"600"``; both mean the same bits. The
    wire must never carry two spellings of one value, because a client that
    echoes the policy literal back at settle would then be told the settlement
    disagrees with the authorization it was just handed. Every mode emitted by
    this process goes through here.
    """
    return format(mode, "o")


def _write_mode_canonical(value):
    """Normalize a mode as it ARRIVES on the wire to the canonical spelling.

    Accepts the unpadded form ("600"), the padded policy literal ("0600") and a
    raw integer, and returns the canonical string; returns None when the value
    is not an octal mode at all, so the caller can report a schema violation
    instead of silently comparing garbage. Comparison at settle is done on this
    normalized value on BOTH sides, so "600" and "0600" are the same mode.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return format(value, "o") if 0 <= value <= 0o7777 else None
    if not isinstance(value, str) or not re.fullmatch(r"0?[0-7]{3,4}", value):
        return None
    return format(int(value, 8), "o")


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
        # Write AUTHORIZATIONS (Option B): one id, one use. Rebuilt from the
        # append-only ledger on start, so single-use survives a restart.
        self.authz = {}
        self.by_attempt = {}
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
        # Option B ledger: authorizations and their settlement (single use).
        authz_id = rec.get("authorizationId")
        event = rec.get("event")
        if event == "write_authorized" and authz_id and rec.get("state") == "pending":
            self.authz.setdefault(authz_id, rec)
            key = (rec.get("caller"), rec.get("attemptId"))
            if key[1]:
                self.by_attempt.setdefault(key, authz_id)
        elif event == "write_settled" and authz_id and rec.get("state") == "used":
            merged = dict(self.authz.get(authz_id) or {"authorizationId": authz_id})
            merged.update(rec)
            merged["state"] = "used"
            self.authz[authz_id] = merged
        elif event == "write_settle_denied" and authz_id and rec.get("state") == "used":
            # A settle refusal that BURNS (settlement_mismatch) must be as
            # durable as a successful settle, or a restart would resurrect a
            # spent authorization. Denials that burn nothing carry the prior
            # state and intentionally do not reach this branch.
            merged = dict(self.authz.get(authz_id) or {"authorizationId": authz_id})
            merged.update(rec)
            merged["state"] = "used"
            self.authz[authz_id] = merged

    def authorization(self, authz_id):
        return self.authz.get(authz_id)

    def attempt_authorization(self, caller_id, attempt_id):
        if not attempt_id:
            return None
        return self.authz.get(self.by_attempt.get((caller_id, attempt_id)))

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
        # TWO different refusals live behind "the realpath moved", and a client
        # must be able to tell them apart: a SYMLINK AT THE DESTINATION
        # (`destination_symlink` — nothing outside the roots is even implied)
        # versus a path that resolves elsewhere through some other component
        # (`path_not_authorized` — the realpath gate proper).
        if os.path.islink(candidate):
            raise Denied("destination_symlink", "destination is a symbolic link")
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
        "worker": "authorization only: the agent plane writes under its own uid "
                  "(dirfd/O_NOFOLLOW chain, temp->fsync->rehash->rename->fsync(dir)); "
                  "no broker write, no chown, no capability",
        "generation": BROKER_GENERATION,
        "testHooks": _write_test_hooks_active(),
    }


# ───────────────────── write authorization (Option B: authorize, don't write) ──
# The broker AUTHORIZES; the AGENT's own contained process WRITES, under its own
# uid. This process performs NO write, NO chown, opens no file for writing and
# holds no capability it did not already have: its only job is to decide whether
# this agent's root-owned workspace policy permits ONE exact (canonical path,
# content sha256, byte count, overwrite) tuple, and to mint a SINGLE-USE,
# HMAC-signed authorization bound to
#
#   agent id + uid, canonical destination, content sha256 + byte count,
#   actionId, attemptId, policy version + sha256, execution generation,
#   overwrite semantics, the destination signature seen at authorization time,
#   issued-at and a SHORT expiry.
#
# The authorization is recorded in the durable, fsync'd ledger (`write_authorized`,
# state `pending`) BEFORE it is returned, so a crash can never produce a silent
# second write and a replay is refused from the ledger alone.
#
# WHY (owner ruling, Option B): the broker runs unprivileged (systemd User=maat-*).
# A policy that declares a per-agent uid is UNENFORCEABLE FROM THE BROKER — it
# cannot chown — so an in-broker write refused `write_ownership_unenforceable`
# and nothing landed. Under Option B the writer IS the agent, so the artifact is
# owned by the agent by construction. No privilege, no capability, no
# ReadWritePaths and no per-content operator approval are added by this change.
#
# The trust boundary is explicit and documented in
# docs/WRITE-AUTHORIZATION-LOCAL-EXECUTION.md: the broker's signature is what
# binds the exact content commitment to an exact destination and a single use;
# the write itself is performed by the agent plane and is later re-observed from
# disk by the independent verifier. Broker privilege is NOT what bounds the blast
# radius — workspace confinement plus independent verification are.
WRITE_AUTHZ_SCHEMA = "maat-write-authorization/1"
WRITE_AUTHORIZE_KEYS = {
    "op", "path", "contentSha256", "bytes", "overwrite", "attemptId", "actionId", "correlationId",
}
WRITE_SETTLE_KEYS = {
    "op", "authorizationId", "attemptId", "actionId", "correlationId",
    "outcome", "sha256", "bytes", "mode", "uid", "gid", "nlink",
}
WRITE_AUTHORIZE_OPS = ("authorize", "write")
WRITE_SETTLE_OPS = ("settle", "commit")
WRITE_SETTLE_OUTCOMES = ("written", "aborted")
WRITE_AUTHZ_DEFAULT_TTL_S = 300
WRITE_AUTHZ_MIN_TTL_S = 5
WRITE_AUTHZ_MAX_TTL_S = 3600
WRITE_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
WRITE_ATTEMPT_RE = re.compile(r"^[A-Za-z0-9:._-]{1,200}$")


def _authz_ttl():
    try:
        ttl = int(os.environ.get("MAAT_WRITE_AUTHZ_TTL_S", "") or WRITE_AUTHZ_DEFAULT_TTL_S)
    except ValueError:
        ttl = WRITE_AUTHZ_DEFAULT_TTL_S
    return max(WRITE_AUTHZ_MIN_TTL_S, min(WRITE_AUTHZ_MAX_TTL_S, ttl))


def _boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id", "r", encoding="utf-8") as f:
            return f.read().strip() or "no-boot-id"
    except OSError:
        return "no-boot-id"


# EXECUTION GENERATION: one broker incarnation. An authorization minted by a
# broker that has since restarted (or been replaced) can never be settled: the
# write it authorized belongs to a dead execution generation.
BROKER_GENERATION = f"{_boot_id()}:{os.getpid()}:{uuid.uuid4().hex}"


def _agent_exec_uid(ent_cfg, caller_id, peer):
    """The uid the agent plane writes as — and therefore the artifact's owner.

    The broker performs no chown, so the ONLY enforceable owner is the uid the
    caller actually connects as (SO_PEERCRED) and that the policy pins. A policy
    that declares a uid the caller is not is refused here, honestly and by name.
    """
    if not isinstance(peer, dict) or not isinstance(peer.get("uid"), int):
        raise Denied("peer_identity_unavailable", "caller uid is not available (SO_PEERCRED)")
    uid = peer["uid"]
    declared = ent_cfg.get("uid")
    if declared is None:
        return uid
    if declared != uid:
        raise Denied(
            "write_ownership_unenforceable",
            f"policy declares uid {declared} but the caller connects as uid {uid}; "
            "the agent plane writes under its OWN uid and the broker performs no chown",
        )
    return declared


def _parse_write_payload(payload, where):
    if isinstance(payload, str):
        try:
            req = json.loads(payload)
        except ValueError:
            raise Denied("schema_invalid", "payload is not valid JSON")
    else:
        req = payload
    if not isinstance(req, dict):
        raise Denied("schema_invalid", "payload must be a JSON object")
    return req


def _write_binding_base(ent, caller_id, cfg, agent, action_id, correlation_id, requested, ack):
    return {
        "kind": "file_write",
        "certifiesEffect": False,
        "contentCorrectnessCertified": False,
        "action": ack,
        "caller": caller_id,
        "actor": (ent.get("actor") or "").strip(),
        "agentId": agent,
        "actionId": action_id,
        "correlationId": correlation_id,
        "requestedPath": requested,
    }


def _bind_caller(cfg, ent, caller_id):
    """The token's actor must be the configured write actor. Never caller-supplied."""
    actor = (ent.get("actor") or cfg["callers"].get(caller_id, {}).get("actor") or "").strip()
    if not actor:
        raise Denied("caller_unbound", "token entry declares no actor")
    declared = (cfg["callers"].get(caller_id) or {}).get("actor")
    if not declared or actor != declared:
        raise Denied("caller_unbound", "token actor is not the configured write actor")
    return actor, cfg["callers"][caller_id]["agentId"]


def _destination_signature(st):
    if st is None:
        return None
    return {
        "dev": st.st_dev,
        "ino": st.st_ino,
        "size": st.st_size,
        "mtimeNs": st.st_mtime_ns,
        "type": stat.S_IFMT(st.st_mode),
    }


def handle_write_authorize(ent, caller_id, payload, peer=None):
    """Mint ONE single-use authorization for ONE file write. Performs no write.

    Every protection the old in-broker write applied is applied here, because
    this is where the decision is made: closed schema, canonicalization,
    traversal/control characters, own-roots-only, peer workspaces, builtin and
    policy protected prefixes, symlink/hardlink/directory/foreign-owner
    destinations, overwrite as a CAP, content ceiling, quota projection.
    """
    # A payload that is not text cannot describe an authorized consequence. This
    # runs BEFORE anything is parsed, decided or minted: no authorization may be
    # issued for a path or a string that has no UTF-8 byte representation.
    reject_non_utf8(payload, "payload")
    req = _parse_write_payload(payload, "write_authorize")
    reject_non_utf8(req, "payload")
    unknown = set(req) - WRITE_AUTHORIZE_KEYS
    if unknown:
        raise Denied("schema_invalid", f"unexpected keys: {sorted(unknown)}")
    for field in ("actionId", "correlationId"):
        value = req.get(field)
        if value is not None and not isinstance(value, str):
            raise Denied("schema_invalid", f"{field} must be a string or null")
    if req.get("op") not in WRITE_AUTHORIZE_OPS:
        raise Denied("schema_invalid", f"op must be one of {list(WRITE_AUTHORIZE_OPS)}")
    requested = req.get("path")
    action_id = req.get("actionId")
    correlation_id = req.get("correlationId")
    attempt_id = req.get("attemptId")
    if not isinstance(attempt_id, str) or not WRITE_ATTEMPT_RE.match(attempt_id):
        raise Denied("schema_invalid", "attemptId must be a bounded identifier")
    sha = req.get("contentSha256")
    if not isinstance(sha, str) or not WRITE_SHA_RE.match(sha):
        raise Denied("schema_invalid", "contentSha256 must be a lowercase hex sha256")
    raw_bytes = req.get("bytes")
    if not isinstance(raw_bytes, int) or isinstance(raw_bytes, bool) or raw_bytes < 1:
        raise Denied("schema_invalid", "bytes must be a positive integer")
    if raw_bytes > WRITE_HARD_MAX_BYTES:
        raise Denied("content_too_large", f"{raw_bytes} > {WRITE_HARD_MAX_BYTES}")
    # DECLARED intent only: `None` means "the caller said nothing", which is NOT
    # the same fact as `False` and must not be flattened into it.
    declared_overwrite = req.get("overwrite")
    if declared_overwrite is not None and not isinstance(declared_overwrite, bool):
        raise Denied("schema_invalid", "overwrite must be a boolean")

    cfg = load_write_policy()
    # ORDER: registration is decided BEFORE the actor binding. An actor that is
    # not the configured writer is not a writer at all, so a caller with no
    # policy entry is `writer_unregistered` (no roots exist for it), while an
    # entry whose actor is not this token's is `caller_unbound`. Two different
    # facts, two different codes, both reachable on the wire.
    bound = cfg["callers"].get(caller_id) or {}
    base = _write_binding_base(ent, caller_id, cfg, bound.get("agentId") or caller_id,
                              action_id, correlation_id, requested, "write_authorize")

    # ONE attemptId is ONE authorization. A replay (or a duplicated attempt) is
    # refused from the durable ledger, not from in-memory state.
    if _write_ledger().attempt_authorization(caller_id, attempt_id) is not None:
        raise Denied("authorization_duplicate", f"attemptId {attempt_id} was already authorized")

    try:
        ent_cfg = cfg["callers"].get(caller_id)
        if ent_cfg is None:
            raise Denied("writer_unregistered", f"caller {caller_id!r} has no write roots")
        actor, agent = _bind_caller(cfg, ent, caller_id)
        canonical = authorize_write_path(cfg, caller_id, requested)
        if raw_bytes > ent_cfg["maxBytes"]:
            raise Denied("content_too_large", f"{raw_bytes} > {ent_cfg['maxBytes']}")
        # PERMITTED is the policy cap for this caller; DECLARED is what this call
        # asked for; EFFECTIVE (the legacy `overwrite` field) is the intersection
        # and is what the writer may act on. Keeping all three on the wire makes
        # "create under a permissive policy" unambiguous instead of reporting
        # `overwrite: true` for a write that replaced nothing.
        permitted_overwrite = bool(ent_cfg["overwrite"])
        # A per-file exception can only ever ADD the exact path the policy named,
        # after authorize_write_path() has already refused traversal, symlinks,
        # peer workspaces, builtin and policy protected prefixes. `overwrite: false`
        # therefore still means create-only for every other destination.
        if not permitted_overwrite and canonical in ent_cfg["overwritePaths"]:
            permitted_overwrite = True
        if declared_overwrite is True and not permitted_overwrite:
            raise Denied(
                "overwrite_not_permitted",
                f"the write policy for {caller_id} forbids replacing existing content",
            )
        overwrite = permitted_overwrite if declared_overwrite is None else declared_overwrite
        root = _write_root_for(ent_cfg, canonical, caller_id)
        rel = os.path.relpath(canonical, root).split("/")
        name = rel[-1]
        parent_parts = rel[:-1]
        parent_path = os.path.dirname(canonical)
        target_uid = _agent_exec_uid(ent_cfg, caller_id, peer)
        target_gid = (peer or {}).get("gid")

        mode = _write_mode_wire(ent_cfg["mode"])
        dir_fd, opened = _open_dir_chain(root, parent_parts)
        try:
            # Race hook: the chain is open, its identity is not asserted yet.
            _write_test_pause("AFTER_DIR_OPEN")
            for fd in opened[:-1]:
                _assert_dir_chain_trusted(os.fstat(fd), target_uid)
            st_dir = _assert_dir_identity(dir_fd, parent_path)
            _assert_dir_chain_trusted(st_dir, target_uid)

            before = _write_entry_state(dir_fd, name)
            # Race hook: observed, not yet decided.
            _write_test_pause("AFTER_SNAPSHOT")
            if before is not None:
                if stat.S_ISLNK(before.st_mode):
                    raise Denied("destination_symlink", "destination is a symbolic link")
                if stat.S_ISDIR(before.st_mode):
                    raise Denied("destination_is_directory", "destination is a directory")
                if not stat.S_ISREG(before.st_mode):
                    raise Denied("destination_not_regular", "destination is not a regular file")
                if before.st_nlink > 1:
                    raise Denied("destination_hardlink", "destination is hardlinked to another name")
                if before.st_uid != target_uid:
                    raise Denied("destination_foreign_owner", f"destination owned by uid {before.st_uid}")
                if not overwrite:
                    raise Denied("overwrite_not_declared", "destination exists and overwrite was not declared")

            usage = _write_usage(ent_cfg["roots"])
            accounted = usage - (before.st_size if before is not None else 0)
            if accounted + raw_bytes > ent_cfg["quotaBytes"]:
                raise Denied(
                    "quota_exceeded",
                    f"{accounted + raw_bytes} > {ent_cfg['quotaBytes']} bytes for {agent}",
                )

            now = time.time()
            core = {
                "schema": WRITE_AUTHZ_SCHEMA,
                "authorizationId": str(uuid.uuid4()),
                "caller": caller_id,
                "actor": actor,
                "agentId": agent,
                "uid": target_uid,
                "gid": target_gid,
                "path": canonical,
                "contentSha256": sha,
                "bytes": raw_bytes,
                # `overwrite` is the EFFECTIVE permission the writer may act on;
                # the two explicit companions say WHY: what this call declared
                # (null = it declared nothing) inside what the policy permits.
                "overwrite": bool(overwrite),
                "overwriteDeclared": declared_overwrite,
                "overwritePermitted": permitted_overwrite,
                "created": before is None,
                "mode": mode,
                "destination": _destination_signature(before),
                "attemptId": attempt_id,
                "actionId": action_id,
                "correlationId": correlation_id,
                "policyPath": cfg["path"],
                "policySha256": cfg["sha256"],
                "policyVersion": f"wp1-{cfg['sha256'][:16]}",
                "generation": BROKER_GENERATION,
                "issuedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
                "expiresAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + _authz_ttl())),
                "expiresAtMs": int((now + _authz_ttl()) * 1000),
            }
            secret = _read_caller_secret(caller_id)
            digest = delegation_digest(core)
            authorization = {**core, "digest": digest, "signature": sign_digest(digest, secret)}
        finally:
            for fd in opened:
                try:
                    os.close(fd)
                except OSError:
                    pass

        record = {
            **base,
            "event": "write_authorized",
            "state": "pending",
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "authorizationId": core["authorizationId"],
            "attemptId": attempt_id,
            "canonicalPath": canonical,
            "uid": target_uid,
            "contentSha256": sha,
            "bytes": raw_bytes,
            "overwrite": bool(overwrite),
            "overwriteDeclared": declared_overwrite,
            "overwritePermitted": permitted_overwrite,
            "created": before is None,
            "mode": core["mode"],
            "policySha256": cfg["sha256"],
            "policyVersion": core["policyVersion"],
            "generation": BROKER_GENERATION,
            "issuedAt": core["issuedAt"],
            "expiresAt": core["expiresAt"],
            "expiresAtMs": core["expiresAtMs"],
            "destination": core["destination"],
            "provenance": _write_provenance(cfg, ent_cfg),
        }
        # DURABLE BEFORE RELEASE: appends + fsyncs. The caller only ever sees an
        # authorization the ledger already holds.
        _write_record(record)
        log({"event": "write_authorized", "caller": caller_id, "agentId": agent,
             "path": canonical, "sha256": sha, "bytes": raw_bytes, "uid": target_uid,
             "attemptId": attempt_id, "authorizationId": core["authorizationId"]})
        return {"authorization": authorization, "provenance": record["provenance"],
                "certifiesEffect": False, "contentCorrectnessCertified": False}
    except Denied as d:
        denial = {
            **base,
            # NOT `write_authorize`: a denial and a mint must never share an
            # event name that differs from the success by one character.
            "event": "write_authorize_denied",
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "status": "write_denied",
            "deniedCode": d.code,
            "deniedDetail": d.detail,
            "attemptId": attempt_id,
            "contentSha256": sha,
            "bytes": raw_bytes,
            "canonicalPath": None,
            "provenance": _write_provenance(cfg, cfg["callers"].get(caller_id) or {}),
        }
        try:
            _write_record(denial)
        except OSError:
            pass
        raise


def handle_write_settle(ent, caller_id, payload):
    """Burn ONE authorization (single use) and record what the agent reports.

    The broker did not perform this write and did not observe the disk, so the
    record it appends here is `certifiesEffect: false` and names the reporting
    plane. Independent verification is a SEPARATE step performed by the runtime
    from the artifacts on disk (never from this claim).
    """
    # Refused before the authorization is looked up, let alone burned: a
    # settlement payload that is not text cannot name a real consequence.
    reject_non_utf8(payload, "payload")
    req = _parse_write_payload(payload, "write_settle")
    reject_non_utf8(req, "payload")
    unknown = set(req) - WRITE_SETTLE_KEYS
    if unknown:
        raise Denied("schema_invalid", f"unexpected keys: {sorted(unknown)}")
    if req.get("op") not in WRITE_SETTLE_OPS:
        raise Denied("schema_invalid", f"op must be one of {list(WRITE_SETTLE_OPS)}")
    authz_id = req.get("authorizationId")
    if not isinstance(authz_id, str) or not UUID_RE.match(authz_id):
        raise Denied("schema_invalid", "authorizationId must be a uuid")
    attempt_id = req.get("attemptId")
    outcome = req.get("outcome")
    if outcome not in WRITE_SETTLE_OUTCOMES:
        raise Denied("schema_invalid", f"outcome must be one of {list(WRITE_SETTLE_OUTCOMES)}")
    # A reported mode is normalized, never compared as text: "600" and the
    # policy literal "0600" are the SAME value. A value that is not an octal mode
    # at all is a schema violation, not a settlement disagreement.
    reported_mode = req.get("mode")
    if reported_mode is not None and _write_mode_canonical(reported_mode) is None:
        raise Denied("schema_invalid", "mode must be an octal string like \"600\" or \"0600\"")

    ledger = _write_ledger()
    prior = ledger.authorization(authz_id)
    base = {
        "kind": "file_write",
        "certifiesEffect": False,
        "contentCorrectnessCertified": False,
        "action": "write_settle",
        "caller": caller_id,
        "actionId": req.get("actionId"),
        "correlationId": req.get("correlationId"),
        "authorizationId": authz_id,
        "attemptId": attempt_id,
        "reportedBy": "agent-plane",
    }

    def refuse(code, detail="", burn=False):
        record = {
            **base,
            # Never `write_settled`: a settlement refusal must not share an
            # event name with a settlement success.
            "event": "write_settle_denied",
            "state": "used" if burn else (prior or {}).get("state", "unknown"),
            "status": "settle_denied",
            "deniedCode": code,
            "deniedDetail": detail,
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        try:
            _write_record(record)
        except OSError:
            pass
        raise Denied(code, detail)

    if prior is None:
        refuse("authorization_unknown", f"no authorization {authz_id}")
    assert prior is not None  # refuse() always raises; explicit for readers/linters
    if prior.get("caller") != caller_id:
        refuse("authorization_foreign_caller",
               f"authorization belongs to {prior.get('caller')}")
    if prior.get("attemptId") != attempt_id:
        refuse("authorization_attempt_mismatch",
               f"authorization is bound to attempt {prior.get('attemptId')}")
    if prior.get("state") != "pending":
        refuse("authorization_replayed", "authorization was already settled")
    if prior.get("generation") != BROKER_GENERATION:
        refuse("authorization_stale_generation", "authorization was minted by another execution generation")
    if int(time.time() * 1000) > int(prior.get("expiresAtMs") or 0):
        refuse("authorization_expired", f"authorization expired at {prior.get('expiresAt')}")
    if outcome == "written":
        # Consistency, not trust: the settlement must describe the SAME artifact
        # the authorization covers. Anything else burns the authorization.
        mismatched = []
        if req.get("sha256") != prior.get("contentSha256"):
            mismatched.append("sha256")
        if req.get("bytes") != prior.get("bytes"):
            mismatched.append("bytes")
        if req.get("uid") != prior.get("uid"):
            mismatched.append("uid")
        # NORMALIZED on both sides: the authorization's canonical "600" matches a
        # client echoing either "600" or the policy's "0600".
        if _write_mode_canonical(req.get("mode")) != _write_mode_canonical(prior.get("mode")):
            mismatched.append("mode")
        if mismatched:
            refuse("settlement_mismatch",
                   f"settlement disagrees with the authorization on {','.join(mismatched)}", burn=True)

    record = {
        **base,
        "event": "write_settled",
        "state": "used",
        "outcome": outcome,
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "canonicalPath": prior.get("canonicalPath"),
        "contentSha256": prior.get("contentSha256"),
        "bytes": prior.get("bytes"),
        "uid": prior.get("uid"),
        "mode": prior.get("mode"),
        "reportedSha256": req.get("sha256"),
        "reportedBytes": req.get("bytes"),
        "reportedUid": req.get("uid"),
        "reportedNlink": req.get("nlink"),
        # Recorded verbatim AND canonically, so the evidence shows exactly what
        # the client said ("0600") next to the value it was compared as ("600").
        "reportedMode": reported_mode,
        "reportedModeCanonical": _write_mode_canonical(reported_mode),
        "generation": BROKER_GENERATION,
    }
    _write_record(record)
    log({"event": "write_settled", "caller": caller_id, "authorizationId": authz_id,
         "attemptId": attempt_id, "outcome": outcome})
    return {
        "settlement": {
            "authorizationId": authz_id,
            "attemptId": attempt_id,
            "state": "used",
            "outcome": outcome,
            "canonicalPath": prior.get("canonicalPath"),
            "contentSha256": prior.get("contentSha256"),
            "bytes": prior.get("bytes"),
            "uid": prior.get("uid"),
            "mode": prior.get("mode"),
            "certifiesEffect": False,
            "contentCorrectnessCertified": False,
            "reportedBy": "agent-plane",
            "verifiedBy": None,
        }
    }

# ───────────────────────── dispatcher ────────────────────────────────────────
def _action_allowed(ent, action):
    """Token action allowlist, with the write actions treated as one family.

    A token that names `write_file` (the historical name) is allowed to mint an
    authorization and to settle it; a token that names the explicit
    `write_authorize`/`write_settle` pair is allowed the legacy name too. The
    family is still opt-in per caller: a token with neither can do neither.
    """
    actions = set(ent.get("actions") or [])
    if action in actions:
        return True
    if action in ("write_file", "write_authorize", "write_settle"):
        return bool(actions & {"write_file", "write_authorize", "write_settle"})
    return False


def _peer_credentials(sock):
    """The uid/gid the caller actually connects as (kernel SO_PEERCRED).

    This is the identity the agent plane writes as, and therefore the only owner
    the broker can honestly bind into an authorization. Unavailable => the write
    actions refuse (`peer_identity_unavailable`), never guess.
    """
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", raw)
        return {"pid": pid, "uid": uid, "gid": gid}
    except OSError:
        return None


WRITE_PLANE_ACTIONS = ("write_file", "write_authorize", "write_settle")


def _non_utf8_string(value, where):
    """(field, offset, reason) of the FIRST string that is not UTF-8 encodable."""
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as e:
            return where, e.start, e.reason
        return None
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            found = _non_utf8_string(item, f"{where}[{index}]")
            if found is not None:
                return found
        return None
    if isinstance(value, dict):
        for key, item in value.items():
            found = _non_utf8_string(key, f"{where} key")
            if found is not None:
                return found
            found = _non_utf8_string(item, f"{where}.{key}")
            if found is not None:
                return found
        return None
    return None


def reject_non_utf8(value, where="payload"):
    """Refuse a payload value whose DECODED string is not UTF-8 text.

    The wire is ASCII (`json.dumps(..., ensure_ascii=True)`), so a lone surrogate
    escape such as "\\ud800" travels fine and decodes into a `str` that is not
    text at all: encoding it later (a path, a filesystem call, a log line) either
    raises deep inside an effector or — worse — silently writes U+FFFD. Refused
    here, per FIELD, with the character offset, before any effector sees it.
    """
    found = _non_utf8_string(value, where)
    if found is not None:
        field, offset, reason = found
        raise Denied("payload_not_utf8",
                     f"{field} character offset {offset} is not UTF-8 ({reason})")


def handle(req, peer=None):
    tokens = load_tokens()
    tok = req.get("token", "")
    ent = tokens.get(tok)
    if not ent:
        log({"event": "deny", "reason": "unauthenticated", "token_seen": bool(tok)})
        return {"ok": False, "error": "unauthenticated"}
    caller = ent["caller"]
    action = req.get("action", "")
    if not _action_allowed(ent, action):
        log({"event": "deny", "caller": caller, "action": action, "reason": "action_not_authorized"})
        return {"ok": False, "error": "action_not_authorized"}
    payload = req.get("payload")
    # Scoped effectors — NO generic shell, NO generic fs, NO secret return.
    try:
        if action in WRITE_PLANE_ACTIONS or action in ("diagnose.exec",):
            # THE WIRE IS TEXT; a payload that is not is refused here, before any
            # effector sees it, so no path or string that cannot be UTF-8 encoded
            # can reach a filesystem call or an authorization. The handlers repeat
            # this for in-process callers (they are imported directly by tests).
            reject_non_utf8(payload, "payload")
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
        elif action == "diagnose.exec":
            # Structured, read-only diagnostics. The caller names an op; this
            # process performs it in-process under root-owned per-caller scope,
            # and records a durable receipt. No shell/subprocess/executable.
            res = handle_diagnose(ent, caller, payload)
        elif action == "diagnose.reconcile":
            res = {
                "kind": "diagnostic_reconciliation",
                "certifiesEffect": False,
                "reconciled": reconcile_diagnose(),
            }
        elif action == "memory.write":
            # Model-authored consolidation, written under THIS broker's own
            # memory identity. Never an effect: the model's result can confirm
            # the record exists, never certify an external consequence.
            res = handle_memory_write(ent, caller, _memory_payload(payload))
        elif action == "memory.recall":
            res = handle_memory_recall(ent, caller, _memory_payload(payload))
        elif action in ("write_file", "write_authorize"):
            # Governed authorship of ONE file under the caller's root-owned
            # scoped workspace policy — AUTHORIZATION ONLY. Nothing is written
            # and no chown happens: the agent's own confined process performs
            # the write under its own uid after this broker has minted and
            # durably recorded a single-use authorization for these exact bytes.
            # `certifiesEffect: false` is always true of this response.
            res = handle_write_authorize(ent, caller, payload, peer)
        elif action == "write_settle":
            # Burn the authorization exactly once and record what the agent
            # reports. The broker performed no write and observed no disk, so
            # this record certifies no effect; verification is separate.
            res = handle_write_settle(ent, caller, payload)
        else:
            return {"ok": False, "error": "no_such_effector"}
    except Denied as d:
        log({"event": "deny", "caller": caller, "action": action, "reason": d.code, "detail": d.detail})
        return {"ok": False, "denied": True, "executed": False, "error": d.code, "detail": d.detail}
    log({"event": "allow", "caller": caller, "action": action})
    return {"ok": True, "result": res}


class Handler(socketserver.StreamRequestHandler):
    """One request line in, one response line out — with HONEST error labelling.

    A single `except Exception -> bad_request` conflated three different faults,
    and the worst conflation was the one that mattered: an INTERNAL exception
    raised inside an effector (a `UnicodeDecodeError` from reading a raw-binary
    identity file as text) escaped `handle()`'s `except Denied` and was reported
    to the caller as its own fault. Each fault now has its own code:

      * `wire_encoding_invalid` — the request line is not UTF-8. Reported with
        the BYTE OFFSET of the first invalid byte, because the wire contract is
        ASCII (`json.dumps(..., ensure_ascii=True)`) and a non-UTF-8 byte means
        the client encoded something it should have kept as bytes.
      * `wire_json_invalid` — valid UTF-8 that is not exactly one JSON object.
      * `internal_error:{Type}` — the request was well-formed and the BROKER
        failed. Never `bad_request`: a broker fault is never the client's.
    """

    def _reply(self, resp):
        self.wfile.write((json.dumps(resp) + "\n").encode())

    def handle(self):
        line = self.rfile.readline()
        if not line:
            return
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError as e:
            log({"event": "deny", "reason": "wire_encoding_invalid", "offset": e.start})
            self._reply({
                "ok": False,
                "error": "wire_encoding_invalid",
                "detail": f"request line byte offset {e.start} is not UTF-8 ({e.reason})",
            })
            return
        try:
            req = json.loads(text)
        except ValueError as e:
            log({"event": "deny", "reason": "wire_json_invalid"})
            self._reply({
                "ok": False,
                "error": "wire_json_invalid",
                "detail": f"request line is not JSON ({e.__class__.__name__})",
            })
            return
        if not isinstance(req, dict):
            log({"event": "deny", "reason": "wire_json_invalid"})
            self._reply({
                "ok": False,
                "error": "wire_json_invalid",
                "detail": f"request line must be a JSON object, got {type(req).__name__}",
            })
            return
        try:
            # The connecting uid is the identity the agent plane will write as.
            resp = handle(req, peer=_peer_credentials(self.request))
        except Exception as e:  # noqa: BLE001 — an INTERNAL fault, never a client error
            log({"event": "internal_error", "reason": type(e).__name__})
            # Type name only: an exception MESSAGE can carry secret material.
            resp = {
                "ok": False,
                "error": f"internal_error:{type(e).__name__}",
                "detail": f"{type(e).__name__} raised inside the broker",
            }
        self._reply(resp)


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
        # A diagnostic interrupted between `started` and its terminal receipt is
        # marked uncertain, never silently promoted to success.
        reconciled = reconcile_diagnose()
        if reconciled:
            log({"event": "diagnose_reconciled", "count": reconciled})
    except Exception as e:  # noqa: BLE001 — reconciliation is best effort
        log({"event": "diagnose_reconcile_skipped", "reason": f"{e.__class__.__name__}"})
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
