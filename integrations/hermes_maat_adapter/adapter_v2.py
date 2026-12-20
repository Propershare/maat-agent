"""Adapter v2 — canonical decision mapping.

  guard allow  → BROKER ELIGIBILITY (never direct execution):
                   adapter asks the Ma'at broker for a release; execution
                   proceeds only if the broker returns released/claimed true.
  guard review → PENDING HUMAN APPROVAL: blocked, distinct state, resumable.
  guard deny   → TERMINAL REJECTION: blocked, no retry path.
  guard error  → FAIL CLOSED: auth failure, malformed response, timeout,
                   unreachable service all block with their own reason codes.

Coverage: every Hermes tool call (native, shell, delegation, cron, extension);
unclassified tools are consequential by default.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .broker_client import BrokerClient, BrokerUnavailable, Release
from .enforcement import ApprovalLedger, EmergencyStop
from .guard_client_v2 import GuardClient, GuardUnavailable, GuardVerdict

READ_ONLY = frozenset({"read_file", "search_files", "web_search", "web_extract", "vision_analyze",
                       "skills_list", "skill_view", "todo_list", "session_search", "fact_store",
                       "memory_search", "maat_diagnose"})
SHELL = frozenset({"terminal", "shell", "bash", "run_command", "exec"})
DELEGATION = frozenset({"delegate_task", "subagent", "spawn_agent"})
CRON = frozenset({"cronjob_manage", "cron_create", "schedule_job"})
WRITE = frozenset({"write_file", "patch", "skill_manage", "memory", "fact_feedback",
                   "browser_exec", "computer_use", "kanban_write", "github_pr"})

# outcome states recorded in the journal (also returned to the caller message)
STATE_EXECUTE = "execute_released"
STATE_PENDING = "pending_human_approval"
STATE_DENIED = "denied_terminal"
STATE_GUARD_FAIL = "blocked_guard_unavailable"
STATE_BROKER_FAIL = "blocked_broker_unreleased"


def classify(tool_name: str) -> tuple[str, str, str]:
    """→ (surface, action.kind, risk)."""
    n = (tool_name or "").strip().lower()
    if n in READ_ONLY:
        return "native_tools", "read", "low"
    if n in SHELL:
        return "shell", "shell.exec", "protected"
    if n in DELEGATION:
        return "delegation", "agent.delegate", "high"
    if n in CRON:
        return "cron", "job.schedule", "high"
    if n in WRITE:
        return "native_tools", "write", "high"
    return "native_tools", "write", "high"  # unknown ⇒ consequential


WRITE_KINDS = frozenset({"write", "file_write", "write_file"})

# Structured diagnostics are a CLOSED schema. There is deliberately no command,
# argv, executable, env, cwd, uid, or redirect field; the broker performs the op
# in-process under a root-owned per-caller scope. Kept in sync with broker.py's
# DIAGNOSE_OPS/DIAGNOSE_PATH_OPS.
DIAGNOSE_OPS = frozenset({"hostname", "whoami", "pwd", "date", "uname", "id",
                          "uptime", "df", "ls", "stat", "memory", "storage",
                          "gpu", "cpu", "load"})
DIAGNOSE_PATH_OPS = frozenset({"df", "ls", "stat"})
DIAGNOSE_KEYS = frozenset({"op", "path", "maxBytes", "actionId", "correlationId"})




@dataclass


class AdapterConfig:
    enabled: bool = True
    journal_path: str = "~/.maat/hermes-adapter-journal.jsonl"
    broker_socket: str | None = None
    guard_endpoint: str | None = None
    machine_id: str | None = None
    actor_id: str = "imhotep"
    role: str = "operator"
    stop_path: str = "/run/maat/GOVERNANCE-STOP"
    ledger_path: str = "~/.maat/approvals.jsonl"

    @classmethod
    def from_env(cls) -> "AdapterConfig":
        flag = (os.environ.get("MAAT_ADAPTER_ENABLED") or "1").strip().lower() not in {"0", "false", "no", "off"}
        return cls(
            enabled=flag,
            journal_path=os.environ.get("MAAT_ADAPTER_JOURNAL", "~/.maat/hermes-adapter-journal.jsonl"),
            broker_socket=os.environ.get("MAAT_BROKER_SOCKET"),
            guard_endpoint=os.environ.get("TEHUTI_GUARD_URL"),
            machine_id=os.environ.get("TEHUTI_GUARD_MACHINE_ID"),
            actor_id=os.environ.get("MAAT_AGENT_ID", "imhotep"),
            role=os.environ.get("MAAT_AGENT_ROLE", "operator"),
            stop_path=os.environ.get("MAAT_STOP_FILE", "/run/maat/GOVERNANCE-STOP"),
            ledger_path=os.environ.get("MAAT_APPROVAL_LEDGER", "~/.maat/approvals.jsonl"),
        )


class MaatAdapterV2:
    def __init__(self, config: AdapterConfig | None = None, guard: GuardClient | None = None,
                 broker: BrokerClient | None = None) -> None:
        self.config = config or AdapterConfig.from_env()
        self.guard = guard or GuardClient(endpoint=self.config.guard_endpoint,
                                         machine_id=self.config.machine_id,
                                         actor_id=self.config.actor_id, role=self.config.role)
        self.broker = broker or BrokerClient(socket_path=self.config.broker_socket)
        self.journal = Path(os.path.expanduser(self.config.journal_path))
        self.stop = EmergencyStop(self.config.stop_path)
        self.ledger = ApprovalLedger(self.config.ledger_path)
        self._pending_settle: dict[str, Any] | None = None

    def _record(self, **f: Any) -> None:
        try:
            self.journal.parent.mkdir(parents=True, exist_ok=True)
            with self.journal.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"ts": time.time(), **f}, sort_keys=True) + "\n")
        except OSError:
            pass

    def authorize(self, tool_name: str, args: dict[str, Any] | None = None) -> tuple[bool, str, dict[str, Any]]:
        args = args or {}
        surface, kind, risk = classify(tool_name)
        resource = str(args.get("path") or args.get("file_path") or args.get("command") or tool_name)
        action_id = os.environ.get("MAAT_RESUME_ACTION_ID") or ""
        attempt_id = os.environ.get("MAAT_RESUME_ATTEMPT") or ""
        if not action_id:
            # Asynchronous operator approval: the grant may be delivered to a RUNNING
            # gateway (active-token) after the call was held. Adopt that exact action
            # only when the delivered record names a resource identical to this call
            # and a held (pending_human_approval) record exists for that action, so an
            # unrelated tool invocation can never consume the pending approval.
            try:
                _tf = os.environ.get("MAAT_APPROVAL_TOKEN_FILE")
                _jp = os.environ.get("MAAT_ADAPTER_JOURNAL")
                if _tf and _jp and os.path.exists(_tf):
                    _p = json.loads(Path(_tf).read_text(encoding="utf-8"))
                    _aid, _att = _p.get("action_id"), _p.get("attempt_id")
                    if _aid and _att and _p.get("resource") == resource:
                        with open(_jp, encoding="utf-8") as _jf:
                            _held = any(
                                json.loads(_l).get("actionId") == _aid
                                and json.loads(_l).get("state") == "pending_human_approval"
                                for _l in _jf if _l.strip())
                        if _held:
                            action_id, attempt_id = _aid, _att
            except Exception:
                pass
        action_id = action_id or str(uuid.uuid4())
        attempt_id = attempt_id or f"hermes:{action_id}:{uuid.uuid4().hex[:8]}"
        correlation_id = str(uuid.uuid4())
        meta: dict[str, Any] = {"surface": surface, "kind": kind, "risk": risk,
                                "resource": resource, "actionId": action_id,
                                "attempt": attempt_id, "correlationId": correlation_id}

        # A patch is a read-modify-write of an EXISTING file. Materialize the
        # exact resulting bytes before the broker is asked to authorize them;
        # the broker still decides whether this caller may replace the path.
        wire_args: dict[str, Any] = args
        if (tool_name or "").strip().lower() == "patch":
            _content, _perr = self._materialize_patch(resource, args)
            if _perr:
                self._record(tool=tool_name, state="blocked_patch_precondition", **meta)
                return False, f"Ma'at patch not prepared: {_perr}", {
                    **meta, "state": "blocked_patch_precondition"}
            wire_args = {**args, "content": _content, "overwrite": True}
            meta["patchBytes"] = len(_content.encode("utf-8"))

        if self.stop.engaged():
            reason = self.stop.reason()
            self._record(tool=tool_name, state="blocked_emergency_stop", **meta)
            return False, f"Ma'at emergency stop engaged — no new governed mutations ({reason})", {**meta, "state": "blocked_emergency_stop"}

        if not self.config.enabled:
            self._record(tool=tool_name, state="adapter_disabled", **meta)
            return False, "maat adapter disabled — consequential execution denied", {**meta, "state": "adapter_disabled"}

        # 1. guard verdict
        try:
            verdict: GuardVerdict = self.guard.decide(kind, resource, risk, args)
        except GuardUnavailable as exc:
            meta["error"] = str(exc)
            self._record(tool=tool_name, state=STATE_GUARD_FAIL, **meta)
            return False, f"Ma'at guard unavailable — execution denied ({exc})", {**meta, "state": STATE_GUARD_FAIL}

        meta.update(guard=verdict.decision, guardReason=verdict.reason,
                    guardCorrelation=verdict.correlation_id, explanation=verdict.explanation_id)

        if verdict.decision == "deny":
            self._record(tool=tool_name, state=STATE_DENIED, **meta)
            return False, f"Ma'at rejected {kind}/{resource}: {verdict.reason}", {**meta, "state": STATE_DENIED}

        if verdict.decision == "review":
            token, why = self._delivered_approval(args, action_id=action_id, attempt_id=attempt_id,
                                                  kind=kind, resource=resource)
            meta["approval"] = why
            if token:
                verdict = GuardVerdict(decision="allow", reason=f"operator approval bound to {action_id}/{attempt_id} ({why})",
                                       severity=verdict.severity, correlation_id=verdict.correlation_id,
                                       explanation_id=verdict.explanation_id, raw=verdict.raw)
                meta["guard"] = "allow_after_approval"
            elif why == "no approval presented":
                self._record(tool=tool_name, state=STATE_PENDING, **meta)
                return False, (f"Ma'at requires human approval for {kind}/{resource} "
                               f"({verdict.reason}); action held as {action_id} attempt {attempt_id}"), {**meta, "state": STATE_PENDING}
            else:
                self._record(tool=tool_name, state="blocked_approval_invalid", **meta)
                return False, f"Ma'at approval rejected: {why}", {**meta, "state": "blocked_approval_invalid"}

        # observation: the guard's allow verdict is the authority for read/observe;
        # no execution is released and no broker release is required
        if kind in ("read", "observe"):
            self._record(tool=tool_name, state="allowed_observe", **meta)
            return True, f"Ma'at observe allowed for {kind}/{resource} ({verdict.reason})", {**meta, "state": "allowed_observe"}

        # 2. allow ⇒ broker eligibility, never direct execution
        try:
            release: Release = self.broker.release(
                action_id=action_id, correlation_id=correlation_id, actor_id=self.config.actor_id,
                operation=kind, resource=resource, params=wire_args,
                guard_correlation_id=verdict.correlation_id, attempt_id=attempt_id)
        except BrokerUnavailable as exc:
            meta["error"] = str(exc)
            self._record(tool=tool_name, state=STATE_BROKER_FAIL, **meta)
            return False, f"Ma'at broker did not release execution — denied ({exc})", {**meta, "state": STATE_BROKER_FAIL}

        if not release.released:
            meta["brokerReason"] = release.reason
            self._record(tool=tool_name, state=STATE_BROKER_FAIL, **meta)
            return False, f"Ma'at broker refused release: {release.reason}", {**meta, "state": STATE_BROKER_FAIL}

        meta.update(released=True, receipt=release.receipt_id, receiptStatus=release.status,
                    attempt=getattr(release, "attempt_id", ""))
        if kind in WRITE_KINDS and os.environ.get("MAAT_EFFECTOR_SOCKET"):
            _auth = ((release.raw.get("result") or {}).get("authorization") or {}) if isinstance(release.raw, dict) else {}
            _content = wire_args.get("content")
            if not isinstance(_content, str):
                _content = ""
            _ok, _why, _em = self._effector_write(
                path=resource, content=_content, mode=_auth.get("mode", "600"),
                action_id=action_id, attempt_id=attempt_id, authorization_id=release.receipt_id,
                correlation_id=correlation_id, overwrite=bool(_auth.get("overwrite")),
                destination=_auth.get("destination"))
            meta.update(item=_em.get("effector"))
            if _ok:
                meta["state"] = STATE_EXECUTE
                self._record(tool=tool_name, state="effector_written", **{
                    k: v for k, v in meta.items() if k != "state"})
                # The effect already happened through the effector; the native tool
                # must NOT run (the workspace is read-only inside the sandbox).
                return False, (f"{_why}: {resource} ({len(_content.encode())} bytes, "
                               f"mode {_em.get('effector', {}).get('mode')}). "
                               f"Do not call write_file again — the write is done."), {**meta, "state": "effector_written"}
            self._record(tool=tool_name, **_em, **meta)
            return False, f"{_why} — no file was written", {**meta, "state": _em.get("state", STATE_BROKER_FAIL)}
        if kind in WRITE_KINDS and release.receipt_id and getattr(release, "attempt_id", ""):
            _auth = ((release.raw.get("result") or {}).get("authorization") or {}) if isinstance(release.raw, dict) else {}
            self._pending_settle = {"tool": tool_name, "authorization_id": release.receipt_id,
                                    "attempt_id": release.attempt_id, "action_id": action_id,
                                    "correlation_id": correlation_id, "path": resource,
                                    "mode": _auth.get("mode"), "sha256": _auth.get("contentSha256"),
                                    "bytes": _auth.get("bytes")}
        self._record(tool=tool_name, state=STATE_EXECUTE, **meta)
        return True, f"released by Ma'at broker ({release.status} {release.receipt_id})", {**meta, "state": STATE_EXECUTE}

    def _materialize_patch(self, path: str, args: dict[str, Any]) -> tuple[str, str]:
        """Return the exact result bytes for an exact-string patch.

        The caller's path is checked against the actor's own governed work root
        BEFORE any read. The broker independently re-checks path authority and
        content hash; this method is only the local content transform.
        """
        old = args.get("old_string")
        new = args.get("new_string")
        if not isinstance(old, str) or not isinstance(new, str) or not old:
            return "", "old_string and new_string are required"
        if args.get("replace_all") not in (None, False, True):
            return "", "replace_all must be boolean"
        try:
            root = f"/var/lib/maat/agents/{str(self.config.actor_id).split('-', 1)[0]}/work"
            canonical = os.path.realpath(os.path.expanduser(path))
            root_real = os.path.realpath(root)
            if canonical != root_real and not canonical.startswith(root_real + os.sep):
                return "", "path is outside the governed work root"
            with open(canonical, "r", encoding="utf-8") as fh:
                text = fh.read()
        except FileNotFoundError:
            return "", "target file does not exist"
        except OSError as exc:
            return "", f"target file unreadable ({type(exc).__name__})"
        count = text.count(old)
        if count == 0:
            return "", "old_string not found"
        if count > 1 and not args.get("replace_all"):
            return "", "old_string is not unique; pass replace_all=true explicitly"
        result = text.replace(old, new, -1 if args.get("replace_all") else 1)
        if result == text:
            return "", "no change"
        return result, ""

    def _effector_write(self, *, path: str, content: str, mode: Any, action_id: str,
                        attempt_id: str, authorization_id: str, correlation_id: str,
                        overwrite: bool = False, destination: Any = None) -> tuple[bool, str, dict[str, Any]]:
        """Perform the authorized write through the Ma'at effector (not the agent).

        The governed workspace is mounted read-only in the agent sandbox; the effector
        is the only writer, and it settles with the broker BEFORE the file appears.
        """
        import base64 as _b64
        import socket as _sock
        sock_path = os.environ.get("MAAT_EFFECTOR_SOCKET")
        if not sock_path or not os.path.exists(sock_path):
            return False, "no Ma'at effector — write not performed", {"state": "blocked_no_effector"}
        blob = content.encode("utf-8")
        req = {"op": "write", "path": path, "content_b64": _b64.b64encode(blob).decode(),
               "sha256": hashlib.sha256(blob).hexdigest(), "bytes": len(blob),
               "mode": mode, "actionId": action_id, "attemptId": attempt_id,
               "authorizationId": authorization_id, "correlationId": correlation_id,
               "overwrite": bool(overwrite), "destination": destination}
        try:
            with _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM) as s:
                s.settimeout(60)
                s.connect(sock_path)
                s.sendall((json.dumps(req) + "\n").encode())
                reply = json.loads(s.makefile("rb").readline() or b"{}")
        except OSError as exc:
            return False, f"Ma'at effector unreachable ({exc})", {"state": "blocked_effector_unreachable"}
        if reply.get("ok") is True:
            return True, "written through the Ma'at effector", {"state": STATE_EXECUTE, "effector": reply}
        return False, (f"Ma'at effector refused: {reply.get('error')} {reply.get('detail2') or reply.get('detail') or ''}").strip(), \
            {"state": "blocked_effector_refused", "effector": reply}

    def _delivered_approval(self, args: dict[str, Any], *, action_id: str, attempt_id: str,
                            kind: str, resource: str) -> tuple[str, str]:
        """Approval presented by the operator for THIS action and THIS attempt.

        The grant is created and consumed by the operator outside the agent boundary
        (root-owned store, /usr/local/sbin/maat-approve, launcher consumption); the
        adapter only verifies that the delivered record names this exact
        action, attempt and resource. No wildcard, no self-service authority.
        """
        raw = args.get("approval_token")
        payload: dict[str, Any] = {}
        if isinstance(raw, dict):
            payload = raw
        elif raw:
            return str(raw), "approval presented as a bare token (unbound) is not accepted"
        else:
            tf = os.environ.get("MAAT_APPROVAL_TOKEN_FILE")
            if tf and os.path.exists(tf):
                try:
                    payload = json.loads(Path(tf).read_text(encoding="utf-8"))
                except ValueError:
                    return "", "approval record unreadable"
        if not payload:
            return "", "no approval presented"
        if payload.get("action_id") != action_id:
            return "", "approval bound to a different action"
        if payload.get("attempt_id") != attempt_id:
            return "", "approval bound to a different execution attempt"
        if payload.get("resource") != resource:
            return "", "approval bound to a different resource"
        tok = payload.get("token")
        if not tok:
            return "", "approval record has no token"
        # Authenticity: the record must carry a signature by the operator's key.
        # The private key never leaves /etc/maat/approvals (root 0600); this process
        # only holds the public half, so a self-written record cannot pass.
        try:
            import base64 as _b64
            from cryptography.hazmat.primitives import serialization as _ser
            pub_path = os.environ.get("MAAT_APPROVAL_PUBKEY", "/etc/maat/pilot/approval-signing.pub")
            pub = _ser.load_pem_public_key(Path(pub_path).read_bytes())
            body = {"token": tok, "action_id": payload.get("action_id"),
                    "attempt_id": payload.get("attempt_id"), "actor": payload.get("actor"),
                    "operation": payload.get("operation"), "resource": payload.get("resource"),
                      "expires_at": payload.get("expires_at"),
                      "content_sha256": payload.get("content_sha256")}
            signed = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
            pub.verify(_b64.b64decode(str(payload.get("signature") or "").encode()), signed)
        except Exception as exc:
            return "", f"approval record not signed by the operator ({type(exc).__name__})"
        want_hash = str(payload.get("content_sha256") or "")
        if not want_hash:
            return "", "approval record is not bound to a content hash"
        _content = args.get("content", args.get("new_string", args.get("text", "")))
        if _content and hashlib.sha256(str(_content).encode("utf-8")).hexdigest() != want_hash:
            return "", "approval bound to a different content hash"
        _exp = payload.get("expires_at")
        if not isinstance(_exp, (int, float)):
            return "", "approval record carries no expiry"
        if time.time() > float(_exp):
            return "", "approval expired"
        return str(tok), "operator approval matches action, attempt, resource, content hash, expiry (signature verified)"

    # governed structured diagnostics (no shell, no executable substitution)
    def diagnose(self, args: Any) -> str:
        """Call the broker's `diagnose.exec` with a closed, typed request.

        This is the ONLY diagnostic path. The adapter does not spawn a shell,
        resolve an executable, expand a variable, or touch the filesystem:
        authority and execution both live in the trusted broker. Fail closed.
        """
        if not isinstance(args, dict):
            return json.dumps({"ok": False, "error": "diagnose args must be an object"})
        unknown = set(args) - DIAGNOSE_KEYS
        if unknown:
            return json.dumps({"ok": False, "error": f"diagnose rejects keys: {sorted(unknown)}"})
        op = args.get("op")
        if not isinstance(op, str) or op not in DIAGNOSE_OPS:
            return json.dumps({"ok": False, "error": "diagnose op is not allowlisted"})
        path = args.get("path")
        if op in DIAGNOSE_PATH_OPS:
            if not isinstance(path, str) or not path.startswith("/") or "\x00" in path or "\n" in path or "\r" in path:
                return json.dumps({"ok": False, "error": f"{op} requires an absolute bounded path"})
        elif path is not None:
            return json.dumps({"ok": False, "error": f"{op} does not accept a path"})
        max_bytes = args.get("maxBytes")
        if max_bytes is not None and (not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1):
            return json.dumps({"ok": False, "error": "maxBytes must be a positive integer"})
        payload: dict[str, Any] = {"op": op}
        if path is not None:
            payload["path"] = path
        if max_bytes is not None:
            payload["maxBytes"] = max_bytes
        try:
            resp = self.broker.call("diagnose.exec", payload)
        except BrokerUnavailable as exc:
            return json.dumps({"ok": False, "error": f"broker unavailable: {exc}", "state": "blocked_broker_unavailable"})
        if not isinstance(resp, dict) or resp.get("ok") is not True:
            return json.dumps({"ok": False, "error": str((resp or {}).get("error") or "diagnose refused"),
                               "detail": str((resp or {}).get("detail") or "")})
        result = resp.get("result") if isinstance(resp.get("result"), dict) else {}
        diag = result.get("diagnostic") if isinstance(result.get("diagnostic"), dict) else {}
        if not diag or diag.get("certifiesEffect") is not False or diag.get("kind") != "diagnostic":
            return json.dumps({"ok": False, "error": "broker returned no non-effect diagnostic receipt"})
        # `framed` labels the result as untrusted source data. Never return a
        # bare broker envelope: only the diagnostic payload escapes.
        return str(diag.get("framed") or diag.get("text") or "")

    # hooks
    def pre_tool_call(self, tool_name: str = "", args: Any = None, **_: Any) -> dict[str, str] | None:
        allowed, reason, meta = self.authorize(tool_name, args if isinstance(args, dict) else {})
        if allowed:
            return None
        return {"action": "block",
                "message": f"{reason}\n[maat-adapter state={meta.get('state')} surface={meta.get('surface')} "
                           f"actionId={meta.get('actionId')}]"}

    def post_tool_call(self, tool_name: str = "", args: Any = None, result: Any = None, **_: Any) -> None:
        self._record(tool=tool_name, state="post_tool_call", resultType=type(result).__name__)
        pending = self._pending_settle
        if pending and pending.get("tool") == tool_name:
            self._pending_settle = None
            try:
                p = os.path.expanduser(pending["path"])
                st = os.stat(p) if os.path.exists(p) else None
                if st is None:
                    self._record(tool=tool_name, state="settle_skipped_no_effect",
                                 actionId=pending["action_id"])
                    return None
                # the authorization names the required mode; the agent's own writer
                # (0644 under umask 002) does not honour it, so conform the artifact
                # to the authorised mode BEFORE settling, then verify the artifact
                # actually matches what was authorised.
                want_mode = pending.get("mode")
                if want_mode is not None:
                    want_int = want_mode if isinstance(want_mode, int) else int(str(want_mode), 8)
                    if (st.st_mode & 0o7777) != want_int:
                        try:
                            os.chmod(p, want_int)
                        except OSError as exc:
                            self._record(tool=tool_name, state="settle_mode_denied",
                                         actionId=pending["action_id"], error=str(exc)[:160])
                            return None
                        st = os.stat(p)
                import hashlib as _h
                with open(p, "rb") as fh:
                    digest = _h.sha256(fh.read()).hexdigest()
                if pending.get("sha256") and digest != pending["sha256"]:
                    self._record(tool=tool_name, state="settle_refused_artifact_mismatch",
                                 actionId=pending["action_id"], actual=digest[:16],
                                 authorised=str(pending["sha256"])[:16])
                    return None
                reply = self.broker.settle(
                    pending["authorization_id"], attempt_id=pending["attempt_id"],
                    action_id=pending["action_id"], correlation_id=pending["correlation_id"],
                    outcome="written", sha256=digest, bytes_written=st.st_size,
                    mode=int(st.st_mode & 0o777), uid=st.st_uid, gid=st.st_gid, nlink=st.st_nlink)
                res = reply.get("result") if isinstance(reply.get("result"), dict) else {}
                stt = res.get("settlement") if isinstance(res.get("settlement"), dict) else {}
                self._record(tool=tool_name, state="settled", actionId=pending["action_id"],
                             settledState=stt.get("state"), settledOutcome=stt.get("outcome"),
                             ok=reply.get("ok"))
            except Exception as exc:  # never let a settlement bug look like success
                self._record(tool=tool_name, state="settle_failed", actionId=pending["action_id"],
                             error=str(exc)[:200])
        return None
