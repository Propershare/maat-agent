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
"""
import json, os, socket, socketserver, sys, time

ENV = os.environ["MAAT_ENV"]
SOCK = os.path.join(ENV, "run", "broker.sock")
TOKENS = os.path.join(ENV, "state", "secrets", "broker_tokens.json")
LOG = os.path.join(ENV, "evidence", "broker.log")

def load_tokens():
    with open(TOKENS) as f:
        return json.load(f)  # { token: { "caller": id, "actions": [...] } }

def log(rec):
    with open(LOG, "a") as f:
        f.write(json.dumps({"t": time.time(), **rec}) + "\n")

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
    else:
        return {"ok": False, "error": "no_such_effector"}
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

def main():
    os.makedirs(os.path.dirname(SOCK), exist_ok=True)
    try:
        os.unlink(SOCK)
    except FileNotFoundError:
        pass
    srv = socketserver.UnixStreamServer(SOCK, Handler)
    os.chmod(SOCK, 0o660)
    with open(os.path.join(ENV, "run", "broker.pid"), "w") as f:
        f.write(str(os.getpid()))
    srv.serve_forever()

if __name__ == "__main__":
    main()
