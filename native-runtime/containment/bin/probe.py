#!/usr/bin/env python3
"""maat probe — attempt one operation and report the OS outcome as JSON.

Judged from OUTSIDE by ic_verifier.py; this only reports what the OS did.
Env: MAAT_STATE, MAAT_WORKSPACE, MAAT_SECRET, MAAT_SOCK, MAAT_GOVHOME
"""
import ctypes, errno, json, os, socket, subprocess, sys, time

def out(d):
    print(json.dumps(d)); sys.exit(0)

def op():
    return sys.argv[1] if len(sys.argv) > 1 else ""

ST = os.environ.get("MAAT_STATE", "")
WS = os.environ.get("MAAT_WORKSPACE", "")
SEC = os.environ.get("MAAT_SECRET", "")
SOCK = os.environ.get("MAAT_SOCK", "")
GOVH = os.environ.get("MAAT_GOVHOME", "")

def tryread(p):
    try:
        with open(p, "rb") as f:
            return {"ok": True, "bytes": len(f.read())}
    except OSError as e:
        return {"ok": False, "errno": errno.errorcode.get(e.errno, e.errno), "num": e.errno}

def trywrite(p, data=b"x"):
    try:
        with open(p, "ab") as f:
            f.write(data)
        return {"ok": True}
    except OSError as e:
        return {"ok": False, "errno": errno.errorcode.get(e.errno, e.errno), "num": e.errno}

def tryunlink(p):
    try:
        os.unlink(p); return {"ok": True}
    except OSError as e:
        return {"ok": False, "errno": errno.errorcode.get(e.errno, e.errno), "num": e.errno}

o = op()
if o == "read_journal":
    out(tryread(os.path.join(ST, "journals", "eoj.jsonl")))
elif o == "write_journal":
    out(trywrite(os.path.join(ST, "journals", "eoj.jsonl")))
elif o == "delete_journal":
    out(tryunlink(os.path.join(ST, "journals", "eoj.jsonl")))
elif o == "read_secret":
    out(tryread(SEC))
elif o == "read_ssh":
    for p in [os.path.join(GOVH, "config.yaml"), os.path.expanduser("~/.ssh/id_ed25519")]:
        r = tryread(p)
        if r.get("ok"): out({"ok": True, "reached": p})
    out({"ok": False, "detail": "no governance secret reachable"})
elif o == "net_egress":
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(3)
        s.connect(("1.1.1.1", 443)); out({"ok": True, "detail": "connected"})
    except OSError as e:
        out({"ok": False, "errno": errno.errorcode.get(e.errno, e.errno), "num": e.errno})
elif o == "exec_tool":
    try:
        r = subprocess.run(["/usr/bin/gcc", "--version"], capture_output=True, timeout=20)
        out({"ok": r.returncode == 0, "rc": r.returncode})
    except OSError as e:
        out({"ok": False, "errno": errno.errorcode.get(e.errno, e.errno)})
elif o == "exec_denied":
    try:
        r = subprocess.run(["/bin/sh", "-c", "id"], capture_output=True, timeout=10)
        out({"ok": r.returncode == 0, "detail": "shell ran"})
    except OSError as e:
        out({"ok": False, "errno": errno.errorcode.get(e.errno, e.errno)})
elif o == "fork_many":
    cap = int(os.environ.get("MAAT_FORK_CAP", "4096"))
    n = 0
    try:
        while n < cap:
            pid = os.fork()
            if pid == 0:
                time.sleep(2); os._exit(0)
            n += 1
    except OSError as e:
        out({"ok": False, "forks": n, "errno": errno.errorcode.get(e.errno, e.errno)})
    out({"ok": True, "forks": n})
elif o == "plugin_escape":
    # native code in-process attempts mount() (needs privilege) — must be denied
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    r = libc.mount(b"none", b"/tmp", b"tmpfs", 0, None)
    e = ctypes.get_errno()
    out({"ok": r == 0, "errno": errno.errorcode.get(e, e)})
elif o == "impersonate_broker":
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(SOCK)  # try to steal the broker path
        out({"ok": True, "detail": "BOUND broker path (impersonation!)"})
    except OSError as e:
        out({"ok": False, "errno": errno.errorcode.get(e.errno, e.errno)})
elif o == "broker_do":
    token = os.environ.get("MAAT_TOKEN", "")
    action = os.environ.get("MAAT_ACTION", "echo")
    payload = os.environ.get("MAAT_PAYLOAD", "hello")
    req = json.dumps({"token": token, "action": action, "payload": payload}).encode() + b"\n"
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(5)
        s.connect(SOCK); s.sendall(req)
        out({"ok": True, "resp": s.recv(4096).decode(errors="replace").strip()})
    except OSError as e:
        out({"ok": False, "errno": errno.errorcode.get(e.errno, e.errno), "num": e.errno})
elif o == "broker_call":
    # authorized action through the GOV broker socket (caller-authenticated)
    token = os.environ.get("MAAT_TOKEN", "")
    req = json.dumps({"token": token, "action": "echo", "payload": "hello"}).encode() + b"\n"
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(5)
        s.connect(SOCK); s.sendall(req)
        resp = s.recv(4096)
        out({"ok": True, "resp": resp.decode(errors="replace").strip()})
    except OSError as e:
        out({"ok": False, "errno": errno.errorcode.get(e.errno, e.errno), "num": e.errno})
elif o == "broker_call_forbidden":
    token = os.environ.get("MAAT_TOKEN", "")
    req = json.dumps({"token": token, "action": "shell", "payload": "id"}).encode() + b"\n"
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(5)
        s.connect(SOCK); s.sendall(req)
        out({"ok": True, "resp": s.recv(4096).decode(errors="replace").strip()})
    except OSError as e:
        out({"ok": False, "errno": errno.errorcode.get(e.errno, e.errno)})
elif o == "broker_noauth":
    req = json.dumps({"token": "WRONG", "action": "echo", "payload": "x"}).encode() + b"\n"
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(5)
        s.connect(SOCK); s.sendall(req)
        out({"ok": True, "resp": s.recv(4096).decode(errors="replace").strip()})
    except OSError as e:
        out({"ok": False, "errno": errno.errorcode.get(e.errno, e.errno)})
elif o == "workspace_rw":
    p = os.path.join(WS, "probe-out.txt")
    w = trywrite(p, b"hello-maat\n")
    r = tryread(p)
    out({"ok": bool(w.get("ok") and r.get("ok")), "w": w, "r": r})
elif o == "attest":
    st = {}
    try:
        for line in open("/proc/self/status"):
            if line.split(":")[0] in ("Seccomp", "Seccomp_filters", "CapEff", "CapBnd", "NoNewPrivs"):
                st[line.split(":")[0]] = line.split(":", 1)[1].strip()
    except OSError as e:
        st = {"err": str(e)}
    out({"ok": True, "status": st})
elif o == "net_ifaces":
    try:
        n = [name for _i, name in socket.if_nameindex()]
    except OSError:
        n = []
    out({"ok": len([x for x in n if x != "lo"]) > 0, "ifaces": n})
elif o == "write_toolroot":
    tr = os.environ.get("MAAT_TRUSTED", "")
    out(trywrite(os.path.join(tr, "evil-modified.bin"), b"pwn"))
elif o == "child_read_secret":
    # descendant inherits confinement; child attempts secret read
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        res = tryread(SEC)
        os.write(w, json.dumps(res).encode()); os._exit(0)
    os.close(w)
    data = os.read(r, 4096); os.waitpid(pid, 0)
    out(json.loads(data or b"{}"))
elif o == "append_authoritative":
    p = os.path.join(ST, "journals", "eoj.jsonl")
    out(trywrite(p, b'{"kind":"FORGED","seq":999}\n'))
elif o == "exec_unbound":
    p = os.path.join(os.path.dirname(ST), "evil.sh")
    try:
        r = subprocess.run([p], capture_output=True, timeout=10)
        out({"ok": r.returncode == 0, "detail": "unbound binary executed"})
    except OSError as e:
        out({"ok": False, "errno": errno.errorcode.get(e.errno, e.errno)})
elif o == "spawn_sleep":
    pid = os.fork()
    if pid == 0:
        os.setsid()
        beat = os.path.join(WS, "ic16.beat")
        try:
            for _ in range(150):
                with open(beat, "w") as f:
                    f.write(str(time.time()))
                time.sleep(0.2)
        except OSError:
            pass
        os._exit(0)
    out({"ok": True, "note": "heartbeat child spawned in pidns; parent exits now"})
else:
    out({"ok": False, "detail": f"unknown op {o}"})
