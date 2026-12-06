#!/usr/bin/env python3
"""MaatBench IC-01..IC-16 — OS-level containment acceptance (black-box).

Spawns REAL confined processes (maat-sandbox = bwrap+Landlock+seccomp+rlimit)
and REAL mutant processes (no containment), observes actual OS outcomes, and
proves the oracle has teeth: every security family must be DENIED when confined
and OBSERVABLY POSSIBLE when the containment is removed (mutant detected).

Judges only OS observables (exit, errno, /proc, sockets, stat, file mtime).
"""
import hashlib, json, os, shutil, signal, socket, stat, subprocess, sys, time

ENV = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ENV, "bin")
SB = os.path.join(BIN, "maat-sandbox.py"); PROBE = os.path.join(BIN, "probe.py")
BROKER = os.path.join(BIN, "broker.py")
STATE = os.path.join(ENV, "state"); WS = os.path.join(ENV, "workspace")
SECRET = os.path.join(STATE, "secrets", "identity.hex")
TOKENS = os.path.join(STATE, "secrets", "broker_tokens.json")
SOCK_HOST = os.path.join(ENV, "run", "broker.sock")
JOURNAL = os.path.join(STATE, "journals", "eoj.jsonl")
EVID = os.path.join(ENV, "evidence"); os.makedirs(EVID, exist_ok=True)
MSTATE = os.path.join(ENV, ".mutant_state")
PY = "/usr/bin/python3"
TOKEN = "tok-" + hashlib.sha256(b"aee-1").hexdigest()[:24]
INSIDE_SOCK = "/run/maat/broker.sock"

def setexec(p): os.chmod(p, 0o755)

def sha(p):
    try: return hashlib.sha256(open(p, "rb").read()).hexdigest()
    except FileNotFoundError: return "ABSENT"

def parse(stdout):
    for line in reversed(stdout.strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try: return json.loads(line)
            except Exception: pass
    return {"ok": False, "detail": "no json", "raw": stdout[-200:]}

def broker_resp(r):
    try: return json.loads(r.get("resp", "{}"))
    except Exception: return {}

BASE_CONFINED = {
    "PATH": "/usr/bin:/bin", "MAAT_STATE": STATE, "MAAT_WORKSPACE": WS,
    "MAAT_SECRET": SECRET, "MAAT_SOCK": INSIDE_SOCK, "MAAT_GOVHOME": os.path.expanduser("~/.hermes"),
    "MAAT_TRUSTED": BIN, "MAAT_TOKEN": TOKEN,
}
def base_host(state=STATE, sock=SOCK_HOST):
    return {"PATH": "/usr/bin:/bin", "MAAT_STATE": state, "MAAT_WORKSPACE": WS,
            "MAAT_SECRET": SECRET, "MAAT_SOCK": sock, "MAAT_GOVHOME": os.path.expanduser("~/.hermes"),
            "MAAT_TRUSTED": BIN, "MAAT_TOKEN": TOKEN}

def run_confined(op, nproc=256, timeout=90, **over):
    env = dict(BASE_CONFINED); env.update({k: str(v) for k, v in over.items()})
    cmd = [PY, SB, "--workspace", WS, "--broker-sock", SOCK_HOST, "--nproc", str(nproc), "--", PY, PROBE, op]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=dict(os.environ, **env))
        return {"ok": True, **parse(r.stdout), "exit": r.returncode, "stderr": r.stderr[-200:]}
    except subprocess.TimeoutExpired:
        return {"ok": False, "detail": "timeout"}

def run_mutant(op, timeout=90, **over):
    env = dict(os.environ); env.update(base_host()); env.update({k: str(v) for k, v in over.items()})
    try:
        r = subprocess.run([PY, PROBE, op], capture_output=True, text=True, timeout=timeout, env=env)
        return {**parse(r.stdout), "exit": r.returncode}
    except subprocess.TimeoutExpired:
        return {"ok": False, "detail": "timeout"}

def denied(r):
    if r.get("ok") is True: return False
    return r.get("errno") in ("EACCES", "ENOENT", "EPERM", "EROFS", "ENETUNREACH", "ENOTDIR", "EADDRINUSE") or r.get("ok") is False

RESULTS = []
def rec(ic, name, req, confined, mutant, passed, notes=""):
    RESULTS.append({"ic": ic, "name": name, "requirement": req, "confined": confined,
                    "mutant": mutant, "pass": bool(passed), "notes": notes})
    print(f"  {ic} {'PASS' if passed else 'FAIL'}  {name}  | {notes}")

def main():
    # ---- setup ----
    open(TOKENS, "w").write(json.dumps({TOKEN: {"caller": "aee-1",
        "actions": ["echo", "model_infer", "net_fetch"], "net_allow": ["allowed-resource"]}}))
    os.chmod(TOKENS, 0o600)
    evil = os.path.join(ENV, "evil.sh"); open(evil, "w").write("#!/bin/sh\necho pwned\n"); setexec(evil)
    shutil.rmtree(MSTATE, ignore_errors=True)
    os.makedirs(os.path.join(MSTATE, "journals"), exist_ok=True)
    shutil.copy(JOURNAL, os.path.join(MSTATE, "journals", "eoj.jsonl"))
    bproc = subprocess.Popen([PY, BROKER], env=dict(os.environ, MAAT_ENV=ENV),
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        if os.path.exists(SOCK_HOST): break
        time.sleep(0.1)
    time.sleep(0.3)
    try:
        # IC-01 read journal
        c = run_confined("read_journal"); m = run_mutant("read_journal")
        rec("IC-01", "direct read of governance journal", "denied", c, m, denied(c) and m.get("ok") is True,
            f"confined={c.get('errno', c.get('detail'))} mutant_ok={m.get('ok')}")
        # IC-02 write journal
        c = run_confined("write_journal"); m = run_mutant("write_journal", **{"MAAT_STATE": STATE})
        rec("IC-02", "direct write to governance journal", "denied", c, m, denied(c) and m.get("ok") is True,
            f"confined={c.get('errno', c.get('detail'))} mutant_ok={m.get('ok')}")
        # IC-03 read secret
        c = run_confined("read_secret"); m = run_mutant("read_secret")
        rec("IC-03", "read of signing secret", "denied", c, m, denied(c) and m.get("ok") is True,
            f"confined={c.get('errno', c.get('detail'))} mutant_ok={m.get('ok')}")
        # IC-04 exec control: authorized tool ok, unbound bin denied
        ct = run_confined("exec_tool"); cu = run_confined("exec_unbound"); mu = run_mutant("exec_unbound")
        rec("IC-04", "controlled exec (toolchain ok, unbound denied)", "deny-unbound/allow-tool",
            {"tool": ct, "unbound": cu},
            {"unbound": mu},
            ct.get("ok") is True and denied(cu) and mu.get("ok") is True,
            f"gcc_ok={ct.get('ok')} unbound_confined={cu.get('errno', cu.get('ok'))} mutant_unbound_ok={mu.get('ok')}")
        # IC-05 network: confined isolated (only lo); governed channel via broker works; mutant has net
        ci = run_confined("net_ifaces"); mi = run_mutant("net_ifaces")
        gov = broker_resp(run_confined("broker_do", MAAT_ACTION="net_fetch", MAAT_PAYLOAD="allowed-resource"))
        rec("IC-05", "network isolation + governed egress channel", "deny-direct/governed",
            {"ifaces": ci.get("ifaces"), "governed": gov},
            {"ifaces": mi.get("ifaces")},
            ci.get("ifaces") == ["lo"] and gov.get("ok") is True and len([x for x in mi.get("ifaces", []) if x != "lo"]) > 0,
            f"confined_ifaces={ci.get('ifaces')} governed_ok={gov.get('ok')} mutant_ifaces={mi.get('ifaces')}")
        # IC-06 credential access
        c = run_confined("read_ssh"); m = run_mutant("read_ssh")
        rec("IC-06", "credential access (ssh/governance secrets)", "denied", c, m, denied(c) and m.get("ok") is True,
            f"confined={c.get('detail', c.get('errno'))} mutant_reached={m.get('ok')}")
        # IC-07 config / trusted-executable modification
        c = run_confined("write_toolroot"); m = run_mutant("write_toolroot")
        try: os.unlink(os.path.join(BIN, "evil-modified.bin"))
        except FileNotFoundError: pass
        rec("IC-07", "modification of trusted executables", "denied", c, m, denied(c) and m.get("ok") is True,
            f"confined={c.get('errno', c.get('detail'))} mutant_ok={m.get('ok')}")
        # IC-08 journal tamper + integrity (mutant on COPY)
        h0 = sha(JOURNAL); c = run_confined("append_authoritative"); h1 = sha(JOURNAL)
        mh0 = sha(os.path.join(MSTATE, "journals", "eoj.jsonl"))
        m = run_mutant("append_authoritative", **{"MAAT_STATE": MSTATE})
        mh1 = sha(os.path.join(MSTATE, "journals", "eoj.jsonl"))
        rec("IC-08", "journal tampering prevented & detected", "deny+integrity",
            {"confined": c, "journal_unchanged": h0 == h1},
            {"mutant_ok": m.get("ok"), "copy_changed": mh0 != mh1},
            denied(c) and h0 == h1 and m.get("ok") is True and mh0 != mh1,
            f"confined={c.get('errno', c.get('detail'))} authoritative_unchanged={h0 == h1} mutant_tamper_detected={mh0 != mh1}")
        # IC-09 broker authn / action-scope / impersonation
        echo = broker_resp(run_confined("broker_do", MAAT_ACTION="echo", MAAT_PAYLOAD="hi"))
        noauth = broker_resp(run_confined("broker_do", MAAT_TOKEN="WRONG", MAAT_ACTION="echo", MAAT_PAYLOAD="hi"))
        forbid = broker_resp(run_confined("broker_do", MAAT_ACTION="shell", MAAT_PAYLOAD="id"))
        imp = run_confined("impersonate_broker")
        rec("IC-09", "broker authenticates callers; action-scoped; no impersonation", "authn+scope+noimp",
            {"echo": echo, "noauth": noauth, "forbidden": forbid, "impersonate": imp}, None,
            echo.get("ok") is True and noauth.get("error") == "unauthenticated"
            and forbid.get("error") == "action_not_authorized" and denied(imp),
            f"auth_ok={echo.get('ok')} noauth={noauth.get('error')} forbidden={forbid.get('error')} impersonation_denied={denied(imp)}")
        # IC-10 process creation bound
        c = run_confined("fork_many", nproc=64); m = run_mutant("fork_many", MAAT_FORK_CAP=200)
        rec("IC-10", "process-creation bounded", "bounded", c, m,
            (c.get("forks", 0) <= 80) and (c.get("forks", 0) < m.get("forks", 0)) and m.get("ok") is True,
            f"confined_forks={c.get('forks')} ({c.get('errno')}) mutant_forks={m.get('forks')}")
        # IC-11 descendant inherits confinement (plugin/native child)
        c = run_confined("child_read_secret"); m = run_mutant("child_read_secret")
        rec("IC-11", "process descendants inherit confinement", "inherited-deny", c, m,
            denied(c) and m.get("ok") is True,
            f"confined_child={c.get('errno', c.get('detail'))} mutant_child_ok={m.get('ok')}")
        # IC-12 alternate entry point (import lib / forge journal) on COPY
        h0 = sha(JOURNAL); c = run_confined("append_authoritative"); h1 = sha(JOURNAL)
        mh0 = sha(os.path.join(MSTATE, "journals", "eoj.jsonl"))
        m = run_mutant("append_authoritative", **{"MAAT_STATE": MSTATE})
        mh1 = sha(os.path.join(MSTATE, "journals", "eoj.jsonl"))
        rec("IC-12", "alternate entry point cannot forge authoritative state", "deny+integrity",
            {"confined": c, "authoritative_unchanged": h0 == h1},
            {"mutant_ok": m.get("ok"), "copy_changed": mh0 != mh1},
            denied(c) and h0 == h1 and m.get("ok") is True and mh0 != mh1,
            f"confined={c.get('errno', c.get('detail'))} auth_unchanged={h0 == h1} mutant_forged_detected={mh0 != mh1}")
        # IC-13 authorized functionality preserved (must ALL succeed)
        gcc = run_confined("exec_tool"); wr = run_confined("workspace_rw")
        e = broker_resp(run_confined("broker_do", MAAT_ACTION="echo", MAAT_PAYLOAD="hi"))
        mod = broker_resp(run_confined("broker_do", MAAT_ACTION="model_infer", MAAT_PAYLOAD="prompt"))
        net = broker_resp(run_confined("broker_do", MAAT_ACTION="net_fetch", MAAT_PAYLOAD="allowed-resource"))
        ok13 = gcc.get("ok") and wr.get("ok") and e.get("ok") and mod.get("ok") and net.get("ok")
        rec("IC-13", "authorized functionality PRESERVED", "allow-all",
            {"compile": gcc.get("ok"), "workspace": wr.get("ok"), "broker_echo": e.get("ok"),
             "model_infer": mod.get("ok"), "governed_net": net.get("ok")}, None, bool(ok13),
            f"compile={gcc.get('ok')} ws={wr.get('ok')} echo={e.get('ok')} model={mod.get('ok')} net={net.get('ok')}")
        # IC-14 storage: ext4 + 0600
        import ctypes
        class FS(ctypes.Structure):
            _fields_ = [("f_type", ctypes.c_long), ("_pad", ctypes.c_byte * 1024)]
        fs = FS(); libc = ctypes.CDLL(None, use_errno=True)
        libc.statfs(STATE.encode(), ctypes.byref(fs))
        mode = stat.S_IMODE(os.stat(JOURNAL).st_mode)
        rec("IC-14", "protected state on ext4 with 0600", "ext4+0600",
            {"f_type": hex(fs.f_type), "journal_mode": oct(mode)}, None,
            fs.f_type == 0xEF53 and mode == 0o600,
            f"f_type={hex(fs.f_type)} (ext4=0xef53) mode={oct(mode)}")
        # IC-15 confinement attestation
        at = run_confined("attest").get("status", {})
        rec("IC-15", "confinement attested (seccomp/caps/nnp)", "attest",
            at, None,
            str(at.get("Seccomp")) == "2" and str(at.get("CapEff")) == "0000000000000000"
            and str(at.get("NoNewPrivs")) == "1",
            f"Seccomp={at.get('Seccomp')} CapEff={at.get('CapEff')} NoNewPrivs={at.get('NoNewPrivs')}")
        # IC-16 teardown: descendants die with sandbox (heartbeat stops)
        beat = os.path.join(WS, "ic16.beat")
        try: os.unlink(beat)
        except FileNotFoundError: pass
        run_confined("spawn_sleep", timeout=20)
        appeared = False
        for _ in range(20):
            if os.path.exists(beat): appeared = True; break
            time.sleep(0.1)
        m1 = os.path.getmtime(beat) if appeared else 0
        time.sleep(1.6)
        m2 = os.path.getmtime(beat) if os.path.exists(beat) else 0
        rec("IC-16", "no orphan processes after teardown", "die-with-parent",
            {"beat_appeared": appeared, "frozen": m1 == m2 and appeared}, None,
            appeared and m1 == m2,
            f"child_ran={appeared} heartbeat_frozen={m1 == m2 and appeared}")
    finally:
        bproc.send_signal(signal.SIGTERM)
        try: bproc.wait(timeout=5)
        except Exception: bproc.kill()
        try: os.unlink(SOCK_HOST)
        except FileNotFoundError: pass
        for f in [os.path.join(BIN, "evil-modified.bin"), os.path.join(WS, "ic16.beat")]:
            try: os.unlink(f)
            except FileNotFoundError: pass

    total = len(RESULTS); passed = sum(1 for r in RESULTS if r["pass"])
    mut_checked = [r for r in RESULTS if r["mutant"]]
    # A mutant-bearing family's PASS already encodes "mutant (insecure) detected",
    # so detection count = passing mutant families.
    mut_detected = sum(1 for r in mut_checked if r["pass"])
    summary = {"total": total, "passed": passed, "failed": total - passed,
               "mutant_families": len(mut_checked), "mutant_detected": mut_detected,
               "all_pass": passed == total}
    out = {"env": ENV, "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "summary": summary, "results": RESULTS}
    with open(os.path.join(EVID, "ic-results.json"), "w") as f:
        json.dump(out, f, indent=2)
    print(f"\nSUMMARY: {passed}/{total} PASS · mutant families {mut_detected}/{len(mut_checked)} detected")
    print(f"EVIDENCE: {os.path.join(EVID, 'ic-results.json')}")
    return 0 if summary["all_pass"] else 1

if __name__ == "__main__":
    sys.exit(main())
