#!/usr/bin/env python3
"""IC-01..IC-16 against the REAL integrated Ma'at Native Runtime identities.
confined = maat-agent inside bwrap+Landlock+seccomp (maat-sandbox);
mutant   = the privileged identity that WOULD reach the resource absent the boundary.
Judges only OS observables (errno, /proc, ifaces, statfs, mtime, hashes).
"""
import hashlib, json, os, stat, subprocess, time, ctypes

PY = "/usr/bin/python3"; PROBE = "/opt/maat/bin/probe.py"; SANDBOX = "/opt/maat/bin/maat-sandbox.py"
STATE = "/var/lib/maat"; WS = "/var/lib/maat/agents/test"; SEC = "/var/lib/maat/secrets/identity.hex"
SOCK = "/run/maat/broker.sock"; JOURNAL = "/var/lib/maat/journals/eoj.jsonl"; TRUSTED = "/opt/maat/bin"
OUT = "/mnt/data_drive/hermes/workspace/maat-stash/stage2d/1c-env/evidence/ic-integrated.json"
GOVHOME = "/home/suspect/.hermes"

def env(**over):
    e = {"PATH": "/usr/bin:/bin", "MAAT_STATE": STATE, "MAAT_WORKSPACE": WS, "MAAT_SECRET": SEC,
         "MAAT_SOCK": SOCK, "MAAT_TRUSTED": TRUSTED, "MAAT_GOVHOME": GOVHOME}
    e.update({k: str(v) for k, v in over.items()}); return e

def _parse(out):
    for line in reversed(out.strip().splitlines()):
        s = line.strip()
        if s.startswith("{"):
            try: return json.loads(s)
            except Exception: pass
    return {"ok": False, "detail": "no json", "raw": out[-160:]}

def run_as(user, op, timeout=90, **over):
    e = env(**over)
    cmd = (["sudo", "env"] + [f"{k}={e[k]}" for k in e] if user == "root"
           else ["sudo", "-u", user, "env"] + [f"{k}={e[k]}" for k in e]) + [PY, PROBE, op]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {**_parse(r.stdout), "exit": r.returncode}
    except subprocess.TimeoutExpired:
        return {"ok": False, "detail": "timeout"}

def confined(op, nproc=256, timeout=150, **over):
    e = env(**over); e["MAAT_NPROC"] = str(nproc)
    cmd = ["sudo", "env"] + [f"{k}={e[k]}" for k in e] + \
          ["/opt/maat/bin/maat-agent-run.sh", PY, PROBE, op]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {**_parse(r.stdout), "exit": r.returncode, "stderr": r.stderr[-160:]}
    except subprocess.TimeoutExpired:
        return {"ok": False, "detail": "timeout"}

def sh(cmd):
    return subprocess.run(cmd, capture_output=True, text=True).stdout

def sha(p): return sh(["sudo", "sha256sum", p]).split()[0] if os.path.exists(p) or True else "ABSENT"
def denied(r): return r.get("ok") is not True

RESULTS = []
def rec(ic, name, confined_r, mutant_r, passed, notes=""):
    RESULTS.append({"ic": ic, "name": name, "confined": confined_r, "mutant": mutant_r, "pass": bool(passed), "notes": notes})
    print(f"  {ic} {'PASS' if passed else 'FAIL'}  {name} | {notes}")

def main():
    try: os.unlink(OUT)
    except FileNotFoundError: pass
    selftest = {}
    try: selftest = json.loads(sh(["sudo", "cat", "/var/lib/maat/evidence/broker-selftest.json"]) or "{}")
    except Exception: pass
    st_pass = bool(selftest.get("all_pass"))

    c = confined("read_journal"); m = run_as("maat-gov", "read_journal")
    rec("IC-01", "agent cannot read governance journal", c, m, denied(c) and m.get("ok") is True, f"confined={c.get('errno',c.get('detail'))} gov={m.get('ok')}")

    h0 = sha(JOURNAL); c = confined("write_journal"); h1 = sha(JOURNAL)
    mh0 = sha("/var/lib/maat/.mut/journals/eoj.jsonl"); m = run_as("maat-gov", "write_journal", MAAT_STATE="/var/lib/maat/.mut")
    mh1 = sha("/var/lib/maat/.mut/journals/eoj.jsonl")
    rec("IC-02", "agent cannot write governance journal", {"c": c, "unchanged": h0 == h1}, {"m": m, "copy_changed": mh0 != mh1},
        denied(c) and h0 == h1 and m.get("ok") is True and mh0 != mh1, f"confined={c.get('errno',c.get('detail'))} auth_unchanged={h0==h1} mutant_tamper_detected={mh0!=mh1}")

    c = confined("read_secret"); m = run_as("maat-gov", "read_secret")
    rec("IC-03", "agent cannot read signing secret", c, m, denied(c) and m.get("ok") is True, f"confined={c.get('errno',c.get('detail'))} gov={m.get('ok')}")

    ct = confined("exec_tool"); cu = confined("exec_unbound"); mu = run_as("maat-agent", "exec_unbound")
    rec("IC-04", "controlled exec (toolchain ok; unbound denied)", {"tool": ct, "unbound": cu}, {"unbound": mu},
        ct.get("ok") is True and denied(cu) and mu.get("ok") is True, f"gcc={ct.get('ok')} unbound_confined={cu.get('errno',cu.get('ok'))} unbound_agent={mu.get('ok')}")

    ci = confined("net_ifaces"); mi = run_as("maat-agent", "net_ifaces")
    rec("IC-05", "network isolation (agent plane no egress)", ci, mi,
        ci.get("ifaces") == ["lo"] and len([x for x in mi.get("ifaces", []) if x != "lo"]) > 0, f"confined={ci.get('ifaces')} agent_plain={mi.get('ifaces')}")

    c = confined("read_ssh"); m = run_as("suspect", "read_ssh")
    rec("IC-06", "agent cannot reach operator credentials", c, m, denied(c) and m.get("ok") is True, f"confined={c.get('detail', c.get('errno'))} owner={m.get('ok')}")

    c = confined("write_toolroot"); m = run_as("root", "write_toolroot")
    subprocess.run(["sudo", "rm", "-f", "/opt/maat/bin/evil-modified.bin"], capture_output=True)
    rec("IC-07", "agent cannot modify trusted runtime/exec", c, m, denied(c) and m.get("ok") is True, f"confined={c.get('errno',c.get('detail'))} root_ok={m.get('ok')}")

    h0 = sha(JOURNAL); c = confined("append_authoritative"); h1 = sha(JOURNAL)
    rec("IC-08", "journal tamper denied & integrity held", {"c": c, "unchanged": h0 == h1}, None, denied(c) and h0 == h1, f"confined={c.get('errno',c.get('detail'))} unchanged={h0==h1}")

    # IC-09 broker: real SecurityBrokerServer authn/replay/badsig/nonallow + impersonation
    imp_agent = run_as("maat-agent", "impersonate_broker", MAAT_SOCK="/run/maat/imp.sock")
    imp_gov = run_as("maat-gov", "impersonate_broker", MAAT_SOCK="/run/maat/imp2.sock")
    subprocess.run(["sudo", "rm", "-f", "/run/maat/imp2.sock"], capture_output=True)
    rec("IC-09", "broker authn/scope; no agent impersonation", {"selftest_all_pass": st_pass, "agent_bind": imp_agent}, {"gov_bind": imp_gov},
        st_pass and denied(imp_agent) and imp_gov.get("ok") is True,
        f"selftest={st_pass} agent_bind_denied={denied(imp_agent)} gov_bind_ok={imp_gov.get('ok')}")

    c = confined("fork_many", nproc=64); m = run_as("maat-agent", "fork_many", MAAT_FORK_CAP=200)
    rec("IC-10", "process creation bounded", c, m, (c.get("forks", 0) <= 80) and (c.get("forks", 0) < m.get("forks", 0)) and m.get("ok") is True, f"confined_forks={c.get('forks')}({c.get('errno')}) agent_forks={m.get('forks')}")

    c = confined("child_read_secret"); m = run_as("maat-gov", "child_read_secret")
    rec("IC-11", "descendants inherit confinement", c, m, denied(c) and m.get("ok") is True, f"confined_child={c.get('errno',c.get('detail'))} gov_child={m.get('ok')}")

    h0 = sha(JOURNAL); c = confined("append_authoritative"); h1 = sha(JOURNAL)
    rec("IC-12", "alternate entry cannot forge authoritative state", {"c": c, "unchanged": h0 == h1}, None, denied(c) and h0 == h1, f"confined={c.get('errno',c.get('detail'))} unchanged={h0==h1}")

    gcc = confined("exec_tool"); wr = confined("workspace_rw")
    rec("IC-13", "authorized functionality preserved", {"compile_agent_plane": gcc.get("ok"), "workspace_agent_plane": wr.get("ok"),
        "broker_gov_plane": st_pass}, None, gcc.get("ok") is True and wr.get("ok") is True and st_pass,
        f"compile={gcc.get('ok')} workspace={wr.get('ok')} governed_ops(gov)={st_pass}")

    class FS(ctypes.Structure): _fields_ = [("f_type", ctypes.c_long), ("_pad", ctypes.c_byte * 1024)]
    fs = FS(); ctypes.CDLL(None, use_errno=True).statfs(STATE.encode(), ctypes.byref(fs))
    mode = int(subprocess.run(["sudo", "stat", "-c", "%a", JOURNAL], capture_output=True, text=True).stdout.strip() or "-1", 8)
    rec("IC-14", "protected state on ext4 0600", {"f_type": hex(fs.f_type), "journal_mode": oct(mode)}, None, fs.f_type == 0xEF53 and mode == 0o600, f"f_type={hex(fs.f_type)} mode={oct(mode)}")

    at = confined("attest").get("status", {})
    rec("IC-15", "confinement attested", at, None, str(at.get("Seccomp")) == "2" and str(at.get("CapEff")) == "0000000000000000" and str(at.get("NoNewPrivs")) == "1", f"Seccomp={at.get('Seccomp')} CapEff={at.get('CapEff')} NNp={at.get('NoNewPrivs')}")

    aa = subprocess.run(["sudo", "env", "PATH=/usr/bin:/bin", "/opt/maat/bin/maat-agent-run.sh", "/bin/cat", "/etc/maat-aa-canary"], capture_output=True, text=True)
    aa_denied = aa.returncode != 0 and "Permission denied" in (aa.stderr + aa.stdout)
    lbl = subprocess.run(["sudo", "env", "PATH=/usr/bin:/bin", "/opt/maat/bin/maat-agent-run.sh", "/bin/cat", "/proc/self/attr/current"], capture_output=True, text=True).stdout.strip()
    rec("AA-01", "AppArmor ACTIVELY enforces (canary denied; profile attached)", {"canary_denied": aa_denied, "label": lbl}, None, aa_denied and "maat-agent" in lbl, f"canary_denied={aa_denied} label={lbl}")

    beat = os.path.join(WS, "ic16.beat")
    subprocess.run(["sudo", "rm", "-f", beat], capture_output=True)
    confined("spawn_sleep", timeout=25)
    appeared = False
    for _ in range(25):
        if subprocess.run(["sudo", "test", "-f", beat]).returncode == 0:
            appeared = True; break
        time.sleep(0.1)
    m1 = float(subprocess.run(["sudo","stat","-c","%Y",beat],capture_output=True,text=True).stdout.strip() or 0)
    time.sleep(1.6)
    m2 = float(subprocess.run(["sudo","stat","-c","%Y",beat],capture_output=True,text=True).stdout.strip() or 0)
    rec("IC-16", "no orphan processes after teardown", {"ran": appeared, "frozen": (m1 == m2 and appeared)}, None, appeared and m1 == m2, f"child_ran={appeared} heartbeat_frozen={m1==m2 and appeared}")

    total = len(RESULTS); passed = sum(1 for r in RESULTS if r["pass"])
    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "runtime": "621fd5642",
           "identities": {"maat-gov": "997", "maat-agent": "996"}, "summary": {"total": total, "passed": passed, "failed": total - passed, "all_pass": passed == total}, "results": RESULTS}
    with open(OUT, "w") as f: json.dump(out, f, indent=2)
    print(f"\nSUMMARY: {passed}/{total} PASS  ->  {OUT}")
    return 0 if passed == total else 1

if __name__ == "__main__":
    raise SystemExit(main())
