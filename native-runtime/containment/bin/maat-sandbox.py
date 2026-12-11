#!/usr/bin/env python3
"""maat-sandbox — authoritative FAIL-CLOSED containment launcher (unprivileged).

Composes bubblewrap (user/pid/net/ipc/uts/cgroup namespaces + mount view +
capability drop + die-with-parent) around inner-exec (Landlock FS allowlist +
seccomp denylist + RLIMIT_NPROC). If any required mechanism is unavailable the
launcher EXITS NON-ZERO — it never silently downgrades protections.

usage:
  maat-sandbox.py --workspace DIR [--broker-sock PATH] [--nproc N] -- CMD [..]
Env passthrough (re-exported into the sandbox): MAAT_STATE MAAT_WORKSPACE
  MAAT_SECRET MAAT_SOCK MAAT_GOVHOME MAAT_TOKEN
"""
import os, shutil, subprocess, sys

TOOLROOT = os.path.dirname(os.path.abspath(__file__))
INNER = os.path.join(TOOLROOT, "inner-exec.py")
RO = ["/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc"]
PASSTHROUGH = ["MAAT_STATE", "MAAT_WORKSPACE", "MAAT_SECRET", "MAAT_SOCK", "MAAT_GOVHOME", "MAAT_TOKEN", "MAAT_TRUSTED", "MAAT_FORK_CAP", "MAAT_ACTION", "MAAT_PAYLOAD"]

def die(m):
    sys.stderr.write(f"maat-sandbox: FATAL {m}\n"); sys.exit(90)

def main(argv):
    ws = None; broker = None; nproc = 256
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--": i += 1; break
        if a == "--workspace": ws = argv[i+1]; i += 2
        elif a == "--broker-sock": broker = argv[i+1]; i += 2
        elif a == "--nproc": nproc = int(argv[i+1]); i += 2
        else: die(f"bad arg {a}")
    cmd = argv[i:]
    if not ws or not cmd: die("--workspace and CMD required")

    bwrap = shutil.which("bwrap")
    if not bwrap: die("bubblewrap not installed (fail-closed)")
    # host-compatibility preflight: unprivileged user namespaces must work
    if subprocess.run(["unshare", "--user", "true"], capture_output=True).returncode != 0:
        die("unprivileged user namespaces unavailable (fail-closed)")

    inside_sock = "/run/maat/broker.sock"
    a = [bwrap,
         "--unshare-all", "--die-with-parent", "--new-session", "--hostname", "maat-aee",
         "--clearenv", "--setenv", "PATH", "/usr/bin:/bin",
         "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
         "--setenv", "HOME", ws]
    for k in PASSTHROUGH:
        if k in os.environ:
            a += ["--setenv", k, os.environ[k]]
    for p in RO:
        if os.path.exists(p):
            a += ["--ro-bind", p, p]
    a += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
          "--ro-bind", TOOLROOT, TOOLROOT,
          "--bind", ws, ws]
    if broker and os.path.exists(broker):
        a += ["--dir", "/run/maat", "--bind", broker, inside_sock]
        sock_arg = inside_sock
    else:
        sock_arg = "/run/maat/broker.sock"
    a += ["--cap-drop", "ALL", "--chdir", ws, "--",
          "/usr/bin/python3", INNER,
          "--ro", "/usr", "--ro", "/lib", "--ro", "/lib64", "--ro", "/bin",
          "--ro", "/sbin", "--ro", "/etc", "--ro", "/proc", "--ro", "/dev",
          "--ro", TOOLROOT,
          "--rw", ws, "--sock", sock_arg, "--nproc", str(nproc), "--"] + cmd
    os.execv(bwrap, a)

if __name__ == "__main__":
    main(sys.argv[1:])
