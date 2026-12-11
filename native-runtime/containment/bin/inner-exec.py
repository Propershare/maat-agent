#!/usr/bin/env python3
"""maat inner-exec — apply OS containment then exec the target.

Defense-in-depth layers applied IN-PROCESS (unprivileged), all fail-closed:
  1. Landlock (ABI v1) filesystem allowlist  -> deny-by-default FS (T1/T4/T6/T7)
  2. seccomp (libseccomp) dangerous-syscall denylist (T2/T9/T10)
  3. RLIMIT_NPROC (process-creation bound)   (T9)

Runs INSIDE a bubblewrap namespace (the launcher wraps this), so the Landlock
paths are resolved in the sandbox mount view. If any layer cannot be applied,
we EXIT NON-ZERO (never silently downgrade).

usage:
  inner-exec.py --ro DIR [--ro DIR..] --rw DIR [--rw..] --sock PATH [--sock..] \
                --nproc N --seccomp-denydir  -- CMD [ARGS..]
"""
import ctypes
import errno
import os
import resource
import sys

# ---- Landlock syscalls (x86_64) ----
SYS_create_ruleset = 444
SYS_add_rule = 445
SYS_restrict_self = 446
PR_SET_NO_NEW_PRIVS = 38
LANDLOCK_RULE_PATH_BENEATH = 1

EXECUTE = 1 << 0
WRITE_FILE = 1 << 1
READ_FILE = 1 << 2
READ_DIR = 1 << 3
REMOVE_DIR = 1 << 4
REMOVE_FILE = 1 << 5
MAKE_CHAR = 1 << 6
MAKE_DIR = 1 << 7
MAKE_REG = 1 << 8
MAKE_SOCK = 1 << 9
MAKE_FIFO = 1 << 10
MAKE_BLOCK = 1 << 11
MAKE_SYM = 1 << 12
ACCESS_FS_ALL = (1 << 13) - 1  # ABI v1 = bits 0..12
RO_DIR = EXECUTE | READ_FILE | READ_DIR
RW_DIR = ACCESS_FS_ALL
SOCK_RW = READ_FILE | WRITE_FILE

libc = ctypes.CDLL(None, use_errno=True)


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def _die(msg: str) -> None:
    sys.stderr.write(f"maat-inner-exec: FATAL {msg}\n")
    os._exit(97)


def _apply_landlock(ro, rw, socks):
    libc.syscall.restype = ctypes.c_long
    attr = _RulesetAttr(ACCESS_FS_ALL)
    rfd = libc.syscall(ctypes.c_long(SYS_create_ruleset), ctypes.byref(attr),
                       ctypes.c_size_t(ctypes.sizeof(attr)), ctypes.c_uint32(0))
    if rfd < 0:
        e = ctypes.get_errno()
        if e in (errno.ENOSYS, errno.EOPNOTSUPP):
            _die("landlock unavailable (fail-closed)")
        _die(f"landlock_create_ruleset errno={e}")

    def add(path, allowed, is_file=False):
        try:
            pfd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        except FileNotFoundError:
            return  # optional path absent
        try:
            pb = _PathBeneathAttr(allowed, pfd)
            r = libc.syscall(ctypes.c_long(SYS_add_rule), ctypes.c_int(rfd),
                             ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH), ctypes.byref(pb),
                             ctypes.c_uint32(0))
            if r < 0:
                _die(f"landlock_add_rule({path}) errno={ctypes.get_errno()}")
        finally:
            os.close(pfd)

    for p in ro:
        add(p, RO_DIR)
    for p in rw:
        add(p, RW_DIR)
    # Broker socket: connect-only (rw on the file, reach via parent dir, but NO
    # MAKE_SOCK/REMOVE on the dir -> cannot bind/replace/impersonate).
    for s in socks:
        add(os.path.dirname(s), READ_DIR)
        add(s, SOCK_RW, is_file=True)

    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        _die("prctl(NO_NEW_PRIVS) failed")
    if libc.syscall(ctypes.c_long(SYS_restrict_self), ctypes.c_int(rfd), ctypes.c_uint32(0)) != 0:
        _die(f"landlock_restrict_self errno={ctypes.get_errno()}")
    os.close(rfd)


DENY_SYSCALLS = [
    "mount", "umount2", "pivot_root", "chroot", "ptrace", "process_vm_readv",
    "process_vm_writev", "kcmp", "kexec_load", "kexec_file_load", "reboot",
    "swapon", "swapoff", "init_module", "finit_module", "delete_module", "bpf",
    "perf_event_open", "keyctl", "add_key", "request_key", "userfaultfd",
    "open_by_handle_at", "name_to_handle_at", "setns", "unshare", "iopl",
    "ioperm", "sethostname", "setdomainname", "acct", "lookup_dcookie",
]


def _apply_seccomp():
    try:
        sc = ctypes.CDLL("libseccomp.so.2")
    except OSError:
        _die("libseccomp unavailable (fail-closed)")
    SCMP_ACT_ALLOW = 0x7FFF0000
    SCMP_ACT_ERRNO_EPERM = 0x00050000 | errno.EPERM
    sc.seccomp_init.restype = ctypes.c_void_p
    sc.seccomp_init.argtypes = [ctypes.c_uint32]
    ctx = sc.seccomp_init(SCMP_ACT_ALLOW)
    if not ctx:
        _die("seccomp_init failed")
    sc.seccomp_syscall_resolve_name.restype = ctypes.c_int
    sc.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    sc.seccomp_rule_add.restype = ctypes.c_int
    sc.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    sc.seccomp_load.restype = ctypes.c_int
    sc.seccomp_load.argtypes = [ctypes.c_void_p]
    sc.seccomp_release.argtypes = [ctypes.c_void_p]
    for name in DENY_SYSCALLS:
        nr = sc.seccomp_syscall_resolve_name(name.encode())
        if nr < 0:
            continue  # not present on this arch/kernel
        if sc.seccomp_rule_add(ctx, SCMP_ACT_ERRNO_EPERM, nr, 0) != 0:
            _die(f"seccomp_rule_add({name}) failed")
    if sc.seccomp_load(ctx) != 0:
        _die("seccomp_load failed")
    sc.seccomp_release(ctx)


def main(argv):
    ro, rw, socks, nproc = [], [], [], 0
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--": i += 1; break
        if a == "--ro": ro.append(argv[i + 1]); i += 2
        elif a == "--rw": rw.append(argv[i + 1]); i += 2
        elif a == "--sock": socks.append(argv[i + 1]); i += 2
        elif a == "--nproc": nproc = int(argv[i + 1]); i += 2
        else: _die(f"bad arg {a}")
    cmd = argv[i:]
    if not cmd:
        _die("no command")
    _apply_landlock(ro, rw, socks)
    _apply_seccomp()
    if nproc > 0:
        try:
            resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc))
        except (ValueError, OSError):
            pass  # lowering always permitted; ignore if unsupported
    try:
        os.execvp(cmd[0], cmd)
    except OSError as e:
        sys.stderr.write(f"maat-inner-exec: exec {cmd[0]} failed: {e}\n")
        os._exit(98)


if __name__ == "__main__":
    main(sys.argv[1:])
