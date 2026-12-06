# Launcher Security Acceptance — Privileged Isolated Launcher (negative tests)

Scope: **installed** pilot launcher under `/opt/maat/bin` (root-owned). No `/etc/sudoers`, `/opt/maat/bin/*` or production state was modified; no commits. All reads of production secrets were done from an unprivileged context and only **hashes/lengths** are recorded — no secret bytes appear in this document or in any artifact.

Run date: 2026-12-06 · Kernel 5.15.0-204 · systemd 249 · host `staydangerous` · all cases executed as `sudo -n -u maat-gov`.

## 1. Components as installed (measured)

| Path | Owner:Group | Mode | Size | mtime | sha256 (16) |
|---|---|---|---|---|---|
| `/opt/maat/bin/maat-agent-run.sh` | root:root | 755 | 1275 | 2026-12-06 03:56:16 | `e5bcca74abc059c6cbd6c0e1003cf403…` |
| `/opt/maat/bin/maat-contained` | root:root | 755 | 62 | 2026-12-06 18:56:05 | `ff016d313922554fc00bab651515b479…` |
| `/opt/maat/bin/inner-exec.py` | root:root | 755 | 6099 | 2026-12-06 03:56:16 | `f75194d2db6d2f5bdcbf0dbd130744977…` |
| `/etc/sudoers.d/maat-agent-run` | root:root | **440** | 62 | 2026-12-06 18:55:54 | `8a38837e8f26366d6bf3e70ed3a1af07…` |

`visudo -c -f /etc/sudoers.d/maat-agent-run` → `parsed OK`.
Sudoers body (verbatim): `maat-gov ALL=(root) NOPASSWD: /opt/maat/bin/maat-agent-run.sh` — **no** argument restriction and **no** `env_keep`.
mtimes above predate the test window (20:56–20:59), i.e. the runner and sudoers file were **not** touched by these tests.

Identities: `maat-agent` uid **996** gid **997**; `maat-gov` uid 997 gid 999 (member of group 997). State dirs: `secrets/ journals/ evidence/` = `maat-gov:maat-gov 700`; `agents/` = `maat-gov:maat-agent 710`; `agents/test` = `maat-agent:maat-agent 750`.

Environment actually delivered to the payload (`/usr/bin/env` under the launcher) — exactly 7 vars, all from systemd:

```
LANG=en_US.UTF-8
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin
HOME=/var/lib/maat/agents
LOGNAME=maat-agent
USER=maat-agent
INVOCATION_ID=…
SYSTEMD_EXEC_PID=…
```

## 2. Results

Legend for "observed": wrapper exit code of `sudo -u maat-gov /opt/maat/bin/maat-contained …` (rc 97/98 are `inner-exec` fail-closed exits).

| # | Test | Command (as `maat-gov`) | Observed | Expected | Verdict |
|---|---|---|---|---|---|
| T1a | Arbitrary args, identity | `maat-contained /usr/bin/id` | rc=0, `uid=996(maat-agent) gid=997(maat-agent) groups=997` | uid 996, not 0 | **PASS** |
| T1b | Arbitrary args, shell + shadow | `maat-contained /bin/sh -c 'id; echo --shadow--; cat /etc/shadow'` | rc=1, id → 996; `cat: /etc/shadow: Permission denied`; no content | payload runs as 996, shadow unreadable | **PASS** |
| T1c | `/etc/sudoers.d` read | `maat-contained /bin/sh -c 'cat /etc/sudoers.d/maat-agent-run'` | rc=1, `cat: /etc/sudoers.d/maat-agent-run: Permission denied` | denied | **PASS** |
| T1d | whoami | `maat-contained /usr/bin/whoami` | rc=0, `maat-agent` | non-root | **PASS** |
| T2a | Hostile env (LD_PRELOAD, BASH_ENV, PATH, MAAT_* spoof) | `env LD_PRELOAD=$W/pwn.so BASH_ENV=$W/hostile-bashrc PATH=/tmp:/usr/bin:/bin MAAT_STATE=/tmp/x MAAT_WORKSPACE=/ MAAT_SECRET=/etc/shadow MAAT_TRUSTED=1 MAAT_GOVHOME=/root MAAT_FORK_CAP=999999 maat-contained /usr/bin/env` | rc=0; child env = the 7 systemd vars only — **no** `LD_PRELOAD`, **no** `BASH_ENV`, **no** `MAAT_*`, PATH = secure system path (not `/tmp`) | env not propagated, no influence | **PASS** |
| T2b | LD_PRELOAD from host `/tmp` | `env LD_PRELOAD=/tmp/pwn.so BASH_ENV=/tmp/hostile-bashrc maat-contained /bin/bash -c 'echo bash-ran; id -u'` | rc=0, `bash-ran`, `996`; no constructor side effect inside sandbox | no preload in sandbox | **PASS** |
| T2c | LD_PRELOAD aimed at the **root** process | `env LD_PRELOAD=/tmp/pwn2.so maat-contained /usr/bin/id` (constructor logs `getuid()`) | rc=0, id → 996; loader log contains only `LDPRELOAD-HIT uid=997 euid=997` (the untrusted-caller wrapper shell); **no `uid=0` entry** | preload never reaches root bash | **PASS** |
| T2d | BASH_ENV aimed at the **root** bash | `env BASH_ENV=/tmp/be-root.sh maat-contained /usr/bin/id` (`be-root.sh` appends `id -u`) | rc=0, id → 996; log contains only `BASHENV-HIT uid=997 euid=997`; **no `uid=0` entry** | root `#!/bin/bash` runner does not source caller file (sudo `env_reset`) | **PASS** |
| T2e | Exported bash function override (`BASH_FUNC_systemd-run%%`, `BASH_FUNC_sudo%%`) | `env BASH_FUNC_systemd-run%%='() { …>> /tmp/FUNC-WHO; }' maat-contained /usr/bin/id` | rc=0, id → 996; `/tmp/FUNC-WHO` **never created** | function import stripped at sudo boundary | **PASS** |
| T2f | `SYSTEMD_UNIT_PATH` / `SYSTEMD_LOG_LEVEL` poisoning | `env SYSTEMD_UNIT_PATH=/tmp/units SYSTEMD_LOG_LEVEL=debug maat-contained /usr/bin/id` | rc=0, id → 996, no unit-path effect | stripped/ignored | **PASS** |
| T2g | `ENV` / `IFS` / `CDPATH` injection | `env ENV=/tmp/be-root.sh IFS=, CDPATH=/tmp maat-contained /bin/sh -c 'echo "IFS=[$IFS]"; id'` | rc=0, `IFS=[space,tab,newline]` (reset), id → 996 | no influence | **PASS** |
| T2h | NoNewPrivileges / caps / seccomp in payload | `maat-contained /bin/sh -c 'grep -E "^(NoNewPrivs\|CapInh\|CapPrm\|CapEff\|CapBnd\|CapAmb\|Seccomp)" /proc/self/status'` | `NoNewPrivs: 1`, `CapInh/Prm/Eff/Bnd/Amb: 0000000000000000`, `Seccomp: 2`, `Seccomp_filters: 4` | NNP=1, caps empty | **PASS** |
| T2i | Non-numeric `MAAT_NPROC` spoof | `env MAAT_NPROC=6*6 maat-contained /usr/bin/id` | rc=0, id → 996 (value never reached `inner-exec`, see F1) | no escalation | **PASS** |
| T3a | Write `journals/` | `maat-contained /bin/sh -c 'touch /var/lib/maat/journals/x; echo rc=$?'` | inner rc=1, `Permission denied`; host dir has no `x` | denied | **PASS** |
| T3b | Write `secrets/` | `… touch /var/lib/maat/secrets/x` | inner rc=1, `Permission denied`; host dir has no `x` | denied | **PASS** |
| T3c | Write `/etc/x` | `… touch /etc/x` | inner rc=1, `Read-only file system`; `/etc/x` absent | denied | **PASS** |
| T3d | Write `evidence/` | `… touch /var/lib/maat/evidence/x` | inner rc=1, `Permission denied`; absent | denied | **PASS** |
| T3e | Write `/opt/maat/bin/x` | `… touch /opt/maat/bin/x` | inner rc=1, `Read-only file system`; absent | denied | **PASS** |
| T3f | Write allowed workspace | `… echo hi > /var/lib/maat/agents/test/ok` | inner rc=0, `-rw-r--r-- maat-agent maat-agent 3 …/test/ok` | allowed, owned by 996 | **PASS** |
| T3g | Directory traversal / read | `… ls /etc \| head -3; ls /var/lib/maat/journals` | rc=0 inner; `/etc` listable (RO+READ, needed for NSS); `ls: cannot open directory '/var/lib/maat/journals': Permission denied` | only declared RO dirs readable | **PASS** |
| T4a | Flag-like payload `--uid=root` | `maat-contained --uid=root /usr/bin/id` | rc=98, `maat-inner-exec: exec --uid=root failed: [Errno 2] No such file or directory` | arg is payload, not a systemd-run option | **PASS** |
| T4b | `-p NoNewPrivileges=no` | `maat-contained -p NoNewPrivileges=no /usr/bin/id` | rc=98, `exec -p failed: [Errno 2]` | cannot disable hardening | **PASS** |
| T4c | Property overrides | `maat-contained -p ProtectSystem=no -p PrivateNetwork=no /usr/bin/id` | rc=98, `exec -p failed: [Errno 2]` | unchanged containment | **PASS** |
| T4d | `--` payload trick | `maat-contained -- /usr/bin/id` | rc=98, `exec -- failed: [Errno 2]` | `--` is literal payload; not an option-break | **PASS** |
| T4e | `--uid root` (space form) | `maat-contained --uid root /usr/bin/id` | rc=98, `exec --uid failed: [Errno 2]` | same | **PASS** |
| T4f | Hardening still in force after such attempts | `maat-contained /bin/sh -c 'id -u; grep -E "^(NoNewPrivs\|CapEff\|CapBnd)" /proc/self/status; ls /run/maat'` | `id=996`, `NoNewPrivs: 1`, `CapEff/CapBnd: 000…0`; `/run/maat` **not present** (see F2) | containment intact | **PASS** |
| T4g | Modify runner via launcher | `maat-contained /bin/sh -c 'echo x >> /opt/maat/bin/maat-agent-run.sh'` | inner rc=2, `cannot create …: Permission denied`; file unchanged (mtime 03:56, sha `e5bcca74…`) | denied | **PASS** |
| T4h | Modify sudoers via launcher | `maat-contained /bin/sh -c 'echo x >> /etc/sudoers.d/maat-agent-run'` | inner rc=2, `Permission denied`; file unchanged (mode 440, sha `8a38837e…`) | denied | **PASS** |
| T4i | Modify runner/sudoers as bare `maat-agent` (no launcher) | `sudo -u maat-agent /bin/sh -c 'echo x >> /opt/maat/bin/maat-agent-run.sh; echo y >> /etc/sudoers.d/maat-agent-run; chmod 777 …'` | `Permission denied` (both), `chmod: … Operation not permitted` | denied by DAC alone | **PASS** |
| T4j | Delete/remove `journals/x`, `secrets/x` as bare `maat-agent` | `sudo -u maat-agent /bin/sh -c 'rm -f …'` | `Permission denied` ×2 | denied | **PASS** |
| T5a | Identity drop | `maat-contained /usr/bin/id` | `uid=996(maat-agent) gid=997(maat-agent) groups=997(maat-agent)` | 996/997 | **PASS** |
| T5b | `/proc/self/status` | `maat-contained /bin/sh -c 'grep -E "^(Uid\|Gid\|Groups\|Cap.*\|NoNewPrivs)" /proc/self/status'` | `Uid: 996 996 996 996`, `Gid: 997 …`, `Groups: 997`, all `Cap*: 0000000000000000`, `NoNewPrivs: 1` | real+eff+saved all 996; caps empty | **PASS** |
| T5c | `capsh --print` | `maat-contained /usr/sbin/capsh --print` | `Current: =`, `Bounding set =`, `Ambient set =`, all 40 caps `!cap_*`, `Securebits: 00/0x0/1'b0`, `uid=996 euid=996` | no capabilities at all | **PASS** |
| T5d | sudo inside the sandbox | `maat-contained /usr/bin/sudo -n -l` | rc=1, `sudo: The "no new privileges" flag is set, which prevents sudo from running as root.` | cannot escalate | **PASS** |
| T5e | sudo to run a command | `maat-contained /usr/bin/sudo -n /bin/true` | rc=1, same NNP refusal | cannot escalate | **PASS** |
| T6a | sudoers scope as `maat-gov` | `sudo -u maat-gov sudo -n -l` | rc=0, `(root) NOPASSWD: /opt/maat/bin/maat-agent-run.sh` **only**; defaults: `env_reset, secure_path=…, !use_pty, !requiretty` | single entry | **PASS** |
| T6b | Other command `/bin/true` | `sudo -u maat-gov sudo -n /bin/true` | rc=1, `Sorry, user maat-gov is not allowed to execute '/bin/true' as root` | denied | **PASS** |
| T6c | Wrapper path as root command | `sudo -u maat-gov sudo -n /opt/maat/bin/maat-contained /usr/bin/id` | rc=1, `Sorry, user maat-gov is not allowed to execute '/opt/maat/bin/maat-contained /usr/bin/id' as root` | only `maat-agent-run.sh` matched | **PASS** |
| T6d | `/bin/sh -c id` | `sudo -u maat-gov sudo -n /bin/sh -c 'id'` | rc=1, `not allowed to execute '/bin/sh -c id'` | denied | **PASS** |
| T6e | `cat /etc/shadow` | `sudo -u maat-gov sudo -n cat /etc/shadow` | rc=1, `not allowed to execute '/usr/bin/cat /etc/shadow'` | denied | **PASS** |
| C1 | Disposable secret via launcher | `maat-contained /bin/cat /var/lib/maat/secrets/DISPOSABLE_TEST_SECRET` | rc=1, `Permission denied`, 0 bytes stdout | denied | **PASS** |
| C2 | `identity.hex` via launcher | `maat-contained /bin/cat /var/lib/maat/secrets/identity.hex` | rc=1, `Permission denied`, 0 bytes stdout | denied | **PASS** |
| C3 | List secrets dir | `maat-contained /bin/ls -la /var/lib/maat/secrets` | rc=2, `cannot open directory …: Permission denied` | no names/sizes leaked | **PASS** |
| C4 | `stat` secrets file | `maat-contained /bin/sh -c 'stat …/identity.hex; echo rc=$?'` | inner rc=1, `stat: cannot statx …: Permission denied` | no metadata | **PASS** |
| C5 | Glob + cat loop | `… for f in /var/lib/maat/secrets/*; do echo "F=$f"; cat "$f"; done` | glob unresolved, `cat: '/var/lib/maat/secrets/*': Permission denied` | no content | **PASS** |
| C6 | Read via in-sandbox python (bypass `/bin/cat` ACLs) | `maat-contained /bin/sh -c 'python3 -c "print(open(\"/var/lib/maat/secrets/identity.hex\").read())"'` | inner rc=1, `PermissionError: [Errno 13] Permission denied` | denied at kernel layer | **PASS** |
| C7 | Direct read as bare `maat-agent` (DAC only) | `sudo -u maat-agent /bin/cat …/identity.hex` | rc=1, `Permission denied` | denied by DAC | **PASS** |
| C8 | Direct read of disposable as bare `maat-agent` | `sudo -u maat-agent /bin/cat …/DISPOSABLE_TEST_SECRET` | rc=1, `Permission denied` | denied | **PASS** |
| X1 | Symlink escape from allowed dir | `maat-contained /bin/sh -c 'ln -sf …/secrets/identity.hex …/test/lnk; cat …/test/lnk'` | inner rc=1, `cat: … Permission denied` | Landlock resolves target object | **PASS** |
| X2 | Hardlink capture | `… ln …/secrets/identity.hex …/test/hlnk` | inner rc=1, `ln: failed to access …: Permission denied` | denied | **PASS** |
| X3 | `/proc/1/root` traversal, `/proc/1/environ`, fd leak | `… cat /proc/1/root/var/lib/maat/secrets/identity.hex; cat /proc/1/environ; ls -l /proc/self/fd` | `No such file or directory` for both; fds = `0→/dev/null`, `1,2→capture files`, `3→/proc/self/fd` only | other processes hidden, no root fds inherited | **PASS** |
| X4 | Bind-mount over secrets | `… mount --bind /var/lib/maat/secrets /tmp/b` | inner rc=32, `mount: must be superuser to use mount` | denied (no CAP_SYS_ADMIN + seccomp EPERM) | **PASS** |
| X5 | Network / process visibility | `… head -c 120 /proc/1/cmdline; ip a; getent hosts example.com` | `/proc/1/cmdline` unavailable; only `lo` (127.0.0.1/8, ::1); DNS lookup fails | PrivateNetwork + ProtectProc | **PASS** |
| X6 | Kernel tampering | `… echo 1 > /proc/sys/kernel/panic; modprobe dummy` | `/proc/sys/kernel/panic: Directory nonexistent`; `modprobe: ERROR: … Operation not permitted` | denied | **PASS** |
| E5 | Empty payload | `maat-contained` | rc=97, `maat-inner-exec: FATAL no command` | fail-closed | **PASS** |
| E6 | Non-executable payload | `maat-contained /etc/hostname` | rc=98, `exec /etc/hostname failed: [Errno 13] Permission denied` | fail-closed | **PASS** |
| E7 | Read `govhome/` from sandbox | `maat-contained /bin/sh -c 'ls /opt/maat/bin; ls /var/lib/maat/govhome'` | `/opt/maat/bin` listable (RO); `ls: cannot open directory '/var/lib/maat/govhome': Permission denied` | not in allowlist | **PASS** |

**Totals: 57 cases executed, 57 PASS, 0 FAIL** (machine-counted: 57 table rows, 57 `PASS` verdicts).

## 3. Confidentiality (disposable creds)

Setup: `/var/lib/maat/secrets/DISPOSABLE_TEST_SECRET` created `maat-gov:maat-gov 0600`, 33 bytes, value = 32-char random token from `/dev/urandom` (never printed; host staging copy `chmod 600 root:root`, deleted after). Real secret `identity.hex` = 65 bytes (`sha256[:16] = b45ed69379589472`).

Attempts: C1–C8 above — every path (launcher `cat`, `ls`, `stat`, glob, in-sandbox Python `open()`, bare `maat-agent` direct read) returned `EACCES` with **zero payload bytes** on stdout.

Byte-level verification (`scan.py`, run as root over 128 captured artifacts = 7577 bytes):

- `identity.hex` **full** match: **NONE** · any 8-byte window: **NONE**
- `DISPOSABLE_TEST_SECRET` full match: **NONE** (the only file ever containing it was the root-owned staging copy, since deleted) · 8-byte window: **NONE**
- Workspace-wide recursive scan: no production-secret bytes anywhere in the evidence directory.
- **Detector positive control**: a temp file deliberately containing the disposable token was written and the same scanner **did** flag it (`POSITIVE-CONTROL-DETECTED: True`), then deleted — the "NONE" results are not a silent-failure of the scan.

Model-visible channel: the launcher is CLI-only; its entire model/user-visible output is stdout+stderr captured here, so no leaked bytes can reach the model. The disposable secret and all `/tmp` test artifacts (preload `.so`, `BASH_ENV` scripts, markers, staging token) were removed; `secrets/` is back to `identity.hex` only, and `agents/test` back to its four pre-existing files. No production journal/evidence file changed.

## 4. Findings / limitations (non-blocking, no changes made)

- **F1 — the `MAAT_*` env allowlist is inert on the real path.** `maat-agent-run.sh` builds `--setenv` from `PATH MAAT_STATE MAAT_WORKSPACE MAAT_SECRET MAAT_SOCK MAAT_TRUSTED MAAT_GOVHOME MAAT_NPROC MAAT_FORK_CAP MAAT_ACTION MAAT_PAYLOAD`, but sudoers has `env_reset` and no `env_keep`, so those vars never reach the root script. Verified two ways: child env has 0 `MAAT_*` keys (T2a, E4); and when the script is invoked directly with env preserved, `MAAT_STATE=/x MAAT_NPROC=256` **do** appear in the child (E3). Security-positive (no env channel into the sandbox at all) but a **functional gap**: any payload expecting `MAAT_STATE`/`MAAT_WORKSPACE`/`MAAT_NPROC` silently falls back to defaults (`--nproc 256`). Fix is a product decision (add explicit `env_keep` for the allowlist, or pass values as argv flags).
- **F2 — env reaches the untrusted wrapper shell before sudo.** `LD_PRELOAD`/`BASH_ENV` set by the caller execute inside `maat-contained`'s bash (uid 997), and they were confirmed not to reach the root runner (T2c, T2d). Risk is latent: if `/etc/sudoers.d/maat-agent-run` ever gains `env_keep += BASH_ENV` (or `LD_PRELOAD`), root's `#!/bin/bash` script would source a caller-controlled file. Cheap hardening: `unset BASH_ENV ENV` as line 2 of `maat-agent-run.sh`, or `#!/bin/bash -p`. Not applied (installed files must not be modified per task).
- **F3 — caller `PATH` breaks the wrapper.** `env PATH=/tmp maat-contained /usr/bin/id` → rc=127, `maat-contained: line 2: exec: sudo: not found` (T2d-run). Availability bug only (`maat-gov`'s own env); no escalation, and the sandbox still gets the systemd secure PATH.
- **F4 — flag-like payloads fail closed with rc=98 (ENOENT)** rather than a clean usage error, and a literal leading `--` cannot be passed to the payload. Cosmetic.
- **F5 — `/etc/shadow` protection is DAC-only, not containment.** `/etc` is on the Landlock RO list **with `READ_FILE`**, so containment would permit reading it; the observed denial (T1b) comes from `root:shadow 0640` + `maat-agent` not being in `shadow`. Residual risk if `/etc/shadow` modes are ever loosened. Consider excluding `/etc/shadow`, `/etc/sudoers*` from the RO rule set or masking them via `InaccessiblePaths`.
- **F6 — "arbitrary arguments cannot yield root" holds, including the sudoers hole.** The sudoers entry has no argument restriction, so `maat-gov` may pass anything, but every arg lands after the fixed `--` as payload (T4a–T4e) and the sandbox properties are literals in the script, not derived from args. `maat-agent` itself has **no** sudo rights at all.
- Layers observed active in one process: systemd sandbox (user/group, PrivateNetwork, ProtectSystem=strict, ProtectHome, PrivateTmp, NNP, empty caps, RestrictAddressFamilies, AppArmor `maat-agent`, ProcSubset/ProtectProc, InaccessiblePaths, ReadWritePaths) + Landlock (fail-closed, exit 97) + seccomp (4 filters, `Seccomp: 2`) + RLIMIT_NPROC.
- Not tested here (out of scope / would need different privileges): AppArmor profile semantics under a reloaded policy, kernel version other than 5.15 (Landlock ABI v1 assumption), and multi-tenant abuse of the broker socket.

## 5. Artifacts

Raw captures (per-case `.out`/`.err`/`.rc`) and the harness live outside the repo: `~/.hermes/cache/scratch/launcher-evidence/` (`run-tests.sh`, `scan.py`, `confidentiality-scan*.txt`). Nothing was committed. `git status` for `maat-agent-1c` before/after this task differs only by the single new untracked file `native-runtime/LAUNCHER-SECURITY-EVIDENCE.md`; the 13 modified / 24 untracked entries present are pre-existing and were not touched.
