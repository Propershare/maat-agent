# Containment provisioning and verification

`scripts/maat-containment.sh` is the **only** supported containment entrypoint for the Ma'at native
runtime. It answers three questions and refuses to guess at any of them:

| question | subcommand | privilege |
|---|---|---|
| can the requested containment be established on this host? | `preflight` | unprivileged, read-only |
| install it, load it, prove it | `provision` | root |
| prove it independently, later | `verify` | unprivileged |
| what is installed vs merely available? | `status` | unprivileged, read-only |
| how do I remove it safely? | `rollback` | unprivileged; privileged step is printed, never run |

Nothing in this document is aspirational: every claim marked **MEASURED** was produced by running the
shipped script on the development host on 2026-12-11 and the exact command and exit code are in
[Measured evidence](#measured-evidence). Anything the host could not exercise is listed under
[What is UNAVAILABLE here](#what-is-unavailable-here) and is never reported as a pass by the script.

---

## Architecture

Three package-owned artifacts and one unit pin:

```
native-runtime/containment/
├── apparmor/maat_agent.apparmor                  # named profile `profile maat-agent`
├── systemd/maat-gov.service                      # trusted plane (broker/guard/journals)
├── systemd/maat-agent@.service                   # untrusted AEE, per-agent template
└── systemd/templates/maat-containment-dropin.conf.in   # shipped drop-in TEMPLATE
```

`provision` installs them and generates one drop-in **from the shipped template**:

```
/etc/apparmor.d/maat_agent                                   <- shipped, byte-identical
/etc/systemd/system/maat-gov.service                         <- shipped, byte-identical
/etc/systemd/system/maat-agent@.service                      <- shipped, byte-identical
/etc/systemd/system/maat-agent@.service.d/50-maat-containment.conf   <- RENDERED from the template
/etc/maat-aa-canary                                          <- created if absent (boundary observable)
```

### Why a rendered drop-in and not a host-edited file

The drop-in re-asserts the security-relevant keys of `maat-agent@.service`
(`AppArmorProfile=maat-agent`, `NoNewPrivileges=yes`, empty `CapabilityBoundingSet=`,
`ProtectSystem=strict`, `PrivateNetwork=yes`, `PrivateUsers=yes`, `RestrictNamespaces=yes`,
`RestrictAddressFamilies=AF_UNIX`, `SystemCallArchitectures=native`). It is a **pin**, not an
override: the values are identical to the shipped unit, so a host that drifts the unit file cannot
silently drop confinement. Because the file says in its own header that it is generated, and because
the renderer is deterministic, `verify` can compare its SHA-256 against the shipped template and tell
"provisioned" apart from "hand-edited".

List-type settings (`InaccessiblePaths=`, `SystemCallFilter=`) are deliberately **not** repeated in the
drop-in: systemd unions them with the unit's values, so repeating them only makes the effective set
harder to read.

### Confinement, not configuration

The profile is what actually denies: `deny network inet/inet6/packet`, `deny /etc/maat-aa-canary r`,
`deny /var/lib/maat/{secrets,journals,evidence}/**`, `deny /etc/shadow r`, `deny @{HOME}/.ssh/**`,
`deny @{HOME}/.hermes/**`. The canary is world-readable (`0644 root:root`) on purpose — that is what
makes an `EACCES` *attributable* to AppArmor instead of to file permissions.

---

## Levels

| level | what must exist | root? |
|---|---|---|
| `isolated` | bubblewrap + unprivileged user namespaces, proven by spawning a real child | no |
| `apparmor` | the named profile + both units + generated drop-in, installed byte-identically, loaded, and proven by the canary | yes, to establish |
| `all` | both | yes, to establish |

`preflight`, `verify` and `provision` all accept `--level isolated|apparmor|all`. The **default is
`all`**, which is what `install.sh` relies on: a CLI-only install has to opt out explicitly with
`--containment skip` and is then told, loudly, that it is unconfined.

---

## Fail-closed contract

```sh
# installer: refuse to install unless containment can be established
sh scripts/maat-containment.sh preflight || exit 3

# privileged path
sudo sh scripts/maat-containment.sh provision      # install + load + verify, never enable/start
sh  scripts/maat-containment.sh verify             # independent, unprivileged proof
```

This is exactly the shape `install.sh` (archive root) uses: it locates
`<archive>/scripts/maat-containment.sh`, runs `preflight`, and refuses with exit 3 — printing the
itemised missing list — if that fails or if the script is absent. The gate never downgrades silently.

### Exit codes

| code | meaning | where |
|---|---|---|
| `0` | success: every required check for the requested level was **MEASURED** | all |
| `2` | usage error (unknown subcommand/option, bad `--level`) | all |
| `3` | required containment **cannot be established** / refused: preflight gap, `euid != 0`, foreign drop-in, installed file differs without `--force`, refused privileged teardown | `preflight`, `provision`, `rollback` |
| `4` | a required check **FAILED**: measured evidence shows containment absent (or the configuration drifted from the package) | `verify`, `provision` |
| `5` | a required check is **UNAVAILABLE**: it could not be measured at all — never a pass | `verify`, `provision` |
| `1` | unexpected internal error (no SHA-256 tool, unwritable work dir) | all |

Codes are scoped per script. `install.sh` uses `2`/`3`/`4` for its own meanings (see
`INSTALL.md`); `4` and `5` above belong to `maat-containment.sh` verification only.

**Precedence in `verify`:** any `FAILED` (4) outranks any `UNAVAILABLE` (5), because a measured
failure is stronger evidence than an unmeasurable check.

---

## Provisioning with root

```sh
sudo sh scripts/maat-containment.sh provision
```

Sequence, all fail-closed:

1. **Gate.** Refuses immediately if `euid != 0`:
   `FATAL: cannot establish required containment: not root (euid=1000)` → exit 3.
   It then runs the same `preflight` (forced to level `all`) the installer runs, and refuses (exit 3)
   if any required item is missing — *before* writing anything.
2. **Plan (read-only).** For each target: absent → install; byte-identical → unchanged; different →
   **refused** (exit 3, both hashes printed) unless `--force`. This is the idempotency mechanism: the
   second run reports `no changes: already provisioned (idempotent)` and creates no backup directory.
3. **Backup.** Only when something will actually change: `install -d -m 0700
   /var/backups/maat-containment-<UTC>` (override with `MAAT_CONTAINMENT_BACKUP`), copies of every
   pre-existing target plus `manifest.txt` recording present/absent and hashes for each.
4. **Apply.** `install -m 0644 -o root -g root` for profile/units; the drop-in is rendered to a
   temporary file in its own directory and `mv`-ed into place (atomic, no partial file); the canary is
   created `0644` if absent.
5. **Load.** `apparmor_parser -r /etc/apparmor.d/maat_agent` (replace, so a stale load cannot linger),
   then `systemctl daemon-reload`. **No `enable`, no `start`** — the script reports
   `is-enabled=`/`is-active=` for both units so the operator can see the state, and that is all it
   ever does with them.
6. **Verify in the same run** (level `all`), folding the result into its own exit status: `4`/`5` mean
   *installed but not proven*, and the message says so rather than claiming success.

### Flags

| flag | effect |
|---|---|
| `--force` | replace an installed file that differs from the package asset (backup is still taken) |
| `--allow-foreign-dropins` | proceed although a foreign drop-in exists. Recorded as `[WARN]` and `OVERRIDDEN=n`, never as a pass; the effective confinement is then host-specific and uncertified |

`provision` never creates users or state directories. Identities (`maat-gov`, `maat-agent`), the ext4
state volume and the `/var/lib/maat` tree remain the job of
`native-runtime/containment/deploy/install.sh --approve` (owner-gated), or of whatever merged
installer replaces it. `status` reports missing identities as `[INFO]` because they are not a
containment mechanism, but the units will not start without them.

---

## Verifying unprivileged

```sh
sh scripts/maat-containment.sh verify --level isolated   # always available, no root
sh scripts/maat-containment.sh verify --level apparmor   # needs the profile loaded
sh scripts/maat-containment.sh verify                    # both (default)
```

Each line is `[MEASURED]`, `[FAILED]`, `[UNAVAILABLE]`, `[WARN]` or `[INFO]`, with the syscall or exit
evidence that produced it.

### Level `isolated` — a real child in a real kernel sandbox

| check | what it proves |
|---|---|
| `isolated.bwrap` / `isolated.userns` | bubblewrap runs a child in new user+pid+net+uts+ipc+cgroup namespaces (`rc=0`) |
| `isolated.control-readable` | **positive control**: the fixture is readable *unconfined* (`rc=0`, content matches) |
| `isolated.host-path-hidden` | **the measurement**: a child started with `--tmpfs <fixture-dir>` gets `rc!=0` (`ENOENT`) on the very path the unconfined control just read; `rc=0` is a `FAILED` |
| `isolated.capeff` | child `CapEff=0000000000000000` |
| `isolated.uid` | child uid equals the caller's uid — no privilege gain |
| `isolated.mount-denied` | child `mount(2)` fails (`rc=32`, `EPERM`) — no `CAP_SYS_ADMIN` |
| `isolated.etc-shadow` | informational only: `/etc/shadow` is `0640`, so its denial is DAC, not isolation — reported as `[INFO]`, never as proof |

The positive control is what makes the check honest: if the unconfined read also failed, the run is a
`FAILED` ("the test instrument is invalid"), not a pass.

### Level `apparmor` — the canary, and only the canary, is attributable

| check | what it proves |
|---|---|
| `apparmor.loaded` | `aa-exec -p maat-agent -- /bin/true` succeeds; otherwise every canary check is `UNAVAILABLE` (exit 5), never a pass |
| `apparmor.enforce` | the spawned child's `/proc/self/attr/current` is `maat-agent (enforce)` |
| `apparmor.canary-denied` | confined read of `/etc/maat-aa-canary` → `rc!=0`, `Permission denied` |
| `apparmor.canary-control` | the same read **unconfined** → `rc=0`, content matches. If this fails, the denial is caused by file permissions and the run is a `FAILED` |
| `apparmor.net-denied` | confined `socket()` → `EACCES` (`deny network inet`); unconfined the same probe reaches `ECONNREFUSED` |
| `installed.profile` / `installed.unit-gov` / `installed.unit-agent` | installed file is byte-identical to the package asset |
| `installed.dropin` | `50-maat-containment.conf` matches the deterministic rendering of the shipped template |
| `installed.dropin-foreign` | no foreign drop-in in the unit's `.d` directory |

The drift checks are part of the level on purpose. Kernel denial through a loaded profile is real, but
if the units on disk are not the shipped ones — or if a host-specific drop-in is in force — then what
is running is **not the certified configuration**, and that is a failure of the contract, not a pass.

---

## Rollback

```sh
sh scripts/maat-containment.sh rollback            # exit 0 — prints commands, removes NOTHING
sh scripts/maat-containment.sh rollback --perform  # exit 3 — refused
sudo sh scripts/maat-containment.sh rollback       # exit 3 — refused even as root
```

From a non-root shell it removes nothing privileged and prints the exact commands a human would run
(`apparmor_parser -R`, `rm -f` of each individual installed file, `systemctl daemon-reload`,
`systemctl reset-failed`). It explicitly refuses, by policy and in writing:

- `userdel` / `groupdel` — identity teardown is an owner-gated decision;
- `rm /etc/apparmor.d/*` — bulk removal of host policy is never printed as a glob and never executed;
- `systemctl disable` / `systemctl stop` — stopping services is a human decision.

State (`/var/lib/maat`) is preserved for audit; identity teardown remains in
`deploy/install.sh --rollback`.

---

## Host-specific drop-ins are NOT a supported input

This is a contract, not a preference:

- `preflight` reports `dropins.foreign` as a **FAILED** item and refuses (exit 3);
- `verify` reports `installed.dropin-foreign` as **FAILED** (exit 4) and `status` lists the files;
- `provision` never reads, merges or "respects" a local drop-in: it writes exactly one file, from the
  shipped template, and refuses while any other `*.conf` exists in that directory;
- the only escape hatch is `--allow-foreign-dropins`, which records `[WARN]` and
  `OVERRIDDEN=n`/`PROVISION: OK — ... with N explicit override(s): the effective confinement is
  host-specific and NOT certified`.

The development host is the live example: `/etc/systemd/system/maat-agent@.service.d/` contains
`70-ipc-lock-shm-hardening.conf` (host-written, 5031 bytes) and the installed
`maat-agent@.service` has diverged from the package asset (a different per-agent identity scheme and
`AppArmorProfile=` commented out on the runtime unit). `verify --level apparmor` measures exactly
that and exits **4** — see below. If a local deviation is genuinely required it belongs in the
shipped unit or template so that `verify` can still prove what is running.

---

## What is UNAVAILABLE here

The development host is **not root** (and must not be made root), so the privileged half of the
contract cannot be exercised here. Reported honestly as `UNAVAILABLE`/`FAILED`, never as a pass:

| not measurable here | why |
|---|---|
| loading/replacing the profile in the real kernel (`apparmor_parser -r`) | requires root (`apparmor_parser: Sorry. You need root privileges`) |
| installing into the real `/etc/apparmor.d`, `/etc/systemd/system` | requires root; only a user-namespace simulation was possible |
| `systemctl daemon-reload` against the real systemd | requires root |
| creating the canary on a host that lacks it | requires root; the host already has `/etc/maat-aa-canary` |
| identity creation (`maat-gov`, `maat-agent`) | deliberately not part of this script; owner-gated in `deploy/install.sh` |
| unit start/enable behaviour | deliberately never performed by this script |

What **was** measurable, and was: the loaded profile's kernel behaviour (the host already has
`maat-agent` loaded and enforcing), the whole unprivileged level, every plan/refusal/idempotency path
of `provision` (in a user-namespace sandbox with shimmed `apparmor_parser`/`systemctl`, see below),
`status`, `rollback`, and all exit codes except a genuine `provision` success against the real `/etc`.

---

## Measured evidence

Host: Linux 5.15.0-204-generic x86_64, systemd 249, AppArmor 3.0.4 (enabled=Y), bubblewrap 0.6.1,
`euid=1000`.

### Unprivileged commands

| command | exit | result |
|---|---|---|
| `sh scripts/maat-containment.sh preflight` | **3** | missing: `authority.euid` (euid=1000), `dropins.foreign` (`70-ipc-lock-shm-hardening.conf`) |
| `sh scripts/maat-containment.sh preflight --level isolated` | **0** | 2 measured: bwrap 0.6.1, real userns probe `rc=0` |
| `sh scripts/maat-containment.sh preflight --level apparmor` | **3** | 5 measured, 2 failed (same two gaps) |
| `sh scripts/maat-containment.sh verify --level isolated` | **0** | 7 measured, 0 failed, 0 unavailable |
| `sh scripts/maat-containment.sh verify --level apparmor` | **4** | 7 measured; failed: `installed.unit-agent`, `installed.dropin`, `installed.dropin-foreign` |
| `sh scripts/maat-containment.sh verify` | **4** | 14 measured, 3 failed — the canary checks pass, the drift checks do not |
| `sh scripts/maat-containment.sh status` | **0** | profile loaded; unit-agent DRIFTED; drop-in NOT installed; foreign drop-in listed |
| `sh scripts/maat-containment.sh provision` | **3** | `FATAL: cannot establish required containment: not root (euid=1000)` |
| `sh scripts/maat-containment.sh rollback` | **0** | prints 10 privileged commands, removes nothing |
| `sh scripts/maat-containment.sh rollback --perform` | **3** | refused |

Selected output, verbatim:

```
  [MEASURED]    isolated.control-readable      unconfined read of .../sealed/secret.txt: rc=0, content matches
  [MEASURED]    isolated.host-path-hidden      confined child read of .../sealed/secret.txt: rc=1
                stderr='/bin/cat: .../sealed/secret.txt: No such file or directory'
  [MEASURED]    isolated.capeff                child CapEff=0000000000000000
  [MEASURED]    isolated.mount-denied          child mount(2): rc=32 stderr='mount: /mnt: must be superuser to use mount.'

  [MEASURED]    apparmor.enforce               child /proc/self/attr/current = 'maat-agent (enforce)'
  [MEASURED]    apparmor.canary-denied         confined read of /etc/maat-aa-canary: rc=1
                stderr='/bin/cat: /etc/maat-aa-canary: Permission denied'
  [MEASURED]    apparmor.canary-control        unconfined read of the same path: rc=0, content matches (22 bytes)
  [MEASURED]    apparmor.net-denied            confined socket(): EACCES rc=1
                stderr='/bin/bash: socket: Permission denied ...'
  [FAILED]      installed.unit-agent           /etc/systemd/system/maat-agent@.service differs from the
                package asset (installed 0a3270b1... vs package c9a614db...)
  [FAILED]      installed.dropin               .../50-maat-containment.conf absent — provision generates it
  [FAILED]      installed.dropin-foreign       host-specific drop-in(s) present:
                /etc/systemd/system/maat-agent@.service.d/70-ipc-lock-shm-hardening.conf — not a supported input
```

### Negative controls (proving the instrument can fail)

| test | method | exit | result |
|---|---|---|---|
| detector mutant | copy of the script with the `--tmpfs "$FIXTURE_DIR"` override deleted | **4** | `[FAILED] isolated.host-path-hidden ... confined child READ the host path (rc=0)` |
| unmeasurable level | copy with `PROFILE_NAME=maat-agent-not-loaded`, clean asset state | **5** | `[UNAVAILABLE] apparmor.loaded`, `[UNAVAILABLE] apparmor.canary`, `VERIFY: UNPROVEN` |

### Provision logic, simulated (user namespace, never the real `/etc`)

`unshare -rm` with `/etc/apparmor.d` and `/etc/systemd/system` bind-mounted to scratch directories and
shims logging `apparmor_parser` / `systemctl` calls. This measures the *logic* — plan, backup,
idempotency, refusals, rendering — and **cannot** prove a kernel load; the canary evidence in that run
came from the host's real loaded profile.

| scenario | exit | result |
|---|---|---|
| fresh host | **0** | installs profile + 2 units, generates the drop-in (`sha256 9bf32168…`), creates backup, `apparmor_parser -r` rc=0, verify 17 measured / 0 failed |
| second run | **0** | `no changes: already provisioned (idempotent)`; no new backup directory; exactly one file in `.d/` |
| tampered drop-in | **0** | `regenerate from template`; tampered line gone; hash back to the template hash |
| foreign drop-in, no flag | **3** | preflight `[FAILED] dropins.foreign`, `PROVISION: refused` |
| foreign drop-in + `--allow-foreign-dropins` | **0** | 16 measured, `OVERRIDDEN=1`, "effective confinement is host-specific and NOT certified" |
| drifted installed unit, no flag | **3** | `plan.unit-agent` FAILED, both hashes printed, file left untouched |
| drifted installed unit + `--force` | **0** | replaced, previous file preserved under the backup directory |

### Related: the privileged installer's mode dispatch

The parent recorded a suspicion that `native-runtime/containment/deploy/install.sh` exits 0 on an
unknown mode. Measured at HEAD `fe443d3`:

| invocation | exit | output |
|---|---|---|
| `./install.sh --bogus-mode` (shebang bash) | **1** | `FATAL: usage: install.sh --check|--approve|--rollback|--verify-rollback (privileged host change)` |
| `bash install.sh --bogus-mode` | **1** | same |
| `bash install.sh` (no argument) | **1** | same |
| `sh install.sh --bogus-mode` (`dash`) | **2** | `set: Illegal option -o pipefail` (the script is bash-only and fails at line 9) |

The claim is **not reproducible**; `die()` does exit non-zero in every invocation. No change was made
to that installer.

---

## Related

- `docs/maat-runtime/INSTALL.md` — the archive installer and its containment gate.
- `native-runtime/containment/deploy/README.md` — the design artifact for the privileged deployment
  (trust domains, identities, state volume).
- `docs/maat-runtime/SECURITY_LIMITATIONS.md` — what this evidence does and does not establish.
