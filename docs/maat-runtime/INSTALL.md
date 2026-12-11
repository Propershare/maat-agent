# Ma'at Runtime — installation

Development release candidate. Not published. Not a production release.

## One authoritative installer

`install.sh` at the archive root is the **only** supported installation entrypoint. It installs the release
tarballs with npm globally and exposes **two commands**:

| command | entrypoint | purpose |
|---|---|---|
| `prime-agent` | `dist/bundle/cli.js` | the public agent CLI |
| `maat` | `dist/maat/cli.js` | the Ma'at runtime and governance CLI |

Retired, and shipped only as loud stubs that exit 2: `packages/coding-agent/scripts/maat-install.sh` (copied
tarballs from a `scripts/tarballs/` directory no release ever contained and invoked a `smoke.mjs` absent from the
tree) and `packages/coding-agent/scripts/maat-install-test.sh` (invoked `maat-portable-bundle.sh`, absent from the
tree). Do not use them.

## Prerequisites

- Linux x86_64
- Node.js **>= 22.8.0** (the installer refuses v18 with an explicit message; 20.6.0–22.7.9 is a discriminating band
  and is refused)
- npm
- For a confined deployment: AppArmor with `apparmor_parser`, systemd, and root for the provisioning step
- For the unprivileged containment check: bubblewrap and unprivileged user namespaces

## Install

From a freshly extracted archive:

    sh install.sh                       # containment required (default)
    sh install.sh --containment skip    # CLI-only install, explicitly unconfined
    sh install.sh 0.8.0-dev.3           # pin an exact version
    sh install.sh --help

### Containment gate — fails closed

`--containment required` (the default) runs `scripts/maat-containment.sh preflight` **before** downloading anything:

- preflight passes → installation proceeds, then `scripts/maat-containment.sh provision` (root) and `verify`
  establish and prove confinement;
- preflight fails, or the containment entrypoint is not present next to `install.sh` → **installation is refused
  with exit 3** and the itemised list of missing mechanisms. Nothing is installed.

The gate never downgrades silently. Leaving containment unprovisioned is only possible by explicitly passing
`--containment skip`, which prints an unconfined-mode warning and requires the operator to run
`sh scripts/maat-containment.sh provision && sh scripts/maat-containment.sh verify` afterwards.

Exit codes: `2` invalid argument · `3` required containment cannot be established · `4` installation modified shell
configuration (the affected files are restored from a pre-install snapshot and the install is reported as failed).
`scripts/maat-containment.sh` has its own codes for verification (`4` required check failed, `5` required check
unavailable); see `CONTAINMENT-PROVISIONING.md`.

### Shell configuration is never modified

The installer snapshots `~/.bashrc`, `~/.bash_profile`, `~/.bash_login`, `~/.profile`, `~/.zshrc`, `~/.zprofile`,
`~/.zshenv` and `~/.config/fish/config.fish` before installing, compares after, **restores any change** and exits 4
if anything differs. A dependency postinstall was observed appending shell functions to `~/.bashrc`; that is
classified as a defect to report, not tolerated behaviour.

## Verify

    prime-agent --version          # runtime version
    prime-agent status             # service state
    maat status                    # Ma'at ecosystem table
    maat --help

Both commands must resolve from `PATH` after installation. If npm's global bin directory is not on `PATH`, the
installer says so and prints the directory to add.

## Configuration

`MAAT_UKMT_CORPUS` must be supplied by deployment configuration; see `docs/maat-runtime/CONFIGURATION.md` for the
supported method and the exact defect that exists when it is unset.

## Containment

See `docs/maat-runtime/CONTAINMENT-PROVISIONING.md` for the fail-closed contract, the privileged provisioning step,
the unprivileged verification, and why host-specific systemd drop-ins are not a supported input.

## Rollback

    npm uninstall -g prime-agent

Then, for a confined deployment, follow the unprivileged-safe rollback in `CONTAINMENT-PROVISIONING.md`; privileged
teardown commands are printed for a human to run and are never executed by tooling.

## Security

Do not use production Tehuti Guard credentials with this candidate. Verified security paths use a disposable local
HTTP fixture and test credentials only.
