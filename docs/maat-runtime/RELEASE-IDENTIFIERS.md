# Release identifiers and distribution identity

Status: measurement record for branch `fix/attempt-bound-receipts`, HEAD `fe443d3`, against certified commit
`2e6c0f0`. Everything marked **[measured]** was produced by running the command shown on this host; everything
marked **[inspected]** was read from files without executing them. No figures are estimated.

Two releases of this project currently declare the same version and produce tarballs with the same file name. A
version string therefore cannot identify a build. This document defines the identifiers that can, reconciles the
executable-mode counts that appear in earlier records, and audits the install-time scripts of the dependency closure.

---

## 1. The version-collision defect

**[measured]** Both the certified commit and the distribution commit declare version `0.8.0` at the same two
package manifests:

```
$ git show 2e6c0f0:package.json | grep -m1 '"version"'                     ->  "version": "0.8.0"
$ git show 2e6c0f0:packages/coding-agent/package.json | grep -m1 '"version"' ->  "version": "0.8.0"
$ node -p "require('./package.json').version"                             ->  0.8.0
$ node -p "require('./packages/coding-agent/package.json').version"       ->  0.8.0
```

**[inspected]** The release tarball name is derived from that version and nothing else,
`scripts/pack-prime-agent-release.mjs:151-152`:

```js
function npmTarballName(packageName, version) {
	return `${packageName.replace(/^@/, "").replace("/", "-")}-${version}.tgz`;
}
```

with the version defaulting to the CLI package version when `--version`/`PRIME_AGENT_VERSION` is not supplied
(`:248`), and the download URL keyed by version (`:155-157`):

```js
`${baseUrl}/releases/v${version}/${tarballFile}`
```

Consequences, all structural rather than hypothetical:

- Both builds publish `prime-agent-0.8.0.tgz`. `prime-agent-ai-0.8.0.tgz`, `-core-` and `-tui-` collide the same way.
- The mirror path `/releases/v0.8.0/prime-agent-0.8.0.tgz` is a single slot: publishing the second build silently
  replaces the first, and any mirror, CDN cache, or operator download directory keyed by file name serves whichever
  build was written last.
- `sh install.sh 0.8.0` (the documented "pin an exact version" form, see `INSTALL.md`) selects by version. It cannot
  distinguish the certified build from the distribution build. It is not a pin.
- Release notes or a manifest that records `version: "0.8.0"` records nothing that identifies the artifact.

**Rule: never pin, cite, cache, or approve a release by its version string or tarball file name. Pin by archive
digest.** A digest is the only field that differs between two builds of the same version.

## 2. Identifiers to use

| Identifier | Value for the build on this branch | How it is produced | Use it for |
| --- | --- | --- | --- |
| Archive digest (primary) | see §2.1 | `sha256sum <tarball>` after packing | pinning, mirrors, approvals, provenance records |
| Build id | `v0.8.0-dev.3-rc1-2-gfe443d3` **[measured]** | `git describe --tags --always --long` | human-readable reference to a commit + distance |
| Distribution commit | `fe443d3cdfbbf74de7a4ff7a43f337106542a648` (2026-12-11 21:31:06 +0000, "revert(maat): restore source parity with certified 2e6c0f0") **[measured]** | `git rev-parse HEAD` | provenance of the packaging/mode changes |
| Certified commit | `2e6c0f0a5a911e37aaca66a3a21150a91f0fa922` (2026-12-11 17:36:36 +0000, "test(maat): correct acceptance assertions to the ratified observation-only contract") **[measured]** | `git rev-parse 2e6c0f0` | the source that is certified; `packages/*/src` must be identical to it |
| Tags present | `v0.8.0-dev.2`, `v0.8.0-dev.3-rc1` **[measured]** (`git tag`) | — | note: no tag exists at `fe443d3`; the build id carries `-2-g` because it is 2 commits past `v0.8.0-dev.3-rc1` |

Two commits matter and they are not interchangeable:

- **Certified commit** `2e6c0f0` — the reviewed source. Its `packages/*/src` content is the contract.
- **Distribution commit** `fe443d3` — certified source plus packaging corrections only (file modes, Node floor in
  `install.sh`, corpus default reverted for source parity). **[inspected]** `git diff 2e6c0f0..fe443d3` touches no
  `packages/*/src` or `packages/*/dist` file except `packages/coding-agent/scripts/maat-install.sh` (outside `src`),
  and the only source-tree file with a behavioural change is `install.sh`.

A provenance record must state both commits. Stating only one of them is how "same version, different bytes" happened
in the first place.

### 2.1 Measured digests of the artifacts present in the tree

**[measured]** `find . -name "*.tgz" -not -path "*/node_modules/*" -exec sha256sum {} \;`

| Artifact | SHA-256 |
| --- | --- |
| `packages/coding-agent/release/packtest/artifacts/prime-agent-0.8.0-dev.3.tgz` | `3aa0cd947ad794354a467f9b3fbc03cac5e95f1074c93e4265219dab79267fcf` |
| `.../prime-agent-ai-0.8.0-dev.3.tgz` | `906d0ac70ba3f8099cedaebfb1997a7e5cdd3d3cb19ba9ed9753d41a31253d31` |
| `.../prime-agent-core-0.8.0-dev.3.tgz` | `04dbd146a043eaf5d4548e95edcc86ea7f3135c5a6fa6b47e12d80e189a37a3c` |
| `.../prime-agent-tui-0.8.0-dev.3.tgz` | `5292b58b968acc859bd0e3f56edc750aa3e135374e325eef95524d6e4aa68b76` |

These are the only tarballs in the tree, and they are named `0.8.0-dev.3`, not `0.8.0`. **[measured]** No
`prime-agent-0.8.0.tgz` exists anywhere in the tree, so no `0.8.0` digest can be recorded here; the digest of a
production build must be captured at pack time and written into the release record before distribution. Recording it
after the fact is guesswork.

Note the four artifacts of one build already have four different digests — the digest of a multi-package release is
the set of per-package digests, not a single value. Name the artifact alongside its digest.

### 2.2 Pinning procedure

1. Pack, then record digests: `sha256sum out/artifacts/*.tgz | tee SHA256SUMS`.
2. Distribute `SHA256SUMS` with the artifacts; it is the release identity.
3. Before install: `sha256sum -c SHA256SUMS` in the artifact directory. Refuse to install on any mismatch or
   `FAILED open or read`.
4. Record in the release note: distribution commit, certified commit, build id, and the digest set.
5. Do not accept "version 0.8.0" as evidence that two hosts run the same build. Compare digests.

## 3. Mode-count reconciliation

Earlier records in this branch state both "32 mode-only changes" and "33 mode-only changes". Both statements can be
made correct, but only one of them describes mode-only changes. The discrepancy is a counting-unit error, not a
measurement error. Measured now:

```
$ git diff --summary 2e6c0f0..fe443d3 | wc -l                              -> 33
$ git diff --summary 2e6c0f0..fe443d3 | grep -c "mode change"              -> 33
$ git diff --numstat 2e6c0f0..fe443d3 | wc -l                              -> 34
$ git diff --numstat 2e6c0f0..fe443d3 | awk '$1=="0" && $2=="0"' | wc -l    -> 32
$ git diff --numstat 2e6c0f0..fe443d3 | awk '$1!="0" || $2!="0"'            -> 9  9  install.sh
                                                                              2  2  packages/coding-agent/scripts/maat-install.sh
```

| Measured quantity | Count |
| --- | --- |
| Files changed in total (`git diff --numstat` lines) | **34** |
| Files whose only change is mode (`0 0` numstat lines) | **32** |
| Files carrying a mode change (`100644 -> 100755`) | **33** |
| Files with a content change | **2** (`install.sh`, `packages/coding-agent/scripts/maat-install.sh`) |
| `install.sh` mode before/after | `100755` -> `100755` (content-only, +9/-9) |
| `maat-install.sh` mode before/after | `100644` -> `100755` (mode **and** content, +2/-2) |

Arithmetic that must close: 34 files = 32 mode-only + 1 content-only (`install.sh`) + 1 mode-and-content
(`maat-install.sh`). Mode changes = 32 mode-only + 1 mode-and-content = **33**.

### Why both numbers were written

| Earlier statement | What it actually counted | Correct as written? |
| --- | --- | --- |
| "32 mode-only" | files whose *only* diff is a mode bit | **Yes**, exactly 32 |
| "33 mode-only" | files that *contain* a mode change (includes `maat-install.sh`, which also has a +2/-2 content change) | **No**, as worded — 33 files have a mode change, but only 32 are mode-only |

Canonical wording to use from now on: **34 files changed; 33 change mode (all `100644 -> 100755`); 32 of those are
mode-only; the 33rd, `packages/coding-agent/scripts/maat-install.sh`, also has a 2-line content change; `install.sh`
has a 9-line content change and no mode change.** Any record that says "33 mode-only" should be corrected to
"33 mode changes, 32 of them mode-only".

Distribution by top-level directory of the 32 mode-only files **[measured]**: `native-runtime/` 22, `scripts/` 7,
`packages/` 3.

Why modes matter at all: a `100644 -> 100755` change with identical blob ids is invisible to a content diff and to any
build that ignores modes, but it changes the archive bytes and therefore the digest. Two archives can be
bit-identical in content and differ only in mode bits — another reason the digest, not the diff, is the release
identity. Mode changes are also why `pack-prime-agent-release.mjs` is in the changed set: tar records the mode.

## 4. Dependency lifecycle audit

Scope: every entry in `package-lock.json` with `hasInstallScript: true`, plus this repository's own
`postinstall.cjs`. Hooks were read from each installed `package.json`, not assumed.

**[measured]** `node -e` over `package-lock.json` selecting `hasInstallScript` yields exactly **8** entries:
`@google/genai@1.52.0`, `canvas@3.2.3`, `esbuild@0.28.1`, `fsevents@2.3.3`, `koffi@2.16.2`, `protobufjs@7.6.4`,
`zeromq@6.5.0`, `packages/coding-agent@0.8.0`. No other package in the tree declares an install hook.

| Package | Hook (verbatim) | Declared by | Runs in release install path? | Class | Evidence |
| --- | --- | --- | --- | --- | --- |
| `esbuild@0.28.1` | `postinstall: node install.js` | devDependency of `packages/coding-agent` | **No** — dev deps are not installed by `npm install -g <tarball>` | **build-only** | `scripts/check-browser-smoke.mjs:4`, `packages/coding-agent/scripts/bundle.mjs:18` import `build` from esbuild; the release path is `install.sh:1615/1626` `npm install -g ... <tarball_path>`, and the tarball's `files` are `["dist","docs","examples","skills","postinstall.cjs","CHANGELOG.md"]` **[inspected]** |
| `zeromq@6.5.0` | `install: node ./script/install.js` | dependency of `packages/coding-agent` | **Yes** | **required** | `packages/coding-agent/src/core/kernel/index.ts:9` `import { Dealer, Subscriber } from "zeromq"` — static runtime import; native binding must exist or the kernel cannot load |
| `protobufjs@7.6.4` | `postinstall: node scripts/postinstall` | transitive: `@earendil-works/pi-ai@0.8.0 -> @google/genai@1.52.0 -> protobufjs@7.6.4` (measured, `npm ls protobufjs --all`) | **Yes** | **required** (when the Google provider is used) | chain measured with `npm ls protobufjs --all`; `packages/ai/src/providers/google.ts`, `google-shared.ts`, `google-vertex.ts` import `@google/genai` **[inspected]** |
| `@google/genai@1.52.0` | `prepare: node scripts/prepare.js` | dependency of `packages/ai` | **No** — `prepare` runs only for git checkouts and local path installs, not registry/tarball installs | **build-only** (git-dependency only) | hook is `prepare`, not `install`/`postinstall`; **[measured]** `node_modules/@google/genai/scripts/` does not exist in the installed tree, so the hook has no target |
| `canvas@3.2.3` | `install: prebuild-install -r napi \|\| node-gyp rebuild` | **devDependency** of `packages/ai` (`package.json:109-113`) | **No** | **build-only** | only consumer is `packages/ai/scripts/generate-test-image.ts:3` `import { createCanvas } from "canvas"` — a test-fixture generator, not a runtime import (measured: `grep` over `packages/ai/src` returns zero hits) |
| `koffi@2.16.2` | `install: node src/cnoke/cnoke.js -P . -D src/koffi --prebuild` | optionalDependency of `packages/tui` (`package.json:45-46`) | Attempted, failure tolerated (optional) | **platform-conditional, not required on Linux** | `packages/tui/src/terminal.ts:359-380`: `if (process.platform !== "win32") return;` before `cjsRequire("koffi")` and `koffi.load("kernel32.dll")`, inside a `try/catch` that degrades silently |
| `fsevents@2.3.3` | `install` (macOS-only, `os: ["darwin"]`) | optional dependency | **No** on Linux | **not applicable on this platform** | **[measured]** `node_modules/fsevents` contains no `package.json` — not installed here |
| `packages/coding-agent@0.8.0` | `postinstall: node postinstall.cjs` | this repository | **Yes** | **required, and inert by default** | `postinstall.cjs` (`postinstall.cjs:1-14`) only spawns `dist/postinstall.js` and exits 0 if it is absent; `src/postinstall.ts` is 32 lines and returns immediately unless `PRIME_AGENT_BOOTSTRAP_KERNEL_ON_INSTALL=1` or `PRIME_AGENT_BOOTSTRAP_TOOLS_ON_INSTALL=1`. It writes **no** shell configuration **[inspected]** |

Summary: **one** hook is unconditionally required in the release install path (`zeromq`), **one** is required when the
Google provider is used (`protobufjs`), **one** is optional and platform-conditional (`koffi`), **three** are
build-only (`esbuild`, `canvas`, `@google/genai` `prepare`), **one** does not apply on Linux (`fsevents`), and **one**
is this repository's own, gated no-op by default.

### 4.1 The observed `~/.bashrc` mutation — investigation and classification

**Observation to explain:** during a build (`npm ci`), shell functions preceded by a comment containing
"OpenCode Extension" were observed to be appended to `~/.bashrc`.

**Evidence gathered [measured]:**

```
$ grep -rl "OpenCode Extension" node_modules                    -> (no output; exit 1)
$ grep -rli "opencode extension" node_modules                  -> (no output)
$ grep -c "OpenCode Extension" package-lock.json               -> 0
$ grep -in "opencode" package-lock.json                        -> (no output)
$ grep -c "opencode" node_modules/.package-lock.json           -> 0
$ find node_modules -maxdepth 3 -name "*opencode*"             -> (no output)
```

The string is absent from every installed package and from both lockfiles. No package in this closure is named
`opencode`, and no hook script in any of the eight packages above contains `bashrc`, `zshrc`, or `.profile`
(measured: per-package `grep -rn -E "bashrc|zshrc|\.profile|shell_?rc"` over each hook package — zero hits outside
bundled babel/jiti code that refers to *config* files, not shell rc files).

Where the string *does* live — on this host, in the shell configuration itself:

```
$ grep -n -i "opencode" ~/.bashrc
125:# opencode
126:export PATH=/home/suspect/.opencode/bin:$PATH
128:# Save sessions to OpenCode extension with constitutional access
...
217:        echo "✅ OpenCode Extension Server: OPERATIONAL"
```

**[inspected]** That block defines local convenience functions (`maat-save`, `maat-recall`, `maat-search`,
`maat-status`, `maat-start`, `maat-stop`) that POST to `http://localhost:8019/tools/call` and start a local
`/mnt/ai_backup/tehuti-memory/start_maat_server.sh`. It sits among other hand-maintained sections (`# opencode`,
OLLAMA, nvm, bun, OpenClaw, Hermes) in a long personal `.bashrc`.

**[measured]** Attempting to attribute the string to a generator outside the closure found nothing: a recursive
`grep -rl "OpenCode extension with constitutional access"` over `/home/suspect`, `/mnt/stash/clawd` and
`/mnt/ai_backup/tehuti-memory` returned no source file. `~/.bash_history` records repeated manual edits of the same
file (`grep -c "nano ~/.bashrc" ~/.bash_history` -> **5**, plus further `nano ~/.bashrc` / `source ~/.bashrc` pairs).

**Classification: unresolvable from this release's dependency closure.** Concretely:

- It is **not** in the release install path: no package installed by `npm install -g <tarball>` emits the string, and
  `zeromq`, the only unconditionally required hook, is an upstream ZMQ binding.
- It is **not** attributable to build-only tooling in this lockfile either: `esbuild`, `canvas`, `protobufjs`,
  `@google/genai` and `fsevents` were each checked and none writes shell configuration.
- The block's content (a local `localhost:8019` memory server, `~/.opencode/bin`, `maat-*` helper functions) does not
  correspond to any artifact this repository produces.
- What remains is third-party or hand-applied configuration in this host's `.bashrc`. Attribution to a specific npm
  postinstall cannot be substantiated from the tree, and the historical `nano ~/.bashrc` entries point at manual
  editing. It is therefore recorded as **unresolvable**, not as "harmless" and not as "in this release".

The distinction matters for the defect record: an **unattributable shell-config mutation on a build host** is a
finding about the host, while a mutation **inside the release closure** would be a release-blocking defect. This
audit establishes the latter does not exist here. It does not establish that the former never happened.

### 4.2 Shell-configuration policy

Policy, binding on every release:

- **No installer step may modify `~/.bashrc`, `~/.zshrc`, `~/.profile`, `~/.bash_profile`, `~/.bash_login`,
  `~/.zprofile`, `~/.zshenv` or `~/.config/fish/config.fish`** — not directly, not through a dependency
  postinstall, not through a template, not "just adding a PATH line".
- Any such mutation observed during install, build, or upgrade is a **defect to be reported, not tolerated**. The
  installer's job is to fail loudly, not to make the change work.
- Required environment (for example `MAAT_UKMT_CORPUS`, see `CONFIGURATION.md`) is supplied through an explicit
  environment file and `EnvironmentFile=` / unit environment, never through shell configuration.
- Temporary PATH guidance may be *printed* for a human to act on; it may not be *written* by tooling.

This policy is already enforced in the current installer, which is the reference implementation:

**[inspected]** `install.sh:1716-1729` snapshots the eight files above to a temporary directory before installing;
`install.sh:1731-1754` compares them afterwards, **restores any file that differs**, and exits `4`:

```
ERROR: installation modified your shell configuration: <files>
  The affected files were restored to their pre-install contents.
  No installer step may modify shell configuration; this is a defect, not a feature.
```

Two consequences for reviewers: a dependency that appends to shell configuration cannot silently succeed on a modern
install of this project — the install fails with exit 4 and the file is restored — and any future change that removes
or weakens that snapshot/verify pair is a regression against this policy, not a convenience.

## 5. Reproducing this document

```
export PATH=/home/suspect/.nvm/versions/node/v22.22.3/bin:$PATH
cd /mnt/stash/clawd/maat-agent/runtime-maat-1e580f74

git diff --summary 2e6c0f0..fe443d3 | grep -c "mode change"        # 33
git diff --numstat 2e6c0f0..fe443d3 | wc -l                        # 34
git diff --numstat 2e6c0f0..fe443d3 | awk '$1=="0" && $2=="0"' | wc -l   # 32
git describe --tags --always --long                                 # v0.8.0-dev.3-rc1-2-gfe443d3
node -e 'const l=require("./package-lock.json");console.log(Object.entries(l.packages).filter(([k,v])=>k&&v.hasInstallScript).map(([k,v])=>k.replace(/^.*node_modules\//,"")+"@"+v.version).join("\n"))'
grep -rl "OpenCode Extension" node_modules package-lock.json        # no matches
```
