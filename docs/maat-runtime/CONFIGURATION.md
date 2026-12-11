# Configuration

## Model

Ma'at is configured by constructing explicit objects. The Ma'at modules do not load production credentials implicitly.

## Entry points

- dist/maat/orchestrator.js - MaatOrchestrator, Ka2Agent, CodingAgent
- dist/maat/researcher.js - Ka2Researcher, getRegisteredMethodCount
- dist/maat/runtime.js - MaatRuntime
- dist/maat/adaptive-intelligence.js - AdaptiveIntelligence
- dist/maat/prime-agent.js - PrimeAgentSessionRunner
- dist/maat/governed-actions.js - GovernedActionService
- dist/maat/broker-tool.js - createBrokerAgentTool
- dist/governance/ - policy, Guard HTTP, broker, replay, GitMaat evidence

## Required values

| Setting | Purpose |
| --- | --- |
| Guard endpoint | Local or approved Tehuti Guard HTTP endpoint |
| Guard token | Bearer token; use a disposable test token only in this RC |
| Guard machine ID | Identity supplied to the Guard adapter |
| Actor ID | Policy actor identity |
| Policy | Ma'at policy document or default policy |
| Broker identity secret | HMAC signing secret for action bindings |
| Replay store | In-memory for the RC; durable store required for production |
| Evidence path | Writable JSONL path for GitMaat receipts |
| Methodology corpus path | `MAAT_UKMT_CORPUS` — see "Methodology corpus" below |

## Governed execution

Privileged actions must pass through MaatPolicyEngine, TehutiGuardHttpAdapter, GovernedToolRuntime, GovernedActionService, SideEffectBroker, and GitMaatEvidenceLog.

GovernedActionService requires a broker dependency; there is no direct operation path.

## Example

config.example.json is a deployment template. It is not automatically loaded by the CLI. Populate the constructors in your host application. Never commit a real token or identity secret.

## Fixture-only values

The verified security test uses 127.0.0.1, an ephemeral Guard port, the literal test token test-token, machine ID test-machine, actor outer-agent, in-memory replay stores, and disposable temporary evidence files.

---

# Methodology corpus — `MAAT_UKMT_CORPUS`

Status legend used below: **[measured]** = observed by running the command in this repository or on this host;
**[inspected]** = read from source without executing it. No claim in this section is tested behaviour that was
not run.

## What the runtime reads

The Art of Research methodology registry (**[measured]** 27 entries: 16 `verified`, 11 `unverified`) carries a
`path` on every source record. That path comes from a single module-scope constant.

**[inspected]** `packages/coding-agent/src/maat/research-methods.ts:44-45`:

```ts
const CORPUS_PATH =
	process.env.MAAT_UKMT_CORPUS ?? "/home/suspect/.n8n/maatlangchain/docs/art_of_research/25_Research_Template.txt";
```

**[inspected]** The compiled artifact carries the identical expression, byte-for-byte, in
`packages/coding-agent/dist/maat/research-methods.js:3`. The maintainer home path is therefore compiled into the
shipped build, not injected at install time.

**[measured]** The baked-in default is present in the compiled output:

```
$ grep -o '/home/[^"]*25_Research_Template.txt' packages/coding-agent/dist/maat/research-methods.js
/home/suspect/.n8n/maatlangchain/docs/art_of_research/25_Research_Template.txt
```

### Precedence

1. **`MAAT_UKMT_CORPUS`** — process environment variable.
2. **The compiled default** — the absolute maintainer home path quoted above, used when the variable is absent from
   the environment. `??` falls back only on `null`/`undefined`, so an empty value does *not* fall back:
   **[measured]** `MAAT_UKMT_CORPUS= node -p ...` prints `""`, which reaches the governed read as an empty path and
   fails there (`methodology path is required`, `governed-research.ts:101`). An empty value is a broken
   configuration, not a reset to the default.
3. *(Library embedders only)* `MethodologyLoader` accepts a `corpusPath` constructor argument that overrides both,
   per `packages/coding-agent/src/maat/methodology-loader.ts:137,161,184` (`this.corpusPath ?? entry.source?.path`).
   This is not reachable from the `prime-agent` / `maat` CLIs; it is not a deployment configuration method.

There is **no** config-file key, **no** CLI flag, and **no** installer prompt for this value. **[measured]** A
repository-wide search finds the variable only in `research-methods.ts`, its compiled copy, and four test files —
no installer, packaging script, or shipped example sets it.

**[inspected]** `CORPUS_PATH` is a module-scope `const`. It is resolved once at module load, so exporting the variable
after the process has imported the module has no effect. Set it in the environment of the process, before start.

### When it is unset — the current defect

With the variable unset the runtime uses the compiled absolute maintainer path. On the maintainer host that file
exists (**[measured]** 120531 bytes), so the defect is silent there. On any other host the path does not exist, and
methodology loading fails closed at read time, not at startup:

**[inspected]** `governed-research.ts:97-104` performs the read through a governed action
(`readFile(record.path)`), and `methodology-loader.ts:199-206` converts any failure into:

```
unable to read methodology corpus <CORPUS_PATH>: <system error>
```

If the configured file exists but is the wrong document, the loader still fails closed with
`MethodologyIntegrityError: methodology title mismatch for <id>: expected <title>, found <title>`
(`methodology-loader.ts:220-224`) — the line ranges are anchored to `25_Research_Template.txt`, so a substitute file
cannot be silently accepted.

Consequences, stated plainly:

- An unconfigured deployment does not report a configuration error at install time. It starts, and fails later on
  the first methodology load, with an error naming a path that belongs to the maintainer's home directory.
- The failure is a governance-visible governed-action failure, not a warning.
- Nothing in the certified tree documents the variable, so an operator has no way to discover it from the release.

This defect can only be fixed in certified source (`research-methods.ts`). A distribution commit on this branch
(`64052e2`) changed the default to the relative `"25_Research_Template.txt"` with an explanatory comment; the next
commit (`fe443d3`, "restore source parity with certified 2e6c0f0") reverted it to keep source parity. **[measured]**
`git diff 2e6c0f0..64052e2 -- packages/coding-agent/src/maat/research-methods.ts` shows exactly that two-line change
and its revert. Until certified source changes, the supported remedy is deployment configuration, below.

## Supported configuration method (no source change)

### 1. Environment file — shipped template

`docs/maat-runtime/maat-runtime.env.example` in this repository is the reference file. Copy it to a stable,
root-owned location outside any home directory:

```
sudo install -d -m 0755 /etc/maat
sudo install -m 0644 docs/maat-runtime/maat-runtime.env.example /etc/maat/runtime.env
sudoedit /etc/maat/runtime.env      # set the real corpus path
```

The file is a systemd-compatible environment file: `KEY=value`, one per line, `#` comments. Do not quote the value
unless the path contains characters that require it, and do not use `export`.

### 2. systemd `EnvironmentFile=` — the deployment pattern

The unit templates live in `native-runtime/containment/systemd/`. **[inspected]** `maat-agent@.service` sets
`ProtectHome=yes`, so a corpus under `/home` is unreachable from the confined plane regardless of the variable's
value. Put the corpus somewhere like `/var/lib/maat/corpus/` and grant read access explicitly.

A drop-in referencing the environment file:

```
# /etc/systemd/system/maat-agent@.service.d/10-corpus.conf
[Service]
EnvironmentFile=/etc/maat/runtime.env
ReadOnlyPaths=/var/lib/maat/corpus
```

then:

```
sudo systemctl daemon-reload
sudo systemctl restart 'maat-agent@*'
```

`EnvironmentFile=` values are visible in the unit's environment, so the variable is in effect for every process the
unit starts. Use `ReadOnlyPaths=` (or `InaccessiblePaths=` for everything else under `/var/lib/maat`) rather than
loosening `ProtectSystem=`.

For a non-systemd / interactive deployment, the operator sources the same file in their own shell session. This is an
operator action; **no installer step may append it to a shell configuration file** (see
`RELEASE-IDENTIFIERS.md`, shell-configuration policy).

### 3. Deployment step after install

The installer (`install.sh`) does not set the variable and must not be edited to do so. The supported sequence is:

1. `sh install.sh` — install the release (see `INSTALL.md`).
2. Place the corpus: `sudo install -d -m 0755 /var/lib/maat/corpus && sudo cp 25_Research_Template.txt /var/lib/maat/corpus/`
3. Install `/etc/maat/runtime.env` from the shipped template and set `MAAT_UKMT_CORPUS=/var/lib/maat/corpus/25_Research_Template.txt`.
4. Add the systemd drop-in above, `daemon-reload`, restart the unit.
5. Run the verification command below **as the service identity** and confirm it prints the deployment path.

Step 5 matters: the value must be verified in the same environment the runtime runs in, not in the shell that
happens to be open.

## Verification — one line

Prints the path the registry will actually hand to the governed read:

```
node -p "require('$(npm root -g)/prime-agent/dist/maat/research-methods.js').ART_OF_RESEARCH_METHODS[0].source.path"
```

**[measured]** Run against this checkout's compiled output, both branches of the fallback behave as documented:

```
$ MAAT_UKMT_CORPUS=/var/lib/maat/corpus/25_Research_Template.txt node -p "...source.path"
/var/lib/maat/corpus/25_Research_Template.txt
$ env -u MAAT_UKMT_CORPUS node -p "...source.path"
/home/suspect/.n8n/maatlangchain/docs/art_of_research/25_Research_Template.txt
```

Under systemd use `sudo systemd-run --uid=<service uid> --property=EnvironmentFile=/etc/maat/runtime.env ...` or
`sudo -u <service uid> --preserve-env=MAAT_UKMT_CORPUS` so the check runs with the unit's environment and the unit's
filesystem view. If the printed value is the `/home/...` default, the deployment is unconfigured and will fail on the
first methodology load.

A second, independent check that the build carries the defect (and therefore that configuration is mandatory):

```
grep -o '/home/[^"]*25_Research_Template.txt' $(npm root -g)/prime-agent/dist/maat/research-methods.js
```

Non-empty output means the absolute maintainer default is compiled in.
