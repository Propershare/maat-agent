#!/usr/bin/env node
/**
 * Stage 2C pilot integration — protected-path placement proof.
 *
 * Runs ONE verified execution and ONE containment-blocked execution through the
 * real built pilot composition on a caller-supplied state root, so the accepted
 * ActionReservationJournal + ExecutionOutcomeJournal can be proven to construct
 * and execute on the protected ext4 state root (/var/lib/maat).
 *
 * Usage: node native-runtime/stage2c-placement-proof.mjs <stateRoot> [--standin <path>]
 *
 * It NEVER touches an existing journal: everything is written under <stateRoot>
 * itself (callers pass a dedicated, empty prefix directory).
 */
import { chmodSync, mkdirSync, statfsSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const REPO = resolve(new URL("..", import.meta.url).pathname);
const DIST = join(REPO, "packages/coding-agent/dist");
const stateRoot = process.argv[2];
if (!stateRoot) {
	console.error("usage: stage2c-placement-proof.mjs <stateRoot>");
	process.exit(2);
}
const { createPilotComposition } = await import(join(DIST, "maat/pilot-composition.js"));
const { createBrokerAgentTool } = await import(join(DIST, "maat/broker-tool.js"));

const ACTOR = "pilot-native-runtime";
const SECRET = "stage2c-integration-identity-secret-0123456789abcdef";

const STANDIN = `#!/bin/bash
set -uo pipefail
RWROOT="\${MAAT_TEST_RWROOT:?rw root required}"
args=("\$@")
CWD="\$RWROOT"
if [ "\${args[0]:-}" = "--cwd" ]; then CWD="\${args[1]}"; args=("\${args[@]:2}"); fi
deny() { echo "maat-containment: write outside rw root denied: \$1" >&2; exit 13; }
check_path() {
  local target="\$1"
  case "\$target" in /*) ;; *) target="\$CWD/\$target" ;; esac
  local resolved; resolved="\$(readlink -m "\$target")"
  case "\$resolved" in "\$RWROOT"|\$RWROOT/*) ;; *) deny "\$resolved" ;; esac
}
cmd="\${args[*]:-}"
tokens=( \$cmd )
need=0
for t in "\${tokens[@]}"; do
  t="\${t%\\"}"; t="\${t#\\"}"; t="\${t%\\'}"; t="\${t#\\'}"; t="\${t%\\;}"; t="\${t%;}"
  if [ "\$need" = 1 ]; then check_path "\$t"; need=0; continue; fi
  case "\$t" in ">"|">>"|touch|mkdir|tee|truncate) need=1 ;; esac
done
mkdir -p "\$CWD" 2>/dev/null || true
cd "\$CWD" || exit 14
exec "\${args[@]}"
`;

const type = statfsSync(stateRoot).type;
if (type !== 0xef53) {
	console.error(`state root is not ext4 (f_type=0x${type.toString(16)})`);
	process.exit(2);
}
const workspace = join(stateRoot, "workspace");
mkdirSync(workspace, { recursive: true });
const standin = join(stateRoot, "maat-agent-run-standin.sh");
writeFileSync(standin, STANDIN);
chmodSync(standin, 0o755);

const pilot = createPilotComposition({
	actorId: ACTOR,
	identitySecret: SECRET,
	stateRoot,
	workspace,
	containedRunner: standin,
	execTimeoutMs: 20_000,
	effectOwner: { uid: process.getuid(), name: process.env.USER ?? undefined },
	effectIntents: { bash: (params) => params?.expectedEffect },
});
const tool = createBrokerAgentTool({
	service: pilot.service,
	actorId: ACTOR,
	secret: SECRET,
	name: "bash",
	label: "bash",
	description: "contained shell",
	parameters: { type: "object", properties: {}, additionalProperties: true },
});

async function run(params) {
	process.env.MAAT_TEST_RWROOT = workspace;
	try {
		await tool.execute("proof-" + Math.random().toString(36).slice(2), params);
		return { threw: false };
	} catch (error) {
		return { threw: true, message: error instanceof Error ? error.message.slice(0, 200) : String(error) };
	}
}

const verifiedTarget = join(workspace, "placement-proof.txt");
const out1 = await run({ command: `printf '%s' 'placement-proof' > '${verifiedTarget}'`, expectedEffect: { path: verifiedTarget, content: "placement-proof" } });
const s1 = pilot.lastStatus;

const blockedTarget = "/var/lib/maat/journals/stage2c-placement-blocked.jsonl";
const out2 = await run({ command: `touch '${blockedTarget}'`, expectedEffect: { path: blockedTarget, content: "" } });
const s2 = pilot.lastStatus;

const result = {
	stateRoot,
	fstype: `0x${type.toString(16)}`,
	ownerUid: process.getuid(),
	case_verified: {
		status: s1?.status,
		basis: s1?.basis,
		tool: out1,
		releaseId: s1?.releaseId,
		eoj: s1?.eoj,
		observed: s1?.observed,
	},
	case_containment: {
		target: blockedTarget,
		status: s2?.status,
		basis: s2?.basis,
		reason: s2?.reason,
		tool: out2,
		eoj: s2?.eoj,
	},
	journals: {
		arj: join(stateRoot, "journals/stage2c-arj.jsonl"),
		eoj: join(stateRoot, "journals/stage2c-eoj.jsonl"),
	},
};
console.log(JSON.stringify(result, null, 2));
const ok = s1?.status === "effect_verified" && s2?.status === "denied";
process.exit(ok ? 0 : 1);
