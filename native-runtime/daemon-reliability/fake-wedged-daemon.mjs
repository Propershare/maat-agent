#!/usr/bin/env node
/**
 * A deliberately wedged "daemon supervisor": it holds the real proper-lockfile
 * socket lease, publishes a durable owner record, listens on the daemon socket,
 * accepts connections — and never answers. This is the exact state a governed
 * turn killed mid-flight can leave behind.
 *
 * Usage: fake-wedged-daemon.mjs <socketPath> <registryDir> <generation> [descriptorDir] [workerPid]
 * Optional workerPid registers a durable worker descriptor owned by a live
 * "client" (active-session evidence).
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import { createRequire } from "node:module";

const [socketPath, registryDir, generation, descriptorDir, workerPidRaw] = process.argv.slice(2);
if (!socketPath || !registryDir || !generation) {
	console.error("usage: fake-wedged-daemon.mjs <socketPath> <registryDir> <generation> [descriptorDir] [workerPid]");
	process.exit(64);
}

const require = createRequire(join(process.env.EVIDENCE_PKG_ROOT, "package.json"));
const lockfile = require("proper-lockfile");

function processStartId(pid) {
	try {
		const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
		const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
		return fields[19] ? `proc:${fields[19]}` : undefined;
	} catch {
		return undefined;
	}
}

const startId = processStartId(process.pid);
const now = new Date().toISOString();

// Hold the same lease the real supervisor holds, with the same heartbeat
// cadence, so a naive replacement times out with "Lock file is already being
// held" while this process keeps breathing.
await lockfile.lock(socketPath, { realpath: false, stale: 5000, update: 1000 });

mkdirSync(join(registryDir, `${generation}.owner`), { recursive: true, mode: 0o700 });
const ownerRecord = {
	version: 1,
	role: "supervisor",
	token: `fake-${generation}`,
	generation,
	pid: process.pid,
	...(startId ? { processStartId: startId } : {}),
	socketPath,
	descriptorDir: descriptorDir ?? join(registryDir, `fake-descriptors-${generation}`),
	agentDir: join(registryDir, "fake-agent"),
	appVersion: "0.0.0-fake",
	phase: "owner",
	createdAt: now,
	updatedAt: now,
};
mkdirSync(ownerRecord.descriptorDir, { recursive: true });
writeFileSync(join(registryDir, `${generation}.owner`, "owner.json"), `${JSON.stringify(ownerRecord, null, 2)}\n`);
writeFileSync(
	join(registryDir, `${generation}.owner`, "scope.json"),
	`${JSON.stringify(
		{
			version: 1,
			role: "supervisor",
			token: ownerRecord.token,
			generation,
			socketPath,
			descriptorDir: ownerRecord.descriptorDir,
		},
		null,
		2,
	)}\n`,
);

if (descriptorDir && workerPidRaw) {
	const workerPid = Number.parseInt(workerPidRaw, 10);
	const workerStartId = processStartId(workerPid);
	mkdirSync(descriptorDir, { recursive: true });
	writeFileSync(
		join(descriptorDir, "worker-fixture.json"),
		`${JSON.stringify(
			{
				version: 2,
				workerId: "worker-fixture",
				pid: workerPid,
				...(workerStartId ? { processStartId: workerStartId } : {}),
				socketPath: join(descriptorDir, "worker.sock"),
				recoveryJournalPath: join(descriptorDir, "worker.recovery.jsonl"),
				supervisorSocketPath: socketPath,
				authenticationToken: "fake-token",
				rootActiveSessionId: "active-session-fixture",
				ownerClientId: "daemon-client:fixture-owner",
				createdAt: now,
				updatedAt: now,
				lifecycle: "ready",
				createCommand: { type: "create", config: {} },
				consecutiveFailures: 0,
			},
			null,
			2,
		)}\n`,
	);
}

const server = createServer((socket) => {
	// Accept and hold the connection, deliberately never sending daemon_hello.
	socket.on("error", () => undefined);
});
server.listen(socketPath, () => {
	process.stdout.write(`${JSON.stringify({ ready: true, pid: process.pid, processStartId: startId, socketPath })}\n`);
});

const shutdown = () => {
	try {
		server.close();
	} catch {
		// already closing
	}
	process.exit(0);
};
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
setInterval(() => {}, 1 << 30);
