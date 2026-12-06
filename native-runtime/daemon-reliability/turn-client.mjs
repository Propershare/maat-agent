#!/usr/bin/env node
/**
 * One "governed turn" client cycle against the real Prime Agent daemon.
 *
 * A real turn needs a model provider; this harness is offline (no paid API), so
 * the turn exercises the same daemon client lifecycle without an LLM call:
 *
 *   ensureInteractiveDaemonRunning  (probe -> classify holder -> recover -> spawn)
 *   connect + daemon_hello
 *   create   (client-owned session worker)
 *   execute_bash  (a real command executed inside that worker)
 *   complete_owned_session  (worker stops, daemon stays up)
 *
 * Everything below the prompt (socket lease, owner registry, supervisor
 * startup, worker spawn/adoption) is the production path.
 */
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const pkgRoot = process.env.EVIDENCE_PKG_ROOT;
const socketPath = process.env.EVIDENCE_SOCKET;
const mode = process.env.EVIDENCE_MODE ?? "turn";
const label = process.env.EVIDENCE_LABEL ?? "turn";
const cwd = process.env.EVIDENCE_CWD ?? process.cwd();

if (!pkgRoot || !socketPath) {
	console.error("EVIDENCE_PKG_ROOT and EVIDENCE_SOCKET are required");
	process.exit(64);
}

// ensureInteractiveDaemonRunning spawns `${process.execPath} ...process.execArgv
// <process.argv[1]> --mode daemon`, so point argv[1] at the built CLI and drop
// any inherited loader flags.
process.argv[1] = join(pkgRoot, "dist", "cli.js");
process.execArgv = [];

const importDist = (relative) => import(pathToFileURL(join(pkgRoot, "dist", relative)).href);

const { ensureInteractiveDaemonRunning } = await importDist("cli/daemon-launch.js");
const { DaemonClient } = await importDist("modes/daemon/daemon-client.js");
const { getAgentDir } = await importDist("config.js");

function sleep(ms) {
	return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForFile(path, timeoutMs) {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		try {
			await (await import("node:fs/promises")).access(path);
			return true;
		} catch {
			await sleep(25);
		}
	}
	return false;
}

const result = { label, mode, ok: false };
let client;
try {
	const startedAt = Date.now();
	await ensureInteractiveDaemonRunning(socketPath);
	result.ensureMs = Date.now() - startedAt;

	client = new DaemonClient(socketPath);
	await client.connect(5000);
	const hello = await client.waitForHello(5000);
	result.supervisorPid = hello.supervisorPid;
	result.supervisorGeneration = hello.supervisorGeneration;
	result.supervisorProcessStartId = hello.supervisorProcessStartId;
	result.daemonAppVersion = hello.appVersion;

	const agentDir = getAgentDir();
	const created = await client.request(
		{
			type: "create",
			// Hold mode uses a resident session so any client can list it, which is
			// what the runner asserts while the session is kept alive.
			...(mode === "hold" ? {} : { lifecycle: "client_owned" }),
			config: { cwd, agentDir, sessionDir: join(agentDir, "sessions"), noTools: true, noExtensions: true },
		},
		120_000,
	);
	if (!created.success) throw new Error(`create failed: ${created.error}`);
	const summary = created.data;
	result.activeSessionId = summary.activeSessionId;
	result.workerPid = summary.workerPid;

	const bash = await client.request(
		{ type: "execute_bash", activeSessionId: summary.activeSessionId, command: `echo ${label}-ok` },
		60_000,
	);
	if (!bash.success) throw new Error(`execute_bash failed: ${bash.error}`);
	result.bashOutput = JSON.stringify(bash.data ?? "").slice(0, 200);

	if (mode === "hold") {
		// Keep the session (and its attached client) alive so the runner can
		// classify the holder as active-session while it works.
		const readyFile = process.env.EVIDENCE_READY_FILE;
		const stopFile = process.env.EVIDENCE_STOP_FILE;
		await (await import("node:fs/promises")).writeFile(
			readyFile,
			JSON.stringify({
				supervisorPid: result.supervisorPid,
				activeSessionId: result.activeSessionId,
				workerPid: result.workerPid,
			}),
		);
		const keepAlive = setInterval(async () => {
			// Prove the session is still live on the daemon while we hold it.
			try {
				await client.request({ type: "get_state", activeSessionId: summary.activeSessionId }, 5000);
			} catch {
				// the daemon may disappear under test; the runner asserts on it
			}
		}, 1000);
		await waitForFile(stopFile, 120_000);
		clearInterval(keepAlive);
	}

	if (mode === "turn") {
		const completed = await client.request(
			{ type: "complete_owned_session", activeSessionId: summary.activeSessionId },
			60_000,
		);
		if (!completed.success) throw new Error(`complete_owned_session failed: ${completed.error}`);
	}

	result.ok = true;
} catch (error) {
	result.ok = false;
	result.error = error instanceof Error ? error.message : String(error);
} finally {
	client?.close();
}

process.stdout.write(`${JSON.stringify(result)}\n`);
process.exit(result.ok ? 0 : 1);
