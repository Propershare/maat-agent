#!/usr/bin/env node
/**
 * Daemon reliability evidence runner.
 *
 * Proves, against the real built supervisor/client, that repeated governed
 * turns and clean restarts work without manual `pkill`/`rm` cleanup, that only
 * dead or live-unresponsive holders are recovered, and that healthy daemons and
 * active sessions are preserved.
 *
 * Isolation: HOME and the supervisor registry live in a throwaway directory,
 * TMPDIR stays /tmp, and the socket path is unique, so the real user's daemon is
 * never touched.
 */
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../..");
const pkgRoot = join(repoRoot, "packages", "coding-agent");

const runId = `${process.pid}-${randomUUID().slice(0, 8)}`;
const home = join(tmpdir(), `maat-daemon-test-${runId}`);
const socketDir = join(tmpdir(), `maat-rel-${runId}`);
const socketPath = join(socketDir, "daemon.sock");
const registryDir = join(home, ".prime", "supervisor-owners");

process.env.HOME = home;
process.env.TMPDIR = "/tmp";
process.env.PRIME_AGENT_INTERNAL_DAEMON_SUPERVISOR_REGISTRY_DIR = registryDir;

mkdirSync(home, { recursive: true });
mkdirSync(socketDir, { recursive: true });

const importDist = (relative) => import(pathToFileURL(join(pkgRoot, "dist", relative)).href);
const { classifyDaemonHolder, recoverDaemonHolder } = await importDist("modes/daemon/daemon-holder-recovery.js");
const { DaemonClient } = await importDist("modes/daemon/daemon-client.js");
const { shutdownDaemonAndWait } = await importDist("cli/daemon-launch.js");
const { getProcessStartId } = await importDist("core/session-lease.js");

const childEnv = {
	...process.env,
	HOME: home,
	TMPDIR: "/tmp",
	PI_OFFLINE: "1",
	PRIME_AGENT_INTERNAL_DAEMON_SUPERVISOR_REGISTRY_DIR: registryDir,
	EVIDENCE_PKG_ROOT: pkgRoot,
	EVIDENCE_SOCKET: socketPath,
	EVIDENCE_CWD: socketDir,
};

const results = [];
const children = new Set();

function log(message) {
	process.stderr.write(`[evidence] ${message}\n`);
}

function sleep(ms) {
	return new Promise((r) => setTimeout(r, ms));
}

function isAlive(pid) {
	if (!pid) return false;
	try {
		process.kill(pid, 0);
	} catch (error) {
		return error.code !== "ESRCH";
	}
	try {
		const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
		return !stat.slice(stat.lastIndexOf(")") + 2).startsWith("Z");
	} catch {
		return true;
	}
}

function spawnNode(script, args, env) {
	const child = spawn(process.execPath, [script, ...args], {
		cwd: socketDir,
		env: { ...childEnv, ...env },
		stdio: ["ignore", "pipe", "pipe"],
	});
	const state = { child, stdout: "", stderr: "" };
	child.stdout.on("data", (c) => (state.stdout += c.toString()));
	child.stderr.on("data", (c) => (state.stderr += c.toString()));
	children.add(state);
	child.once("exit", () => children.delete(state));
	return state;
}

async function waitFor(predicate, timeoutMs, label) {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		if (await predicate()) return true;
		await sleep(25);
	}
	throw new Error(`timed out waiting for ${label}`);
}

function runTurnClient(mode, label, extraEnv = {}) {
	const script = join(here, "turn-client.mjs");
	const state = spawnNode(script, [], { EVIDENCE_MODE: mode, EVIDENCE_LABEL: label, ...extraEnv });
	const done = new Promise((resolvePromise) => {
		state.child.once("exit", (code) => {
			const line = state.stdout.trim().split("\n").filter(Boolean).pop();
			let parsed;
			try {
				parsed = JSON.parse(line);
			} catch {
				parsed = { ok: false, error: `no JSON from turn client (exit ${code}): ${state.stdout}\n${state.stderr}` };
			}
			resolvePromise({ ...parsed, exitCode: code, stderr: state.stderr });
		});
	});
	return { state, done };
}

async function daemonHello() {
	const client = new DaemonClient(socketPath);
	try {
		await client.connect(1500);
		const hello = await client.waitForHello(3000);
		return { pid: hello.supervisorPid, generation: hello.supervisorGeneration };
	} catch {
		return undefined;
	} finally {
		client.close();
	}
}

function liveOwnerRecords() {
	let names;
	try {
		names = readdirSync(registryDir);
	} catch {
		return [];
	}
	const records = [];
	for (const name of names) {
		if (!name.endsWith(".owner")) continue;
		try {
			const record = JSON.parse(readFileSync(join(registryDir, name, "owner.json"), "utf8"));
			if (record.socketPath !== socketPath) continue;
			const startOk =
				record.processStartId === undefined || getProcessStartId(record.pid) === record.processStartId;
			records.push({ ...record, alive: isAlive(record.pid) && startOk });
		} catch {
			// torn or released
		}
	}
	return records;
}

async function stopDaemonCleanly() {
	if (!existsSync(socketPath) && liveOwnerRecords().length === 0) return true;
	return shutdownDaemonAndWait(socketPath, 5000);
}

async function canConnectSocket() {
	return new Promise((resolveConnect) => {
		const socket = createConnection(socketPath);
		let settled = false;
		const finish = (value) => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			socket.removeAllListeners();
			socket.destroy();
			resolveConnect(value);
		};
		const timer = setTimeout(() => finish(false), 250);
		socket.once("connect", () => finish(true));
		socket.once("error", () => finish(false));
	});
}

/**
 * A daemon is "gone" when nothing answers and no live owner record claims the
 * socket. A stale socket file (crash leftover) is expected and is exactly what
 * the placement lease/recovery path is responsible for cleaning up.
 */
async function waitForNoDaemon(timeoutMs, label) {
	return waitFor(
		async () => !(await canConnectSocket()) && liveOwnerRecords().filter((r) => r.alive).length === 0,
		timeoutMs,
		label,
	);
}

async function runScenario(name, body) {
	const entry = { scenario: name, startedAt: new Date().toISOString() };
	log(`scenario: ${name}`);
	try {
		const detail = await body(entry);
		entry.status = "PASS";
		entry.detail = detail;
	} catch (error) {
		entry.status = "FAIL";
		entry.error = error instanceof Error ? (error.stack ?? error.message) : String(error);
	}
	log(`scenario ${name}: ${entry.status}`);
	results.push(entry);
	return entry;
}

function assert(condition, message) {
	if (!condition) throw new Error(message);
}

// ---------------------------------------------------------------------------
// S1: three sequential governed turns, no manual lock cleanup.
// ---------------------------------------------------------------------------
await runScenario("3 sequential governed turns", async (entry) => {
	const turns = [];
	for (let index = 1; index <= 3; index++) {
		const { done } = runTurnClient("turn", `turn-${index}`);
		const result = await done;
		assert(result.ok, `turn ${index} failed: ${result.error}`);
		turns.push({
			turn: index,
			supervisorPid: result.supervisorPid,
			generation: result.supervisorGeneration,
			activeSessionId: result.activeSessionId,
			workerPid: result.workerPid,
			bashOutput: result.bashOutput,
			ensureMs: result.ensureMs,
		});
	}
	const pids = new Set(turns.map((turn) => turn.supervisorPid));
	assert(pids.size === 1, `expected one daemon across turns, saw ${[...pids].join(", ")}`);
	assert(existsSync(socketPath), "socket disappeared");
	assert(liveOwnerRecords().length === 1, "expected exactly one live owner record");
	entry.evidence = { turns, socketPath, liveOwners: liveOwnerRecords().map((r) => r.pid) };
	return `3/3 turns ok on daemon pid ${[...pids][0]}; no pkill/rm used`;
});

// ---------------------------------------------------------------------------
// S2: SIGKILLed supervisor (turn timed out and was killed) auto-recovers.
// ---------------------------------------------------------------------------
await runScenario("SIGKILLed daemon auto-recovers with exactly one replacement", async (entry) => {
	const before = await daemonHello();
	assert(before?.pid, "no daemon running before scenario");
	const oldPid = before.pid;
	const oldStartId = getProcessStartId(oldPid);
	process.kill(oldPid, "SIGKILL");
	await waitFor(() => !isAlive(oldPid), 5000, "old supervisor exit");
	const staleSocket = existsSync(socketPath);
	const staleLock = existsSync(`${socketPath}.lock`);

	const { done } = runTurnClient("turn", "after-sigkill");
	const result = await done;
	assert(result.ok, `turn after SIGKILL failed: ${result.error}`);
	assert(result.supervisorPid !== oldPid, "replacement reused the killed pid");
	const records = liveOwnerRecords();
	assert(records.length === 1, `expected one live owner, saw ${records.length}`);
	entry.evidence = {
		oldPid,
		oldProcessStartId: oldStartId,
		staleSocketLeftBehind: staleSocket,
		staleLockLeftBehind: staleLock,
		newPid: result.supervisorPid,
		newGeneration: result.supervisorGeneration,
		liveOwnerPids: records.map((r) => r.pid),
		bashOutput: result.bashOutput,
	};
	return `killed pid ${oldPid}; one replacement pid ${result.supervisorPid} now serves; no manual cleanup`;
});

// ---------------------------------------------------------------------------
// S3: live but unresponsive holder (lock heartbeating) is terminated by exact
// identity, bystander processes untouched.
// ---------------------------------------------------------------------------
await runScenario("live-unresponsive holder terminated by verified pid only", async (entry) => {
	const stopOk = await stopDaemonCleanly();
	assert(stopOk, "could not stop daemon cleanly before wedging");
	await waitForNoDaemon(5000, "daemon shutdown");

	const bystander = spawnNode(join(here, "bystander.mjs"), [], {});
	const generation = randomUUID();
	const fake = spawnNode(join(here, "fake-wedged-daemon.mjs"), [socketPath, registryDir, generation], {});
	await waitFor(() => fake.stdout.includes("ready"), 5000, "wedged holder ready");
	const fakePid = JSON.parse(fake.stdout.trim().split("\n")[0]).pid;
	const fakeStartId = getProcessStartId(fakePid);

	// Precondition: the socket accepts connections but never greets.
	const threshold = await classifyDaemonHolder(socketPath);
	assert(
		threshold.kind === "unresponsive",
		`expected unresponsive classification, got ${threshold.kind}`,
	);
	assert(existsSync(`${socketPath}.lock`), "wedged holder did not take the socket lease");

	const { done } = runTurnClient("turn", "after-wedge");
	const result = await done;
	assert(result.ok, `turn after wedged daemon failed: ${result.error}`);
	await waitFor(() => !isAlive(fakePid), 5000, "wedged holder termination");
	assert(result.supervisorPid !== fakePid, "replacement reused the wedged pid");
	const records = liveOwnerRecords();
	assert(records.filter((r) => r.alive).length === 1, `expected one live owner, saw ${records.filter((r) => r.alive).length}`);
	assert(isAlive(bystander.child.pid), "bystander process was killed (blanket kill!)");
	const stillServing = await daemonHello();
	assert(stillServing?.pid === result.supervisorPid, "replacement daemon not serving");
	bystander.child.kill("SIGKILL");

	entry.evidence = {
		wedgeClassification: threshold.kind,
		wedgePid: fakePid,
		wedgeProcessStartId: fakeStartId,
		wedgeHadSocketLease: true,
		newPid: result.supervisorPid,
		liveOwnerPids: records.filter((r) => r.alive).map((r) => r.pid),
		bystanderPid: bystander.child.pid,
		bystanderAlive: true,
	};
	return `unresponsive pid ${fakePid} terminated; single replacement pid ${result.supervisorPid}; bystander untouched`;
});

// ---------------------------------------------------------------------------
// S4: healthy daemon with an attached active session is preserved.
// ---------------------------------------------------------------------------
await runScenario("healthy daemon + active session preserved", async (entry) => {
	const readyFile = join(socketDir, "hold-ready.json");
	const stopFile = join(socketDir, "hold-stop");
	const { done, state } = runTurnClient("hold", "active-session", {
		EVIDENCE_READY_FILE: readyFile,
		EVIDENCE_STOP_FILE: stopFile,
	});
	await waitFor(() => existsSync(readyFile), 60_000, "active session ready");
	const holdInfo = JSON.parse(readFileSync(readyFile, "utf8"));

	const classification = await classifyDaemonHolder(socketPath);
	assert(classification.kind === "responsive", `expected responsive, got ${classification.kind}`);
	const recovery = await recoverDaemonHolder(socketPath, {});
	assert(recovery.action === "none", `recovery touched a healthy daemon: ${recovery.action}`);
	assert(isAlive(holdInfo.supervisorPid), "healthy supervisor died");
	assert(isAlive(state.child.pid), "holding client was killed");
	assert(isAlive(holdInfo.workerPid ?? 0), "session worker died");

	const client = new DaemonClient(socketPath);
	await client.connect(1500);
	const listed = await client.request({ type: "list", includeClientOwned: true });
	client.close();
	assert(listed.success, "session list failed after recovery attempt");
	const sessions = listed.data?.sessions ?? [];
	assert(
		sessions.some((s) => s.activeSessionId === holdInfo.activeSessionId),
		"active session disappeared from the daemon",
	);

	writeFileSync(stopFile, "stop");
	const holdResult = await done;
	assert(holdResult.ok, `holding client failed: ${holdResult.error}`);

	entry.evidence = {
		classification: classification.kind,
		recoveryAction: recovery.action,
		supervisorPid: holdInfo.supervisorPid,
		activeSessionId: holdInfo.activeSessionId,
		workerPid: holdInfo.workerPid,
		daemonStillAlive: true,
		workerStillAlive: true,
		activeSessionListed: sessions.filter((s) => s.activeSessionId).length,
	};
	return `healthy pid ${holdInfo.supervisorPid} + active session ${holdInfo.activeSessionId} untouched`;
});

// ---------------------------------------------------------------------------
// S5: unresponsive holder that owns an attached session is never killed.
// ---------------------------------------------------------------------------
await runScenario("active-session holder preserved (never killed)", async (entry) => {
	const stopOk = await stopDaemonCleanly();
	assert(stopOk, "could not stop daemon before active-session wedge");
	await waitForNoDaemon(5000, "daemon shutdown");

	const sleeper = spawnNode(join(here, "bystander.mjs"), [], {});
	const descriptorDir = join(socketDir, "fake-descriptors");
	const generation = randomUUID();
	const fake = spawnNode(
		join(here, "fake-wedged-daemon.mjs"),
		[socketPath, registryDir, generation, descriptorDir, String(sleeper.child.pid)],
		{},
	);
	await waitFor(() => fake.stdout.includes("ready"), 5000, "wedged holder ready");
	const fakePid = JSON.parse(fake.stdout.trim().split("\n")[0]).pid;

	const classification = await classifyDaemonHolder(socketPath);
	assert(classification.kind === "active-session", `expected active-session, got ${classification.kind}`);
	const recovery = await recoverDaemonHolder(socketPath, {});
	assert(recovery.action === "none", `recovery terminated an active-session holder: ${recovery.action}`);
	assert(isAlive(fakePid), "active-session holder was killed");

	fake.child.kill("SIGKILL");
	sleeper.child.kill("SIGKILL");
	await waitFor(() => !isAlive(fakePid), 5000, "fake shutdown");
	// The fake left a stale socket + owner record; the next clean start must
	// recover it as dead (its descriptor's worker is also gone).
	rmSync(descriptorDir, { recursive: true, force: true });

	entry.evidence = {
		classification: classification.kind,
		recoveryAction: recovery.action,
		holderPid: fakePid,
		holderAlive: true,
		activeWorkerPid: sleeper.child.pid,
	};
	return `holder pid ${fakePid} with live attached session preserved`;
});

// ---------------------------------------------------------------------------
// S6: clean restart.
// ---------------------------------------------------------------------------
await runScenario("clean restart serves a new daemon", async (entry) => {
	// The previous scenario left a dead fake holder; this start also proves the
	// dead-holder path cleans that residue without manual rm.
	const started = await runTurnClient("turn", "before-clean-restart").done;
	assert(started.ok, `turn before clean restart failed: ${started.error}`);
	const before = { pid: started.supervisorPid, generation: started.supervisorGeneration };
	assert(before?.pid, "no daemon to restart");
	const stopped = await shutdownDaemonAndWait(socketPath, 8000);
	assert(stopped, "shutdown did not complete");
	assert(!isAlive(before.pid), "old supervisor still alive after shutdown");
	assert(!existsSync(socketPath), "socket not removed by clean shutdown");
	assert(liveOwnerRecords().filter((r) => r.alive).length === 0, "owner record survived clean shutdown");

	const { done } = runTurnClient("turn", "after-clean-restart");
	const result = await done;
	assert(result.ok, `turn after clean restart failed: ${result.error}`);
	assert(result.supervisorPid !== before.pid, "restart reused the old pid");
	entry.evidence = {
		oldPid: before.pid,
		newPid: result.supervisorPid,
		socketRemovedOnShutdown: true,
		liveOwnersAfterShutdown: 0,
		liveOwnerPids: liveOwnerRecords().map((r) => r.pid),
	};
	return `clean shutdown of pid ${before.pid}; new daemon pid ${result.supervisorPid}`;
});

// ---------------------------------------------------------------------------
// S7: two concurrent clients on a cold socket yield one daemon.
// ---------------------------------------------------------------------------
await runScenario("concurrent two-client startup yields one daemon", async (entry) => {
	const stopOk = await stopDaemonCleanly();
	assert(stopOk, "could not stop daemon before concurrent start");
	await waitForNoDaemon(5000, "daemon shutdown");

	const first = runTurnClient("turn", "concurrent-a");
	const second = runTurnClient("turn", "concurrent-b");
	const [a, b] = await Promise.all([first.done, second.done]);
	assert(a.ok, `client A failed: ${a.error}`);
	assert(b.ok, `client B failed: ${b.error}`);
	assert(a.supervisorPid === b.supervisorPid, `clients hit different daemons: ${a.supervisorPid} vs ${b.supervisorPid}`);
	const live = liveOwnerRecords().filter((r) => r.alive);
	assert(live.length === 1, `expected one live owner, saw ${live.length}`);
	entry.evidence = {
		clientAPid: a.supervisorPid,
		clientBPid: b.supervisorPid,
		liveOwnerPids: live.map((r) => r.pid),
		bothTurnsServed: true,
	};
	return `both clients served by pid ${a.supervisorPid}; exactly one live owner`;
});

// ---------------------------------------------------------------------------
// Wrap up
// ---------------------------------------------------------------------------
const finalPid = (await daemonHello())?.pid;
await stopDaemonCleanly().catch(() => undefined);
for (const state of children) {
	if (state.child.exitCode === null) state.child.kill("SIGKILL");
}
// Prove the run never needed manual cleanup: report what remains without
// touching it, then remove only this run's isolated directories.
const leftovers = {
	socketPresent: existsSync(socketPath),
	lockPresent: existsSync(`${socketPath}.lock`),
	registryEntries: liveOwnerRecords().map((r) => ({ pid: r.pid, alive: r.alive })),
};

const summary = {
	generatedAt: new Date().toISOString(),
	platform: `${process.platform} ${process.arch}`,
	node: process.version,
	repoRoot,
	pkgRoot,
	isolated: { home, tmpdir: "/tmp", socketPath, registryDir },
	scenarios: results,
	finalDaemonPid: finalPid,
	leftovers,
	passed: results.filter((r) => r.status === "PASS").length,
	total: results.length,
};

const outPath = join(here, "evidence-latest.json");
writeFileSync(outPath, `${JSON.stringify(summary, null, 2)}\n`);
process.stdout.write(`${JSON.stringify({ passed: summary.passed, total: summary.total, outPath, leftovers }, null, 2)}\n`);

// Clean up isolated dirs (never the real user's).
await sleep(200);
rmSync(socketDir, { recursive: true, force: true });
rmSync(home, { recursive: true, force: true });
process.exit(summary.passed === summary.total ? 0 : 1);
