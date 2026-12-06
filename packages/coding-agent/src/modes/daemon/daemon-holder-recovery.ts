import { existsSync, readdirSync, readFileSync } from "node:fs";
import { createConnection } from "node:net";
import { join } from "node:path";
import { getProcessStartId } from "../../core/session-lease.js";
import { isProcessAlive } from "../../utils/child-process.js";
import { DaemonClient } from "./daemon-client.js";
import {
	type DaemonSupervisorOwnerSummary,
	listDaemonSupervisorOwners,
} from "./daemon-supervisor-ownership.js";
import {
	acquireDaemonSocketPathLease,
	cleanupDaemonSocketPath,
	getDaemonSocketIdentity,
	normalizeSocketPath,
} from "./daemon-socket.js";

/**
 * Targeted stale-lock / unresponsive-daemon recovery.
 *
 * A daemon socket can outlive the process that served it. The supervisor
 * already records the exact identity (pid + processStartId) of whoever owns a
 * socket in its durable owner registry, and every worker it spawned in a
 * durable worker descriptor. This module turns those existing records into a
 * classification and a *targeted* recovery:
 *
 *   dead              owner identity is gone or PID-reused   -> unlink the stale
 *                                                              socket under the
 *                                                              socket lease after
 *                                                              re-verifying that
 *                                                              nothing answers.
 *   live-unresponsive owner identity alive, socket accepts a
 *                     connection but never greets          -> terminate ONLY that
 *                                                              verified PID, then
 *                                                              unlink the socket.
 *   live-responsive   a daemon answers the handshake        -> never touched.
 *   active-session    a live worker with an attached client  -> never touched.
 *   starting/stopping owner is mid-transition                -> never touched.
 *   unverified                                                             a socket
 *                     but no durable owner record           -> never touched
 *                                                              (cannot prove
 *                                                              ownership, so no
 *                                                              blind unlink/kill).
 *
 * Nothing here is allowed to kill a process group, enumerate-and-kill by name,
 * or unlink a socket while something answers on it. Every destructive step is
 * gated on the durable identity plus the existing socket lease.
 */

const DEFAULT_CONNECT_TIMEOUT_MS = 750;
const DEFAULT_HELLO_TIMEOUT_MS = 1500;
const STALE_SOCKET_PROBE_TIMEOUT_MS = 250;
const TERMINATE_GRACE_MS = 5000;
const TERMINATE_POLL_MS = 50;
const SIGKILL_GRACE_MS = 3000;

export interface DaemonHolderProbeOptions {
	/** Overrides the durable owner registry location (tests use isolated dirs). */
	registryDir?: string;
	connectTimeoutMs?: number;
	helloTimeoutMs?: number;
	terminateGraceMs?: number;
	log?: (message: string) => void;
}

export interface DaemonHolderWorkerSummary {
	workerId: string;
	pid: number;
	processStartId?: string;
	lifecycle: string;
	activeSessionId?: string;
	ownerClientId?: string;
	alive: boolean;
}

export type DaemonHolderClassification =
	| { kind: "no-holder" }
	| { kind: "stale-socket"; socketPath: string }
	| { kind: "dead"; owner?: DaemonSupervisorOwnerSummary; staleSocket: boolean }
	| { kind: "responsive"; owner?: DaemonSupervisorOwnerSummary }
	| { kind: "starting"; owner: DaemonSupervisorOwnerSummary }
	| { kind: "active-session"; owner: DaemonSupervisorOwnerSummary; workers: DaemonHolderWorkerSummary[] }
	| { kind: "unresponsive"; owner: DaemonSupervisorOwnerSummary; workers: DaemonHolderWorkerSummary[] }
	| { kind: "ambiguous"; owners: DaemonSupervisorOwnerSummary[] }
	| { kind: "unverified-holder"; socketPath: string };

export type DaemonHolderRecoveryAction =
	| "none"
	| "cleaned-stale-socket"
	| "terminated-unresponsive"
	| "terminated-and-cleaned";

export interface DaemonHolderRecoveryResult {
	classification: DaemonHolderClassification;
	action: DaemonHolderRecoveryAction;
	terminatedPid?: number;
	removedSocket: boolean;
	message: string;
}

interface SocketProbe {
	connected: boolean;
	greeted: boolean;
	supervisorPid?: number;
	supervisorProcessStartId?: string;
}

function ownerIdentityMatches(owner: DaemonSupervisorOwnerSummary): boolean {
	if (!isProcessAlive(owner.pid)) {
		return false;
	}
	if (!owner.processStartId) {
		return true;
	}
	return getProcessStartId(owner.pid) === owner.processStartId;
}

/**
 * Exact-identity re-check used immediately before a signal is sent. A PID that
 * was reused by an unrelated process must never be signalled, so a mismatch or
 * an unreadable start id fails closed.
 */
export function matchesVerifiedDaemonIdentity(owner: { pid: number; processStartId?: string }): boolean {
	if (!isProcessAlive(owner.pid)) {
		return false;
	}
	if (!owner.processStartId) {
		return true;
	}
	return getProcessStartId(owner.pid) === owner.processStartId;
}

async function probeSocket(socketPath: string, connectTimeoutMs: number, helloTimeoutMs: number): Promise<SocketProbe> {
	const client = new DaemonClient(socketPath);
	try {
		await client.connect(connectTimeoutMs);
	} catch {
		client.close();
		return { connected: false, greeted: false };
	}
	try {
		const hello = await client.waitForHello(helloTimeoutMs);
		return {
			connected: true,
			greeted: true,
			...(typeof hello.supervisorPid === "number" ? { supervisorPid: hello.supervisorPid } : {}),
			...(hello.supervisorProcessStartId ? { supervisorProcessStartId: hello.supervisorProcessStartId } : {}),
		};
	} catch {
		return { connected: true, greeted: false };
	} finally {
		client.close();
	}
}

async function canConnectToSocket(socketPath: string): Promise<boolean> {
	return new Promise<boolean>((resolveConnect) => {
		const socket = createConnection(socketPath);
		let settled = false;
		const finish = (value: boolean) => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			socket.removeAllListeners();
			socket.destroy();
			resolveConnect(value);
		};
		const timer = setTimeout(() => finish(false), STALE_SOCKET_PROBE_TIMEOUT_MS);
		socket.once("connect", () => finish(true));
		socket.once("error", () => finish(false));
	});
}

function readWorkerSummaries(owner: DaemonSupervisorOwnerSummary): DaemonHolderWorkerSummary[] {
	let names: string[];
	try {
		names = readdirSync(owner.descriptorDir);
	} catch {
		return [];
	}
	const summaries: DaemonHolderWorkerSummary[] = [];
	for (const name of names) {
		if (!name.endsWith(".json")) continue;
		let parsed: unknown;
		try {
			parsed = JSON.parse(readFileSync(join(owner.descriptorDir, name), "utf8"));
		} catch {
			continue;
		}
		if (!parsed || typeof parsed !== "object") continue;
		const descriptor = parsed as {
			workerId?: unknown;
			pid?: unknown;
			processStartId?: unknown;
			lifecycle?: unknown;
			rootActiveSessionId?: unknown;
			ownerClientId?: unknown;
			stopRequestedAt?: unknown;
		};
		if (typeof descriptor.workerId !== "string" || typeof descriptor.pid !== "number") continue;
		const alive =
			descriptor.stopRequestedAt === undefined &&
			matchesVerifiedDaemonIdentity({
				pid: descriptor.pid,
				...(typeof descriptor.processStartId === "string" ? { processStartId: descriptor.processStartId } : {}),
			});
		summaries.push({
			workerId: descriptor.workerId,
			pid: descriptor.pid,
			...(typeof descriptor.processStartId === "string" ? { processStartId: descriptor.processStartId } : {}),
			lifecycle: typeof descriptor.lifecycle === "string" ? descriptor.lifecycle : "unknown",
			...(typeof descriptor.rootActiveSessionId === "string"
				? { activeSessionId: descriptor.rootActiveSessionId }
				: {}),
			...(typeof descriptor.ownerClientId === "string" ? { ownerClientId: descriptor.ownerClientId } : {}),
			alive,
		});
	}
	return summaries;
}

/**
 * A worker counts as an *active session* when its process is alive and either a
 * protocol client owns it or it is mid-startup/recovery. A merely resident
 * (idle, owner-less) worker is adopted by the replacement supervisor from its
 * durable descriptor, so it does not block recovery.
 */
function isActiveWorker(worker: DaemonHolderWorkerSummary): boolean {
	if (!worker.alive) return false;
	if (worker.ownerClientId !== undefined) return true;
	return worker.lifecycle === "starting" || worker.lifecycle === "recovering";
}

/** Classify whoever currently holds the daemon socket. Never mutates state. */
export async function classifyDaemonHolder(
	socketPathRaw: string,
	options: DaemonHolderProbeOptions = {},
): Promise<DaemonHolderClassification> {
	const socketPath = normalizeSocketPath(socketPathRaw);
	const owners = listDaemonSupervisorOwners(socketPath, options.registryDir);
	const liveOwners = owners.filter(ownerIdentityMatches);
	const socketPresent = process.platform !== "win32" && existsSync(socketPath);
	const probe = socketPresent
		? await probeSocket(
				socketPath,
				options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS,
				options.helloTimeoutMs ?? DEFAULT_HELLO_TIMEOUT_MS,
			)
		: { connected: false, greeted: false };

	if (liveOwners.length > 1) {
		return { kind: "ambiguous", owners: liveOwners };
	}
	const owner = liveOwners[0];
	if (owner) {
		if (probe.greeted) {
			return { kind: "responsive", owner };
		}
		// The owner only flips to "owner" once it has listened successfully; any
		// other phase is a live transition that a replacement must not interrupt.
		if (owner.phase !== "owner") {
			return { kind: "starting", owner };
		}
		const workers = readWorkerSummaries(owner);
		if (workers.some(isActiveWorker)) {
			return { kind: "active-session", owner, workers };
		}
		return { kind: "unresponsive", owner, workers };
	}

	if (probe.greeted) {
		// Something answers but no durable record claims it: healthy, never touch.
		return { kind: "responsive" };
	}
	if (probe.connected) {
		// Accepts connections but cannot be identified: refuse to act blind.
		return { kind: "unverified-holder", socketPath };
	}
	if (socketPresent) {
		return { kind: "dead", ...(owners[0] ? { owner: owners[0] } : {}), staleSocket: true };
	}
	if (owners[0]) {
		return { kind: "dead", owner: owners[0], staleSocket: false };
	}
	return { kind: "no-holder" };
}

function delay(ms: number): Promise<void> {
	return new Promise((resolveDelay) => setTimeout(resolveDelay, ms));
}

async function waitForIdentityGone(owner: { pid: number; processStartId?: string }, timeoutMs: number): Promise<boolean> {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		if (!matchesVerifiedDaemonIdentity(owner)) {
			return true;
		}
		await delay(TERMINATE_POLL_MS);
	}
	return !matchesVerifiedDaemonIdentity(owner);
}

/**
 * Terminate only the exact supervisor identity that was classified as
 * unresponsive. The PID is re-verified immediately before each signal so a
 * recycled PID is never signalled, and no process group is targeted.
 */
async function terminateVerifiedSupervisor(
	owner: DaemonSupervisorOwnerSummary,
	graceMs: number,
): Promise<boolean> {
	if (!matchesVerifiedDaemonIdentity(owner)) {
		return true;
	}
	try {
		process.kill(owner.pid, "SIGTERM");
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code !== "ESRCH") {
			return false;
		}
		return true;
	}
	if (await waitForIdentityGone(owner, graceMs)) {
		return true;
	}
	if (!matchesVerifiedDaemonIdentity(owner)) {
		return true;
	}
	try {
		process.kill(owner.pid, "SIGKILL");
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code !== "ESRCH") {
			return false;
		}
		return true;
	}
	return waitForIdentityGone(owner, SIGKILL_GRACE_MS);
}

/**
 * Unlink a socket that provably has no listener, while holding the same socket
 * lease the supervisor uses for startup. Never unlinks a socket that answers,
 * and bails out if another process holds the lease.
 */
async function removeStaleDaemonSocket(socketPath: string): Promise<boolean> {
	if (process.platform === "win32" || !existsSync(socketPath)) {
		return false;
	}
	let lease: Awaited<ReturnType<typeof acquireDaemonSocketPathLease>>;
	try {
		lease = await acquireDaemonSocketPathLease(socketPath);
	} catch {
		// A live holder still keeps the lock fresh; leaving it alone is the safe
		// choice and the caller will report the preserved holder.
		return false;
	}
	try {
		if (!existsSync(socketPath)) {
			return false;
		}
		if (await canConnectToSocket(socketPath)) {
			return false;
		}
		const identity = getDaemonSocketIdentity(socketPath);
		cleanupDaemonSocketPath(socketPath, identity, lease);
		return !existsSync(socketPath);
	} finally {
		await lease?.release();
	}
}

export function describeDaemonHolder(classification: DaemonHolderClassification): string {
	switch (classification.kind) {
		case "no-holder":
			return "no daemon holder";
		case "stale-socket":
			return `stale daemon socket without a listener: ${classification.socketPath}`;
		case "dead":
			return classification.owner
				? `daemon supervisor pid ${classification.owner.pid} (generation ${classification.owner.generation}) has exited`
				: "a daemon socket has no durable owner and no listener";
		case "responsive":
			return classification.owner
				? `daemon supervisor pid ${classification.owner.pid} is responsive`
				: "a daemon is responsive";
		case "starting":
			return `daemon supervisor pid ${classification.owner.pid} is ${classification.owner.phase}`;
		case "active-session":
			return (
				`daemon supervisor pid ${classification.owner.pid} is unresponsive but owns ` +
				`${classification.workers.filter(isActiveWorker).length} active session(s)`
			);
		case "unresponsive":
			return (
				`daemon supervisor pid ${classification.owner.pid} accepts connections but does not answer ` +
				`(generation ${classification.owner.generation})`
			);
		case "ambiguous":
			return `multiple live supervisors claim the socket: ${classification.owners.map((o) => o.pid).join(", ")}`;
		case "unverified-holder":
			return `a listener on ${classification.socketPath} has no durable supervisor record`;
	}
}

/**
 * Classify the current holder and recover only what is provably safe:
 *   dead/dangling socket -> unlink under the socket lease (no listener re-check)
 *   live-unresponsive    -> terminate the verified PID, then unlink
 * Everything else is preserved and reported.
 */
export async function recoverDaemonHolder(
	socketPathRaw: string,
	options: DaemonHolderProbeOptions = {},
): Promise<DaemonHolderRecoveryResult> {
	const socketPath = normalizeSocketPath(socketPathRaw);
	const classification = await classifyDaemonHolder(socketPath, options);
	const log = options.log ?? (() => {});

	if (classification.kind === "dead") {
		const removedSocket = classification.staleSocket ? await removeStaleDaemonSocket(socketPath) : false;
		const message =
			`${describeDaemonHolder(classification)}; ` +
			(removedSocket ? "removed the stale daemon socket under the socket lease" : "no stale socket to remove");
		log(`daemon holder recovery: ${message}`);
		return {
			classification,
			action: removedSocket ? "cleaned-stale-socket" : "none",
			removedSocket,
			message,
		};
	}

	if (classification.kind === "unresponsive") {
		const terminated = await terminateVerifiedSupervisor(classification.owner, options.terminateGraceMs ?? TERMINATE_GRACE_MS);
		if (!terminated) {
			const message = `${describeDaemonHolder(classification)}; refused to act because the supervisor identity could not be verified at signal time`;
			log(`daemon holder recovery: ${message}`);
			return { classification, action: "none", removedSocket: false, message };
		}
		const removedSocket = await removeStaleDaemonSocket(socketPath);
		const message =
			`terminated unresponsive daemon supervisor pid ${classification.owner.pid} ` +
			`(generation ${classification.owner.generation})` +
			(removedSocket ? " and removed its stale socket" : "; no stale socket remained");
		log(`daemon holder recovery: ${message}`);
		return {
			classification,
			action: removedSocket ? "terminated-and-cleaned" : "terminated-unresponsive",
			terminatedPid: classification.owner.pid,
			removedSocket,
			message,
		};
	}

	const message = preserveMessage(classification);
	log(`daemon holder recovery: ${message}`);
	return { classification, action: "none", removedSocket: false, message };
}

function preserveMessage(classification: DaemonHolderClassification): string {
	switch (classification.kind) {
		case "responsive":
			return `${describeDaemonHolder(classification)}; preserving the live daemon`;
		case "active-session":
			return `${describeDaemonHolder(classification)}; preserving the daemon and its active sessions`;
		case "starting":
			return `${describeDaemonHolder(classification)}; letting the in-flight startup finish`;
		case "ambiguous":
			return `${describeDaemonHolder(classification)}; refusing to choose a victim`;
		case "unverified-holder":
			return `${describeDaemonHolder(classification)}; refusing to unlink or kill an unidentifiable listener`;
		case "stale-socket":
			return `${describeDaemonHolder(classification)}; preserving it until the socket lease is free`;
		default:
			return `${describeDaemonHolder(classification)}; nothing to recover`;
	}
}

/** True when recovery left a holder in place that callers must not replace. */
export function isPreservedDaemonHolder(classification: DaemonHolderClassification): boolean {
	return (
		classification.kind === "active-session" ||
		classification.kind === "ambiguous" ||
		classification.kind === "unverified-holder"
	);
}
