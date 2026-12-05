/**
 * Stage 2C §1.1 — shared durable-journal primitives.
 *
 * Extracted verbatim (behavior-identical) from Stage 2B execution-intent-journal.ts so the
 * reservation, outcome, intent, and evidence journals share ONE in-process path-lock domain
 * and ONE advisory cross-process file-lock implementation with owner-token recovery.
 *
 * Storage model: append-only JSONL protected by a single-process async path lock plus an
 * O_EXCL advisory file lock whose owner is {pid, processStartTime, token}; stale ownership is
 * removed only by PID-reuse/start-time proof, never by timeout.
 *
 * Limitation: application-level locking and evidence durability only — no OS containment, no
 * power-loss durability, no tamper resistance, no execution proof.
 */
import { createHash, randomUUID } from "node:crypto";
import {
	mkdir as mkdirFs,
	open as openFile,
	readFile as readFileFs,
	stat as statFs,
	truncate as truncateFs,
	unlink as unlinkFs,
} from "node:fs/promises";
import { dirname } from "node:path";

export interface JournalFileHandle {
	write(data: Uint8Array): Promise<{ bytesWritten: number }>;
	sync(): Promise<void>;
	close(): Promise<void>;
}

export interface JournalIO {
	mkdir(path: string): Promise<void>;
	open(path: string, flags: "a" | "r" | "wx"): Promise<JournalFileHandle>;
	readFile(path: string): Promise<string>;
	stat(path: string): Promise<{ size: number; mtimeMs: number }>;
	truncate(path: string, length: number): Promise<void>;
	unlink(path: string): Promise<void>;
	syncDirectory(path: string): Promise<void>;
}

export const nodeJournalIO: JournalIO = {
	async mkdir(path) {
		await mkdirFs(path, { recursive: true });
	},
	async open(path, flags) {
		const handle = await openFile(path, flags);
		return {
			async write(data) {
				const result = await handle.write(data);
				return { bytesWritten: result.bytesWritten };
			},
			async sync() {
				await handle.sync();
			},
			async close() {
				await handle.close();
			},
		};
	},
	async readFile(path) {
		return await readFileFs(path, "utf8");
	},
	async stat(path) {
		const result = await statFs(path);
		return { size: result.size, mtimeMs: result.mtimeMs };
	},
	async truncate(path, length) {
		await truncateFs(path, length);
	},
	async unlink(path) {
		await unlinkFs(path);
	},
	async syncDirectory(path) {
		const handle = await openFile(path, "r");
		try {
			await handle.sync();
		} finally {
			await handle.close();
		}
	},
};

// One shared in-process path-lock domain for every journal that uses these primitives.
const locks = new Map<string, Promise<void>>();

export async function processStartTime(pid: number): Promise<string | null> {
	if (!Number.isInteger(pid) || pid <= 0) return null;
	try {
		const stat = await readFileFs(`/proc/${pid}/stat`, "utf8");
		const endOfCommand = stat.lastIndexOf(")");
		if (endOfCommand < 0) return null;
		const fields = stat.slice(endOfCommand + 2).split(" ");
		return fields[19] ?? null;
	} catch {
		return null;
	}
}

export async function processIsAlive(pid: number): Promise<boolean> {
	if (!Number.isInteger(pid) || pid <= 0) return false;
	try {
		process.kill(pid, 0);
		return true;
	} catch (error) {
		return (error as NodeJS.ErrnoException).code === "EPERM";
	}
}

export async function withPathLock<T>(path: string, operation: () => Promise<T>): Promise<T> {
	const previous = locks.get(path) ?? Promise.resolve();
	let release!: () => void;
	const gate = new Promise<void>((resolveGate) => {
		release = resolveGate;
	});
	const queued = previous.then(() => gate);
	locks.set(path, queued);
	await previous;
	try {
		return await operation();
	} finally {
		release();
		if (locks.get(path) === queued) locks.delete(path);
	}
}

export function canonicalJson(value: unknown): string {
	if (value === null || typeof value !== "object") return JSON.stringify(value);
	if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
	const record = value as Record<string, unknown>;
	return (
		"{" +
		Object.keys(record)
			.filter((key) => record[key] !== undefined)
			.sort()
			.map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
			.join(",") +
		"}"
	);
}

export function sha256Canonical(value: unknown): string {
	return createHash("sha256").update(canonicalJson(value)).digest("hex");
}

export async function writeAll(handle: JournalFileHandle, bytes: Uint8Array): Promise<void> {
	let offset = 0;
	while (offset < bytes.length) {
		const result = await handle.write(bytes.subarray(offset));
		if (result.bytesWritten <= 0) throw new Error("Durable journal write made no progress");
		offset += result.bytesWritten;
	}
}

export type JournalLockFailureKind = "lock_failure" | "lock_timeout";

export class JournalLockError extends Error {
	constructor(
		readonly kind: JournalLockFailureKind,
		message: string,
	) {
		super(message);
		this.name = "JournalLockError";
	}
}

export interface FileLockDomain {
	io: JournalIO;
	/** Journal path; the lock file is <path>.lock in the same directory. */
	path: string;
	now: () => Date;
	lockTimeoutMs: number;
	lockRetryMs: number;
}

/**
 * Advisory cross-process lock, verbatim Stage 2B semantics: O_EXCL "wx" create, owner JSON
 * {pid, processStartTime, token, acquiredAt} written+fsynced, directory fsynced, EEXIST retried
 * after stale-owner proof, non-EEXIST open failure is lock_failure, deadline exhaustion is
 * lock_timeout. Release unlinks only when pid+token ownership is proven.
 */
export async function withFileLock<T>(domain: FileLockDomain, operation: () => Promise<T>): Promise<T> {
	const lockPath = `${domain.path}.lock`;
	const deadline = Date.now() + domain.lockTimeoutMs;
	let acquired = false;
	let lockToken: string | undefined;
	while (Date.now() <= deadline) {
		try {
			const handle = await domain.io.open(lockPath, "wx");
			try {
				const startTime = await processStartTime(process.pid);
				if (!startTime) {
					throw new Error("Cannot establish process ownership start time");
				}
				lockToken = randomUUID();
				await handle.write(
					Buffer.from(
						JSON.stringify({
							pid: process.pid,
							processStartTime: startTime,
							token: lockToken,
							acquiredAt: domain.now().toISOString(),
						}),
						"utf8",
					),
				);
				await handle.sync();
			} finally {
				await handle.close();
			}
			await domain.io.syncDirectory(dirname(domain.path));
			acquired = true;
			break;
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code !== "EEXIST") {
				throw new JournalLockError("lock_failure", error instanceof Error ? error.message : String(error));
			}
			if (await removeStaleLock(domain, lockPath)) continue;
			await new Promise((resolveDelay) => setTimeout(resolveDelay, domain.lockRetryMs));
		}
	}
	if (!acquired) {
		throw new JournalLockError("lock_timeout", "Timed out acquiring durable journal lock");
	}
	try {
		return await operation();
	} finally {
		try {
			const raw = await domain.io.readFile(lockPath);
			const owner = JSON.parse(raw) as {
				pid?: number;
				processStartTime?: string;
				token?: string;
			};
			if (owner.pid === process.pid && owner.token === lockToken) {
				await domain.io.unlink(lockPath);
				await domain.io.syncDirectory(dirname(domain.path));
			}
		} catch {
			// A release that cannot prove ownership is not forced.
		}
	}
}

export async function removeStaleLock(domain: FileLockDomain, lockPath: string): Promise<boolean> {
	const recoveryPath = `${lockPath}.recovery`;
	let guard: JournalFileHandle | undefined;
	try {
		guard = await domain.io.open(recoveryPath, "wx");
		await guard.write(
			Buffer.from(
				JSON.stringify({
					pid: process.pid,
					token: randomUUID(),
					acquiredAt: domain.now().toISOString(),
				}),
				"utf8",
			),
		);
		await guard.sync();
	} catch {
		if (guard) {
			try {
				await guard.close();
			} catch {
				// Recovery guard remains fail-closed.
			}
		}
		return false;
	}
	try {
		const raw = await domain.io.readFile(lockPath);
		const owner = JSON.parse(raw) as {
			pid?: number;
			processStartTime?: string;
		};
		if (typeof owner.pid !== "number") return false;
		const actualStartTime = await processStartTime(owner.pid);
		if (actualStartTime) {
			if (!owner.processStartTime) return false;
			if (owner.processStartTime === actualStartTime) return false;
			// The PID was reused by a different process; the recorded owner is gone.
		} else if (await processIsAlive(owner.pid)) {
			return false;
		}
		if (!owner.processStartTime) return false;
		await domain.io.unlink(lockPath);
		await domain.io.syncDirectory(dirname(domain.path));
		return true;
	} catch {
		// Unreadable or malformed ownership evidence is never removed by timeout.
		return false;
	} finally {
		if (guard) {
			try {
				await guard.close();
			} catch {
				// Recovery guard remains fail-closed.
			}
			try {
				await domain.io.unlink(recoveryPath);
				await domain.io.syncDirectory(dirname(domain.path));
			} catch {
				// Recovery guard remains fail-closed.
			}
		}
	}
}
