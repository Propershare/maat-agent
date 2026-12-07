/**
 * Option-A governed delegation delivery — BROKER-MEDIATED, end to end.
 *
 * These tests run the REAL trusted broker (`native-runtime/containment/bin/broker.py`)
 * as a separate process with its own socket, a trusted (root-owned) delegation
 * registry and a per-caller token file, and drive it through the certified
 * transport (`createBrokerDeliveryTransport`) and the full dispatcher.
 *
 * Covered invariants:
 *   (a) authorized delivery succeeds and produces a receipt whose sha256 equals
 *       the bytes the delegate signed
 *   (b) unregistered recipient                          -> refused
 *   (c) authority widening / narrowing                  -> refused
 *   (d) impersonation (delegator != authenticated caller) -> refused
 *   (e) destination identity mismatch                   -> refused
 *   (f) path substitution / scheme injection            -> refused (schema)
 *   (g) duplicate delivery                              -> refused (ledger + file)
 *   (h) correlation replay with a fresh delegation id    -> refused
 *   (i) tampering after signing                         -> refused
 *   (j) expired envelope                                -> refused
 *   (k) a peer token cannot use the delivery action      -> refused
 *   (l) kill -9 mid-write: no final/partial envelope, sweep recovers, retry lands exactly one
 *   (m) an inbox that is not 0700 is refused (delivery never relaxes the cell)
 *   (n) no broker configured => the dispatcher fails CLOSED (never a local write)
 */

import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
	chmodSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeAll, describe, expect, it } from "vitest";

import {
	createBrokerDeliveryTransport,
	DELEGATION_SCHEMA,
	type DelegationEnvelope,
	DelegationFailureError,
	delegationDigest,
	GovernedDelegationDispatcher,
	signDelegationDigest,
	verifyDelegationEnvelope,
} from "../src/maat/delegation.js";
import { loadTrustedDelegation } from "../src/maat/delegation-config.js";
import { createPilotComposition } from "../src/maat/pilot-composition.js";

const REPO_BROKER = new URL("../../../native-runtime/containment/bin/broker.py", import.meta.url).pathname;
// The broker client is a system, root-owned helper (not part of the repo tree).
const BROKER_CLIENT = process.env.MAAT_TEST_BROKER_CLIENT ?? "/usr/local/lib/maat/bin/broker-client.py";
const SECRET = "broker-delivery-test-identity-secret-0123456789abcdef";
const CALLER_ACTOR = "maat-orchestrator";
const UID = process.getuid?.() ?? 0;
const GID = process.getgid?.() ?? 0;

const cleanups: Array<() => void> = [];
afterEach(() => {
	for (const fn of cleanups.splice(0)) {
		try {
			fn();
		} catch {
			/* best effort */
		}
	}
});

function sandbox(tag: string): string {
	const dir = mkdtempSync(join(tmpdir(), `maat-bkr-${tag}-`));
	cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
	return dir;
}

/** The broker only trusts a registry owned by root and not group/world writable. */
function makeTrustedRegistry(dir: string, doc: unknown): string {
	const path = join(dir, "delegation.json");
	writeFileSync(path, JSON.stringify(doc, null, 2));
	// chown first makes the file root-owned, so the mode change also needs root.
	execFileSync("sudo", ["-n", "chown", "root:root", path]);
	execFileSync("sudo", ["-n", "chmod", "0644", path]);
	expect(statSync(path).uid).toBe(0);
	expect(statSync(path).mode & 0o022).toBe(0);
	return path;
}

interface BrokerRig {
	dir: string;
	sock: string;
	tokenFile: string;
	secretsDir: string;
	registryPath: string;
	inbox: (agent: string) => string;
	env: (extra?: Record<string, string>) => Record<string, string>;
	proc: () => ChildProcess;
	stop: () => void;
	start: () => Promise<void>;
	kill: (signal: NodeJS.Signals) => void;
	alive: () => boolean;
	waitExit: () => Promise<void>;
	waitForSock: () => Promise<void>;
}

function registryDoc(dir: string, opts?: { recipientExtra?: Record<string, unknown> }): unknown {
	return {
		caller: { actorId: CALLER_ACTOR, capabilities: ["research", "development"], ring: "middle-ring" },
		recipients: [
			{
				agentId: "ka2",
				actorId: "ka2-master-researcher",
				capabilities: ["research"],
				inboxDir: join(dir, "cell-ka2", "inbox"),
				uid: opts?.recipientExtra?.uid ?? UID,
				gid: opts?.recipientExtra?.gid ?? GID,
			},
			{
				agentId: "code",
				actorId: "maat-coding-agent",
				capabilities: ["development"],
				inboxDir: join(dir, "cell-code", "inbox"),
				uid: opts?.recipientExtra?.uid ?? UID,
				gid: opts?.recipientExtra?.gid ?? GID,
			},
		],
	};
}

async function makeRig(tag = "rt"): Promise<BrokerRig> {
	const dir = sandbox(tag);
	const envRoot = join(dir, "env");
	const secretsDir = join(dir, "secrets");
	for (const sub of ["run", "state/secrets", "evidence"]) mkdirSync(join(envRoot, sub), { recursive: true });
	mkdirSync(secretsDir, { recursive: true });
	writeFileSync(join(secretsDir, "orch.identity"), `${SECRET}\n`, { mode: 0o600 });
	for (const cell of ["cell-ka2", "cell-code"]) {
		mkdirSync(join(dir, cell, "inbox"), { recursive: true, mode: 0o700 });
		mkdirSync(join(dir, cell, "outbox"), { recursive: true, mode: 0o700 });
	}
	const registryPath = makeTrustedRegistry(dir, registryDoc(dir));

	const tokenFile = join(dir, "orch.broker.token");
	writeFileSync(tokenFile, "tok-orch\n", { mode: 0o600 });
	writeFileSync(
		join(envRoot, "state/secrets/broker_tokens.json"),
		JSON.stringify({
			"tok-orch": { caller: "orch", actor: CALLER_ACTOR, actions: ["echo", "delegate.deliver", "delegate.collect"] },
			"tok-ka2": { caller: "ka2", actor: "ka2-master-researcher", actions: ["echo"] },
		}),
	);
	const peerToken = join(dir, "peer.broker.token");
	writeFileSync(peerToken, "tok-ka2\n", { mode: 0o600 });

	const sock = join(envRoot, "run/broker.sock");
	let child: ChildProcess | undefined;
	let exited: Promise<void> | undefined;

	const env = (extra: Record<string, string> = {}) => ({
		...process.env,
		MAAT_ENV: envRoot,
		MAAT_DELEGATION_FILE: registryPath,
		MAAT_AGENT_SECRETS_DIR: secretsDir,
		...extra,
	});

	/** Connected means the socket accepts a connection (a stale socket file does not). */
	const connectable = (path: string): Promise<boolean> =>
		new Promise<boolean>((resolve) => {
			const socket = createConnection(path);
			let timer: ReturnType<typeof setTimeout> | undefined;
			const done = (ok: boolean) => {
				if (timer) clearTimeout(timer);
				socket.removeAllListeners();
				socket.destroy();
				resolve(ok);
			};
			socket.once("connect", () => done(true));
			socket.once("error", () => done(false));
			timer = setTimeout(() => done(false), 250);
		});

	const waitForSock = async () => {
		const deadline = Date.now() + 15_000;
		while (Date.now() < deadline) {
			if (existsSync(sock) && (await connectable(sock))) return;
			await new Promise((r) => setTimeout(r, 25));
		}
		throw new Error(`broker socket never became connectable at ${sock}`);
	};

	const start = async () => {
		// A SIGKILLed broker leaves its socket file behind; it is dead, so remove
		// it before the replacement binds, then wait for a CONNECTABLE socket.
		if (existsSync(sock)) rmSync(sock, { force: true });
		child = spawn("python3", [REPO_BROKER], { env: env(), stdio: ["ignore", "pipe", "pipe"] });
		child.on("error", () => {});
		const thisChild = child;
		exited = new Promise<void>((resolve) => thisChild.once("exit", () => resolve()));
		await waitForSock();
	};

	const stop = () => {
		if (child && child.exitCode === null) {
			child.kill("SIGKILL");
		}
		child = undefined;
	};
	cleanups.push(stop);

	return {
		dir,
		sock,
		tokenFile,
		secretsDir,
		registryPath,
		inbox: (agent: string) => join(dir, `cell-${agent}`, "inbox"),
		env,
		proc: () => child as ChildProcess,
		stop,
		start,
		kill: (signal: NodeJS.Signals) => child?.kill(signal),
		alive: () => Boolean(child) && child?.exitCode === null,
		waitExit: () => exited ?? Promise.resolve(),
		waitForSock,
	};
}

function dispatcherFor(rig: BrokerRig, opts: { tokenFile?: string; transport?: unknown } = {}) {
	return new GovernedDelegationDispatcher({
		caller: {
			actorId: CALLER_ACTOR,
			capabilities: ["research", "development"],
			ring: "middle-ring",
		},
		recipients: [
			{
				agentId: "ka2",
				actorId: "ka2-master-researcher",
				capabilities: ["research"],
				inboxDir: rig.inbox("ka2"),
			},
			{
				agentId: "code",
				actorId: "maat-coding-agent",
				capabilities: ["development"],
				inboxDir: rig.inbox("code"),
			},
		],
		identitySecret: SECRET,
		transport:
			(opts.transport as never) ??
			createBrokerDeliveryTransport({
				socketPath: rig.sock,
				tokenFile: opts.tokenFile ?? rig.tokenFile,
				clientPath: BROKER_CLIENT,
			}),
	});
}

function brokerCall(rig: BrokerRig, action: string, payload: string, tokenFile?: string): Record<string, unknown> {
	const raw = execFileSync(
		"python3",
		[
			BROKER_CLIENT,
			"--sock",
			rig.sock,
			"--token-file",
			tokenFile ?? rig.tokenFile,
			"--action",
			action,
			"--payload",
			payload,
		],
		{ encoding: "utf8", timeout: 20_000 },
	);
	return JSON.parse(raw.trim().split("\n").pop() ?? "{}") as Record<string, unknown>;
}

/** A signed envelope, built the way the trusted runtime builds it. */
function signedEnvelope(overrides: Partial<Record<string, unknown>> = {}): DelegationEnvelope {
	const now = Date.now();
	const core = {
		schema: DELEGATION_SCHEMA,
		delegationId: crypto.randomUUID(),
		correlationId: crypto.randomUUID(),
		actionId: null,
		issuedAt: new Date(now).toISOString(),
		expiresAt: new Date(now + 600_000).toISOString(),
		delegator: { actorId: CALLER_ACTOR, ring: "middle-ring", capabilities: ["research"] },
		recipient: { agentId: "ka2", actorId: "ka2-master-researcher", capabilities: ["research"] },
		assignment: { objective: "assess the authorized corpus", deliverable: "ranked findings" },
		...overrides,
	};
	const digest = delegationDigest(core as never);
	return { ...core, digest, signature: signDelegationDigest(digest, SECRET) } as DelegationEnvelope;
}
function resign(env: DelegationEnvelope, secret = SECRET): DelegationEnvelope {
	const { digest: _d, signature: _s, ...core } = env;
	const digest = delegationDigest(core as never);
	return { ...(core as object), digest, signature: signDelegationDigest(digest, secret) } as DelegationEnvelope;
}

let rig: BrokerRig;

describe("Option A — broker-mediated delegation delivery", () => {
	beforeAll(async () => {
		// Fails loudly if passwordless sudo is unavailable: the trusted registry
		// invariant (root-owned) is part of the property under test.
		execFileSync("sudo", ["-n", "true"]);
	});

	it("(a) authorized delivery lands one 0600 envelope and returns a matching receipt", async () => {
		rig = await makeRig("auth");
		await rig.start();
		const dispatcher = dispatcherFor(rig);
		const record = dispatcher.dispatch({
			proposal: { agent: "ka2", objective: "assess the authorized corpus", deliverable: "ranked findings" },
		});

		expect(record.status).toBe("dispatched");
		expect(record.delivery?.receiptId).toMatch(/^[0-9a-f-]{36}$/);
		expect(record.delivery?.kind).toBe("delivery_receipt");
		expect(record.delivery?.atomic).toBe("temp+fsync+rename+fsyncdir+rehash");
		expect(record.delivery?.mode).toBe("0600");

		const files = readdirSync(rig.inbox("ka2"));
		expect(files).toEqual([`deleg-${record.delegationId}.task`]);
		const path = join(rig.inbox("ka2"), files[0] as string);
		const bytes = readFileSync(path);
		expect(createHash("sha256").update(bytes).digest("hex")).toBe(record.delivery?.sha256);
		expect(statSync(path).mode & 0o777).toBe(0o600);
		expect(statSync(path).uid).toBe(UID);
		expect(statSync(rig.inbox("ka2")).mode & 0o777).toBe(0o700);
		expect(verifyDelegationEnvelope(JSON.parse(bytes.toString("utf8")), SECRET)).toBe(true);
	});

	it("(b) an unregistered recipient is refused and nothing is written", async () => {
		const rig2 = await makeRig("unknown");
		await rig2.start();
		const env = signedEnvelope({
			recipient: { agentId: "mallory", actorId: "maat-coding-agent", capabilities: ["research"] },
		});
		const res = brokerCall(rig2, "delegate.deliver", JSON.stringify(env, null, 2));
		expect(res.ok).toBe(false);
		expect(res.error).toBe("unknown_recipient");
		expect(existsSync(join(rig2.dir, "cell-mallory"))).toBe(false);
		expect(readdirSync(rig2.inbox("ka2"))).toHaveLength(0);
	});

	it("(c) authority widening (recipient set) and mismatch (granted) are refused", async () => {
		const rig3 = await makeRig("authority");
		await rig3.start();
		const widened = signedEnvelope({
			delegator: { actorId: CALLER_ACTOR, ring: "middle-ring", capabilities: ["research", "development"] },
			recipient: { agentId: "ka2", actorId: "ka2-master-researcher", capabilities: ["research", "development"] },
		});
		expect(brokerCall(rig3, "delegate.deliver", JSON.stringify(widened, null, 2)).error).toBe(
			"authority_exceeded_recipient",
		);
		const narrowed = signedEnvelope({
			recipient: { agentId: "code", actorId: "maat-coding-agent", capabilities: ["research"] },
		});
		expect(brokerCall(rig3, "delegate.deliver", JSON.stringify(narrowed, null, 2)).error).toBe(
			"authority_exceeded_recipient",
		);
		const mismatch = signedEnvelope({
			delegator: { actorId: CALLER_ACTOR, ring: "middle-ring", capabilities: ["development"] },
		});
		expect(brokerCall(rig3, "delegate.deliver", JSON.stringify(mismatch, null, 2)).error).toBe("authority_mismatch");
		expect(readdirSync(rig3.inbox("ka2"))).toHaveLength(0);
		expect(readdirSync(rig3.inbox("code"))).toHaveLength(0);
	});

	it("(d) impersonating another delegator is refused", async () => {
		const rig4 = await makeRig("impersonate");
		await rig4.start();
		const env = resign(
			signedEnvelope({
				delegator: { actorId: "ka2-master-researcher", ring: "middle-ring", capabilities: ["research"] },
			}),
		);
		const res = brokerCall(rig4, "delegate.deliver", JSON.stringify(env, null, 2));
		expect(res.error).toBe("impersonation_refused");
	});

	it("(e) a destination identity that does not match the registered actor is refused", async () => {
		const rig5 = await makeRig("destid");
		await rig5.start();
		const env = signedEnvelope({
			recipient: { agentId: "ka2", actorId: "maat-coding-agent", capabilities: ["research"] },
		});
		expect(brokerCall(rig5, "delegate.deliver", JSON.stringify(env, null, 2)).error).toBe(
			"destination_identity_mismatch",
		);
	});

	it("(f) path/scheme substitution cannot name a destination", async () => {
		const rig6 = await makeRig("pathsub");
		await rig6.start();
		// a path-looking field is refused outright (strict key set)
		const injected = sign(
			{
				...signedEnvelope(),
				inboxDir: "/tmp/evil",
			},
			SECRET,
		);
		expect(brokerCall(rig6, "delegate.deliver", JSON.stringify(injected, null, 2)).error).toBe("schema_invalid");
		// a traversal-shaped delegation id is refused (uuid only)
		const traversal = resign(signedEnvelope({ delegationId: "../../etc/x" }));
		expect(brokerCall(rig6, "delegate.deliver", JSON.stringify(traversal, null, 2)).error).toBe("schema_invalid");
		// a nested recipient override is refused
		const nested = resign(
			signedEnvelope({
				recipient: {
					agentId: "ka2",
					actorId: "ka2-master-researcher",
					capabilities: ["research"],
					inboxDir: "/tmp/x",
				},
			}),
		);
		expect(brokerCall(rig6, "delegate.deliver", JSON.stringify(nested, null, 2)).error).toBe("schema_invalid");
		expect(existsSync("/tmp/evil")).toBe(false);
		expect(readdirSync(rig6.inbox("ka2"))).toHaveLength(0);
	});

	it("(g) a duplicate delivery is refused and leaves exactly one envelope", async () => {
		const rig7 = await makeRig("dup");
		await rig7.start();
		const env = signedEnvelope();
		const body = JSON.stringify(env, null, 2);
		expect(brokerCall(rig7, "delegate.deliver", body).ok).toBe(true);
		const again = brokerCall(rig7, "delegate.deliver", body);
		expect(again.ok).toBe(false);
		expect(again.error).toBe("duplicate_delivery");
		expect(readdirSync(rig7.inbox("ka2"))).toHaveLength(1);
	});

	it("(h) a replay under the same correlation id but a fresh delegation id is refused", async () => {
		const rig8 = await makeRig("replay");
		await rig8.start();
		const first = signedEnvelope();
		expect(brokerCall(rig8, "delegate.deliver", JSON.stringify(first, null, 2)).ok).toBe(true);
		const replay = resign(signedEnvelope({ correlationId: first.correlationId }));
		const res = brokerCall(rig8, "delegate.deliver", JSON.stringify(replay, null, 2));
		expect(res.error).toBe("replay_refused");
		expect(readdirSync(rig8.inbox("ka2"))).toHaveLength(1);
	});

	it("(i) tampering with a signed envelope is refused", async () => {
		const rig9 = await makeRig("tamper");
		await rig9.start();
		const env = signedEnvelope();
		const tampered = { ...env, assignment: { objective: "do something else", deliverable: "rm -rf" } };
		expect(brokerCall(rig9, "delegate.deliver", JSON.stringify(tampered, null, 2)).error).toBe("envelope_tampered");
		const wrongSigner = resign(signedEnvelope(), "not-the-caller-secret");
		expect(brokerCall(rig9, "delegate.deliver", JSON.stringify(wrongSigner, null, 2)).error).toBe(
			"envelope_tampered",
		);
	});

	it("(j) an expired envelope is refused", async () => {
		const rig10 = await makeRig("expired");
		await rig10.start();
		const past = Date.now() - 120_000;
		const env = signedEnvelope({
			issuedAt: new Date(past - 600_000).toISOString(),
			expiresAt: new Date(past).toISOString(),
		});
		expect(brokerCall(rig10, "delegate.deliver", JSON.stringify(env, null, 2)).error).toBe("envelope_expired");
	});

	it("(k) a peer token cannot use the delivery action", async () => {
		const rig11 = await makeRig("peertoken");
		await rig11.start();
		const env = signedEnvelope();
		const res = brokerCall(
			rig11,
			"delegate.deliver",
			JSON.stringify(env, null, 2),
			join(rig11.dir, "peer.broker.token"),
		);
		expect(res.ok).toBe(false);
		expect(res.error).toBe("action_not_authorized");
		expect(readdirSync(rig11.inbox("ka2"))).toHaveLength(0);
	});

	it("(m) an inbox that is not 0700 is refused (delivery never relaxes the cell)", async () => {
		const rig12 = await makeRig("inboxmode");
		await rig12.start();
		chmodSync(rig12.inbox("ka2"), 0o755);
		const env = signedEnvelope();
		expect(brokerCall(rig12, "delegate.deliver", JSON.stringify(env, null, 2)).error).toBe("inbox_not_private");
		chmodSync(rig12.inbox("ka2"), 0o700);
	});

	it("(l) kill -9 mid-write leaves no final envelope, recovery sweeps, retry lands exactly one", async () => {
		const rig13 = await makeRig("interrupt");
		await rig13.start();
		const inbox = rig13.inbox("ka2");

		// Deliveries are handed to the client as argv, so one payload string must
		// stay under Linux' 128 KiB per-argument limit. The write itself is what is
		// interrupted: SIGKILL is fired the instant the broker's in-flight temp file
		// appears, which is strictly after the durable ledger reservation and
		// strictly before the atomic rename.
		const finalName = (id: string) => `deleg-${id}.task`;
		const tempPrefix = (id: string) => `.${finalName(id)}.tmp-`;

		let interrupted: DelegationEnvelope | undefined;
		for (let attempt = 0; attempt < 30 && !interrupted; attempt++) {
			if (!rig13.alive()) await rig13.start();
			const env = signedEnvelope({
				assignment: { objective: "o".repeat(120_000), deliverable: "d".repeat(2_000) },
			});
			const body = JSON.stringify(env, null, 2);
			const pending = spawn(
				"python3",
				[
					BROKER_CLIENT,
					"--sock",
					rig13.sock,
					"--token-file",
					rig13.tokenFile,
					"--action",
					"delegate.deliver",
					"--payload",
					body,
				],
				{ stdio: ["ignore", "pipe", "pipe"] },
			);
			const closed = new Promise<void>((resolve) => pending.once("close", () => resolve()));
			const deadline = Date.now() + 10_000;
			let sawTemp = false;
			let sawFinal = false;
			while (Date.now() < deadline && !sawTemp && !sawFinal) {
				const names = readdirSync(inbox);
				sawTemp = names.some((n) => n.startsWith(tempPrefix(env.delegationId)));
				sawFinal = names.includes(finalName(env.delegationId));
			}
			if (sawTemp) {
				// Mid-write: kill the trusted broker before it can rename.
				rig13.kill("SIGKILL");
				await rig13.waitExit();
				await closed;
				if (readdirSync(inbox).includes(finalName(env.delegationId))) {
					// Lost the race: the rename already happened, so this one landed.
					continue;
				}
				interrupted = env;
				break;
			}
			await closed;
			// The window was missed: this envelope was delivered normally and the
			// broker is still healthy — try again with a fresh delegation id.
		}

		expect(interrupted).toBeDefined();
		const env = interrupted as DelegationEnvelope;

		// No FINAL envelope may exist for the interrupted attempt: an interrupted
		// write is never a delivery. Only the incomplete temp is left behind.
		const after = readdirSync(inbox);
		expect(after.filter((n) => n.endsWith(".task"))).toHaveLength(0);
		expect(after.some((n) => n.startsWith(tempPrefix(env.delegationId)))).toBe(true);

		// Restart: startup recovery sweeps the temp AND closes the incomplete
		// reservation in the (append-only) ledger, so the id is retryable.
		await rig13.start();
		expect(readdirSync(inbox).filter((n) => n.includes(".tmp-"))).toHaveLength(0);
		const ledger = readFileSync(join(rig13.dir, "env/state/delegate-ledger.jsonl"), "utf8")
			.split("\n")
			.filter((line) => line.trim().length > 0)
			.map((line) => JSON.parse(line) as Record<string, unknown>);
		const aborts = ledger.filter(
			(r) =>
				r.event === "aborted" &&
				r.delegationId === env.delegationId &&
				r.reason === "incomplete_delivery_recovered",
		);
		expect(aborts).toHaveLength(1);

		// The retry lands exactly one envelope and leaves no temp behind.
		const retry = brokerCall(rig13, "delegate.deliver", JSON.stringify(env, null, 2));
		expect(retry.ok).toBe(true);
		const finals = readdirSync(inbox).filter((n) => n.endsWith(".task"));
		expect(finals).toEqual([finalName(env.delegationId)]);
		expect(readdirSync(inbox).filter((n) => n.includes(".tmp-"))).toHaveLength(0);

		// And now it is a real delivery: a second identical attempt is refused.
		const again = brokerCall(rig13, "delegate.deliver", JSON.stringify(env, null, 2));
		expect(again.ok).toBe(false);
		expect(again.error).toBe("duplicate_delivery");
	});

	it("(n) with no broker configured the dispatcher fails CLOSED — there is no local write path", () => {
		const savedSock = process.env.MAAT_BROKER_SOCKET;
		const savedCred = process.env.CREDENTIALS_DIRECTORY;
		const savedToken = process.env.MAAT_BROKER_TOKEN_FILE;
		delete process.env.MAAT_BROKER_SOCKET;
		delete process.env.CREDENTIALS_DIRECTORY;
		delete process.env.MAAT_BROKER_TOKEN_FILE;
		try {
			const dir = sandbox("nobroker");
			const dispatcher = new GovernedDelegationDispatcher({
				caller: { actorId: CALLER_ACTOR, capabilities: ["research"], ring: "middle-ring" },
				recipients: [
					{
						agentId: "ka2",
						actorId: "ka2-master-researcher",
						capabilities: ["research"],
						inboxDir: join(dir, "inbox"),
					},
				],
				identitySecret: SECRET,
			});
			expect(() =>
				dispatcher.dispatch({ proposal: { agent: "ka2", objective: "o", deliverable: "d" } }),
			).toThrowError(DelegationFailureError);
			expect(existsSync(join(dir, "inbox"))).toBe(false);
		} finally {
			if (savedSock !== undefined) process.env.MAAT_BROKER_SOCKET = savedSock;
			if (savedCred !== undefined) process.env.CREDENTIALS_DIRECTORY = savedCred;
			if (savedToken !== undefined) process.env.MAAT_BROKER_TOKEN_FILE = savedToken;
		}
	});

	it("(o) the trusted registry loader accepts the broker's file and the composition wires delegate", async () => {
		const rig14 = await makeRig("wiring");
		await rig14.start();
		const trusted = loadTrustedDelegation({ path: rig14.registryPath });
		expect(trusted.loaded).toBe(true);
		expect(trusted.recipients.map((r) => r.agentId).sort()).toEqual(["code", "ka2"]);

		// The composition root registers `delegate` ONLY when a trusted registry is
		// supplied; the delivery transport it would use is the broker (never a
		// direct inbox write). No delegation => the operation does not exist.
		const stateRoot = sandbox("wiring-state");
		const withDelegation = createPilotComposition({
			actorId: CALLER_ACTOR,
			identitySecret: SECRET,
			workspace: rig14.dir,
			stateRoot,
			delegation: {
				caller: { actorId: CALLER_ACTOR, capabilities: ["research", "development"], ring: "middle-ring" },
				recipients: trusted.recipients,
				deliveryTransport: createBrokerDeliveryTransport({
					socketPath: rig14.sock,
					tokenFile: rig14.tokenFile,
					clientPath: BROKER_CLIENT,
				}),
			},
		});
		expect(withDelegation.delegationEnabled).toBe(true);

		const withoutDelegation = createPilotComposition({
			actorId: CALLER_ACTOR,
			identitySecret: SECRET,
			workspace: rig14.dir,
			stateRoot: sandbox("wiring-state-off"),
		});
		expect(withoutDelegation.delegationEnabled).toBe(false);

		// The loader's recipients are directly usable as the governed dispatch set:
		// a real dispatch through the broker lands exactly one verified envelope.
		const dispatcher = new GovernedDelegationDispatcher({
			caller: { actorId: CALLER_ACTOR, capabilities: ["research", "development"], ring: "middle-ring" },
			recipients: trusted.recipients,
			identitySecret: SECRET,
			transport: createBrokerDeliveryTransport({
				socketPath: rig14.sock,
				tokenFile: rig14.tokenFile,
				clientPath: BROKER_CLIENT,
			}),
		});
		const record = dispatcher.dispatch({
			proposal: { agent: "ka2", objective: "assess the wired corpus", deliverable: "ranked findings" },
		});
		expect(record.status).toBe("dispatched");
		expect(readdirSync(rig14.inbox("ka2"))).toEqual([`deleg-${record.delegationId}.task`]);
	});
});

/** Sign an arbitrary object (used to build tampered/substituted envelopes). */
function sign(obj: Record<string, unknown>, secret: string): DelegationEnvelope {
	const { digest: _d, signature: _s, ...core } = obj;
	const digest = delegationDigest(core as never);
	return { ...(core as object), digest, signature: signDelegationDigest(digest, secret) } as DelegationEnvelope;
}
