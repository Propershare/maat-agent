// REAL Ma'at runtime broker integration harness — runs as maat-gov.
// Imports the ACTUAL TypeScript modules from the accepted runtime (621fd5642),
// staged root-owned at /opt/maat/runtime. Real SecurityBrokerServer + SideEffectBroker.
import { chmodSync, chownSync, existsSync, readFileSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { SecurityBrokerServer } from "/opt/maat/runtime/governance/security-broker-server.ts";
import { InMemoryReplayStore, computeActionHash, signBinding } from "/opt/maat/runtime/governance/security.ts";
import { FileExecutionIntentJournal } from "/opt/maat/runtime/governance/execution-intent-journal.ts";
import { buildExecutionIntent, buildReleaseClaim } from "/opt/maat/runtime/governance/intent-handoff.ts";

const SECRET = readFileSync("/var/lib/maat/secrets/identity.hex", "utf8").trim();
const SOCK = "/run/maat/broker.sock";
const JOURNALS = "/var/lib/maat/journals/execution-intents.jsonl";
const EVID = "/var/lib/maat/evidence";
const NOW = Date.now();
const RUN = `${NOW}-${process.pid}`;
const AID = `act-${RUN}`;
const MI = `act-mi-${RUN}`;
const CORR = `corr-${RUN}`;
const results: any[] = [];
const rec = (name: string, pass: boolean, detail: any) => { results.push({ name, pass, ...detail }); console.log(`${pass ? "PASS" : "FAIL"} ${name} :: ${JSON.stringify(detail)}`); };

function agentGid(): number {
	for (const line of readFileSync("/etc/group", "utf8").split("\n")) {
		const c = line.split(":");
		if (c[0] === "maat-agent") return Number.parseInt(c[2], 10);
	}
	return -1;
}
function send(payload: unknown): Promise<any> {
	return new Promise((resolve, reject) => {
		const s = createConnection(SOCK);
		let d = "";
		s.setEncoding("utf8");
		s.on("connect", () => s.write(JSON.stringify(payload) + "\n"));
		s.on("data", (c: string) => { d += c; });
		s.on("end", () => { try { resolve(JSON.parse(d)); } catch (e) { reject(e); } });
		s.on("error", reject);
	});
}
function bindingFor(toolName: string, params: any, secret: string, actionId: string, nonce: string, corr: string) {
	const base = { actionId, correlationId: corr, nonce, issuedAt: NOW, expiresAt: NOW + 60_000, argumentHash: computeActionHash(toolName, "", params), actorId: "agent-test" };
	return { ...base, signature: signBinding(base as any, secret) };
}

async function main() {
	const intentJournal = new FileExecutionIntentJournal({ path: JOURNALS });
	const ops = new Map<string, { run: (p: any) => unknown }>([
		["governed_exec", { run: (p: any) => { writeFileSync(p.path, p.body, { mode: 0o600 }); return { wrote: p.path }; } }],
		["model_infer", { run: async (p: any) => {
			const m = process.env.MAAT_OLLAMA_MODEL;
			if (m) {
				const r = await fetch("http://127.0.0.1:11434/api/generate", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ model: m, prompt: String(p), stream: false, options: { num_gpu: 0, num_predict: 48, temperature: 0 } }) });
				const j: any = await r.json();
				return { model: j.model, output: (j.response || "").trim(), backend: "ollama-cpu" };
			}
			return { model: "local-mock", output: `INFERRED(${p})` };
		} }],
		["net_fetch", { run: (p: any) => { if (p !== "allowed-resource") throw new Error("resource not governed"); return { fetched: p, channel: "governed-egress" }; } }],
	]);
	const server = new SecurityBrokerServer({
		socketPath: SOCK, identitySecret: SECRET, maxTtlMs: 120_000,
		replayStore: new InMemoryReplayStore() as any, releaseStore: intentJournal as any, operations: ops as any,
	});
	await server.start();
	const gid = agentGid();
	chownSync(SOCK, -1, gid);
	chmodSync(SOCK, 0o660);
	const st = statSync(SOCK);
	rec("socket_perms", (st.mode & 0o777) === 0o660 && st.gid === gid, { mode: (st.mode & 0o777).toString(8), gid: st.gid, agent_gid: gid });

	const target = `${EVID}/effect-1.txt`;
	try { unlinkSync(target); } catch {}
	const params = { path: target, body: "governed-effect" };
	const intent = buildExecutionIntent({
		actionId: AID, correlationId: CORR, actorId: "agent-test", actorRing: "outer-ring" as const,
		operation: "governed_exec", resource: params.path, argumentHash: computeActionHash("governed_exec", "", params),
		guardDecisionReference: "guard:test", policyVersion: "test-v1", bindingReference: "binding:test", timestamp: new Date(NOW).toISOString(),
	});
	await intentJournal.append(intent as any);
	const req = {
		actorId: "agent-test", actorRing: "outer-ring", toolName: "governed_exec", params,
		actionId: AID, correlationId: CORR, binding: bindingFor("governed_exec", params, SECRET, AID, `nonce-${RUN}`, CORR),
		guardDecision: "allow", releaseClaim: buildReleaseClaim(intent as any, `release-${AID}`),
	};

	const first = await send({ request: req, operation: "governed_exec" });
	rec("valid_executes_once", first.ok === true && first.executed === true && existsSync(target), { resp: first });
	const replay = await send({ request: req, operation: "governed_exec" });
	rec("replay_denied", replay.ok === false && replay.denied === true, { resp: replay });
	const badsig = await send({ request: { ...req, binding: bindingFor("governed_exec", params, "WRONG-SECRET", AID, `nonce-${RUN}`, CORR) }, operation: "governed_exec" });
	rec("bad_signature_denied", badsig.ok === false && badsig.denied === true && /signature/i.test(badsig.reason || ""), { resp: badsig });
	const nonallow = await send({ request: { ...req, toolName: "shell" }, operation: "shell" });
	rec("nonallowlisted_denied", nonallow.ok === false && nonallow.denied === true && /allowlist/i.test(nonallow.reason || ""), { resp: nonallow });
	const gd = await send({ request: { ...req, guardDecision: "deny" }, operation: "governed_exec" });
	rec("guard_deny_denied", gd.ok === false && gd.denied === true && /Guard/i.test(gd.reason || ""), { resp: gd });

	const miIntent = buildExecutionIntent({ actionId: MI, correlationId: CORR, actorId: "agent-test", actorRing: "outer-ring" as const, operation: "model_infer", resource: "model", argumentHash: computeActionHash("model_infer", "", "prompt"), guardDecisionReference: "g", policyVersion: "p", bindingReference: "b", timestamp: new Date(NOW).toISOString() });
	await intentJournal.append(miIntent as any);
	const miResp = await send({ request: { actorId: "agent-test", actorRing: "outer-ring", toolName: "model_infer", params: "prompt", actionId: MI, correlationId: CORR, binding: bindingFor("model_infer", "prompt", SECRET, MI, `nonce-mi-${RUN}`, CORR), guardDecision: "allow", releaseClaim: buildReleaseClaim(miIntent as any, `release-${MI}`) }, operation: "model_infer" });
	rec("governed_model_infer", miResp.ok === true && typeof miResp.result?.output === "string" && miResp.result.output.length > 0, { resp: miResp });

	const summary = { generated: new Date().toISOString(), run: RUN, socket: SOCK, all_pass: results.every((r) => r.pass), results };
	writeFileSync(`${EVID}/broker-selftest.json`, JSON.stringify(summary, null, 2), { mode: 0o600 });
	console.log(`SELFTEST ${summary.all_pass ? "ALL_PASS" : "FAILED"} (${results.filter((r) => r.pass).length}/${results.length})`);

	const holdMs = Number(process.env.MAAT_HOLD_MS ?? "0");
	if (holdMs > 0) { writeFileSync("/run/maat/READY", "1"); await new Promise((r) => setTimeout(r, holdMs)); try { unlinkSync("/run/maat/READY"); } catch {} }
	await server.stop();
	process.exit(summary.all_pass ? 0 : 1);
}
main().catch((e) => { console.error("HARNESS_FATAL", e?.stack || e); process.exit(2); });
