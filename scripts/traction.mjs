// TrustGate ID — honest single-tenant T3N traction runner.
//
// What it does (idempotent; safe to re-run, creates nothing twice):
//   1. Handshake + SIWE auth with the claimed sandbox developer key
//      (read from env T3N_API_KEY only — never printed, never written).
//   2. Reuses your existing organisation (myOrgs) or creates ONE
//      "TrustGate ID" organisation. Docs: even solo builders need an org
//      to create/fund agents; creation is NOT idempotent, hence the guard.
//      https://docs.terminal3.io/developers/adk/get-started/create-organisation
//   3. Reuses the existing "TrustGate ID Agent" or creates ONE agent.
//      Its one-time apiKey is written ONLY to a 0600 file outside the repo
//      (T3N_AGENT_KEY_FILE, default ../.trustgate-agent-key) — never
//      printed, never in the proof file, never committed.
//   4. Funds the agent ONCE with 5 credits from your own balance
//      (docs walkthrough amount; 1 credit = 1,000,000 base units).
//      Re-fund only with an explicit --fund <credits>.
//   5. Runs real TrustGate policy checks (allowed placeholder payload,
//      denied raw-PII payload, denied out-of-scope call), each paired with
//      a real metered T3N session call (listContracts / getBalance), and
//      records balance + usage-ledger charges before/after as proof.
//      Docs: "Your own calls are metered too: registering, storing,
//      granting, and the session calls … all come out of your balance."
//   6. Appends a non-secret proof record to proof/traction-proof.json
//      (DIDs, timestamps, call counts, balances, charge entries).
//
// No fake users, no Sybil DIDs, no spam loops: one tenant, one org,
// one agent, a handful of legitimate product calls per run.
//
// Usage:
//   T3N_API_KEY=<from secure connector/vault> npm run traction
//   T3N_API_KEY=... node scripts/traction.mjs --fund 5   # explicit top-up
// Env: T3N_ENV=sandbox|testnet (same node; default sandbox, NOT production)
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  T3nClient, setEnvironment, loadWasmComponent, resolveTrustAnchor,
  eth_get_address, metamask_sign, createEthAuthInput,
  createOrgDataClientFromSession, getNodeUrl, toBaseUnits, formatTokens,
} from "@terminal3/t3n-sdk";
import { makeGrant, checkCall, AuditLog } from "../src/policy.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const statePath = join(root, "proof", "traction-state.json");
const proofPath = join(root, "proof", "traction-proof.json");
const agentKeyPath = process.env.T3N_AGENT_KEY_FILE
  || join(root, "..", ".trustgate-agent-key"); // outside the public repo

const key = process.env.T3N_API_KEY;
if (!key) {
  console.error(
    "FAIL CLOSED: T3N_API_KEY is not set.\n" +
    "Connect the claimed sandbox key via the secure connector/vault, then run:\n" +
    "  T3N_API_KEY=<injected by vault> npm run traction\n" +
    "Never paste the key in chat, a file, or a commit. Claim page:\n" +
    "  https://docs.terminal3.io/developers/adk/get-started/prerequisites/request-test-tokens"
  );
  process.exit(2);
}
const env = process.env.T3N_ENV || "sandbox";
if (env === "production") {
  console.error("FAIL CLOSED: refusing production — traction runs on sandbox/testnet credits only.");
  process.exit(2);
}
const fundArg = process.argv.indexOf("--fund");
const explicitFund = fundArg >= 0 ? Number(process.argv[fundArg + 1]) : null;
if (explicitFund !== null && !(explicitFund > 0 && explicitFund <= 100)) {
  console.error("FAIL CLOSED: --fund must be a number of credits in (0, 100].");
  process.exit(2);
}

const readJson = async (p, fallback) =>
  existsSync(p) ? JSON.parse(await readFile(p, "utf8")) : fallback;
const state = await readJson(statePath, {});
const proof = await readJson(proofPath, { product: "TrustGate ID", runs: [] });
const run = {
  startedAt: new Date().toISOString(), env, calls: [], policyChecks: [],
};
const logCall = (name, detail = {}) =>
  run.calls.push({ name, at: new Date().toISOString(), ...detail });

setEnvironment(env);
const address = eth_get_address(key);
const t3n = new T3nClient({
  trustAnchor: await resolveTrustAnchor(env),
  wasmComponent: await loadWasmComponent(),
  handlers: { EthSign: metamask_sign(address, undefined, key) },
});
await t3n.handshake(); logCall("handshake");
const tenantDid = (await t3n.authenticate(createEthAuthInput(address))).value;
logCall("authenticate (SIWE)");
run.tenantDid = tenantDid;
console.log("Tenant DID:", tenantDid);

const balanceBefore = await t3n.getBalance(); logCall("getBalance");
run.balanceBefore = { availableBaseUnits: balanceBefore.available,
  availableCredits: formatTokens(balanceBefore.available) };
console.log("Balance before (credits):", run.balanceBefore.availableCredits);

// --- Organisation: reuse, never duplicate ---
let orgDid = state.orgDid;
if (!orgDid) {
  const mine = (await t3n.myOrgs()).map((d) => d.value ?? d);
  logCall("myOrgs", { count: mine.length });
  orgDid = mine[0] || (await t3n.createOrganisation("TrustGate ID")).value;
  if (!mine[0]) logCall("createOrganisation");
}
run.orgDid = orgDid;
console.log("Organisation DID:", orgDid);

// --- Agent: reuse by name, create at most one ---
let agentDid = state.agentDid;
if (!agentDid) {
  const orgData = createOrgDataClientFromSession(t3n, getNodeUrl());
  const { agents } = await orgData.listAgents({ orgDid });
  logCall("listAgents", { count: agents.length });
  const existing = agents.find((a) => a.name === "TrustGate ID Agent");
  if (existing) {
    agentDid = existing.did;
    console.log("Reusing existing agent:", agentDid);
  } else {
    const agent = await t3n.createAgent(orgDid, "TrustGate ID Agent");
    logCall("createAgent");
    agentDid = agent.agentDid.value ?? agent.agentDid;
    state.agentKeyId = agent.keyId; // keyId is a lookup id, not a secret
    if (existsSync(agentKeyPath)) {
      console.error(`Agent created (${agentDid}) but ${agentKeyPath} already exists; ` +
        "refusing to overwrite — move it into the vault, the new key was NOT saved.");
    } else {
      await writeFile(agentKeyPath, agent.apiKey + "\n", { mode: 0o600 });
      console.log(`Agent created: ${agentDid} — one-time apiKey saved to ${agentKeyPath} (0600, outside repo). Move it to the vault; never commit/print it.`);
    }
  }
}
run.agentDid = agentDid;

// --- Fund once (5 credits, docs amount), or explicit --fund ---
const fundCredits = explicitFund ?? (state.fundedCredits ? 0 : 5);
if (fundCredits > 0) {
  const { seqNo } = await t3n.fundAgent(agentDid, toBaseUnits(fundCredits),
    { note: "TrustGate ID initial agent credit" });
  logCall("fundAgent", { credits: fundCredits, seqNo });
  state.fundedCredits = (state.fundedCredits || 0) + fundCredits;
  console.log(`Funded agent with ${fundCredits} credits (ledger seq ${seqNo}).`);
}
run.agentFundedCreditsTotal = state.fundedCredits || 0;

// --- Legitimate product calls: TrustGate policy gate + real T3N call ---
const grant = makeGrant({
  agentDid, functions: ["send-invoice", "follow-up-client"],
  hosts: ["api.example.id"], expiresAt: Date.now() + 7 * 864e5,
  budgetCredits: 100,
});
const audit = new AuditLog();
const scenarios = [
  { label: "allowed: placeholder invoice", call: { agentDid, function: "send-invoice",
    host: "api.example.id", costCredits: 1,
    payload: "Invoice for {{profile.first_name}} <{{profile.email}}>" } },
  { label: "denied: raw PII leak", call: { agentDid, function: "send-invoice",
    host: "api.example.id", costCredits: 1,
    payload: "Invoice for client@example.id" } },
  { label: "denied: out-of-scope function", call: { agentDid, function: "wire-transfer",
    host: "api.example.id", costCredits: 1, payload: "{{profile.first_name}}" } },
];
for (const s of scenarios) {
  const verdict = checkCall(grant, s.call);
  const rec = await audit.append({ action: s.label, allowed: verdict.allowed });
  // Real metered T3N session call per product check (contract discovery
  // is what the agent's grant would be checked against in production).
  const contracts = await t3n.listContracts();
  logCall("listContracts", { scenario: s.label });
  run.policyChecks.push({ label: s.label, allowed: verdict.allowed,
    reasons: verdict.reasons, auditHash: rec.hash,
    contractsDiscovered: contracts?.contracts?.length ?? null });
  console.log(`${s.label}: ${verdict.allowed ? "ALLOWED" : "DENIED"} ${verdict.reasons.join("; ")}`);
}
run.auditChainValid = await audit.verify();
run.auditHead = audit.head;

// --- Proof: balance + usage ledger after ---
const balanceAfter = await t3n.getBalance(); logCall("getBalance");
run.balanceAfter = { availableBaseUnits: balanceAfter.available,
  availableCredits: formatTokens(balanceAfter.available) };
run.creditsConsumedThisRunBaseUnits =
  balanceBefore.available - balanceAfter.available;
const usage = await t3n.getUsage({ limit: 50 }); logCall("getUsage");
run.usageEntries = (usage.entries || []).map((e) => ({
  seq_no: e.seq_no, kind: e.kind, amountBaseUnits: e.amount,
  direction: e.direction, timestamp: new Date(e.timestamp_ms).toISOString(),
  reason: e.reason ?? null,
}));
run.finishedAt = new Date().toISOString();
run.uniqueDids = [...new Set([tenantDid, orgDid, agentDid])];

await mkdir(dirname(statePath), { recursive: true });
Object.assign(state, { tenantDid, orgDid, agentDid,
  updatedAt: run.finishedAt });
await writeFile(statePath, JSON.stringify(state, null, 2) + "\n");
proof.runs.push(run);
await writeFile(proofPath, JSON.stringify(proof, null, 2) + "\n");
console.log(`Proof written: ${proofPath}`);
console.log(`Calls this run: ${run.calls.length}; credits consumed (base units): ${run.creditsConsumedThisRunBaseUnits}; balance after (credits): ${run.balanceAfter.availableCredits}`);
