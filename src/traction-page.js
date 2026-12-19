// Browser traction runner — same steps as scripts/traction.mjs, runs
// entirely in the user's phone browser. The T3N key is read from a
// password field, used only for local SIWE signing via the official
// @terminal3/t3n-sdk, never stored, never logged, never sent anywhere
// except the T3N sandbox node (https://cn-api.sg.testnet.t3n.terminal3.io)
// as part of the SDK handshake/auth flow.
import {
  T3nClient, setEnvironment, loadWasmComponent, resolveTrustAnchor,
  eth_get_address, metamask_sign, createEthAuthInput,
  createOrgDataClientFromSession, getNodeUrl, toBaseUnits, formatTokens,
} from "@terminal3/t3n-sdk";
import { makeGrant, checkCall, AuditLog } from "./policy.js";

const $ = (id) => document.getElementById(id);
const logEl = $("log"), proofEl = $("proof"), agentKeyEl = $("agentkey");
const stateKey = "trustgate-traction-state-v1"; // DIDs + funded flag only, NO keys
const loadState = () => { try { return JSON.parse(localStorage.getItem(stateKey)) || {}; } catch { return {}; } };
const saveState = (s) => localStorage.setItem(stateKey, JSON.stringify(s));
function log(msg) { logEl.textContent += msg + "\n"; logEl.scrollTop = logEl.scrollHeight; }

export function validateKey(raw) {
  const k = (raw || "").trim();
  return /^0x[0-9a-fA-F]{64}$/.test(k) ? k : null;
}

async function run() {
  const key = validateKey($("key").value);
  if (!key) { log("❌ Key tidak valid: harus 0x + 64 karakter hex. Cek lagi copy-nya."); return; }
  $("run").disabled = true;
  const state = loadState();
  const proof = { product: "TrustGate ID", startedAt: new Date().toISOString(), env: "sandbox", calls: [], policyChecks: [] };
  const logCall = (name, detail = {}) => proof.calls.push({ name, at: new Date().toISOString(), ...detail });
  try {
    setEnvironment("sandbox");
    const address = eth_get_address(key);
    log("⏳ Handshake + login SIWE ke T3N sandbox…");
    const t3n = new T3nClient({
      trustAnchor: await resolveTrustAnchor("sandbox"),
      wasmComponent: await loadWasmComponent(),
      handlers: { EthSign: metamask_sign(address, undefined, key) },
    });
    await t3n.handshake(); logCall("handshake");
    proof.tenantDid = (await t3n.authenticate(createEthAuthInput(address))).value;
    logCall("authenticate (SIWE)");
    log("✅ Login. Tenant DID: " + proof.tenantDid);

    const balBefore = await t3n.getBalance(); logCall("getBalance");
    proof.balanceBeforeCredits = formatTokens(balBefore.available);
    log("💰 Saldo sebelum: " + proof.balanceBeforeCredits + " credits");

    let orgDid = state.orgDid;
    if (!orgDid) {
      const mine = (await t3n.myOrgs()).map((d) => d.value ?? d);
      logCall("myOrgs", { count: mine.length });
      orgDid = mine[0] || (await t3n.createOrganisation("TrustGate ID")).value;
      if (!mine[0]) logCall("createOrganisation");
    }
    proof.orgDid = orgDid; log("🏢 Org DID: " + orgDid);

    let agentDid = state.agentDid;
    if (!agentDid) {
      const orgData = createOrgDataClientFromSession(t3n, getNodeUrl());
      const { agents } = await orgData.listAgents({ orgDid });
      logCall("listAgents", { count: agents.length });
      const existing = agents.find((a) => a.name === "TrustGate ID Agent");
      if (existing) { agentDid = existing.did; log("🤖 Agent lama dipakai lagi: " + agentDid); }
      else {
        const agent = await t3n.createAgent(orgDid, "TrustGate ID Agent");
        logCall("createAgent");
        agentDid = agent.agentDid.value ?? agent.agentDid;
        // One-time agent apiKey: shown once in its own box, never in proof.
        agentKeyEl.hidden = false;
        $("agentkeyval").value = agent.apiKey;
        log("🤖 Agent dibuat: " + agentDid + " — copy agent key di kotak kuning, simpan aman.");
      }
    }
    proof.agentDid = agentDid;

    if (!state.fundedCredits) {
      const { seqNo } = await t3n.fundAgent(agentDid, toBaseUnits(5),
        { note: "TrustGate ID initial agent credit" });
      logCall("fundAgent", { credits: 5, seqNo });
      state.fundedCredits = 5;
      log("💸 Agent didanai 5 credits (ledger seq " + seqNo + ")");
    } else log("💸 Agent sudah pernah didanai, tidak diulang.");
    proof.agentFundedCreditsTotal = state.fundedCredits;

    const grant = makeGrant({ agentDid, functions: ["send-invoice", "follow-up-client"],
      hosts: ["api.example.id"], expiresAt: Date.now() + 7 * 864e5, budgetCredits: 100 });
    const audit = new AuditLog();
    const scenarios = [
      { label: "allowed: placeholder invoice", call: { agentDid, function: "send-invoice", host: "api.example.id", costCredits: 1, payload: "Invoice for {{profile.first_name}} <{{profile.email}}>" } },
      { label: "denied: raw PII leak", call: { agentDid, function: "send-invoice", host: "api.example.id", costCredits: 1, payload: "Invoice for client@example.id" } },
      { label: "denied: out-of-scope function", call: { agentDid, function: "wire-transfer", host: "api.example.id", costCredits: 1, payload: "{{profile.first_name}}" } },
    ];
    for (const s of scenarios) {
      const verdict = checkCall(grant, s.call);
      const rec = await audit.append({ action: s.label, allowed: verdict.allowed });
      const contracts = await t3n.listContracts();
      logCall("listContracts", { scenario: s.label });
      proof.policyChecks.push({ label: s.label, allowed: verdict.allowed, reasons: verdict.reasons,
        auditHash: rec.hash, contractsDiscovered: contracts?.contracts?.length ?? null });
      log((verdict.allowed ? "✅ ALLOWED " : "⛔ DENIED ") + s.label);
    }
    proof.auditChainValid = await audit.verify();
    proof.auditHead = audit.head;

    const balAfter = await t3n.getBalance(); logCall("getBalance");
    proof.balanceAfterCredits = formatTokens(balAfter.available);
    proof.creditsConsumedBaseUnits = balBefore.available - balAfter.available;
    const usage = await t3n.getUsage({ limit: 50 }); logCall("getUsage");
    proof.usageEntries = (usage.entries || []).map((e) => ({ seq_no: e.seq_no, kind: e.kind,
      amountBaseUnits: e.amount, direction: e.direction,
      timestamp: new Date(e.timestamp_ms).toISOString(), reason: e.reason ?? null }));
    proof.finishedAt = new Date().toISOString();
    proof.uniqueDids = [...new Set([proof.tenantDid, orgDid, agentDid])];
    saveState({ ...state, tenantDid: proof.tenantDid, orgDid, agentDid, updatedAt: proof.finishedAt });
    log("🎉 Selesai. Saldo sesudah: " + proof.balanceAfterCredits + " credits. Screenshot kotak PROOF di bawah.");
  } catch (e) {
    log("❌ Error: " + (e?.message || e));
    proof.error = String(e?.message || e);
  } finally {
    $("key").value = ""; // wipe key from field immediately
    proofEl.textContent = JSON.stringify(proof, null, 2);
    $("proofbox").hidden = false;
    $("run").disabled = false;
  }
}
$("run").addEventListener("click", run);
$("copyagent").addEventListener("click", () => { $("agentkeyval").select(); navigator.clipboard?.writeText($("agentkeyval").value); });
