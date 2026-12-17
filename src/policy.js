// TrustGate ID — delegation policy engine for AI agents on Terminal 3 (T3N).
// The agent never sees raw PII: outbound payloads carry {{profile.*}}
// placeholders that T3N substitutes inside the TEE at call time.

export function makeGrant({ agentDid, functions, hosts, expiresAt, budgetCredits }) {
  return { agentDid, functions, hosts, expiresAt, budgetCredits, spentCredits: 0, revoked: false };
}

const PII_PATTERNS = [
  { name: "email", re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/ },
  { name: "phone-id", re: /(?:\+62|0)8\d{7,12}\b/ },
  { name: "nik", re: /\b\d{16}\b/ },
  { name: "card", re: /\b(?:\d[ -]?){13,16}\b/ },
];

export function scanForPiiLeaks(payload) {
  const text = typeof payload === "string" ? payload : JSON.stringify(payload);
  // Placeholders are the sanctioned path; strip them before scanning.
  const stripped = text.replace(/\{\{profile\.[a-z_]+\}\}/g, "");
  return PII_PATTERNS.filter((p) => p.re.test(stripped)).map((p) => p.name);
}

export function sealPayload(template, profile) {
  // Replace known profile values in a draft with placeholders, so the
  // agent's outbound request never contains the raw values.
  let out = template;
  for (const [field, value] of Object.entries(profile)) {
    if (value) out = out.split(String(value)).join(`{{profile.${field}}}`);
  }
  return out;
}

export function checkCall(grant, call, now = Date.now()) {
  const reasons = [];
  if (!grant || grant.revoked) reasons.push("grant revoked or missing");
  else {
    if (grant.agentDid !== call.agentDid) reasons.push("agent DID does not match grant");
    if (!grant.functions.includes(call.function)) reasons.push(`function ${call.function} not in grant scope`);
    if (call.host && !grant.hosts.includes(call.host)) reasons.push(`host ${call.host} not allowlisted`);
    if (now > grant.expiresAt) reasons.push("grant expired");
    if (grant.spentCredits + (call.costCredits || 0) > grant.budgetCredits) reasons.push("credit budget exceeded");
  }
  const leaks = scanForPiiLeaks(call.payload ?? "");
  if (leaks.length) reasons.push(`raw PII in payload: ${leaks.join(", ")} — use {{profile.*}} placeholders`);
  return { allowed: reasons.length === 0, reasons };
}

export async function auditHash(prevHash, entry) {
  const data = new TextEncoder().encode(prevHash + JSON.stringify(entry));
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export class AuditLog {
  constructor() { this.entries = []; this.head = "GENESIS"; }
  async append(entry) {
    const hash = await auditHash(this.head, entry);
    const record = { ...entry, prev: this.head, hash };
    this.entries.push(record); this.head = hash;
    return record;
  }
  async verify() {
    let prev = "GENESIS";
    for (const e of this.entries) {
      const { hash, prev: p, ...rest } = e;
      if (p !== prev || (await auditHash(prev, rest)) !== hash) return false;
      prev = hash;
    }
    return true;
  }
}
