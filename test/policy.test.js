import { test } from "node:test";
import assert from "node:assert";
import { makeGrant, checkCall, sealPayload, scanForPiiLeaks, AuditLog } from "../src/policy.js";

const grant = () => makeGrant({
  agentDid: "did:t3n:agent-1", functions: ["send-invoice"], hosts: ["api.example.id"],
  expiresAt: Date.now() + 3600e3, budgetCredits: 100,
});
const call = (over = {}) => ({
  agentDid: "did:t3n:agent-1", function: "send-invoice", host: "api.example.id",
  costCredits: 5, payload: "Invoice for {{profile.name}} <{{profile.email}}>", ...over,
});

test("in-scope placeholder call allowed", () => assert.equal(checkCall(grant(), call()).allowed, true));
test("wrong function denied", () => assert.equal(checkCall(grant(), call({ function: "wire-transfer" })).allowed, false));
test("non-allowlisted host denied", () => assert.equal(checkCall(grant(), call({ host: "evil.example" })).allowed, false));
test("expired grant denied", () => { const g = grant(); g.expiresAt = Date.now() - 1; assert.equal(checkCall(g, call()).allowed, false); });
test("budget exceeded denied", () => assert.equal(checkCall(grant(), call({ costCredits: 500 })).allowed, false));
test("revoked grant denied", () => { const g = grant(); g.revoked = true; assert.equal(checkCall(g, call()).allowed, false); });
test("raw email in payload blocked", () => {
  const r = checkCall(grant(), call({ payload: "send to budi@example.id" }));
  assert.equal(r.allowed, false); assert.match(r.reasons.join(), /raw PII/);
});
test("raw Indonesian phone blocked", () => assert.deepEqual(scanForPiiLeaks("call 081234567890"), ["phone-id"]));
test("sealPayload replaces values with placeholders", () => {
  const out = sealPayload("Hi Budi, mail budi@example.id", { name: "Budi", email: "budi@example.id" });
  assert.equal(out, "Hi {{profile.name}}, mail {{profile.email}}");
  assert.deepEqual(scanForPiiLeaks(out), []);
});
test("audit log hash chain verifies and detects tampering", async () => {
  const log = new AuditLog();
  await log.append({ action: "grant", agent: "did:t3n:agent-1" });
  await log.append({ action: "call", allowed: true });
  assert.equal(await log.verify(), true);
  log.entries[0].action = "tampered";
  assert.equal(await log.verify(), false);
});
