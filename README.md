# TrustGate ID — Delegation governance for AI agents on Terminal 3

Built for the **Terminal 3 Build+Scale Agent Micro Grant** (DoraHacks, deadline
24 Dec 2026). Live demo: https://fmaulana9.github.io/trustgate-id/

## Problem
AI agents that do useful work for freelancers and small businesses need private
data — client names, emails, phone numbers, bank details. Giving an agent raw
PII means it lands in prompts, logs and vendor systems. Terminal 3's T3N solves
the transport (TEE substitution of `{{profile.*}}` placeholders, DID-scoped
delegation), but builders still need a governance layer that decides, per call,
whether an agent is acting inside its grant — and proves it afterwards.

## What TrustGate does
- **Scoped delegation grants**: agent DID, allowed functions, per-host egress
  allowlist, expiry, and a T3N credit budget — mirroring T3N member-delegation.
- **PII leak gate**: every outbound payload is scanned (email, Indonesian
  phone, NIK, card patterns); raw PII is denied, `{{profile.*}}` placeholders
  pass. `sealPayload()` converts drafts containing real values into
  placeholder form before the agent ever sends them.
- **Tamper-evident audit log**: SHA-256 hash chain over every allowed/denied
  call, verifiable offline.
- **Real T3N connection**: `src/connect.js` uses the official
  `@terminal3/t3n-sdk` (sandbox) — handshake, trust-anchor verification, SIWE
  auth, prints your `did:t3n` tenant identity.

## Run
```bash
npm install
npm test                      # policy engine tests
npm run traction              # idempotent org+agent+fund+policy checks -> proof/traction-proof.json (needs T3N_API_KEY in env)
# Claim a free sandbox developer key + test credits (self-serve):
# https://docs.terminal3.io/developers/adk/get-started/prerequisites/request-test-tokens
T3N_API_KEY=<your key> node src/connect.js
```

## Honest scope
The policy engine and audit log are complete and tested. The T3N sandbox
connection script is written against the official SDK quickstart; it needs a
claimed developer key (free, self-serve, shown once at claim) to run against
the live sandbox — no key is committed to this repo. Traction metrics (unique
DIDs, credits consumed) start once the key is claimed and the agent is
registered; we claim no users yet.

AI assistance was used for code and documentation, with human review.
