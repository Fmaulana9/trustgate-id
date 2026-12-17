// Real T3N sandbox connection (Terminal 3 ADK).
// Claim a free developer key + test credits (self-serve, no approval):
//   https://docs.terminal3.io/developers/adk/get-started/prerequisites/request-test-tokens
// Then:  T3N_API_KEY=<key> node src/connect.js
// Prints your did:t3n tenant identity. The key is read from the
// environment only — never commit it.
import {
  T3nClient, setEnvironment, loadWasmComponent, resolveTrustAnchor,
  eth_get_address, metamask_sign, createEthAuthInput,
} from "@terminal3/t3n-sdk";

const key = process.env.T3N_API_KEY;
if (!key) {
  console.error("Set T3N_API_KEY first (claim free sandbox key + credits, see README).");
  process.exit(2);
}
setEnvironment("sandbox");
const address = eth_get_address(key);
const t3n = new T3nClient({
  trustAnchor: await resolveTrustAnchor("sandbox"),
  wasmComponent: await loadWasmComponent(),
  handlers: { EthSign: metamask_sign(address, undefined, key) },
});
await t3n.handshake();
const did = await t3n.authenticate(createEthAuthInput(address));
console.log("Connected to T3N sandbox as:", did.value);
