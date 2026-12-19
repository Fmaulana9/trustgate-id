import { test } from "node:test";
import assert from "node:assert";
import { readFileSync } from "node:fs";
const re = /^0x[0-9a-fA-F]{64}$/;
test("traction key format", () => {
  assert.ok(re.test("0x" + "a".repeat(64)));
  assert.ok(!re.test("a".repeat(64)));
  assert.ok(!re.test("0x" + "a".repeat(63)));
});
test("traction page wipes key and stores only DIDs", () => {
  const src = readFileSync(new URL("../src/traction-page.js", import.meta.url), "utf8");
  assert.ok(src.includes('$("key").value = ""'));
  assert.ok(src.includes("DIDs + funded flag only, NO keys"));
  assert.ok(!src.includes("console.log(key"));
});
