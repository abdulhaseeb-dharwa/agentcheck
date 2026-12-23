// User-Agent claims: checked against vendor ranges, rated, spoofs refused.
// The same cases as the Python bindings' test_claims.py.

import { test } from "node:test";
import assert from "node:assert/strict";
import { Signer, Verifier } from "agentvetted";

const GOOGLE = '{"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]}';
const GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
const URL = "https://shop.example/";
const ALLOW_GOOGLEBOT = 'default = "deny"\n[[agent]]\nclaimed = "googlebot"\ndecision = "allow"';
const UA: [string, string][] = [["user-agent", GOOGLEBOT]];

const verifier = (policy: string) =>
  new Verifier(policy, { claims: true, ranges: { googlebot: GOOGLE }, reverseDns: false });

test("real Googlebot meets a claimed rule", async () => {
  const v = await verifier(ALLOW_GOOGLEBOT).verify("GET", URL, UA, "192.0.2.4");
  assert.deepEqual([v.decision, v.reason, v.rating], ["allow", "claimed_rule", "claimed_matched"]);
  assert.equal(v.claimed, "googlebot");
});

test("spoofed Googlebot is denied", async () => {
  const v = await verifier('default = "allow"').verify("GET", URL, UA, "203.0.113.4");
  assert.deepEqual([v.decision, v.reason, v.rating], ["deny", "claim_mismatch", "claimed_wrong"]);
});

test("an IPv4-mapped peer is the same address", async () => {
  const v = await verifier(ALLOW_GOOGLEBOT).verify("GET", URL, UA, "::ffff:192.0.2.4");
  assert.equal(v.rating, "claimed_matched");
});

test("no peer, a non-address peer or a browser is unknown", async () => {
  const check = verifier('default = "ask"');
  assert.equal((await check.verify("GET", URL, UA)).rating, "unknown");
  assert.equal((await check.verify("GET", URL, UA, "testclient")).rating, "unknown");
  const curl: [string, string][] = [["user-agent", "curl/8"]];
  assert.equal((await check.verify("GET", URL, curl, "192.0.2.4")).rating, "unknown");
});

test("signed requests are verified and claims are off by default", async () => {
  const signer = Signer.fromSeed(new Uint8Array(32).fill(8), "https://agent.example/keys");
  const check = new Verifier('default = "allow"', { keys: signer.keyDirectory() });
  let v = await check.verify("GET", URL, signer.sign("GET", URL), "203.0.113.4");
  assert.equal(v.rating, "verified");
  v = await check.verify("GET", URL, UA, "203.0.113.4");
  assert.deepEqual([v.decision, v.rating], ["allow", "unknown"]);
});
