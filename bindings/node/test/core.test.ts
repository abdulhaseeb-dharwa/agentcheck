// The native core: signing, verifying, policy and card checks. The same
// cases as the Python bindings' test_core.py.

import { test } from "node:test";
import assert from "node:assert/strict";
import { CardChecker, Signer, Verifier } from "agentvetted";

const AGENT = "https://agent.example/keys";
const URL = "https://shop.example/rooms";

const signer = () => Signer.fromSeed(new Uint8Array(32).fill(5), AGENT);
const verifier = (policy = 'default = "allow"') =>
  new Verifier(policy, { keys: signer().keyDirectory(), authority: "shop.example" });

test("signed request verifies", async () => {
  const verdict = await verifier().verify("GET", URL, signer().sign("GET", URL));
  assert.equal(verdict.decision, "allow");
  assert.equal(verdict.keyid, signer().keyid);
  assert.equal(verdict.evidence[0].status, "verified");
  assert.equal(verdict.rating, "verified");
});

test("changed path fails and is denied", async () => {
  const headers = signer().sign("GET", URL);
  const verdict = await verifier().verify("GET", "https://shop.example/admin", headers);
  assert.equal(verdict.decision, "deny");
  assert.equal(verdict.proceeds, false);
});

test("unsigned request is denied when signing is required", async () => {
  const verdict = await verifier("[require]\nsigned_request = true").verify("GET", URL, []);
  assert.equal(verdict.reason, "signed_request_required");
});

test("bad policy, short seed and bad header pair throw", async () => {
  assert.throws(() => new Verifier("default = 'maybe'"), { code: "InvalidArg" });
  assert.throws(() => Signer.fromSeed(new Uint8Array(5), AGENT), /32 bytes/);
  const bad = verifier().verify("GET", URL, [["only-a-name"]] as never);
  await assert.rejects(bad);
});

test("plain http target card is not present", async () => {
  const verdict = await new CardChecker('default = "ask"').check("http://127.0.0.1:9/");
  assert.equal(verdict.decision, "ask");
  assert.equal(verdict.evidence[0].status, "not_present");
});

test("the same seed gives the same key id as in Rust and Python", () => {
  // RFC 7638 thumbprint of the Ed25519 key for seed [5; 32].
  assert.equal(signer().keyid, "0YuCW4N9LKPsO0jPKKgDYo3H7HH2LkiT8YLuFGslZXI");
});
