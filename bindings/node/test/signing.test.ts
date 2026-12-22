// Key files from `agentvetted keygen`, and agentFetch signing by default.
// The same cases as the Python bindings' test_signing_kit.py.

import { test } from "node:test";
import assert from "node:assert/strict";
import { Blocked, CardChecker, Signer, agentFetch } from "agentvetted";

const AGENT = "https://agent.example";
const SEED = new Uint8Array(32).fill(7);
const JWK = JSON.stringify({
  kty: "OKP",
  crv: "Ed25519",
  d: Buffer.from(SEED).toString("base64url"),
});

function capture(): { fetch: typeof fetch; headers: () => Headers } {
  let seen = new Headers();
  return {
    fetch: async (input) => {
      seen = (input as Request).headers;
      return new Response(null, { status: 204 });
    },
    headers: () => seen,
  };
}

test("key file gives the same key as its seed", () => {
  assert.equal(Signer.fromJwk(JWK, AGENT).keyid, Signer.fromSeed(SEED, AGENT).keyid);
});

test("public or broken key file throws", () => {
  const pub = '{"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}';
  assert.throws(() => Signer.fromJwk(pub, AGENT), { code: "InvalidArg" });
  assert.throws(() => Signer.fromJwk("not json", AGENT), { code: "InvalidArg" });
});

test("agentFetch signs every request", async () => {
  const sink = capture();
  await agentFetch(Signer.fromJwk(JWK, AGENT), { fetch: sink.fetch })("https://shop.example/rooms");
  assert.equal(sink.headers().get("signature-agent"), 'sig1="https://agent.example/"');
  assert.ok(sink.headers().has("signature"));
});

test("agentFetch needs a signer unless asked not to sign", async () => {
  assert.throws(() => agentFetch(null as never), TypeError);
  const sink = capture();
  await agentFetch.unsigned({ fetch: sink.fetch })("https://shop.example/rooms");
  assert.equal(sink.headers().has("signature"), false);
});

test("a checker that denies the target blocks the request", async () => {
  const sink = capture();
  const checker = new CardChecker("[require]\nsigned_card = true");
  const send = agentFetch(Signer.fromSeed(SEED, AGENT), { checker, fetch: sink.fetch });
  await assert.rejects(send("http://127.0.0.1:9/rooms"), (err: Blocked) => {
    assert.ok(err instanceof Blocked);
    assert.equal(err.verdict.reason, "signed_card_required");
    return true;
  });
  assert.equal(sink.headers().has("signature"), false);
});
