// The Hono middleware, in process and with the peer address it is given.

import { test } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import { SIGNED_AGENTS_ONLY, Signer, Verifier, agentFetch } from "agentvetted";
import { agentvetted, type AgentEnv } from "agentvetted/hono";

const SIGNER = Signer.fromSeed(new Uint8Array(32).fill(6), "https://agent.example/keys");
const GOOGLE = '{"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]}';
const GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";

function app(verifier: Verifier, peer?: string) {
  const app = new Hono<AgentEnv>();
  app.use(agentvetted(verifier, { peer: () => peer }));
  app.get("/rooms", (c) => c.json({ keyid: c.get("verdict").keyid, rating: c.get("verdict").rating }));
  return app;
}

const signed = () =>
  app(new Verifier(SIGNED_AGENTS_ONLY, { keys: SIGNER.keyDirectory(), authority: "hono.test" }));

test("signed agent gets in", async () => {
  const res = await agentFetch(SIGNER, { fetch: signed().fetch as typeof fetch })(
    "http://hono.test/rooms",
  );
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { keyid: SIGNER.keyid, rating: "verified" });
});

test("unsigned request and wrong authority get 403", async () => {
  assert.equal((await signed().request("http://hono.test/rooms")).status, 403);
  const headers = SIGNER.sign("GET", "http://other.test/rooms");
  const res = await signed().request("http://hono.test/rooms", { headers });
  assert.equal(res.status, 403);
});

test("claims use the peer the options give", async () => {
  const options = { claims: true, ranges: { googlebot: GOOGLE }, reverseDns: false };
  const check = new Verifier('default = "allow"', options);
  const headers = { "user-agent": GOOGLEBOT };
  const real = await app(check, "192.0.2.4").request("http://hono.test/rooms", { headers });
  assert.equal((await real.json()).rating, "claimed_matched");
  const spoof = await app(check, "203.0.113.4").request("http://hono.test/rooms", { headers });
  assert.equal(spoof.status, 403);
});
