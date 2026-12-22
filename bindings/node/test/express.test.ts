// The Express middleware and agentFetch, end to end over a real socket.

import { after, test } from "node:test";
import assert from "node:assert/strict";
import express from "express";
import { SIGNED_AGENTS_ONLY, Signer, Verifier, agentFetch } from "agentvetted";
import { agentvetted } from "agentvetted/express";
import { serve } from "./serve.js";

const SIGNER = Signer.fromSeed(new Uint8Array(32).fill(6), "https://agent.example/keys");

const { url, server } = await serve((authority) => {
  const app = express();
  const options = { keys: SIGNER.keyDirectory(), authority };
  app.use(agentvetted(new Verifier(SIGNED_AGENTS_ONLY, options)));
  app.get("/rooms", (req, res) => {
    res.json({ decision: req.verdict?.decision, keyid: req.verdict?.keyid });
  });
  return app;
});
after(() => server.close());

test("signed agent gets in", async () => {
  const res = await agentFetch(SIGNER)(`${url}/rooms`);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { decision: "allow", keyid: SIGNER.keyid });
});

test("unsigned request gets 403", async () => {
  assert.equal((await fetch(`${url}/rooms`)).status, 403);
});

test("replayed signature gets 403", async () => {
  const headers = SIGNER.sign("GET", `${url}/rooms`);
  assert.equal((await fetch(`${url}/rooms`, { headers })).status, 200);
  assert.equal((await fetch(`${url}/rooms`, { headers })).status, 403);
});

test("signature for another path gets 403", async () => {
  const headers = SIGNER.sign("GET", `${url}/other`);
  assert.equal((await fetch(`${url}/rooms`, { headers })).status, 403);
});
