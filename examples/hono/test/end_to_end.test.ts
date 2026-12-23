// The signed demo agent gets in over a real socket; unsigned and replayed
// requests do not.

import { after, test } from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { serve } from "@hono/node-server";
import { agentFetch } from "agentvetted";
import { DEMO_SIGNER, createApp } from "../app.js";

// Bind first, then build the app for the port the system picked.
let app = createApp("127.0.0.1:0");
const server = serve({ fetch: (req, env) => app.fetch(req, env), hostname: "127.0.0.1", port: 0 });
await new Promise((done) => server.once("listening", done));
const authority = `127.0.0.1:${(server.address() as AddressInfo).port}`;
app = createApp(authority);
const url = `http://${authority}/rooms`;
after(() => server.close());

test("signed agent is let in", async () => {
  const res = await agentFetch(DEMO_SIGNER)(url);
  assert.equal(res.status, 200);
  const verdict = await res.json();
  assert.equal(verdict.decision, "allow");
  assert.equal(verdict.rating, "verified");
  assert.equal(verdict.keyid, DEMO_SIGNER.keyid);
});

test("unsigned request is refused", async () => {
  assert.equal((await fetch(url)).status, 403);
});

test("replayed signature is refused", async () => {
  const headers = DEMO_SIGNER.sign("GET", url);
  assert.equal((await fetch(url, { headers })).status, 200);
  assert.equal((await fetch(url, { headers })).status, 403);
});
