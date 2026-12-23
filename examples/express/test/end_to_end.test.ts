// The signed demo agent gets in over a real socket; unsigned requests and
// signatures for another path do not.

import { after, test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { agentFetch } from "agentvetted";
import { DEMO_SIGNER, createApp } from "../app.js";

const server = createServer();
await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
const authority = `127.0.0.1:${(server.address() as AddressInfo).port}`;
server.on("request", createApp(authority));
const url = `http://${authority}/rooms`;
after(() => server.close());

test("signed agent is let in", async () => {
  const res = await agentFetch(DEMO_SIGNER)(url);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).rating, "verified");
});

test("unsigned request is refused", async () => {
  assert.equal((await fetch(url)).status, 403);
});

test("signature for another path is refused", async () => {
  const headers = DEMO_SIGNER.sign("GET", url.replace("/rooms", "/other"));
  assert.equal((await fetch(url, { headers })).status, 403);
});
