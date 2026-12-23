// A Hono server whose GET /rooms only lets signed agents in, and the demo
// agent that calls it. The same server and agent as the axum example.

import { readFileSync } from "node:fs";
import { Hono } from "hono";
import { getConnInfo } from "@hono/node-server/conninfo";
import { Signer, Verifier } from "agentvetted";
import { agentvetted, type AgentEnv } from "agentvetted/hono";

const POLICY = readFileSync(new URL("../policy.toml", import.meta.url), "utf8");

/** The demo agent's key, the same as the axum example's. Public on
 * purpose: never use it for real. A real server leaves out `keys` and lets
 * the verifier fetch each agent's keys from its Signature-Agent directory. */
export const DEMO_SIGNER = Signer.fromSeed(
  new Uint8Array(32).fill(42),
  "https://demo-agent.example/.well-known/http-message-signatures-directory",
);

/** The app, checking that signatures were made for `authority`. */
export function createApp(authority: string): Hono<AgentEnv> {
  const verifier = new Verifier(POLICY, { keys: DEMO_SIGNER.keyDirectory(), authority });
  const app = new Hono<AgentEnv>();
  app.use(agentvetted(verifier, { peer: (c) => getConnInfo(c).remote.address }));
  app.get("/rooms", (c) => c.json(c.get("verdict")));
  return app;
}
