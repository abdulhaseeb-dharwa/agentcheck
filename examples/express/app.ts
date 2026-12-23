// An Express server whose GET /rooms only lets signed agents in. The same
// server as the axum and Hono examples; call it with the Hono example's
// agent: node ../hono/dist/call.js http://127.0.0.1:8080/rooms

import { readFileSync } from "node:fs";
import express, { type Express } from "express";
import { Signer, Verifier } from "agentvetted";
import { agentvetted } from "agentvetted/express";

const POLICY = readFileSync(new URL("../policy.toml", import.meta.url), "utf8");

/** The demo agent's key, the same as the other examples'. Public on purpose. */
export const DEMO_SIGNER = Signer.fromSeed(
  new Uint8Array(32).fill(42),
  "https://demo-agent.example/.well-known/http-message-signatures-directory",
);

/** The app, checking that signatures were made for `authority`. */
export function createApp(authority: string): Express {
  const verifier = new Verifier(POLICY, { keys: DEMO_SIGNER.keyDirectory(), authority });
  const app = express();
  app.use(agentvetted(verifier));
  app.get("/rooms", (req, res) => {
    res.json(req.verdict);
  });
  return app;
}
