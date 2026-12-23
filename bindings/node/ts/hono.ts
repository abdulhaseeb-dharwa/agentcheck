// Hono middleware that only lets agents the policy allows through.
//
//     import { Hono } from "hono";
//     import { Verifier, SIGNED_AGENTS_ONLY } from "agentvetted";
//     import { agentvetted, type AgentEnv } from "agentvetted/hono";
//
//     const app = new Hono<AgentEnv>();
//     app.use(agentvetted(new Verifier(SIGNED_AGENTS_ONLY)));
//     app.get("/rooms", (c) => c.json({ agent: c.get("verdict").keyid }));

import type { Context, MiddlewareHandler } from "hono";
import type { Verdict, Verifier } from "./index.js";

/** The variables the middleware sets: `c.get("verdict")`. */
export interface AgentEnv {
  Variables: { verdict: Verdict };
}

/** How the middleware finds the caller's address. */
export interface HonoOptions {
  /**
   * The peer address, for claim checks. It depends on the runtime: on
   * Node, `(c) => getConnInfo(c).remote.address` from
   * `@hono/node-server/conninfo`. Without it, claims rate `unknown`.
   */
  peer?: (c: Context) => string | undefined;
}

/**
 * Verifies each request (and, with `claims`, the agent an unsigned request
 * names in `User-Agent`), answers 403 when the policy denies, and sets the
 * `Verdict` as `c.get("verdict")` otherwise.
 */
export function agentvetted(
  verifier: Verifier,
  options: HonoOptions = {},
): MiddlewareHandler<AgentEnv> {
  return async (c, next) => {
    const peer = options.peer?.(c);
    const verdict = await verifier.verify(c.req.method, c.req.url, c.req.raw.headers, peer);
    if (!verdict.proceeds) return c.body(null, 403);
    c.set("verdict", verdict);
    await next();
  };
}
