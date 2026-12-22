// Express middleware that only lets agents the policy allows through.
//
//     import express from "express";
//     import { Verifier, SIGNED_AGENTS_ONLY } from "agentvetted";
//     import { agentvetted } from "agentvetted/express";
//
//     const app = express();
//     app.use(agentvetted(new Verifier(SIGNED_AGENTS_ONLY)));
//     app.get("/rooms", (req, res) => res.json({ agent: req.verdict?.keyid }));

import type { NextFunction, Request, RequestHandler, Response } from "express";
import type { Verdict, Verifier } from "./index.js";

declare global {
  namespace Express {
    interface Request {
      /** What agentvetted's policy decided about the calling agent. */
      verdict?: Verdict;
    }
  }
}

function headerPairs(raw: string[]): [string, string][] {
  const pairs: [string, string][] = [];
  for (let i = 0; i + 1 < raw.length; i += 2) pairs.push([raw[i], raw[i + 1]]);
  return pairs;
}

/**
 * Verifies each request (and, with `claims`, the agent an unsigned request
 * names in `User-Agent`), answers 403 when the policy denies, and puts the
 * `Verdict` on `req.verdict` otherwise. The peer is `req.ip`: behind a
 * proxy, set Express's `trust proxy` to the proxies you trust.
 */
export function agentvetted(verifier: Verifier): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    const url = `${req.protocol}://${req.get("host") ?? ""}${req.originalUrl}`;
    verifier
      .verify(req.method, url, headerPairs(req.rawHeaders), req.ip)
      .then((verdict) => {
        if (!verdict.proceeds) {
          res.status(403).end();
          return;
        }
        req.verdict = verdict;
        next();
      })
      .catch(next);
  };
}
