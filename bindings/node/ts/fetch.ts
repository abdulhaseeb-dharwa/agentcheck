// A `fetch` that checks the target agent and signs what it sends.

import { Blocked, type CardChecker, type Signer } from "./index.js";

type Fetch = typeof fetch;

/** What `agentFetch` checks and sends with. */
export interface AgentFetchOptions {
  /** Check the target's card by policy first; throw `Blocked` on deny. */
  checker?: CardChecker;
  /** The `fetch` to send with (default the global one). */
  fetch?: Fetch;
}

function wrap(signer: Signer | null, options: AgentFetchOptions): Fetch {
  const send = options.fetch ?? globalThis.fetch;
  return async (input, init) => {
    const request = new Request(input, init);
    if (options.checker) {
      const verdict = await options.checker.check(request.url);
      if (!verdict.proceeds) throw new Blocked(request.url, verdict);
    }
    if (signer) {
      const signed = signer.sign(request.method, request.url, request.headers);
      for (const [name, value] of signed) request.headers.set(name, value);
    }
    return send(request);
  };
}

/**
 * A `fetch` that signs every request as `signer`, after checking the
 * target's card when a checker is given:
 *
 *     const get = agentFetch(Signer.fromJwk(jwk, "https://me.example"));
 *     await get("https://shop.example/rooms");
 *
 * `agentFetch.unsigned(options)` only checks targets and signs nothing.
 */
export const agentFetch = Object.assign(
  (signer: Signer, options: AgentFetchOptions = {}): Fetch => {
    if (!signer) {
      throw new TypeError(
        "agentFetch signs by default: pass a Signer, or use agentFetch.unsigned()",
      );
    }
    return wrap(signer, options);
  },
  {
    /** A `fetch` that only checks targets and signs nothing. */
    unsigned: (options: AgentFetchOptions = {}): Fetch => wrap(null, options),
  },
);
