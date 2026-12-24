# Node and TypeScript

The `agentvetted` npm package wraps the Rust core with napi-rs. It has a
signing `fetch` for agents and Express and Hono middleware for servers.

```sh
npm install agentvetted
```

Node 20 or later, ES modules, types included. Prebuilt binaries for
Linux x64, macOS (arm64 and x64) and Windows x64.

## Servers: Hono

```ts
import { Hono } from "hono";
import { SIGNED_AGENTS_ONLY, Verifier } from "agentvetted";
import { agentvetted, type AgentEnv } from "agentvetted/hono";

const app = new Hono<AgentEnv>();
app.use(agentvetted(new Verifier(SIGNED_AGENTS_ONLY)));
app.get("/rooms", (c) => c.json({ agent: c.get("verdict").keyid }));
```

For claim checks, tell the middleware how to find the peer address. On
Node:

```ts
import { getConnInfo } from "@hono/node-server/conninfo";

app.use(agentvetted(new Verifier(policy, { claims: true }), {
  peer: (c) => getConnInfo(c).remote.address,
}));
```

## Servers: Express

```ts
import express from "express";
import { readFileSync } from "node:fs";
import { Verifier } from "agentvetted";
import { agentvetted } from "agentvetted/express";

const policy = readFileSync("policy.toml", "utf8");
const app = express();
app.use(agentvetted(new Verifier(policy, { authority: "shop.example" })));
app.get("/rooms", (req, res) => {
  if (req.verdict?.decision === "ask") return res.status(202).send("needs a person");
  res.json({ operator: req.verdict?.operator });
});
```

Express passes `req.ip` as the peer. Behind a proxy, set Express's
`trust proxy` to the proxies you trust.

Both middlewares answer `403` when the policy denies, and otherwise put the
`Verdict` on `c.get("verdict")` (Hono) or `req.verdict` (Express).

## Verifier options

`new Verifier(policy?, options?)`. Without a policy everyone is denied.

| Option | Default | Meaning |
|---|---|---|
| `keys` | none | A key directory (JSON) to trust instead of fetching keys |
| `fetchKeys` | `true` | Fetch each signer's `Signature-Agent` key directory |
| `authority` | none | The host (and port) signatures must be made for |
| `claims` | `false` | Check the agent an unsigned request names in `User-Agent` |
| `ranges` | none | `{ agentName: rangeListJson }`, used instead of fetching |
| `reverseDns` | `true` | Confirm claims by forward-confirmed reverse DNS |

Keep one `Verifier` per app: it caches keys, range lists and DNS answers,
and remembers nonces. `verifier.verify(method, url, headers, peer?)` returns
a `Promise<Verdict>` if you want to call it yourself.

## Agents: `agentFetch`

```ts
import { readFileSync } from "node:fs";
import { Blocked, CardChecker, Signer, agentFetch } from "agentvetted";

const signer = Signer.fromJwk(readFileSync("agent-key.jwk", "utf8"), "https://agent.example");
const send = agentFetch(signer, { checker: new CardChecker('default = "allow"') });

try {
  const res = await send("https://shop.example/rooms");
} catch (err) {
  if (err instanceof Blocked) console.log("not calling", err.target, err.verdict.reason);
  else throw err;
}
```

`agentFetch` returns a function with the same shape as `fetch`. Options:
`checker` (a `CardChecker`; throw `Blocked` on deny) and `fetch` (the
`fetch` to send with, default the global one). `agentFetch.unsigned(options)`
checks targets and signs nothing, on purpose.

## The classes

| Export | Use |
|---|---|
| `Signer.fromJwk(jwk, agent, validitySecs?)` | A signer for the file `agentvetted keygen` wrote |
| `Signer.fromSeed(seed, agent, validitySecs?)` | A signer for a 32-byte Ed25519 seed |
| `signer.sign(method, url, headers?)` | The `[name, value]` signature headers to add |
| `signer.keyDirectory()` | The public key directory JSON to serve |
| `signer.keyid` | The key id sent with each signature |
| `new CardChecker(policy?)` | `await checker.check(url)` gives the target's `Verdict`, cached 10 minutes per origin |
| `Verdict` | `decision`, `reason`, `keyid`, `operator`, `claimed`, `rating`, `evidence`, `proceeds` (see [Python](python.md#the-classes-underneath) for meanings) |
| `Blocked` | Error with `target` and `verdict` |
| `SIGNED_AGENTS_ONLY` | The policy that lets in any agent whose signature verifies |
| `version` | The native core's version |

## Runnable examples

[`examples/hono`](https://github.com/abdulhaseeb-dharwa/agentvetted/tree/main/examples/hono)
(server and a TypeScript demo agent) and
[`examples/express`](https://github.com/abdulhaseeb-dharwa/agentvetted/tree/main/examples/express).
