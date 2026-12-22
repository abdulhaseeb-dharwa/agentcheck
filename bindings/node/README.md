# agentcheck for Node and TypeScript

The agentcheck Rust core as an npm package, built with napi-rs. Node 20 or
later; ES modules; types included.

- Agents: `agentFetch(signer, { checker })` is a `fetch` that checks the
  target's card by policy (throwing `Blocked` on deny) and signs every
  request with Web Bot Auth. `agentFetch.unsigned()` signs nothing, on
  purpose.
- Servers: `agentcheck(verifier)` from `agentcheck/express` or
  `agentcheck/hono`. It answers 403 when the policy denies and otherwise
  puts the `Verdict` on `req.verdict` (Express) or `c.get("verdict")` (Hono).

```ts
import { CardChecker, Signer, agentFetch } from "agentcheck";

const signer = Signer.fromJwk(readFileSync("agent-key.jwk", "utf8"), "https://me.example");
const send = agentFetch(signer, { checker: new CardChecker(policy) });
await send("https://shop.example/rooms");
```

```ts
import { Hono } from "hono";
import { SIGNED_AGENTS_ONLY, Verifier } from "agentcheck";
import { agentcheck, type AgentEnv } from "agentcheck/hono";

const app = new Hono<AgentEnv>();
app.use(agentcheck(new Verifier(SIGNED_AGENTS_ONLY)));
app.get("/rooms", (c) => c.json({ agent: c.get("verdict").keyid }));
```

`new Verifier(policy, { claims: true })` also checks unsigned agents'
`User-Agent` claims; give the Hono middleware a `peer` option (on Node,
`getConnInfo(c).remote.address`). Express uses `req.ip`.

## Build and test locally

Needs Rust and Node 20+.

```sh
npm ci --ignore-scripts
npm run build:native   # cargo build, then agentcheck.<platform>.node
npm test               # TypeScript build and node:test
```

The package loads `agentcheck.<platform>.node` from its folder, else the
platform package `agentcheck-<platform>` (`linux-x64-gnu`, `darwin-arm64`,
`darwin-x64`, `win32-x64-msvc`; layouts in `npm/`). CI builds all four and
uploads them as artifacts. The release workflow publishes each platform
package first, then this package with them added as `optionalDependencies`
(see [releasing](../../docs/releasing.md)).

This crate is its own Cargo workspace, so `cargo test --workspace` at the
repository root never needs Node. Deno, Bun and edge runtimes are not
supported yet.
