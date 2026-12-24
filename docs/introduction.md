# agentvetted

agentvetted checks AI agents on the open web. It verifies an agent's
[Web Bot Auth](https://datatracker.ietf.org/doc/draft-meunier-web-bot-auth-architecture/)
request signature (RFC 9421), checks its
[A2A Agent Card](https://a2a-protocol.org), and checks the agents that only
name themselves in `User-Agent` against their vendor's published addresses.

It never says an agent is "trusted". It reports typed evidence about what
it could and could not verify, and a [policy](policy.md) you write turns
that evidence into `allow`, `deny` or `ask`.

One Rust core, used from:

| You have | Use |
|---|---|
| A Rust server (axum, any tower stack) | [`agentvetted-tower`](rust.md#servers) |
| A Rust agent (reqwest) | [`agentvetted-client`](rust.md#agents) |
| A Python server (FastAPI) or agent (httpx) | [`agentvetted` on PyPI](python.md) |
| A Node server (Express, Hono) or agent (`fetch`) | [`agentvetted` on npm](node.md) |
| A terminal, a script or CI | [the CLI](cli.md) and the [GitHub Action](github-action.md) |

## Two ways in

**Servers** that agents call put the middleware in front of their routes.
Each request's signature is verified against the key the agent publishes on
its own site, unsigned requests that claim a known agent are checked
against that vendor's addresses, the policy decides, a denied agent gets
`403`, and the handler gets the verdict. See [Server middleware](middleware.md).

**Agents** send their requests through the client. It checks the target's
card by policy, refuses targets the policy denies, and signs every request
so servers can tell it apart from every other bot. See
[Signing your agent](signing.md).

## What it checks

- **Request signatures**: Web Bot Auth (`tag="web-bot-auth"`), `created`
  and `expires`, `@authority`, nonces, and the key from the signer's
  `/.well-known/http-message-signatures-directory`.
- **Agent Cards**: A2A 1.0 and 0.3.0 schemas, a reproducible SHA-256 of the
  card, every endpoint against the domains the agent claims, risky content
  (instruction-like text, look-alike characters, outside URLs), and signed
  cards (JWS over the JCS canonical card).
- **Claims**: `User-Agent` tokens for Googlebot, Bingbot, Applebot, OpenAI,
  Perplexity and Anthropic agents, checked by range list and reverse DNS.
  See [Claim check](claims.md).

Every result follows a frozen JSON format, described in
[Evidence and report schema](evidence.md) and versioned under
[Stability](stability.md).

## Status

Version 1.0.0, stable. Licensed MIT or Apache-2.0. Source, issues and
releases are on [GitHub](https://github.com/abdulhaseeb-dharwa/agentvetted).
API reference for each crate is on [docs.rs](https://docs.rs/agentvetted-tower).
