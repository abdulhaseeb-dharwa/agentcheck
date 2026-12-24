# Server middleware

Put agentvetted in front of the routes agents call. The middleware is the
same in every language: one Rust core does the checks.

| Stack | Middleware | Where the verdict goes |
|---|---|---|
| axum, any tower stack | `AgentVettedLayer` ([Rust](rust.md#servers)) | `Extension<Verdict>` |
| FastAPI | `verify_agent` or `AgentVerifier(policy)` ([Python](python.md#servers-fastapi)) | the dependency's return value |
| Express | `agentvetted(verifier)` from `agentvetted/express` ([Node](node.md#servers-express)) | `req.verdict` |
| Hono | `agentvetted(verifier, { peer })` from `agentvetted/hono` ([Node](node.md#servers-hono)) | `c.get("verdict")` |

## What happens to each request

1. **Signature.** When the request carries a Web Bot Auth signature, it is
   checked: the `web-bot-auth` tag, `created` and `expires`, `@authority`
   (when you set an authority), the nonce (a replay fails), and the key.
   The key comes from the signer's
   `/.well-known/http-message-signatures-directory`, fetched over HTTPS
   and cached for 10 minutes, unless you gave fixed keys.
2. **Claim.** With claims on, an unsigned request that names a known agent
   in `User-Agent` is checked against that vendor's published addresses.
   See [Claim check](claims.md).
3. **Rating.** The request gets one rating: `verified`, `claimed_matched`,
   `claimed_wrong` or `unknown`.
4. **Policy.** The [policy](policy.md) decides `allow`, `deny` or `ask`.
5. **Answer.** `deny` is answered with `403` and an empty body; the handler
   never runs. `allow` and `ask` reach the handler with the verdict.

## Choosing a policy

- To start, let in every agent that signs:
  `SIGNED_AGENTS_ONLY` in Python and Node, or `default = "allow"` with
  `require.signed_request = true` in Rust.
- With no policy at all, everyone is denied. That is on purpose.
- Use `ask` for routes where a person should confirm, such as a payment,
  and act on `verdict.decision == "ask"` in the handler.

## Set the authority

A signature covers the host it was made for (`@authority`). Set the host
(and port, unless 443) your server is reached at, so a signature made for
another site is refused:

- Rust: `RequestVerifier::new().expect_authority("shop.example")`
- Python: `AgentVerifier(policy, authority="shop.example")`
- Node: `new Verifier(policy, { authority: "shop.example" })`

## Behind a proxy or CDN

Claim checks need the address the request really came from. Behind a proxy
that address is the proxy's, so pass the address the proxy sets, and only
from proxies you trust:

- Rust: read it from the headers in the `with_claims` closure.
- Python: run uvicorn with `--proxy-headers` and `--forwarded-allow-ips`.
- Express: set `trust proxy`. Hono: return it from the `peer` option.

Signature checks don't depend on the address, so they work behind any
proxy that passes the signature headers through unchanged.

## Keep one verifier per app

The verifier holds the key cache, the range lists, DNS answers and the
nonce store. Build it once at startup and share it; building one per
request refetches keys and forgets nonces.

## Testing without the network

Give the verifier a fixed key directory and turn off fetching:
`with_keys` in Rust, `keys=` and `fetch_keys=False` in Python, `keys` and
`fetchKeys: false` in Node. A test signer made from a fixed seed gives you
the matching key directory with `key_directory()`. The
[examples](https://github.com/abdulhaseeb-dharwa/agentvetted/tree/main/examples)
do exactly this with a demo key that is public on purpose.

## What it does not do

Spotting unsigned bots that don't name themselves needs large-scale traffic
data. Pair agentvetted with your CDN's bot tools for that.
