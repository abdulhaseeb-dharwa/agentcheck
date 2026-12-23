# Claim check

Most agents don't sign their requests yet. Many still say who they are in
`User-Agent`, and anyone can copy that header. The claim check asks the one
question that header can't answer by itself: did this request come from an
address the named agent's vendor publishes?

## Ratings

Every request a server checks gets one rating:

| Rating | Meaning |
|---|---|
| `verified` | A Web Bot Auth signature verified. The claim is not checked. |
| `claimed_matched` | Unsigned, and the agent named in `User-Agent` sent from its vendor's addresses. |
| `claimed_wrong` | Unsigned, and the named agent's vendor does not publish this address: a spoof. Always denied. |
| `unknown` | No known agent named, no peer address, or no usable list. |

## How a claim is checked

1. `User-Agent` is read for known agents' tokens, as whole words with case
   ignored (`Googlebot`, not `NotGooglebot` or `Googlebot-Image`).
2. The peer address is looked up in the vendor's published range list.
3. For Googlebot, Bingbot and Applebot, reverse DNS is tried too: the PTR
   name must sit under the vendor's domain by whole labels and resolve back
   to the same address.

A match by either way is `claimed_matched`. A clear no from either is
`claimed_wrong`. Anything else is `unknown`.

Lists are refreshed every 24 hours. If refreshing keeps failing, the old
list is used for up to 7 days, then it is stale: a stale list makes a claim
`unknown`, never a match. The vendor's own `creationTime` is reported but
not used for staleness, since some vendors rarely regenerate their lists.

## Built-in agents

| Name | Token | Checked by |
|---|---|---|
| `googlebot` | `Googlebot` | Google's common crawlers list; reverse DNS `googlebot.com`, `google.com` |
| `bingbot` | `bingbot` | Bing's list; reverse DNS `search.msn.com` |
| `applebot` | `Applebot` | Apple's list; reverse DNS `applebot.apple.com` |
| `gptbot`, `chatgpt-user`, `oai-searchbot`, `oai-adsbot` | `GPTBot`, `ChatGPT-User`, `OAI-SearchBot`, `OAI-AdsBot` | OpenAI's list for each |
| `perplexitybot`, `perplexity-user` | `PerplexityBot`, `Perplexity-User` | Perplexity's list for each |
| `claudebot`, `claude-user`, `claude-searchbot` | `ClaudeBot`, `Claude-User`, `Claude-SearchBot` | Anthropic's shared list |

`ClaimChecker::with_agents` replaces the table.

## Servers

```rust
use agentvetted_tower::{AgentVettedLayer, ClaimChecker, Policy, RequestVerifier};
use axum::extract::ConnectInfo;
use std::net::SocketAddr;

let layer = AgentVettedLayer::new(RequestVerifier::new(), policy)
    .with_claims(ClaimChecker::new(), |ext, _| {
        ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip())
    });
// serve with app.into_make_service_with_connect_info::<SocketAddr>()
```

```python
from agentvetted.fastapi import AgentVerifier

check = AgentVerifier(policy, claims=True)  # peer = request.client.host
```

Behind a proxy or CDN, the peer address is the proxy's. Pass the address
the proxy sets, and only from proxies you trust.

## Policy

```toml
default = "deny"

[[agent]]
claimed = "googlebot"
decision = "allow"
```

A `claimed` rule matches only a `claimed_matched` request. It never
satisfies `require.signed_request`.

## Out of scope

Spotting unsigned bots that don't name themselves needs large-scale
traffic data, which this library doesn't have.
