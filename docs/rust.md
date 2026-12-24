# Rust

Two crates cover both sides of a call: `agentvetted-tower` for servers and
`agentvetted-client` for agents. Full API reference is on docs.rs:
[agentvetted-tower](https://docs.rs/agentvetted-tower),
[agentvetted-client](https://docs.rs/agentvetted-client).

```sh
cargo add agentvetted-tower agentvetted-client
```

## Servers

`AgentVettedLayer` is a tower layer. For each request it verifies the Web
Bot Auth signature (fetching and caching the signer's key directory,
remembering nonces), applies the [policy](policy.md), answers `403` when
the policy denies, and otherwise puts the `Verdict` in the request's
extensions.

```rust
use agentvetted_tower::{AgentVettedLayer, Decision, Policy, RequestVerifier, Verdict};
use axum::{routing::get, Extension, Router};

let policy = Policy::parse(&std::fs::read_to_string("policy.toml")?)?;
let verifier = RequestVerifier::new().expect_authority("shop.example");
let app = Router::new()
    .route("/rooms", get(rooms))
    .layer(AgentVettedLayer::new(verifier, policy));

async fn rooms(Extension(verdict): Extension<Verdict>) -> String {
    match verdict.decision {
        Decision::Ask => "ask a person first".into(),
        _ => format!("hello {}", verdict.operator.as_deref().unwrap_or("agent")),
    }
}
```

`RequestVerifier` options:

| Method | What it does |
|---|---|
| `new()` | Fetch keys from each signer's `Signature-Agent` directory (HTTPS, cached 10 minutes) |
| `with_keys(RequestKeys)` | Verify with these keys only, fetch nothing; for tests and fixed partners |
| `without_key_fetch()` | Never fetch; without trusted keys every signature is `key_unavailable` |
| `expect_authority("host[:port]")` | Fail signatures made for another host |
| `without_nonces()` | Don't remember nonces (replay protection off) |

An `ask` verdict passes through: the handler decides what to do with it.

### Unsigned agents that name themselves

`with_claims` checks the agent an unsigned request names in `User-Agent`
against its vendor's published addresses. Give it a way to find the peer
address:

```rust
use agentvetted_tower::ClaimChecker;
use axum::extract::ConnectInfo;
use std::net::SocketAddr;

let layer = AgentVettedLayer::new(RequestVerifier::new(), policy)
    .with_claims(ClaimChecker::new(), |ext, _headers| {
        ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip())
    });
// axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
```

Behind a proxy, read the address the proxy sets from the headers instead,
and only from proxies you trust. See [Claim check](claims.md).

## Agents

`AgentMiddleware` is a `reqwest-middleware` layer. It signs every request
and, with `.checking(...)`, checks the target's card first.

```rust
use agentvetted_client::{AgentKey, AgentMiddleware, CardChecker, Policy, Signer};

let key = AgentKey::from_jwk(&std::fs::read_to_string("agent-key.jwk")?)?;
let signer = Signer::from_key(key, "https://agent.example".parse()?)?;
let checker = CardChecker::new(Policy::parse(r#"default = "allow""#)?);

let client = reqwest_middleware::ClientBuilder::new(reqwest::Client::new())
    .with(AgentMiddleware::new(signer).checking(checker))
    .build();
let rooms = client.get("https://shop.example/rooms").send().await?;
```

- A target the policy denies fails with `ClientError::Blocked` (inside
  `reqwest_middleware::Error::Middleware`); nothing is sent.
- `CardChecker` fetches `/.well-known/agent-card.json` at the target's
  origin and caches the verdict per origin for 10 minutes. Share one.
- `AgentMiddleware::unsigned()` sends unsigned requests, on purpose.
- `Signer::with_validity(Duration)` changes how long a signature is valid
  (default 5 minutes).

### Any other HTTP client

With `default-features = false` there is no reqwest. Sign and check plain
`http::Request`s yourself:

```rust
use agentvetted_client::{sign, CardChecker, Signer};

let verdict = checker.check(request.uri()).await;
if verdict.proceeds() {
    sign(&mut request, &signer)?;   // adds Signature, Signature-Input, Signature-Agent
}
```

## Making a key

`agentvetted keygen` writes the key file `AgentKey::from_jwk` reads. In
code, `AgentKey::generate()` makes one and `key.private_jwk()` returns it
for you to store. Publish the public half with `signer.key_directory()` or
`agentvetted publish`. The whole flow is in [Signing your agent](signing.md).

## Runnable example

[`examples/axum`](https://github.com/abdulhaseeb-dharwa/agentvetted/tree/main/examples/axum)
is a server behind the layer and a demo agent that gets into it.
