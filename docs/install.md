# Install

All packages are version 1.0.1 and share one Rust core.

## Rust

Pick the crate for your side of the call:

```sh
cargo add agentvetted-tower     # servers: tower layer, works with axum
cargo add agentvetted-client    # agents: signing, card checks, reqwest-middleware
```

`agentvetted-client` turns on its `reqwest` feature by default. Without it
(`default-features = false`) you still get `sign` and `CardChecker` on
plain `http::Request`s, for any HTTP client.

The lower-level crates are published too, for when you want one check on
its own:

| Crate | Job |
|---|---|
| `agentvetted-core` | Evidence, finding and rating types |
| `agentvetted-fetch` | HTTPS fetcher with SSRF defences, DNS TXT lookups |
| `agentvetted-card` | A2A schema validation, normalized view, JCS SHA-256 |
| `agentvetted-origin` | Per-host origin binding against claimed domains |
| `agentvetted-lint` | Content flags on card text |
| `agentvetted-sig` | Card signatures (JWS) and request signatures (RFC 9421) |
| `agentvetted-claim` | Known agents, `User-Agent` matching, range lists |
| `agentvetted-inspect` | The checks that fetch, with caching |
| `agentvetted-policy` | The TOML policy |

Minimum Rust version: 1.95.

## CLI

```sh
cargo install agentvetted
agentvetted --version
```

## Python

```sh
pip install "agentvetted[fastapi]"   # servers
pip install "agentvetted[httpx]"     # agents
```

Wheels are built for Linux, macOS and Windows, one `abi3` wheel per
platform for Python 3.9 and later. FastAPI and httpx are only imported by
`agentvetted.fastapi` and `agentvetted.httpx`; plain `pip install agentvetted`
gives you `Verifier`, `Signer` and `CardChecker` with no web framework.

## Node and TypeScript

```sh
npm install agentvetted
```

Node 20 or later, ES modules, types included. npm installs the prebuilt
native binary for your platform: `linux-x64-gnu`, `darwin-arm64`,
`darwin-x64` or `win32-x64-msvc`. Express (4.18+) and Hono (4+) are
optional peer dependencies. Deno, Bun and edge runtimes are not supported
yet.

## GitHub Action

No install: reference it in a workflow. See [GitHub Action](github-action.md).

## From source

```sh
git clone https://github.com/abdulhaseeb-dharwa/agentvetted
cd agentvetted
cargo install --path crates/agentvetted
```

The Python and Node packages build with maturin and napi-rs; their steps
are in [`bindings/python`](https://github.com/abdulhaseeb-dharwa/agentvetted/tree/main/bindings/python)
and [`bindings/node`](https://github.com/abdulhaseeb-dharwa/agentvetted/tree/main/bindings/node).
