# agentvetted

agentvetted inspects an AI agent by its A2A Agent Card and returns typed
evidence about it. It never says an agent is "trusted"; it reports what it
could and could not verify.

**Docs: [abdulhaseeb-dharwa.github.io/agentvetted](https://abdulhaseeb-dharwa.github.io/agentvetted/)**
(install and usage for Rust, Python, Node, the CLI and the Action).

**Status: v1.0.1 (stable).** The JSON report format is frozen and
published as a [JSON Schema](schema/v1.json), and SemVer applies from here:
see [stability](docs/stability.md). Fetch a card safely, validate it
against a pinned A2A schema, hash it reproducibly, check that the card and
each endpoint sit inside the claimed domains, flag risky content, verify
signed cards (JWS) and verify Web Bot Auth signatures on HTTP requests. Since
0.4, embed it: a tower layer and a FastAPI dependency let only the agents a
policy allows into a server, and a client signs an agent's requests and
checks the other agent's card before talking to it. Since 0.5, check cards
in CI with the [GitHub Action](#github-action) (with SARIF for code
scanning) and in a browser with the [demo page](#browser-demo). Since 0.6,
`agentvetted keygen` and `agentvetted publish` give an agent a key and a
published key directory, and the clients sign by default: see the
[signing guide](docs/signing.md). Since 0.7, an unsigned request that names
a known agent in `User-Agent` (Googlebot, ChatGPT-User, ClaudeBot and
others) is checked against that vendor's published addresses, and every
request gets a rating: see the [claim check](docs/claims.md). Since 0.8,
Node and TypeScript get the same client and middleware: a signing `fetch`,
and Express and Hono middleware (see [`bindings/node`](bindings/node)).

## Two ways to use it

- **Servers** add `agentvetted-tower` (axum, any tower stack),
  `agentvetted.fastapi.verify_agent` (Python) or the Express or Hono
  middleware from `agentvetted/express` and `agentvetted/hono` (Node). Each request's signature is
  verified, a [policy](#policy) decides allow, deny or ask, denied agents get
  403, and the handler gets the verdict.
- **Agents** call through `agentvetted-client` (a `reqwest-middleware`
  layer), `agentvetted.httpx.AgentAuth` (Python) or `agentFetch` (Node). It checks the target's
  card by policy, refuses targets the policy denies, and signs each request
  (unless built unsigned, on purpose).

Runnable examples: [`examples/axum`](examples/axum),
[`examples/fastapi`](examples/fastapi), [`examples/hono`](examples/hono) and
[`examples/express`](examples/express). They share one demo agent: a Rust,
Python or TypeScript agent gets into any of the servers.

## Policy

A small TOML file. Anything not allowed is denied, including when `default`
is left out.

```toml
default = "ask"             # when no rule matches: allow, deny or ask
on_warning = "deny"         # optional: when any evidence is a warning

[require]
signed_request = true       # a verified Web Bot Auth signature
signed_card = false         # a verified card signature (client side)

[[agent]]
operator = "example.com"    # signer's key directory host, subdomains included
decision = "allow"

[[agent]]
keyid = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"
decision = "deny"

[[agent]]
claimed = "googlebot"       # unsigned, but its User-Agent claim matched
decision = "allow"
```

Failed or expired evidence is always denied, and so is a spoofed
`User-Agent` claim. Then `require`, then `keyid` rules, then `operator`
rules, then `claimed` rules (each in file order), then `on_warning`, then
`default`. The operator is only known when the signature verified with keys
fetched from that host's key directory (servers), or when the target was
reached over HTTPS (agents). See [`examples/policies`](examples/policies).

## Usage

```sh
agentvetted card https://agent.example.com/.well-known/agent-card.json
agentvetted card --file card.json --json
agentvetted card --file card.json --strict --schema 0.3.0
agentvetted card https://agent.acme.com/.well-known/agent-card.json --domain acme.com
agentvetted card <url> --domain acme.com --challenge TOKEN:VALUE
agentvetted card --file card.json --keys jwks.json
agentvetted card --file card.json --sarif agentvetted.sarif
agentvetted request --from request.http --authority shop.example
agentvetted request --from request.http --peer 66.249.66.1
agentvetted claim --user-agent "Mozilla/5.0 (compatible; Googlebot/2.1)" --ip 66.249.66.1
agentvetted keygen --out agent-key.jwk
agentvetted publish --key agent-key.jwk --out public
agentvetted publish --key agent-key.jwk --check https://agent.example
```

`--domain acme.com` covers `acme.com` and every name under it, by whole labels,
so `api.acme.com` matches and `notacme.com` or `acme.com.evil.net` don't.
Without `--domain`, the claimed domain comes from `provider.url` (skipped on
shared sites such as github.com), then the card's host, and a host outside it
is a warning. A host outside a domain you
pass is a failure. `--challenge` proves a host by a file at
`/.well-known/agentmesh-challenge/<token>` or a TXT record at
`_agentmesh-challenge.<host>` holding the value.

Card signatures: each JWS in the card's `signatures` is checked over the JCS
canonical card (A2A section 8.4). Only `EdDSA` and `ES256` are checked; any
other algorithm is an `unsupported_algorithm` warning (never verified), `none`
is a failure, only the protected header is read, and `kid` is required. Keys come from
`--keys <jwks.json>`, or from the signature's `jku` (HTTPS, no redirects,
64 KiB), whose host must be inside the claimed domains. A card with no
signatures reports `not_signed`, which is not a failure. `--no-key-fetch`
keeps a run offline. When no key could be found, `key_unavailable` says why
(for example a failed fetch or a key set with no usable keys).

Request signatures: `agentvetted request` reads a captured request (request
line, headers, blank line, body) and checks its Web Bot Auth signature
(RFC 9421, `tag="web-bot-auth"`): `created`, `expires` (24 h at most without
a warning), `@authority` against `--authority`, and the key, from `--keys` or
the signer's `/.well-known/http-message-signatures-directory`.

Claim check: `agentvetted claim` checks the agent a `User-Agent` names
against its vendor's published range list, and by forward-confirmed reverse
DNS where the vendor documents it. It prints the rating (`claimed and
matched`, `claimed but wrong`, `unknown`) and exits 1 on a spoofed claim.
`--ranges <file>` uses a saved list instead of fetching, and
`--no-reverse-dns` skips DNS. `agentvetted request --peer <ip>` does the same
for an unsigned captured request.

Signing kit: `agentvetted keygen` writes a new Ed25519 private key as a JWK
(never over an existing file, owner-only on Unix, never printed).
`agentvetted publish --out <dir>` writes the public key directory at
`<dir>/.well-known/http-message-signatures-directory`, and `--check <url>`
signs a request with the key and verifies it against the live directory the
way a server would, failing unless it verifies. The
[signing guide](docs/signing.md) walks through it.

`--sarif <path>` also writes the findings as a SARIF 2.1.0 log for
code-scanning views: one result per finding and per failed or warning piece
of evidence, with its rule (`schema`, `content_flag/instruction_like_text`,
`endpoint_origin_control/outside_claimed_domains` and so on), its level and
the line its JSON Pointer points at in the card.

| Exit code | Meaning |
|---|---|
| 0 | No failures (warnings allowed unless `--strict`) |
| 1 | A check failed |
| 2 | Warnings only, with `--strict` |
| 3 | Fetch, input or usage error |

## GitHub Action

The action at the root of this repository builds the CLI from its own
source (cached between runs), checks a card file or URL, writes SARIF and
fails the step on an invalid card or a host outside the domains you give.
It is on the Marketplace as
[agentvetted card check](https://github.com/marketplace/actions/agentvetted-card-check).
Details in [docs/github-action.md](docs/github-action.md).

```yaml
- uses: actions/checkout@v4
- uses: abdulhaseeb-dharwa/agentvetted@v1.0.0
  with:
    card: public/.well-known/agent-card.json  # or an https:// URL
    domain: acme.com
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: agentvetted.sarif
```

## Browser demo

`web/` is a static page that checks any card in the browser with the
`agentvetted-wasm` build of the card, origin and lint crates. The browser
fetches the card (or you paste it); card signatures are not checked there.
Many sites don't allow other pages to read their cards (CORS), so pasting
is the fallback.

```sh
./scripts/build-web.sh                 # needs wasm32-unknown-unknown and wasm-bindgen-cli 0.2.130
python3 -m http.server -d web 8000     # then open http://localhost:8000
```

## Crates

| Crate | Job |
|---|---|
| `agentvetted-core` | Evidence, finding and decision types (AgentMesh v0.2 shape) |
| `agentvetted-fetch` | HTTPS fetcher with SSRF defences, DNS TXT lookups |
| `agentvetted-card` | A2A schema validation, normalized view, JCS SHA-256 |
| `agentvetted-origin` | Per-host origin binding against claimed domains |
| `agentvetted-lint` | Content flags: instruction-like text, confusables, outside URLs |
| `agentvetted-sig` | Signed cards (JWS) and Web Bot Auth request signatures (RFC 9421) |
| `agentvetted-claim` | Known agents, `User-Agent` matching, vendor range lists, reverse DNS name matching |
| `agentvetted-inspect` | The checks that fetch: a card with all its evidence, a request with its signer's keys (cached), a `User-Agent` claim with vendor lists (cached, refreshed) |
| `agentvetted-policy` | TOML policy: evidence in, allow, deny or ask out |
| `agentvetted-tower` | Tower layer for servers: verify, check claims, rate, judge, 403 or pass the verdict on |
| `agentvetted-client` | For agents: key files, sign requests (on by default), check the target's card, `reqwest-middleware` adapter |
| `agentvetted-wasm` | Card, origin and lint checks for the browser (`checkCard`) |
| `agentvetted` | The CLI |
| `bindings/python` | The `agentvetted` Python package (FastAPI dependency, httpx auth), built with maturin |
| `bindings/node` | The `agentvetted` npm package (signing `fetch`, Express and Hono middleware), built with napi-rs |

## What the fetcher refuses

- Anything but `https`, and URLs with credentials.
- Loopback, private, link-local, CGNAT, multicast, reserved, documentation
  and cloud metadata addresses, in every notation (decimal, octal, hex,
  short forms, IPv4-mapped/compatible IPv6, NAT64, 6to4, Teredo).
- Host names like `localhost`, `*.internal`, `*.local` and single-label names.
- A second DNS answer: each host is resolved once and the connection is
  pinned to the vetted addresses (no DNS rebinding).
- Redirects, unless enabled (`--follow-redirects`, max 3, each re-vetted).
- Bodies over 256 KiB, non-JSON content types, slow servers (5 s connect,
  10 s total). No proxy, no cookies, no auth headers.

## Pinned schemas

- **A2A 1.0**: derived from `a2a.proto` at tag v1.0.1 (the upstream JSON
  Schema is a build artifact and not published in the repo).
- **A2A 0.3.0**: the official JSON Schema at tag v0.3.0.

The version is detected from the card's shape; `--schema` forces one.

## Code quality rules

- No source file (Rust, TypeScript, JavaScript, Python) over 150 lines
  (`scripts/check-file-length.sh`, run in CI).
- Clippy `pedantic` with warnings as errors; functions over 40 lines fail.
- No `unwrap`, `expect` or `panic` in library code; `unsafe` is forbidden.
- `cargo-deny`, `cargo-audit` and `cargo-machete` on every PR.
- Tests in every crate, run on Linux, macOS and Windows.

Design and architecture rules are in [docs/DESIGN.md](docs/DESIGN.md).

## Development

```sh
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
./scripts/check-file-length.sh
cargo +nightly fuzz run card_check   # needs cargo-fuzz
AGENTVETTED_CORPUS=/path/to/cards cargo test -p agentvetted-card --test corpus
```

The Python package is its own Cargo workspace, so the commands above never
need Python. To build and test it (see [`bindings/python`](bindings/python)):

```sh
cd bindings/python
python -m venv .venv && . .venv/bin/activate
pip install maturin && maturin develop --release --extras test
pytest tests ../../examples/fastapi
```

The Node package is its own Cargo workspace too. To build and test it (see
[`bindings/node`](bindings/node)):

```sh
cd bindings/node
npm ci --ignore-scripts && npm run build:native && npm test
cd ../../examples/hono && npm ci --ignore-scripts && npm test
```

## License

Licensed under either of Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
or MIT ([LICENSE-MIT](LICENSE-MIT)) at your option.
