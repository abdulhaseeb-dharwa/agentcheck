# agentcheck

agentcheck inspects an AI agent by its A2A Agent Card and returns typed
evidence about it. It never says an agent is "trusted"; it reports what it
could and could not verify.

**Status: v0.2.0 (origin and content).** Fetch a card safely, validate it
against a pinned A2A schema, hash it reproducibly, check that the card and each
endpoint sit inside the claimed domains, and flag risky content. Signatures
(v0.3) and embedding (v0.4) follow; see the release plan.

## Usage

```sh
agentcheck card https://agent.example.com/.well-known/agent-card.json
agentcheck card --file card.json --json
agentcheck card --file card.json --strict --schema 0.3.0
agentcheck card https://agent.acme.com/.well-known/agent-card.json --domain acme.com
agentcheck card <url> --domain acme.com --challenge TOKEN:VALUE
```

`--domain acme.com` covers `acme.com` and every name under it, by whole labels,
so `api.acme.com` matches and `notacme.com` or `acme.com.evil.net` don't.
Without `--domain`, the claimed domain comes from `provider.url`, then the
card's host, and a host outside it is a warning. A host outside a domain you
pass is a failure. `--challenge` proves a host by a file at
`/.well-known/agentmesh-challenge/<token>` or a TXT record at
`_agentmesh-challenge.<host>` holding the value.

| Exit code | Meaning |
|---|---|
| 0 | No failures (warnings allowed unless `--strict`) |
| 1 | A check failed |
| 2 | Warnings only, with `--strict` |
| 3 | Fetch, input or usage error |

## Crates

| Crate | Job |
|---|---|
| `agentcheck-core` | Evidence, finding and decision types (AgentMesh v0.2 shape) |
| `agentcheck-fetch` | HTTPS fetcher with SSRF defences, DNS TXT lookups |
| `agentcheck-card` | A2A schema validation, normalized view, JCS SHA-256 |
| `agentcheck-origin` | Per-host origin binding against claimed domains |
| `agentcheck-lint` | Content flags: instruction-like text, confusables, outside URLs |
| `agentcheck` | The CLI |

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

- No `.rs` file over 150 lines (`scripts/check-file-length.sh`, run in CI).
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
AGENTCHECK_CORPUS=/path/to/cards cargo test -p agentcheck-card --test corpus
```

## License

Licensed under either of Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
or MIT ([LICENSE-MIT](LICENSE-MIT)) at your option.
