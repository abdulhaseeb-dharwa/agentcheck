# CLI

```sh
cargo install agentvetted
```

Five commands. Each prints a readable report; `--json` prints the
[JSON report](evidence.md) instead.

| Command | What it checks |
|---|---|
| `card` | An A2A Agent Card: schema, hash, origins, content, signatures |
| `request` | A captured HTTP request's Web Bot Auth signature, or its `User-Agent` claim |
| `claim` | A `User-Agent` and peer address against the vendor's published addresses |
| `keygen` | Writes a new Ed25519 private key for your agent |
| `publish` | Writes your public key directory, or checks the live one |

## `card`

```sh
agentvetted card https://agent.example.com/.well-known/agent-card.json
agentvetted card --file card.json --json
agentvetted card <url> --domain acme.com --strict
```

| Flag | Meaning |
|---|---|
| `<url>` or `--file <path>` | The card, by HTTPS URL or local file |
| `--domain <domain>` | A domain the agent belongs to, with every name under it by whole labels (`api.acme.com` yes, `notacme.com` no). Repeatable |
| `--challenge TOKEN:VALUE` | Prove a host outside those domains by a file at `/.well-known/agentmesh-challenge/TOKEN` or a TXT record at `_agentmesh-challenge.<host>` |
| `--schema auto\|1.0\|0.3.0` | Force a schema (default: detected from the card's shape) |
| `--keys <jwks.json>` | Trust only these keys for card signatures |
| `--no-key-fetch` | Don't fetch signature keys (`jku`); stay offline |
| `--follow-redirects <0-3>` | Redirects to follow, each re-vetted (default 0) |
| `--sarif <path>` | Also write a SARIF 2.1.0 log for code scanning |
| `--json`, `--strict` | JSON output; exit 2 on warnings |

Without `--domain`, the claimed domain comes from `provider.url` (skipped
on shared sites such as github.com), then the card's host, and a host
outside it is only a warning. A host outside a domain you pass is a failure.

Card signatures: each JWS in `signatures` is checked over the JCS canonical
card. `EdDSA` and `ES256` are verified; another algorithm is an
`unsupported_algorithm` warning; `none` fails; `kid` is required. A card
with no signatures reports `not_signed`, which is not a failure.

## `request`

```sh
agentvetted request --from request.http --authority shop.example
agentvetted request --from request.http --peer 66.249.66.1
```

`--from` is a captured request: request line, headers, blank line, body. It
checks the Web Bot Auth signature (`created`, `expires`, `@authority`, and
the key from `--keys <jwks.json>` or the signer's key directory). With
`--peer <ip>`, an unsigned request's `User-Agent` claim is checked instead.

## `claim`

```sh
agentvetted claim --user-agent "Mozilla/5.0 (compatible; Googlebot/2.1)" --ip 66.249.66.1
```

Prints `claimed and matched`, `claimed but wrong` or `unknown`, and exits 1
on a spoofed claim. `--ranges <file>` uses a saved range list;
`--no-reverse-dns` skips DNS. See [Claim check](claims.md).

## `keygen` and `publish`

```sh
agentvetted keygen --out agent-key.jwk
agentvetted publish --key agent-key.jwk --out public
agentvetted publish --key agent-key.jwk --check https://agent.example
```

`keygen` never overwrites a file and never prints the private key.
`publish --out` writes `public/.well-known/http-message-signatures-directory`.
`publish --check` signs a request and verifies it against the live
directory the way a server would. The whole flow is in
[Signing your agent](signing.md).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No failures (warnings allowed unless `--strict`) |
| 1 | A check failed |
| 2 | Warnings only, with `--strict` |
| 3 | Fetch, input or usage error |

## What the fetcher refuses

Every fetch (cards, keys, range lists) goes through one fetcher that
refuses: anything but `https`; URLs with credentials; private, loopback,
link-local, CGNAT, metadata and other reserved addresses in every notation;
names like `localhost` and `*.internal`; DNS rebinding (each host is
resolved once and the connection pinned); redirects unless enabled; bodies
over 256 KiB; and slow servers (5 s connect, 10 s total).
