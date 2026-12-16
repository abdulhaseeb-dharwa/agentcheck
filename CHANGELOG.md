# Changelog

## [0.3.1] - unreleased

Fixes found by scanning 137 public Agent Cards with 0.3.0.

### Fixed
- A card or request signed with an algorithm agentcheck does not check (such
  as RS256) is now an `unsupported_algorithm` warning naming the algorithm,
  not a failure. It is still never verified.
- A `provider.url` on a shared site (github.com, gitlab.com, huggingface.co,
  x.com and a few more) is no longer used as the claimed domain; the card
  host is used instead.
- Mixed-script words are split at punctuation and dashes, so a hyphenated
  compound such as `AI-агента` is not flagged. Look-alikes next to
  punctuation are still caught.
- Schema messages shorten a long quoted value instead of cutting off the
  verdict, such as `is not of type "object"`.
- Connection errors now include their cause (refused, reset, TLS), not only
  "error sending request".
- DNS failures say "the name does not exist" or "no A or AAAA records"
  instead of naming only the AAAA query.
- A card that fails on evidence alone (such as a bad signature) now has an
  `evidence_failed` finding in JSON output, so `findings` says why.

## [0.3.0] - unreleased

### Added
- `agentcheck-sig`: signed Agent Cards. Each JWS in `signatures` is verified
  over the JCS (RFC 8785) canonical card, as served and with empty defaults
  removed (A2A section 8.4). `EdDSA` and `ES256` only (`none`, HMAC and RSA are
  refused), protected header only, `kid` required, `jku` must be `https`,
  `crit` is refused, `exp` is honoured. Evidence type `card_signature`.
- `agentcheck-sig`: Web Bot Auth. RFC 9421 HTTP Message Signatures tagged
  `web-bot-auth`, parsed and verified with Cloudflare's `web-bot-auth` crate;
  `created`, `expires`, validity length, `@authority` and replayed nonces are
  checked here against an injected clock. Evidence type `key_possession`,
  method `web_bot_auth`. A bounded in-memory nonce store and an `.http`
  request parser are included.
- `agentcheck-fetch`: an opt-in key-set mode (`accept_key_set`) for JWK Sets
  and Web Bot Auth key directories.
- CLI: card signature evidence (`not_signed` when there are none), `--keys`
  and `--no-key-fetch` on `card`, and `agentcheck request --from <file>` with
  `--keys`, `--authority`, `--json` and `--strict`. A `key_unavailable`
  record says why: no `jku` or `Signature-Agent`, a failed fetch, or a key
  set with no usable keys.
- Tests: RFC 7515 and RFC 8037 JWS vectors, the RFC 9421 B.2.6 Ed25519 vector
  through our request parser, and a negative suite (alg none, key confusion,
  wrong kid, expired, replayed nonce, wrong authority and more).

### Changed
- MSRV 1.88 to 1.95, forced by `sfv` 0.16, which `web-bot-auth` 0.9 needs.

## [0.2.0] - unreleased

### Added
- `agentcheck-origin`: per-host origin binding in the AgentMesh v0.2 evidence
  shape (`card_origin_control`, `endpoint_origin_control`). Whole-label suffix
  matching on IDNA-normalized hosts, public suffix list checks, IP literals and
  cross-host redirects fail. Optional proof by a challenge file at
  `/.well-known/agentmesh-challenge/<token>` or a `_agentmesh-challenge` TXT record.
- `agentcheck-lint`: content flags for instruction-like text in names, descriptions
  and examples, invisible and bidi characters, mixed scripts, confusable names,
  URLs outside the claimed domains and look-alike hosts. Extension URIs are
  skipped (they name a spec), and an icon URL outside the claimed domains is
  info, not a warning.
- `agentcheck-fetch`: DNS TXT lookups and an opt-in plain-text mode for proof files.
- `agentcheck-core`: `reason` on evidence records, builder methods,
  `Outcome::from_evidence`, and an `info` severity and evidence status that
  never changes the outcome.
- CLI: `--domain` (repeatable; `acme.com` covers it and its subdomains, as does
  `*.acme.com`) and `--challenge TOKEN:VALUE`; claimed domains and evidence in human and `--json`
  output (`claims`, `evidence`). Without `--domain`, claims come from
  `provider.url`, then the card's host, and a mismatch is a warning, not a failure.

### Changed
- Usage errors now exit 3 instead of 2, so 2 keeps meaning "warnings only".

## [0.1.0] - unreleased

### Added
- `agentcheck-core`: evidence records in the AgentMesh v0.2 shape, findings,
  outcomes and policy decision types.
- `agentcheck-fetch`: HTTPS-only fetcher with SSRF defences (address policy,
  internal host names, DNS pinning, re-vetted redirects, timeouts, 256 KiB
  body cap, JSON content types only, no proxy, cookies or auth headers).
- `agentcheck-card`: duplicate-key-safe parsing, pinned A2A 1.0 and 0.3.0
  schemas with version detection, normalized card view, endpoint lints,
  SHA-256 over the JCS (RFC 8785) canonical card.
- `agentcheck` CLI: `agentcheck card <url>` and `--file`, `--json`,
  `--strict`, `--schema`, `--follow-redirects`, exit codes 0 to 3.
- `docs/DESIGN.md`: crate layering, error, API, security and testing rules.
- `card_check` fuzz target, SSRF test suite, CI on Linux, macOS and Windows.
