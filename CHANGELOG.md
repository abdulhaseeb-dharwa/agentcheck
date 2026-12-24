# Changelog

## [Unreleased]

## [1.0.1] - unreleased

Fixes the npm packages, which only installed on Windows in 1.0.0. The Rust
crates and the Python package have no code changes; they move to 1.0.1 so
every package keeps one version.

### Fixed
- npm: the four `agentvetted-<platform>` packages at 1.0.0 had no native
  binary, so `npm install agentvetted` failed to load on Linux and macOS.
  The main package also carried a 15 MB Windows binary it never needed.
- npm: the main package no longer packs any `agentvetted.*.node` file; the
  binary always comes from the platform package.
- npm: `scripts/publish.mjs` packs and checks every tarball before it
  publishes anything: each platform package must carry its binary, byte for
  byte, and the main package must carry none. Each platform package also
  refuses `npm publish` when its binary is missing, so a hand publish fails
  too.

### Added
- A documentation site built with mdBook from `docs/` and published to
  GitHub Pages by the `Docs` workflow: install, Rust, Python, Node, CLI,
  server middleware, signing, policy, claim check, GitHub Action, and the
  evidence and report schema.

### Changed
- The twelve library and CLI crates can be published to crates.io
  (`agentvetted-wasm` and the examples stay unpublished), with the project
  README on each crate page. `docs/releasing.md` gives the publish order.
- Repository links point at `github.com/abdulhaseeb-dharwa/agentvetted`.
- The GitHub Action is named "agentvetted card check": the Marketplace
  needs a name that no action, user or organization already uses.

## [1.0.0] - 2026-12-23

Stable: a contract others can build on, under a new name.

### Changed
- The project is now **agentvetted**. Crates are `agentvetted` and
  `agentvetted-*`, the CLI is `agentvetted`, the Python package and import
  are `agentvetted`, and the npm packages are `agentvetted` and
  `agentvetted-<platform>`. Nothing else changed. The name `agentcheck`
  is taken on PyPI by another project. Entries below keep the old names.
- The JSON report format is frozen at `format_version` `"1.0"` (was
  `"0.1"`). A minor version only adds; a major version renames or removes.
- `Rating` is `#[non_exhaustive]`, so a new rating can come in a minor release.

### Added
- `schema/v1.json`: the JSON Schema for the `card`, `request` and `claim`
  reports, evidence records and the policy verdict. Tests pin every name
  (`agentvetted-core/tests/frozen.rs`) and validate real CLI reports and
  verdicts against the schema.
- `docs/stability.md`: what SemVer covers, how the report format may
  change, a deprecation window (one minor release and six months), and the
  MSRV policy (1.95; at most latest stable minus 2, moved only in a minor).
- A `Release` workflow, run from a version tag: wheels for Linux, macOS and
  Windows plus an sdist to PyPI by trusted publishing, and the npm package
  with a prebuilt binary package per platform. The platform packages are
  published first and added to `optionalDependencies` only at publish time.
  Both publish jobs run in GitHub environments, so a reviewer can be
  required; a manual run is a dry run. See `docs/releasing.md`.
- `scripts/check-release-version.sh`: every package has the tag's version.


## [0.8.0] - unreleased

TypeScript: the same client and middleware for Node agents and servers.

### Added
- `bindings/node` (new): the `agentcheck` npm package. A napi-rs crate,
  `agentcheck-node`, over the same core as the Python package (`Signer`,
  `CardChecker`, `Verifier` with claims), in its own Cargo workspace so the
  root never needs Node. TypeScript types included; ES modules; Node 20+.
- `agentFetch(signer, { checker, fetch })`: a `fetch` that checks the
  target's card by policy (throwing `Blocked` on deny) and signs every
  request. `agentFetch.unsigned()` is the explicit way not to sign.
- `agentcheck/express` and `agentcheck/hono`: middleware that verifies each
  request, answers 403 on deny, and puts the `Verdict` on `req.verdict` or
  `c.get("verdict")`. Express passes `req.ip` as the peer; Hono takes a
  `peer` option.
- `examples/hono` (server and TypeScript demo agent) and `examples/express`.
  A TypeScript agent's signed fetch is verified by the axum example and the
  Hono example, and the Rust agent gets into the Hono and Express servers.
- A `Node` workflow: clippy and types, prebuilt binaries for
  `linux-x64-gnu`, `darwin-arm64`, `darwin-x64` and `win32-x64-msvc`
  (tested where they run, uploaded as artifacts in the `npm/` package
  layouts), and the axum and Hono interop check. Nothing is published.

### Changed
- `scripts/check-file-length.sh` also checks TypeScript, JavaScript and
  Python files.

## [0.7.0] - unreleased

Claim check: a useful answer for agents that don't sign.

### Added
- Every request now gets one rating: `verified` (signed), `claimed_matched`,
  `claimed_wrong` or `unknown`. `Rating` is in `agentcheck-core`, with a new
  `agent_claim` evidence type.
- `agentcheck-claim` (new crate, no I/O): the built-in agents and where
  their vendors publish addresses (Googlebot, Bingbot, Applebot, GPTBot,
  ChatGPT-User, OAI-SearchBot, OAI-AdsBot, PerplexityBot, Perplexity-User,
  ClaudeBot, Claude-User, Claude-SearchBot), whole-word `User-Agent`
  matching, the vendors' shared `{"prefixes": [...]}` list format (bounded,
  prefixes broader than /8 or /16 refused), and whole-label reverse DNS
  name matching.
- `agentcheck-inspect::claim::ClaimChecker`: fetches each list through the
  safe fetcher (any content type, since OpenAI serves its lists as
  `application/octet-stream`, but the body must parse as a range list; up
  to 3 vetted redirects), refreshes it every
  24 hours, retries a failed fetch after a minute, and keeps the old list
  meanwhile. A list with no good fetch for 7 days is stale and makes the
  claim `unknown`, never a match. Googlebot, Bingbot and Applebot are also
  checked by forward-confirmed reverse DNS (cached 10 minutes). `refresh`
  fetches every list at once, for a schedule.
- `agentcheck-fetch`: `SystemResolver::reverse` and `forward`, 3 s each, and
  `FetchConfig::accept_any_content_type` (range lists only; cards and keys
  keep their strict types).
- `AgentCheckLayer::with_claims(checker, peer)`: unsigned requests' claims
  are checked against the peer address `peer` finds (in axum, from
  `ConnectInfo`). The axum example does this.
- Policy: `[[agent]] claimed = "googlebot"` rules, matched only when the
  claim matched; a spoofed claim is always denied, with reason
  `claim_mismatch`. `Policy::judge_agent(Identity, evidence)`.
- CLI: `agentcheck claim --user-agent <ua> --ip <ip>` and
  `agentcheck request --peer <ip>`; request reports carry the rating.
- Python: `Verifier(..., claims=True, ranges=None, reverse_dns=True)` and
  `verify(..., peer)`; `AgentVerifier` passes `request.client.host`;
  `Verdict.rating` and `Verdict.claimed`.
- `docs/claims.md`.

### Changed (breaking)
- `Verdict` has two new public fields, `claimed` and `rating` (both left
  out of JSON when empty). Card verdicts carry no rating.
- `EvidenceType` has a new variant, `AgentClaim` (it is `#[non_exhaustive]`).

## [0.6.0] - unreleased

Signing kit: from no key to verified signed requests.

### Added
- `agentcheck keygen` writes a new Ed25519 private key as a JWK
  (`agent-key.jwk` by default). It never replaces an existing file, makes
  it owner-only on Unix and never prints the private key.
- `agentcheck publish --key <file> --out <dir>` writes the public key
  directory at `<dir>/.well-known/http-message-signatures-directory`.
- `agentcheck publish --key <file> --check <url>` signs a request with the
  key and verifies it against the agent's live key directory, fetched as a
  server would. Anything short of `verified` exits 1 and says why.
- `agentcheck-client`: `AgentKey` (generate, read and write key files; the
  private key is wiped from memory on drop and hidden from `Debug`) and
  `Signer::from_key`.
- Python: `Signer.from_jwk(text, agent)` and `AgentAuth.unsigned(checker)`.
- `docs/signing.md`: the guide from no key to a verified signed request.

### Changed (breaking)
- `AgentMiddleware::new(signer)` takes the signer and signs every request.
  `AgentMiddleware::unsigned()` is the explicit way to send unsigned
  requests; `AgentMiddleware::signing` and `Default` are gone.
- Python `AgentAuth(signer, checker=None)` needs a signer;
  `AgentAuth.unsigned()` sends unsigned requests.
- `Signer` docs: the URL in `Signature-Agent` is the agent's site, and
  servers fetch keys from its origin's well-known path (as they already did).

## [0.5.0] - unreleased

Reach: card checks in CI, in code scanning and in the browser.

### Added
- `agentcheck card --sarif <path>` writes the findings as a SARIF 2.1.0 log
  next to the usual output. Each finding and each failed or warning piece
  of evidence is a result with a rule id (`schema`,
  `content_flag/instruction_like_text`,
  `endpoint_origin_control/outside_claimed_domains` and so on), a level and
  the card line its JSON Pointer points at. Checked against the official
  SARIF 2.1.0 schema.
- GitHub Action (`action.yml`): checks a card file or URL, writes SARIF and
  fails the step on an invalid card, a host outside the given domains, or
  warnings with `strict: true`. It builds the CLI from its own source and
  caches it by a hash of the sources. Outputs `outcome` and `sarif`. A new
  `Action` workflow runs it on Linux and Windows against good, invalid and
  mismatched cards. See `docs/github-action.md`.
- `agentcheck-wasm`: the card, origin and lint checks for
  `wasm32-unknown-unknown`, as one `checkCard` function returning the
  report as JSON. The page passes the card text, the URLs and the time in;
  signatures are not checked.
- `web/`: a static demo page that fetches a card through the browser (or
  takes pasted text) and shows the report. `scripts/build-web.sh` builds it.
  CI builds it, runs a Node smoke test and uploads `web/` as an artifact.

### Changed
- `content_flags` moved from `agentcheck-inspect` to `agentcheck-lint`
  (inspect re-exports it), so the browser build can use it.

## [0.4.0] - unreleased

Embed and client: agentcheck inside servers and agents.

### Added
- `agentcheck-tower`: a tower layer for servers. It verifies each request's
  Web Bot Auth signature (fetching the signer's keys from its
  `Signature-Agent` directory, cached; remembering nonces), applies a
  policy, answers 403 when it denies, and otherwise puts the `Verdict` in
  the request's extensions (`Extension<Verdict>` in axum).
- `agentcheck-policy`: TOML policy files. `allow`, `deny` or `ask` by
  `default`, by `on_warning`, per `keyid` or per `operator` (subdomains
  included), with `require.signed_request` and `require.signed_card`.
  Failed or expired evidence is always denied. A file without `default`
  denies. Examples in `examples/policies`.
- `agentcheck-client`: for agents. `sign` adds a Web Bot Auth signature
  (`@authority`, `@method`, `@path`, `Signature-Agent`; fresh nonce;
  `web-bot-auth` tag) and `CardChecker` fetches the target's card, gathers
  its evidence and applies a policy, cached per origin for ten minutes.
  `AgentMiddleware` wires both into `reqwest-middleware`.
- `agentcheck-inspect`: the checks that fetch, moved out of the CLI so the
  CLI, the tower layer and the client share them: card inspection and
  request verification with a key cache (256 hosts; 10 minutes, or 1 minute
  for a failed fetch).
- Python package `agentcheck` (`bindings/python`, PyO3 and maturin, one
  `abi3` wheel per platform for Python 3.9+): `agentcheck.fastapi`
  (`verify_agent`, `AgentVerifier(policy)`) and `agentcheck.httpx`
  (`AgentAuth(signer, checker)`), on the same Rust core. CI builds and tests
  wheels on Linux, macOS and Windows. Not published to PyPI.
- Examples: `examples/axum` and `examples/fastapi`, each a server that only
  lets signed agents in, with a Rust and a Python agent that call either.

### Changed
- The CLI's card and request checks now run through `agentcheck-inspect`;
  output is unchanged.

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
