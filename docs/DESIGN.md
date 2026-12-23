# Design rules

How agentvetted is put together, and the rules new code follows.
**[CI]** marks a rule a CI job enforces. **[convention]** marks a rule held in review.

## 1. Crate layering

```
agentvetted (CLI)     agentvetted-tower     agentvetted-client     bindings/python, bindings/node
      │                │       │            │        │                │
      │                │       └──► agentvetted-policy ◄┘   (client, policy,
      ▼                ▼                    ▼                inspect, sig)
agentvetted-inspect ◄───┴────────────────────┘
  ├── agentvetted-sig ──► agentvetted-core
  ├── agentvetted-claim ──► agentvetted-core
  ├── agentvetted-lint ──► agentvetted-origin ──► agentvetted-core
  ├── agentvetted-origin ──► agentvetted-core
  ├── agentvetted-card ──► agentvetted-core
  ├── agentvetted-fetch
  └── agentvetted-core

agentvetted-wasm (browser) ──► agentvetted-card, agentvetted-lint, agentvetted-origin, agentvetted-core
```

- `agentvetted-core` depends on no internal crate. It holds shared types only:
  evidence, findings, outcomes, decisions. **[convention]**
- `agentvetted-fetch` depends on no internal crate. It knows nothing about cards. **[convention]**
- `agentvetted-card` depends only on `core`. It never fetches. **[convention]**
- `agentvetted-origin` depends only on `core`. It decides whether a host is inside
  the claimed domains and turns that into evidence; it never fetches. Proof files
  and DNS TXT records are read by the CLI and passed in. **[convention]**
- `agentvetted-lint` depends on `core` and `origin` (for the claimed domains). It
  reads the card's JSON and returns findings; it never fetches. `content_flags`
  turns its findings into `content_flag` evidence. **[convention]**
- `agentvetted-sig` depends only on `core`. It verifies card JWS and Web Bot Auth
  request signatures from bytes it is given; key sets are fetched by the CLI
  and passed in. Request signature parsing is Cloudflare's `web-bot-auth`
  crate; the window, authority and nonce checks are ours, against a clock the
  caller passes. **[convention]**
- A lint that would fire on most real cards is noise: skip it or make it `info`,
  which never changes the outcome. **[convention]**
- `agentvetted-claim` depends only on `core`. It knows the agents, matches
  `User-Agent` tokens, parses vendor range lists and matches PTR names; it
  never fetches or resolves. **[convention]**
- `agentvetted-inspect` wires the checks that fetch: a card with all its
  evidence, and a request verified with its signer's keys (fetched through
  `agentvetted-fetch`, cached with a size and time limit), and a `User-Agent`
  claim checked against cached vendor lists and reverse DNS. It is the one
  place the CLI, the tower layer and the client get evidence from. **[convention]**
- `agentvetted-policy` depends on `core` and `origin`. It turns evidence into
  allow, deny or ask and never fetches. Deny is the default. **[convention]**
- `agentvetted-tower` (servers) and `agentvetted-client` (agents) are thin: they
  call `inspect` and `policy` and move the verdict in and out of HTTP types.
  The client's `reqwest-middleware` adapter is behind its `reqwest` feature.
  **[convention]**
- `agentvetted-wasm` depends on `card`, `origin`, `lint` and `core` only, so
  it builds for `wasm32-unknown-unknown`. It never fetches: the page fetches
  the card and passes the text, the URLs and the time in. It returns the
  report as JSON and checks no signatures. **[CI]** (WASM job)
- `bindings/python` is its own Cargo workspace (so the root never needs
  Python) and only converts between Python and the crates above; the Python
  modules add the FastAPI and httpx glue. **[convention]**
- `bindings/node` is the same for Node: its own Cargo workspace, napi-rs
  conversions only, with the TypeScript in `ts/` adding the `fetch` wrapper
  and the Express and Hono middleware. Express and Hono are optional peer
  dependencies, imported as types only. **[convention]**
- The `agentvetted` binary is the only crate that reads or writes files, prints
  and picks exit codes. **[convention]**
- Dependencies point down this tree only. A cycle is impossible in Cargo; a
  sideways edge (`card` → `fetch`) needs a design note in the PR. **[convention]**
- Later crates from the release plan sit between the libraries and the
  embedders above, and follow the same rules.

## 2. I/O boundaries

- `agentvetted-fetch` is the only crate that touches the network, DNS TXT and
  reverse lookups included. Plain-text bodies are accepted only when a caller opts in
  (`accept_plain_text`, used for origin proof files), and key-set media types
  only when a caller opts in (`accept_key_set`, used for `jku` and key
  directories). Any type is accepted only for vendor range lists
  (`accept_any_content_type`), whose body is then parsed strictly. **[convention]**
- Library crates do no file I/O, read no environment, and print nothing.
  Output goes through return values. **[CI]** for printing (`print_stdout`,
  `print_stderr` lints); **[convention]** for files and environment.
- Validation, normalization and hashing are pure: same bytes in, same report out.
  This is what makes them easy to test and fuzz. **[convention]**
- Async lives only where I/O does. `core` and `card` are synchronous. **[convention]**

## 3. Errors

- Library errors are typed enums built with `thiserror`, one per crate, in
  `error.rs`. Messages are lowercase and name the value that failed. **[convention]**
- No `unwrap`, `expect`, `panic!` or `dbg!` in library code. Tests may use them. **[CI]**
- A bad card is not an error. `agentvetted-card::check` always returns a report,
  and problems become `Finding`s with a JSON pointer path. **[convention]**
- An error means the input could not be read at all (fetch failed, file too big).
  The CLI maps it to exit code 3, as it does a usage error. **[convention]**
- `anyhow` is not used. If the CLI ever needs it, it stays in the CLI. **[convention]**
- Untrusted text in error messages and findings is clipped (200 chars). **[convention]**

## 4. Public API

- Keep the surface small: `lib.rs` re-exports what callers need; modules stay
  private. **[convention]**
- Enums callers match on, that may grow, are `#[non_exhaustive]`
  (`EvidenceType`, `EvidenceStatus`, `Rating`, `FetchError` today).
  `Outcome`, `Severity` and `Decision` are closed sets: they never grow in 1.x. **[convention]**
- Config types keep risky fields private, with builder methods. Escape hatches
  for tests (`danger_allow_loopback`) exist only behind the `test-util` feature. **[convention]**
- Public functions that return a value carry `#[must_use]`. **[CI]** (clippy pedantic)
- From 1.0, SemVer applies to every library crate, the CLI, the Python and
  Node packages and the JSON report; see `docs/stability.md`. A removal is
  deprecated first and waits for the next major release. **[convention]**
- The JSON report's `format_version` is `MAJOR.MINOR`. Adding a field or a
  name bumps the minor version; renaming or removing one bumps the major
  version and starts a new schema file. `schema/v1.json` describes exactly
  what the code emits. **[CI]** (`frozen.rs` and the `schema.rs` tests)

## 5. Security defaults

- Deny by default. Anything not explicitly allowed is refused. **[convention]**
- The fetcher allows HTTPS only, refuses internal and special addresses in every
  notation, resolves once and pins the connection, and re-vets every redirect.
  The SSRF test suite must stay at 100%. **[CI]** (tests)
- Every read is bounded: 5 s connect, 10 s total, 256 KiB body, 3 redirects at
  most, 50 schema findings and 50 lint findings at most, 1 KiB proof files,
  8 proved hosts and 32 TXT records per lookup, 64 KiB and 1000 rules per policy
  file, 256 cached key sets and 256 cached card verdicts, 10,000 remembered
  nonces, 256 KiB and 20,000 prefixes per range list, 64 cached lists, 1,024
  cached reverse DNS answers, 8 PTR names and 2 forward lookups per address,
  3 s per DNS lookup, 1 KiB of `User-Agent` and 4 claimed agents per request.
  New inputs get a limit too. **[convention]**
- Host matching is by whole labels on IDNA-normalized names; IP literals never
  match a domain, and public suffixes can't be claimed. **[CI]** (look-alike tests)
- No proxy, cookies, referer or ambient credentials on outbound requests. **[convention]**
- Private keys are never printed, logged or overwritten. `keygen` creates the
  file new (owner-only on Unix); `AgentKey` wipes the key on drop and hides
  it from `Debug`. Tests check that output never holds it. **[CI]** (tests)
- A stale vendor list is never trusted: it lowers a match to `unknown`.
  A failed claim always denies. **[convention]**
- Agents sign by default. Sending unsigned requests is an explicit choice
  (`AgentMiddleware::unsigned`, `AgentAuth.unsigned`, `agentFetch.unsigned`).
  **[convention]**
- `unsafe` is forbidden in every crate. The Python and Node bindings only
  deny it, because PyO3's and napi-rs's macros expand to unsafe code; they
  write none. **[CI]**
- npm and PyPI packages are published only by the release workflow, from a
  version tag, after a person approves the `pypi` and `npm` environments.
  Crates go to crates.io from a tagged checkout, in the order in
  `docs/releasing.md`; `agentvetted-wasm` and the examples are not published. The repository's npm
  package lists no platform packages: the workflow adds them at publish time,
  after every platform package is published, so no install from a checkout
  can pull a name someone else registered. **[convention]**
- Parsing rejects duplicate JSON keys, so two readers can't see different cards. **[convention]**
- Security issues go through `SECURITY.md`, not public issues.

## 6. Testing

- Every crate has tests in `tests/`, one file per behaviour
  (`ssrf_urls.rs`, `fetch_redirects.rs`). **[CI]** runs them on Linux, macOS, Windows.
- Network tests use the local test server and scripted resolver in
  `tests/common`; no test calls the internet. **[convention]**
- A bug fix lands with a test that failed before it. **[convention]**
- Fixtures live in `tests/fixtures` and also seed the fuzz corpus. **[convention]**
- The `card_check` fuzz target must build on every PR. **[CI]** Long runs are
  manual (`fuzz.yml`) until the repo is public.
- `AGENTVETTED_CORPUS` points the corpus test at a folder of real cards. **[convention]**

## 7. Size and style

- No source file (`.rs`, `.ts`, `.js`, `.mjs`, `.py`) over 150 lines.
  **[CI]** (`scripts/check-file-length.sh`)
- No function over 40 lines. **[CI]** (clippy `too_many_lines`)
- Clippy pedantic with warnings as errors; rustfmt at width 100. **[CI]**
- A file that nears 150 lines is split by responsibility, not by line count:
  `fetcher.rs` drives hops, `hop.rs` sends one, `body.rs` reads it. **[convention]**
- Each public item has a doc comment saying what it does and when it fails. **[convention]**

## 8. Naming and module layout

- Crates are `agentvetted-<area>`; the binary is `agentvetted`. **[convention]**
- One concept per module, named for the noun it owns (`target`, `resolve`,
  `version`). No `utils` or `helpers` modules. **[convention]**
- `lib.rs` holds module declarations, re-exports and the crate's main entry
  point, nothing else. **[convention]**
- Types read as nouns (`Fetcher`, `CardReport`); functions as verbs
  (`fetch`, `check`, `normalize`). **[convention]**

## 9. Adding a crate or a dependency

- Add a crate only when the plan names one, or when code has a separate reason
  to change and a separate set of dependencies. **[convention]**
- Before adding a dependency, check that std or an existing dependency can't do
  it, turn off default features, and prefer well-maintained crates. **[convention]**
- Unused dependencies fail CI. **[CI]** (`cargo machete`)
- Licenses must be on the allow list, sources must be crates.io, and known
  advisories fail CI. **[CI]** (`cargo deny`, `cargo audit`)
- Shared versions go in `[workspace.dependencies]`. **[convention]**
- The MSRV (1.95) moves only when a dependency forces it, at most to latest
  stable minus 2, in a minor release, noted in the CHANGELOG. **[CI]** (MSRV job)

## 10. Commits and history

- Each commit does one thing and its message says what changed. **[convention]**
- No AI attribution in commits, PRs or files. **[convention]**
- `main` is never rewritten; work lands through pull requests. **[convention]**
