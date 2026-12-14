# Changelog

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
