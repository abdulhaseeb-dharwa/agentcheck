# Stability from 1.0

From 1.0, agentvetted follows [SemVer](https://semver.org). This page says
what is covered, how the JSON report may change, and how long old things last.

## What SemVer covers

- The public API of every library crate, the Python package and the npm package.
- The CLI: command names, flags, and exit codes (`0` pass, `1` a check failed,
  `2` warnings with `--strict`, `3` input or fetch error).
- The JSON report format below.
- The policy file format (TOML), and the HTTP status the middleware answers
  a denied agent with (403).

Not covered: the human-readable output, `detail` and `message` text, the
order of evidence records and findings (match on `type`, not position),
SARIF message wording, and the browser demo.

## The JSON report format

Every JSON document agentvetted emits carries `format_version`, now `"1.0"`.
The schema is [`schema/v1.json`](https://github.com/abdulhaseeb-dharwa/agentvetted/blob/main/schema/v1.json) (JSON Schema 2020-12). It
covers the `card`, `request` and `claim` reports, every evidence record, and
the policy verdict the Python and Node bindings return.

| Change | Version |
|---|---|
| New optional field, new evidence `type`, `status` or `rating` (`outcome`, `severity` and `decision` never grow), new `reason`, `method` or finding `code` | minor: `1.0` to `1.1` |
| A field renamed, removed, retyped or made optional; a name's meaning changed | major: `2.0`, with a new `schema/v2.json` |
| A bug fix that makes output match this schema | patch, no format bump |

Consumers should:

- check the major version and refuse a format they don't know;
- ignore fields they don't know, treat an unknown `status` like `warning`
  and an unknown `rating` like `unknown`;
- validate with the `schema/v1.json` from the same release or a later one,
  since it lists exactly the names that release emits.

Codes are stable: a `reason`, `method` or finding `code` is never renamed or
reused for another meaning within 1.x. The codes live in each crate's
`reason.rs` (and `agentvetted-lint` for content flags). Tests keep the schema
and the code in step: `agentvetted-core/tests/frozen.rs` pins every name, and
`agentvetted/tests/schema.rs` and `agentvetted-policy/tests/schema.rs` validate
real reports and verdicts against the schema.

## Deprecation window

A public item is deprecated before it is removed: `#[deprecated]` in Rust,
a `DeprecationWarning` in Python, `@deprecated` in the TypeScript types,
and a line in `CHANGELOG.md`. It keeps working for at least one minor release
and six months, and is removed only in the next major release.

## Minimum supported Rust version (MSRV)

The MSRV is 1.95. We support at least the latest stable Rust and the two
before it, so the MSRV may move up to "latest stable minus 2", never further.
It moves only in a minor release, never in a patch, and every move is noted
in `CHANGELOG.md`. The `MSRV` CI job builds every crate with it.

Node 20+ and Python 3.9+ follow their own upstream support: a version that
reaches end of life upstream may be dropped in a minor release, noted in
`CHANGELOG.md`.
