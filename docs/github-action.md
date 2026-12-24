# GitHub Action

`action.yml` at the root of this repository checks an A2A Agent Card in a
workflow and fails the step when the card is invalid, or when it or one of
its endpoints sits outside the domains you give.

It is on the GitHub Marketplace as
[agentvetted card check](https://github.com/marketplace/actions/agentvetted-card-check).
Pin a release tag such as `v1.0.0`, or a commit SHA.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `card` | required | Path to a card file in the repository, or an `https://` URL |
| `domain` | empty | Domains the agent belongs to, separated by spaces or commas. Each covers its subdomains. Empty uses `provider.url`'s domain, and a host outside it only warns |
| `strict` | `false` | Fail on warnings too |
| `schema` | `auto` | `auto`, `1.0` or `0.3.0` |
| `sarif` | `agentvetted.sarif` | Where to write the SARIF log; empty to skip |

## Outputs

| Output | Meaning |
|---|---|
| `outcome` | `pass`, `warn`, `fail` or `error` (the card could not be read) |
| `sarif` | Path of the SARIF log, when one was written |

The step fails on exit codes 1 (a check failed), 2 (warnings with
`strict: true`) and 3 (fetch or input error), like the CLI.

## Example

```yaml
name: Agent Card
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # only for the SARIF upload
jobs:
  card:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: abdulhaseeb-dharwa/agentvetted@v1.0.0
        with:
          card: public/.well-known/agent-card.json
          domain: acme.com
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: agentvetted.sarif
```

## Notes

- The action builds the CLI with the runner's Rust toolchain on first use
  (a few minutes) and caches the binary, keyed by a hash of its sources.
  It runs on Linux, macOS and Windows runners.
- Code scanning shows results on card files in the repository. Results for
  a card checked by URL point at the URL, not a file.
- Code scanning on private repositories needs GitHub Advanced Security. The
  check itself and its pass or fail work without it.
