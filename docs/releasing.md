# Releasing

npm and PyPI packages go out through
[`release.yml`](https://github.com/abdulhaseeb-dharwa/agentvetted/blob/main/.github/workflows/release.yml), from a version tag such as
`v1.0.1`. It builds Python wheels (Linux x86_64, macOS arm64 and x86_64,
Windows x64) and an sdist for PyPI, and the npm package with a prebuilt
binary package per platform. The Rust crates go to crates.io by hand, from
`cargo publish` (see below).

## Setup (done for 1.0.0)

1. **GitHub environments.** `pypi` and `npm`, each with you as required
   reviewer and a deployment rule of type **Tag** with pattern `v*` (a
   Branch rule blocks the tag).
2. **PyPI.** A trusted publisher on pypi.org: project `agentvetted`, owner
   `abdulhaseeb-dharwa`, repository `agentvetted`, workflow `release.yml`,
   environment `pypi`.
3. **npm.** Trusted publishing on each of the five packages (`agentvetted`
   and the four `agentvetted-<platform>`): GitHub Actions, repository
   `abdulhaseeb-dharwa/agentvetted`, workflow `release.yml`, environment
   `npm`. No `NPM_TOKEN` secret. A token can't publish a package's first
   version without staging it, which is why 1.0.0 went out from a PC.

Before it publishes anything, the workflow packs every npm tarball and
checks it: each platform package must hold its binary, byte for byte, and
the main package must hold none. It then publishes the platform packages
first and stops if any of them fails, so the main package never points at a
package that isn't there. It skips a version that is already published, so a
re-run after a partial publish is safe.

Publish npm from the workflow. If it ever has to happen from a PC, download
the four `node-<platform>` artifacts of the tag's Release run into one
folder, then run `npm ci --ignore-scripts`, `npm run build` and
`node scripts/publish.mjs <folder>` in `bindings/node`, never `npm publish`
by hand: npm 1.0.0 went out that way with empty platform packages. Each
platform package refuses `npm publish` when its binary is missing.

## Each release

1. Set the same version everywhere (the workspace `Cargo.toml` and its
   internal dependencies, `bindings/python/Cargo.toml`,
   `bindings/node/Cargo.toml`, `bindings/node/package.json`,
   `bindings/node/npm/*/package.json`), update `CHANGELOG.md`, and run
   `./scripts/check-release-version.sh`.
2. Run the Release workflow by hand on `main` (Actions > Release > Run
   workflow). That run builds and tests everything and publishes nothing.
3. Tag and push: `git tag -a v1.0.1 -m "agentvetted 1.0.1"` and
   `git push origin v1.0.1`.
4. Approve the `pypi` and `npm` deployments when GitHub asks. If a macOS job
   waits a long time for a runner and is cancelled, use Re-run failed jobs.
5. Publish the crates (below).
6. Check: `pip install agentvetted==1.0.1`, `npm install agentvetted@1.0.1`
   and `cargo install agentvetted --version 1.0.1` in a clean folder.

## crates.io

Twelve crates are published; `agentvetted-wasm` (the browser demo) and the
examples are not. Each depends only on crates earlier in this list, so
publish them in this order:

```
agentvetted-core  agentvetted-card  agentvetted-claim  agentvetted-fetch
agentvetted-origin  agentvetted-sig  agentvetted-lint  agentvetted-policy
agentvetted-inspect  agentvetted-client  agentvetted-tower  agentvetted
```

`cargo publish -p <crate>` for each, from a clean checkout of the tag.
`cargo package --workspace --exclude agentvetted-wasm --exclude
agentvetted-example-axum` checks all twelve first without uploading.
crates.io limits how fast new crates can be created: on a "too many requests"
error, wait the time it names and carry on from the crate that failed.
