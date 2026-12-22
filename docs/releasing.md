# Releasing

Packages go out only through [`release.yml`](../.github/workflows/release.yml),
from a version tag such as `v1.0.0`. It builds Python wheels (Linux x86_64,
macOS arm64 and x86_64, Windows x64) and an sdist for PyPI, and the npm
package with a prebuilt binary package per platform. The Rust crates are not
published to crates.io (`publish = false`).

## One-time setup

Do these once, before the first tag. The repository is still called
`agentcheck`; if you rename it to `agentvetted` (Settings > General; GitHub
redirects the old URL), do that first and use the new name below, since the
trusted publishers name the repository.

1. **GitHub environments.** In Settings > Environments, create `pypi` and
   `npm`. Give each a required reviewer (you) and limit deployments to tags
   matching `v*`. Nothing publishes until you approve it.
2. **PyPI.** On pypi.org, under Your account > Publishing, add a pending
   publisher: project `agentvetted`, owner `abdulhaseeb-dharwa`, repository
   `agentcheck`, workflow `release.yml`, environment `pypi`. The project is
   created by the first upload; no token is needed.
3. **npm, first release.** npm's trusted publishing can only be set up for
   a package that exists, so the first release uses a token: create a
   granular access token that can publish new packages, with a short expiry,
   and save it as the `NPM_TOKEN` secret of the `npm` environment.
4. **npm, after the first release.** For each package (`agentvetted` and the
   four `agentvetted-<platform>` packages), open Settings > Trusted publisher
   on npmjs.com and add GitHub Actions: repository
   `abdulhaseeb-dharwa/agentcheck`, workflow `release.yml`, environment `npm`.
   Then delete the `NPM_TOKEN` secret and revoke the token.

## Names

Check the names just before the first tag: `npm view <name>` should fail
with 404 for all five npm names, and pypi.org/project/<name> should not
exist. The workflow publishes the platform packages first and stops if any
of them fails, for example because someone else took the name, so the main
package never points at a package you don't own. If that happens, rename the
platform packages (`bindings/node/npm/*/package.json` and
`bindings/node/ts/native.ts`) and release again.

## Each release

1. Set the same version everywhere (the workspace `Cargo.toml` and its
   internal dependencies, `bindings/python/Cargo.toml`,
   `bindings/node/Cargo.toml`, `bindings/node/package.json`,
   `bindings/node/npm/*/package.json`), update `CHANGELOG.md`, and run
   `./scripts/check-release-version.sh`.
2. Run the Release workflow by hand on `main` (Actions > Release > Run
   workflow). That run builds and tests everything and packs the npm
   packages without publishing.
3. Tag and push: `git tag v1.0.0 && git push origin v1.0.0`.
4. Approve the `pypi` and `npm` deployments when GitHub asks.
5. Check the result: `pip install agentvetted==1.0.0` and
   `npm install agentvetted@1.0.0` in a clean folder.
