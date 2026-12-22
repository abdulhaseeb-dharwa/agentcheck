// Publishes the npm packages: every platform package first, then the main
// package with those platform packages added as optionalDependencies.
//
//   node scripts/publish.mjs <artifacts-dir> [--dry-run]
//
// <artifacts-dir> holds every platform's `agentvetted.<platform>.node`, as the
// release workflow downloads them. The repository's package.json never lists
// the platform packages; they are added here, only after each one is
// published, so an install can't pull a name that someone else registered. If a platform package fails to publish (for example, the
// name belongs to someone else), the main package is not published.

import { execFileSync } from "node:child_process";
import { copyFileSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const [artifacts, flag] = process.argv.slice(2);
const dryRun = flag === "--dry-run";
if (!artifacts) throw new Error("usage: publish.mjs <artifacts-dir> [--dry-run]");

const read = (file) => JSON.parse(readFileSync(file, "utf8"));
const write = (file, value) => writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);

/** The repository URL npm provenance checks against the workflow's repository. */
function repository() {
  const repo = process.env.GITHUB_REPOSITORY;
  if (!repo) return undefined;
  const server = process.env.GITHUB_SERVER_URL ?? "https://github.com";
  return { type: "git", url: `git+${server}/${repo}.git` };
}

/** Mark a package publishable: drop `private`, set the repository. */
function release(manifest) {
  const { private: _, ...rest } = manifest;
  const repo = repository();
  return repo ? { ...rest, repository: repo } : rest;
}

/** Whether `name@version` is already on the registry (a re-run skips it). */
function published(name, version) {
  try {
    execFileSync("npm", ["view", `${name}@${version}`, "version"], { stdio: "pipe" });
    return true;
  } catch {
    return false;
  }
}

function publish(dir, { name, version }) {
  if (published(name, version)) {
    console.log(`${name}@${version} is already published, skipping`);
    return;
  }
  const args = ["publish", "--access", "public"];
  if (dryRun) args.push("--dry-run");
  else args.push("--provenance");
  execFileSync("npm", args, { cwd: dir, stdio: "inherit" });
}

const mainFile = join(root, "package.json");
const main = read(mainFile);
const optional = {};
for (const triple of readdirSync(join(root, "npm")).sort()) {
  const dir = join(root, "npm", triple);
  const manifest = read(join(dir, "package.json"));
  if (manifest.version !== main.version) {
    throw new Error(`${manifest.name} is at ${manifest.version}, not ${main.version}`);
  }
  const binary = manifest.main;
  copyFileSync(join(artifacts, binary), join(dir, binary));
  write(join(dir, "package.json"), release(manifest));
  publish(dir, manifest);
  optional[manifest.name] = manifest.version;
}

write(mainFile, { ...release(main), optionalDependencies: optional });
publish(root, main);
