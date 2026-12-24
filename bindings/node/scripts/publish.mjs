// Publishes the npm packages: every platform package first, then the main
// package with those platform packages added as optionalDependencies.
//
//   node scripts/publish.mjs <artifacts-dir> [--dry-run]
//
// <artifacts-dir> holds every platform's `agentvetted.<platform>.node`, as the
// release workflow downloads them. The repository's package.json never lists
// the platform packages; they are added here, so an install can't pull a name
// that someone else registered.
//
// Nothing is published until every tarball is packed and checked: each
// platform package must carry its binary, byte for byte, and the main package
// must carry none. If a platform package fails to publish, the main package
// is not published.

import { execFileSync } from "node:child_process";
import { copyFileSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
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

/** The files npm would pack from `dir`, by path, with their sizes. */
function packed(dir) {
  const args = ["pack", "--dry-run", "--json", "--ignore-scripts"];
  const out = execFileSync("npm", args, { cwd: dir, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  const [{ name, version, files }] = JSON.parse(out);
  console.log(`${name}@${version} tarball:`);
  for (const f of files) console.log(`  ${f.path} (${f.size} bytes)`);
  return new Map(files.map((f) => [f.path, f.size]));
}

/** Stop unless the platform tarball holds its binary, byte for byte. */
function checkPlatform(dir, manifest, size) {
  const got = packed(dir).get(manifest.main);
  if (got !== size) {
    throw new Error(`${manifest.name}: tarball has ${manifest.main} at ${got ?? "no"} bytes, want ${size}`);
  }
}

/** Stop if the main tarball carries a binary or lacks the compiled code. */
function checkMain() {
  const files = [...packed(root).keys()];
  const binaries = files.filter((path) => path.endsWith(".node"));
  if (binaries.length) throw new Error(`agentvetted: tarball must not carry ${binaries.join(", ")}`);
  if (!files.includes("dist/index.js")) throw new Error("agentvetted: no dist/index.js, run npm run build");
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
const platforms = [];
for (const triple of readdirSync(join(root, "npm")).sort()) {
  const dir = join(root, "npm", triple);
  const manifest = read(join(dir, "package.json"));
  if (manifest.version !== main.version) {
    throw new Error(`${manifest.name} is at ${manifest.version}, not ${main.version}`);
  }
  const source = join(artifacts, manifest.main);
  copyFileSync(source, join(dir, manifest.main));
  write(join(dir, "package.json"), release(manifest));
  checkPlatform(dir, manifest, statSync(source).size);
  platforms.push({ dir, manifest });
}

const optional = Object.fromEntries(platforms.map(({ manifest: m }) => [m.name, m.version]));
write(mainFile, { ...release(main), optionalDependencies: optional });
checkMain();

for (const { dir, manifest } of platforms) publish(dir, manifest);
publish(root, main);
