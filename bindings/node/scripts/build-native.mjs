// Builds the native core and copies it to agentvetted.<platform>.node, where
// the package loads it. `node scripts/build-native.mjs [rust-target] [triple]`
// cross-builds (for example `x86_64-apple-darwin darwin-x64`).

import { execFileSync } from "node:child_process";
import { copyFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const [target, triple] = process.argv.slice(2);
const { platform, arch } = process;
const host = platform === "linux" ? `linux-${arch}-gnu`
  : platform === "win32" ? `win32-${arch}-msvc` : `${platform}-${arch}`;

const args = ["build", "--release", "--locked"];
if (target) args.push("--target", target);
execFileSync("cargo", args, { cwd: root, stdio: "inherit" });

const file = platform === "win32" ? "agentvetted_node.dll"
  : platform === "darwin" ? "libagentvetted_node.dylib" : "libagentvetted_node.so";
const built = join(root, "target", target ?? "", "release", file);
const out = join(root, `agentvetted.${triple ?? host}.node`);
copyFileSync(built, out);
console.log(`built ${out}`);
