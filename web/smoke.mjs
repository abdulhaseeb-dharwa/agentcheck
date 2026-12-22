// Smoke test for the built web/pkg in Node: `node web/smoke.mjs <fixtures dir>`.
import { readFileSync } from "node:fs";
import { initSync, checkCard, version } from "./pkg/agentvetted_wasm.js";

const fixtures = process.argv[2];
initSync({ module: readFileSync(new URL("./pkg/agentvetted_wasm_bg.wasm", import.meta.url)) });
const card = (name) => readFileSync(`${fixtures}/${name}`, "utf8");
const run = (...args) => JSON.parse(checkCard(...args, Date.now()));
const url = "https://invoice.example.com/.well-known/agent-card.json";
const cases = [
  ["valid fetched card passes", run(card("v0.3-minimal.json"), url, "", "").outcome, "pass"],
  ["host outside the domain fails", run(card("v0.3-minimal.json"), url, "", "other.org").outcome, "fail"],
  ["invalid card fails", run(card("v1-invalid.json"), "", "", "").outcome, "fail"],
  ["content flags warn", run(card("v0.3-origin-flags.json"), "", "", "").outcome, "warn"],
  ["bad URL is an error", run("{}", "nope", "", "").outcome, "error"],
];
let failed = 0;
for (const [name, got, want] of cases) {
  const ok = got === want;
  failed += ok ? 0 : 1;
  console.log(`${ok ? "ok  " : "FAIL"} ${name} (${got})`);
}
console.log(`agentvetted-wasm ${version()}: ${cases.length - failed}/${cases.length} passed`);
process.exit(failed ? 1 : 0);
