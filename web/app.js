// The demo page: fetches a card through the browser and checks it with the
// agentvetted WASM build. All card text is shown with textContent, never as HTML.
import init, { checkCard, version } from "./pkg/agentvetted_wasm.js";

const $ = (id) => document.getElementById(id);
const MAX_BYTES = 256 * 1024;

async function load(url) {
  const res = await fetch(url, { credentials: "omit", redirect: "follow", referrerPolicy: "no-referrer" });
  if (!res.ok) throw new Error(`the server answered ${res.status}`);
  const text = await res.text();
  if (text.length > MAX_BYTES) throw new Error("the card is larger than 256 KiB");
  return { text, fetched: res.url };
}

function item(list, cls, label, text) {
  const li = document.createElement("li");
  const tag = document.createElement("strong");
  tag.className = cls;
  tag.textContent = label;
  li.append(tag, " ", text);
  list.append(li);
}

function fact(dl, name, value) {
  if (value == null || value === "") return;
  const dt = document.createElement("dt");
  const dd = document.createElement("dd");
  dt.textContent = name;
  dd.textContent = value;
  dl.append(dt, dd);
}

function show(report) {
  $("result").hidden = false;
  const outcome = report.outcome;
  $("headline").className = outcome;
  $("headline").textContent = `${outcome.toUpperCase()} ${report.subject ?? ""}`;
  const facts = $("facts"), items = $("items");
  facts.replaceChildren();
  items.replaceChildren();
  if (report.error) return item(items, "error", "error", report.error);
  fact(facts, "schema", report.schema_version && `A2A ${report.schema_version}`);
  fact(facts, "sha256", report.card_sha256);
  fact(facts, "agent", report.card && `${report.card.name} ${report.card.version}`);
  fact(facts, "domains", (report.claims ?? []).join(", "));
  for (const f of report.findings ?? []) item(items, f.severity, f.severity, `[${f.code}] ${f.path || "/"}: ${f.message}`);
  for (const e of report.evidence ?? []) {
    const host = e.host ? ` ${e.host}` : "";
    const detail = e.detail ? `: ${e.detail}` : "";
    item(items, e.status, e.status.replace("_", " "), `${e.type}${host} [${e.reason ?? e.method}]${detail}`);
  }
}

async function check(event) {
  event.preventDefault();
  const url = $("url").value.trim();
  const domains = $("domains").value.trim();
  try {
    let text = $("paste").value, requested = "", fetched = "";
    if (url) {
      if (!url.startsWith("https://")) throw new Error("only https:// URLs are checked");
      ({ text, fetched } = await load(url));
      requested = url;
    }
    show(JSON.parse(checkCard(text, requested, fetched, domains, Date.now())));
  } catch (e) {
    const hint = e instanceof TypeError ? " The site may not let other pages read it (CORS); paste the card instead." : "";
    show({ outcome: "error", subject: url, error: `${e.message}.${hint}` });
  }
}

await init();
$("go").disabled = false;
$("go").textContent = `Check (agentvetted ${version()})`;
$("form").addEventListener("submit", check);
