// Call a server as the signed demo agent: node dist/call.js [url]
// Works against this example (port 8787) and the axum one (port 3000).

import { agentFetch } from "agentvetted";
import { DEMO_SIGNER } from "./app.js";

const url = process.argv[2] ?? "http://127.0.0.1:8787/rooms";
const res = await agentFetch(DEMO_SIGNER)(url);
console.log(res.status);
console.log(await res.text());
process.exitCode = res.ok ? 0 : 1;
