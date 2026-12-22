// Serve the example on 127.0.0.1:8787: node dist/server.js

import { serve } from "@hono/node-server";
import { createApp } from "./app.js";

const port = 8787;
serve({ fetch: createApp(`127.0.0.1:${port}`).fetch, hostname: "127.0.0.1", port }, () => {
  console.log(`listening on http://127.0.0.1:${port}/rooms (signed agents only)`);
});
