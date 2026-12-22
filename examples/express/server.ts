// Serve the example on 127.0.0.1:8080: node dist/server.js

import { createApp } from "./app.js";

const port = 8080;
createApp(`127.0.0.1:${port}`).listen(port, "127.0.0.1", () => {
  console.log(`listening on http://127.0.0.1:${port}/rooms (signed agents only)`);
});
