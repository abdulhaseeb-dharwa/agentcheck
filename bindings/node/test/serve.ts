// Start a Node HTTP server on a free local port for a test.

import { createServer, type RequestListener, type Server } from "node:http";
import type { AddressInfo } from "node:net";

/** Listens on 127.0.0.1, then lets `build` make the handler for that address. */
export async function serve(build: (authority: string) => RequestListener): Promise<{
  url: string;
  server: Server;
}> {
  const server = createServer();
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const authority = `127.0.0.1:${(server.address() as AddressInfo).port}`;
  server.on("request", build(authority));
  return { url: `http://${authority}`, server };
}
