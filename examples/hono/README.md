# Hono example

The same server as the axum example, in Hono on Node, with the
`agentvetted` npm package (see `bindings/node`), and a TypeScript demo agent.

```sh
(cd ../../bindings/node && npm ci --ignore-scripts && npm run build:native && npm run build)
npm ci --ignore-scripts && npm run build
npm start                                  # server on 127.0.0.1:8787
node dist/call.js                          # signed call: 200 and the verdict
node dist/call.js http://127.0.0.1:3000/rooms   # the axum example, same agent
curl -i http://127.0.0.1:8787/rooms        # unsigned: 403
npm test                                   # end to end, over a real socket
```

The demo agent's key is public on purpose, and the server trusts it
directly; a real server leaves out `keys` and lets the verifier fetch each
agent's keys from its `Signature-Agent` key directory over HTTPS.
