# Express example

The same server as the axum and Hono examples, in Express, with the
`agentvetted` npm package (see `bindings/node`).

```sh
(cd ../../bindings/node && npm ci --ignore-scripts && npm run build:native && npm run build)
npm ci --ignore-scripts && npm run build
npm start                                        # server on 127.0.0.1:8080
node ../hono/dist/call.js http://127.0.0.1:8080/rooms   # signed call: 200
npm test                                         # end to end
```
