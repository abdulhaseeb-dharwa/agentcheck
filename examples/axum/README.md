# axum example

A server whose `GET /rooms` only lets signed agents in, and a demo agent
that calls it with `agentvetted-client`.

```sh
cargo run -p agentvetted-example-axum            # server on 127.0.0.1:3000
cargo run -p agentvetted-example-axum --bin call # signed call: 200 and the verdict
curl -i http://127.0.0.1:3000/rooms             # unsigned: 403
```

The policy is [`policy.toml`](policy.toml). The demo agent's key is public
on purpose, and the server trusts it directly; a real server uses
`RequestVerifier::new()`, which fetches each agent's keys from its
`Signature-Agent` key directory over HTTPS.
