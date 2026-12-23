# Signing guide: from no key to a verified signed request

An agent that signs its requests can be told apart from every other bot:
the server checks the signature against a public key the agent publishes
on its own site (Web Bot Auth, RFC 9421). This guide takes an agent from
no key to a signed request that agentvetted verifies. It takes about five
minutes once you have a site to publish on.

You need the `agentvetted` CLI (`cargo install --path crates/agentvetted`
from this repo) and an HTTPS site for the agent, called
`https://agent.example` below.

## 1. Make a key

```sh
agentvetted keygen
```

This writes `agent-key.jwk`, the private key, and prints its key id. It
never overwrites an existing file and never prints the private key. On
Linux and macOS the file is readable by you only (mode 600); on Windows it
gets your user folder's permissions, so keep it inside your user folder.

Keep the key out of version control (`echo agent-key.jwk >> .gitignore`)
and treat it like a password. Use `--out <path>` to put it elsewhere.

## 2. Write the public key directory

```sh
agentvetted publish --key agent-key.jwk --out public
```

This writes `public/.well-known/http-message-signatures-directory`: a JSON
key set holding the public key only.

## 3. Serve it

Upload it so that it is served at
`https://agent.example/.well-known/http-message-signatures-directory` with
the content type `application/http-message-signatures-directory+json`
(`application/json` is accepted too). The file has no extension, so most
hosts need to be told the content type:

- **Netlify or Cloudflare Pages**: add a `_headers` file next to `.well-known`:

  ```text
  /.well-known/http-message-signatures-directory
    Content-Type: application/http-message-signatures-directory+json
  ```

- **nginx**:

  ```nginx
  location = /.well-known/http-message-signatures-directory {
      default_type application/http-message-signatures-directory+json;
  }
  ```

- **Caddy**:

  ```text
  header /.well-known/http-message-signatures-directory Content-Type application/http-message-signatures-directory+json
  ```

GitHub Pages can't set a content type, so it can't serve the directory.

To try it without a site, serve the folder locally and put a temporary
public HTTPS address in front of it, for example with a Cloudflare quick
tunnel (`cloudflared tunnel --url http://127.0.0.1:8080`):

```sh
python -c "import functools, http.server as h; H = h.SimpleHTTPRequestHandler; H.extensions_map = {'': 'application/http-message-signatures-directory+json'}; h.ThreadingHTTPServer(('127.0.0.1', 8080), functools.partial(H, directory='public')).serve_forever()"
```

## 4. Check it live

```sh
agentvetted publish --key agent-key.jwk --check https://agent.example
```

This signs a request as the agent, fetches the live directory the way a
server does (HTTPS only, no redirects, 64 KiB at most, key-set content
types only) and verifies the signature. `PASS` with `verified` means
servers can verify your agent. Anything else fails (exit 1) and says why,
for example a wrong content type or a key that isn't in the directory.

## 5. Sign requests

Signing is on by default in both clients. The `Signature-Agent` URL you
give is the agent's site; servers fetch the key from its origin.

Rust, with `reqwest-middleware`:

```rust
use agentvetted_client::{AgentKey, AgentMiddleware, Signer};

let key = AgentKey::from_jwk(&std::fs::read_to_string("agent-key.jwk")?)?;
let signer = Signer::from_key(key, "https://agent.example".parse()?)?;
let client = reqwest_middleware::ClientBuilder::new(reqwest::Client::new())
    .with(AgentMiddleware::new(signer))
    .build();
client.get("https://shop.example/rooms").send().await?;
```

Python, with httpx:

```python
import httpx
from agentvetted import Signer
from agentvetted.httpx import AgentAuth

signer = Signer.from_jwk(open("agent-key.jwk").read(), "https://agent.example")
httpx.get("https://shop.example/rooms", auth=AgentAuth(signer))
```

Add a `CardChecker` (`.checking(...)` in Rust, the second argument in
Python) to check the other agent's card first. To send unsigned requests,
say so: `AgentMiddleware::unsigned()` or `AgentAuth.unsigned()`.

A server running `agentvetted-tower` or `agentvetted.fastapi` with key
fetching on (the default) now verifies your agent by its key and operator.

## Changing the key

Make a new key, publish its directory, check it, then switch the agent to
it. Requests signed with the old key stop verifying once servers fetch the
new directory (they cache it for up to 10 minutes).

## Not covered yet

The directory is a static file, so its response is not itself signed.
Some verifiers, such as Cloudflare's signed-agent registration, also ask
for a signature on the directory response; agentvetted does not need one.
