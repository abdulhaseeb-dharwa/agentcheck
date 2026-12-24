# Python

The `agentvetted` package wraps the Rust core. It has a FastAPI dependency
for servers, an httpx auth for agents, and three plain classes under both.

```sh
pip install "agentvetted[fastapi]"   # servers
pip install "agentvetted[httpx]"     # agents
```

Python 3.9 or later, on Linux, macOS and Windows.

## Servers: FastAPI

`verify_agent` lets in any agent whose signature verifies with keys fetched
from its own key directory, and answers `403` to everyone else:

```python
from fastapi import Depends, FastAPI
from agentvetted import Verdict
from agentvetted.fastapi import verify_agent

app = FastAPI()

@app.get("/rooms")
def rooms(verdict: Verdict = Depends(verify_agent)):
    return {"agent": verdict.keyid, "operator": verdict.operator}
```

To decide by key id or operator, give your own [policy](policy.md):

```python
from pathlib import Path
from agentvetted.fastapi import AgentVerifier

check = AgentVerifier(Path("policy.toml").read_text(), authority="shop.example")

@app.post("/book")
def book(verdict: Verdict = Depends(check)):
    if verdict.decision == "ask":
        return {"status": "needs a person"}
    ...
```

The dependency is a plain function to FastAPI, so it runs in the
threadpool and a key fetch never blocks the event loop.

`AgentVerifier` and `Verifier` take the same options:

| Option | Default | Meaning |
|---|---|---|
| `policy` | none | Policy TOML. Without one, every agent is denied |
| `keys` | none | A key directory (JSON) to trust instead of fetching keys |
| `fetch_keys` | `True` | Fetch each signer's `Signature-Agent` key directory |
| `authority` | none | The host (and port) signatures must be made for |
| `claims` | `False` | Check the agent an unsigned request names in `User-Agent` |
| `ranges` | none | Agent name to range list JSON, used instead of fetching |
| `reverse_dns` | `True` | Confirm claims by forward-confirmed reverse DNS |

With `claims=True` the peer address is `request.client.host`. Behind a
proxy, run uvicorn with `--proxy-headers` and `--forwarded-allow-ips` set to
the proxies you trust. See [Claim check](claims.md).

## Agents: httpx

`AgentAuth` signs every request, after checking the target's card when you
give it a `CardChecker`:

```python
import httpx
from agentvetted import Blocked, CardChecker, Signer
from agentvetted.httpx import AgentAuth

signer = Signer.from_jwk(open("agent-key.jwk").read(), "https://agent.example")
auth = AgentAuth(signer, CardChecker('default = "allow"\non_warning = "deny"'))

try:
    res = httpx.get("https://shop.example/rooms", auth=auth)
except Blocked as err:
    print("not calling", err.target, "because", err.verdict.reason)
```

It works with `httpx.Client` and `httpx.AsyncClient`.
`AgentAuth.unsigned(checker)` checks targets and signs nothing, on purpose.

## The classes underneath

Use these with any framework or HTTP client.

| Class | Method | Returns |
|---|---|---|
| `Verifier(policy, **options)` | `verify(method, url, headers, peer=None)` | `Verdict` |
| `Signer(seed, agent, *, validity_secs=300)` | `sign(method, url, headers=())` | signature headers as `(name, value)` pairs |
| `Signer.from_jwk(jwk, agent)` | `key_directory()` | the public key directory JSON |
| `CardChecker(policy)` | `check(url)` | `Verdict` for the agent at that origin |

`headers` is any iterable of `(name, value)` pairs. `agent` is the agent's
`https` URL: servers fetch its key from that origin, at
`/.well-known/http-message-signatures-directory`. A `CardChecker` caches
verdicts per origin for 10 minutes, so keep one per app; the same goes for
`Verifier`, which caches keys and remembers nonces.

`Verdict` is a frozen dataclass:

| Field | Meaning |
|---|---|
| `decision` | `"allow"`, `"deny"` or `"ask"` |
| `reason` | Why: `default`, `operator_rule`, `evidence_failed` and others ([Policy](policy.md#reasons)) |
| `keyid`, `operator` | Who signed, when the signature verified |
| `claimed` | The agent whose `User-Agent` claim matched its vendor's addresses |
| `rating` | `verified`, `claimed_matched`, `claimed_wrong` or `unknown` |
| `evidence` | The evidence records, as dicts ([schema](evidence.md#evidence-records)) |
| `proceeds` | `True` unless the decision is `deny` |

`Blocked` carries `target` and `verdict`.

## Runnable example

[`examples/fastapi`](https://github.com/abdulhaseeb-dharwa/agentvetted/tree/main/examples/fastapi)
has a server and a demo agent (`call.py`) that also gets into the Rust and
Node examples.
