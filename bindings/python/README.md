# agentvetted for Python

The agentvetted Rust core as a Python package (built with maturin, one
`abi3` wheel per platform for Python 3.9 and later).

- Servers: `agentvetted.fastapi.verify_agent` (or `AgentVerifier(policy)`)
  as a FastAPI dependency. It answers 403 when the policy denies and hands
  the handler a `Verdict` otherwise.
- Agents: `agentvetted.httpx.AgentAuth(signer, checker)` checks the target's
  card by policy and signs each request with Web Bot Auth.

Build and test locally:

```sh
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install maturin
maturin develop --release --extras test
pytest tests
```

This crate is its own Cargo workspace, so `cargo test --workspace` at the
repository root never needs Python.
