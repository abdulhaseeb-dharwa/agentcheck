"""A FastAPI server whose GET /rooms only lets signed agents in.

Run: uvicorn app:app --port 8000
"""

from pathlib import Path

from fastapi import Depends, FastAPI

from agentvetted import Signer, Verdict
from agentvetted.fastapi import AgentVerifier

POLICY = (Path(__file__).parent / "policy.toml").read_text()

# The demo agent's key, the same as the axum example's. Public on purpose:
# never use it for real. A real server leaves out `keys` and lets the
# verifier fetch each agent's keys from its Signature-Agent directory.
DEMO_SIGNER = Signer(bytes([42] * 32),
                     "https://demo-agent.example/.well-known/http-message-signatures-directory")


def create_app(authority: str) -> FastAPI:
    """The app, checking that signatures were made for `authority`."""
    check = AgentVerifier(POLICY, keys=DEMO_SIGNER.key_directory(), authority=authority)
    app = FastAPI()

    @app.get("/rooms")
    def rooms(verdict: Verdict = Depends(check)):
        return {"decision": verdict.decision, "reason": verdict.reason,
                "keyid": verdict.keyid, "evidence": verdict.evidence}

    return app


app = create_app("127.0.0.1:8000")
