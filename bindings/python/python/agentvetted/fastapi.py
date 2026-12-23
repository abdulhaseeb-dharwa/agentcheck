"""A FastAPI dependency that only lets agents the policy allows through.

    from fastapi import Depends, FastAPI
    from agentvetted import Verdict
    from agentvetted.fastapi import verify_agent

    app = FastAPI()

    @app.get("/rooms")
    def rooms(verdict: Verdict = Depends(verify_agent)):
        return {"agent": verdict.keyid}
"""

from __future__ import annotations

from typing import Dict, Optional

from fastapi import HTTPException, Request

from . import Verdict, Verifier

__all__ = ["SIGNED_AGENTS_ONLY", "AgentVerifier", "verify_agent"]


class AgentVerifier:
    """A dependency: verifies the request (and, with ``claims=True``, the
    agent an unsigned request names in ``User-Agent``), answers 403 when
    the policy denies, and otherwise hands the handler the ``Verdict``.

    It is a plain function to FastAPI, so it runs in the threadpool and a
    key fetch never blocks the event loop.
    """

    def __init__(self, policy: Optional[str] = None, *, keys: Optional[str] = None,
                 fetch_keys: bool = True, authority: Optional[str] = None,
                 claims: bool = False, ranges: Optional[Dict[str, str]] = None,
                 reverse_dns: bool = True) -> None:
        self._verifier = Verifier(policy, keys=keys, fetch_keys=fetch_keys,
                                  authority=authority, claims=claims, ranges=ranges,
                                  reverse_dns=reverse_dns)

    def __call__(self, request: Request) -> Verdict:
        """The peer is the connection's address. Behind a proxy, run uvicorn
        with ``--proxy-headers`` and ``--forwarded-allow-ips`` set to the
        proxies you trust, so this is the real client."""
        peer = request.client.host if request.client else None
        verdict = self._verifier.verify(request.method, str(request.url),
                                        request.headers.items(), peer)
        if not verdict.proceeds:
            raise HTTPException(status_code=403)
        return verdict


SIGNED_AGENTS_ONLY = 'default = "allow"\n[require]\nsigned_request = true\n'
"""The policy behind ``verify_agent``: any agent whose signature verifies."""

verify_agent = AgentVerifier(SIGNED_AGENTS_ONLY)
"""Lets in agents whose Web Bot Auth signature verifies with keys fetched
from their ``Signature-Agent`` directory; refuses the rest with 403. Use
``AgentVerifier(policy)`` to decide by key id or operator."""
