"""httpx auth that checks the target agent and signs what it sends.

    import httpx
    from agentvetted import CardChecker, Signer
    from agentvetted.httpx import AgentAuth

    signer = Signer.from_jwk(open("agent-key.jwk").read(), "https://me.example")
    auth = AgentAuth(signer, CardChecker(policy))
    httpx.get("https://shop.example/rooms", auth=auth)

It signs every request. ``AgentAuth.unsigned(checker)`` skips signing.
"""

from __future__ import annotations

from typing import Generator, Optional

import httpx

from . import Blocked, CardChecker, Signer

__all__ = ["AgentAuth"]


class AgentAuth(httpx.Auth):
    """Signs every request, after checking the target's card (when a
    checker is given) and raising ``Blocked`` when the policy denies it.
    Works with ``httpx.Client`` and ``httpx.AsyncClient``.
    """

    def __init__(self, signer: Signer, checker: Optional[CardChecker] = None) -> None:
        if signer is None:
            raise TypeError("AgentAuth signs by default: pass a Signer, "
                            "or use AgentAuth.unsigned() to send unsigned requests")
        self._signer: Optional[Signer] = signer
        self._checker = checker

    @classmethod
    def unsigned(cls, checker: Optional[CardChecker] = None) -> "AgentAuth":
        """An auth that only checks targets and signs nothing."""
        auth = cls.__new__(cls)
        auth._signer = None
        auth._checker = checker
        return auth

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        url = str(request.url)
        if self._checker is not None:
            verdict = self._checker.check(url)
            if not verdict.proceeds:
                raise Blocked(url, verdict)
        if self._signer is not None:
            for name, value in self._signer.sign(request.method, url, request.headers.items()):
                request.headers[name] = value
        yield request
