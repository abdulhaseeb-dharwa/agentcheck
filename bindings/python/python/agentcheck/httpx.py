"""httpx auth that checks the target agent and signs what it sends.

    import httpx
    from agentcheck import CardChecker, Signer
    from agentcheck.httpx import AgentAuth

    auth = AgentAuth(Signer(seed, "https://me.example/keys"), CardChecker(policy))
    httpx.get("https://shop.example/rooms", auth=auth)
"""

from __future__ import annotations

from typing import Generator, Optional

import httpx

from . import Blocked, CardChecker, Signer

__all__ = ["AgentAuth"]


class AgentAuth(httpx.Auth):
    """Checks the target's card (when a checker is given), raises
    ``Blocked`` when the policy denies it, and signs the request (when a
    signer is given). Works with ``httpx.Client`` and ``httpx.AsyncClient``.
    """

    def __init__(self, signer: Optional[Signer] = None,
                 checker: Optional[CardChecker] = None) -> None:
        self._signer = signer
        self._checker = checker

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
