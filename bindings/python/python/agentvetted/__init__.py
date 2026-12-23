"""Verify Web Bot Auth signed agents, and sign and check them as an agent.

``agentvetted.fastapi`` has the FastAPI dependency for servers;
``agentvetted.httpx`` has the httpx auth for agents. Both share the Rust core.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Optional, Tuple

from . import _native

__version__ = _native.__version__

__all__ = ["Blocked", "CardChecker", "Signer", "Verdict", "Verifier", "__version__"]

Headers = Iterable[Tuple[str, str]]


@dataclass(frozen=True)
class Verdict:
    """What a policy decided about one agent, and the evidence behind it."""

    decision: str
    reason: str
    keyid: Optional[str] = None
    operator: Optional[str] = None
    claimed: Optional[str] = None
    rating: Optional[str] = None
    evidence: list = field(default_factory=list)

    @property
    def proceeds(self) -> bool:
        """Whether the agent may go ahead (``allow`` or ``ask``)."""
        return self.decision != "deny"

    @classmethod
    def from_json(cls, raw: str) -> "Verdict":
        data: dict[str, Any] = json.loads(raw)
        return cls(**data)


class Blocked(Exception):
    """The policy denied the target agent, so the request was not sent."""

    def __init__(self, target: str, verdict: Verdict) -> None:
        super().__init__(f"blocked by policy ({verdict.reason}): {target}")
        self.target = target
        self.verdict = verdict


class Verifier:
    """Verifies signed requests and applies a policy. Keep one per app.

    With ``claims=True``, an unsigned request that names a known agent in
    ``User-Agent`` (Googlebot, ChatGPT-User, ClaudeBot...) is checked
    against that vendor's published addresses; pass the client address as
    ``peer``. ``ranges`` maps agent names to range list JSON to use instead
    of fetching. Every verdict carries a ``rating``: ``verified``,
    ``claimed_matched``, ``claimed_wrong`` or ``unknown``.
    """

    def __init__(self, policy: Optional[str] = None, *, keys: Optional[str] = None,
                 fetch_keys: bool = True, authority: Optional[str] = None,
                 claims: bool = False, ranges: Optional[Dict[str, str]] = None,
                 reverse_dns: bool = True) -> None:
        self._native = _native.Verifier(policy, keys=keys, fetch_keys=fetch_keys,
                                        authority=authority, claims=claims,
                                        ranges=ranges, reverse_dns=reverse_dns)

    def verify(self, method: str, url: str, headers: Headers,
               peer: Optional[str] = None) -> Verdict:
        raw = self._native.verify(method, url, list(headers), peer)
        return Verdict.from_json(raw)


class Signer:
    """An agent's Ed25519 key (32-byte seed) and its ``https`` URL. Servers
    fetch the public key from that URL's origin, at
    ``/.well-known/http-message-signatures-directory``."""

    def __init__(self, seed: bytes, agent: str, *, validity_secs: int = 300) -> None:
        self._native = _native.Signer(seed, agent, validity_secs=validity_secs)

    @classmethod
    def from_jwk(cls, jwk: str, agent: str, *, validity_secs: int = 300) -> "Signer":
        """A signer for the key file ``agentvetted keygen`` wrote (its text)."""
        signer = cls.__new__(cls)
        signer._native = _native.Signer.from_jwk(jwk, agent, validity_secs=validity_secs)
        return signer

    @property
    def keyid(self) -> str:
        return self._native.keyid

    def key_directory(self) -> str:
        """The public key directory JSON to serve at the agent's origin."""
        return self._native.key_directory()

    def sign(self, method: str, url: str, headers: Headers = ()) -> list:
        """The ``(name, value)`` signature headers to add to this request."""
        return self._native.sign(method, url, list(headers))


class CardChecker:
    """Checks target agents' cards against a policy, cached per origin."""

    def __init__(self, policy: Optional[str] = None) -> None:
        self._native = _native.CardChecker(policy)

    def check(self, url: str) -> Verdict:
        return Verdict.from_json(self._native.check(url))
