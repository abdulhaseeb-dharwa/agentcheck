"""Key files from ``agentvetted keygen``, and signing on by default."""

import base64
import json

import httpx
import pytest

from agentvetted import Signer
from agentvetted.httpx import AgentAuth

AGENT = "https://agent.example"
SEED = bytes([7] * 32)
JWK = json.dumps({"kty": "OKP", "crv": "Ed25519",
                  "d": base64.urlsafe_b64encode(SEED).decode().rstrip("=")})


def sent_headers(auth: AgentAuth) -> httpx.Headers:
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["headers"] = request.headers
        return httpx.Response(204)

    with httpx.Client(transport=httpx.MockTransport(handler), auth=auth) as client:
        client.get("https://shop.example/rooms")
    return seen["headers"]


def test_key_file_gives_the_same_key_as_its_seed():
    assert Signer.from_jwk(JWK, AGENT).keyid == Signer(SEED, AGENT).keyid


def test_public_or_broken_key_file_is_a_value_error():
    with pytest.raises(ValueError):
        Signer.from_jwk('{"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}', AGENT)
    with pytest.raises(ValueError):
        Signer.from_jwk("not json", AGENT)


def test_auth_signs_every_request():
    headers = sent_headers(AgentAuth(Signer.from_jwk(JWK, AGENT)))
    assert headers["signature-agent"] == 'sig1="https://agent.example/"'
    assert "signature" in headers


def test_auth_needs_a_signer_unless_asked_not_to_sign():
    with pytest.raises(TypeError):
        AgentAuth(None)
    headers = sent_headers(AgentAuth.unsigned())
    assert "signature" not in headers
