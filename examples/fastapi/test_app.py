"""The signed demo agent gets in; unsigned and replayed requests do not."""

from fastapi.testclient import TestClient

from agentvetted.httpx import AgentAuth
from app import DEMO_SIGNER, create_app


def client() -> TestClient:
    return TestClient(create_app("testserver"))


def test_signed_agent_is_let_in():
    res = client().get("/rooms", auth=AgentAuth(DEMO_SIGNER))
    assert res.status_code == 200
    body = res.json()
    assert body["decision"] == "allow"
    assert body["evidence"][0]["status"] == "verified"


def test_unsigned_request_is_refused():
    assert client().get("/rooms").status_code == 403


def test_replayed_signature_is_refused():
    app = client()
    headers = dict(DEMO_SIGNER.sign("GET", "http://testserver/rooms"))
    assert app.get("/rooms", headers=headers).status_code == 200
    assert app.get("/rooms", headers=headers).status_code == 403
