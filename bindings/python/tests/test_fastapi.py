"""The FastAPI dependency and the httpx auth, end to end in process."""

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from agentvetted import Blocked, CardChecker, Signer, Verdict
from agentvetted.fastapi import AgentVerifier
from agentvetted.httpx import AgentAuth

SIGNER = Signer(bytes([6] * 32), "https://agent.example/keys")
POLICY = 'default = "allow"\n[require]\nsigned_request = true'


def client() -> TestClient:
    app = FastAPI()
    check = AgentVerifier(POLICY, keys=SIGNER.key_directory(), authority="testserver")

    @app.get("/rooms")
    def rooms(verdict: Verdict = Depends(check)):
        return {"decision": verdict.decision, "keyid": verdict.keyid}

    return TestClient(app)


def test_signed_agent_gets_in():
    res = client().get("/rooms", auth=AgentAuth(SIGNER))
    assert res.status_code == 200
    assert res.json() == {"decision": "allow", "keyid": SIGNER.keyid}


def test_unsigned_request_gets_403():
    assert client().get("/rooms").status_code == 403


def test_replayed_signature_gets_403():
    app = client()
    headers = dict(SIGNER.sign("GET", "http://testserver/rooms"))
    assert app.get("/rooms", headers=headers).status_code == 200
    assert app.get("/rooms", headers=headers).status_code == 403


def test_checker_blocks_a_target_the_policy_denies():
    auth = AgentAuth(SIGNER, CardChecker("[require]\nsigned_card = true"))
    with pytest.raises(Blocked) as err:
        client().get("/rooms", auth=auth)
    assert err.value.verdict.reason == "signed_card_required"


def test_verify_agent_refuses_unsigned_requests():
    from agentvetted.fastapi import verify_agent

    app = FastAPI()

    @app.get("/")
    def root(verdict: Verdict = Depends(verify_agent)):
        return {}

    assert TestClient(app).get("/").status_code == 403
