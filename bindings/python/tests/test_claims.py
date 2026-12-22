"""User-Agent claims: checked against vendor ranges, rated, and spoofs refused."""

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from agentvetted import Signer, Verdict, Verifier
from agentvetted.fastapi import AgentVerifier

GOOGLE = '{"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]}'
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
URL = "https://shop.example/"
ALLOW_GOOGLEBOT = 'default = "deny"\n[[agent]]\nclaimed = "googlebot"\ndecision = "allow"'


def verifier(policy: str) -> Verifier:
    return Verifier(policy, claims=True, ranges={"googlebot": GOOGLE}, reverse_dns=False)


def test_real_googlebot_meets_a_claimed_rule():
    v = verifier(ALLOW_GOOGLEBOT).verify("GET", URL, [("user-agent", GOOGLEBOT)], "192.0.2.4")
    assert (v.decision, v.reason, v.rating) == ("allow", "claimed_rule", "claimed_matched")
    assert v.claimed == "googlebot"


def test_spoofed_googlebot_is_denied():
    v = verifier('default = "allow"').verify("GET", URL, [("user-agent", GOOGLEBOT)], "203.0.113.4")
    assert (v.decision, v.reason, v.rating) == ("deny", "claim_mismatch", "claimed_wrong")


def test_no_peer_or_a_browser_is_unknown():
    check = verifier('default = "ask"')
    assert check.verify("GET", URL, [("user-agent", GOOGLEBOT)]).rating == "unknown"
    assert check.verify("GET", URL, [("user-agent", GOOGLEBOT)], "testclient").rating == "unknown"
    assert check.verify("GET", URL, [("user-agent", "curl/8")], "192.0.2.4").rating == "unknown"


def test_signed_requests_are_verified_and_claims_off_by_default():
    signer = Signer(bytes([8] * 32), "https://agent.example/keys")
    check = Verifier('default = "allow"', keys=signer.key_directory())
    v = check.verify("GET", URL, signer.sign("GET", URL), "203.0.113.4")
    assert v.rating == "verified"
    v = check.verify("GET", URL, [("user-agent", GOOGLEBOT)], "203.0.113.4")
    assert (v.decision, v.rating) == ("allow", "unknown")


def test_fastapi_passes_the_client_address():
    app = FastAPI()
    check = AgentVerifier('default = "allow"', claims=True, ranges={"googlebot": GOOGLE},
                          reverse_dns=False)

    @app.get("/")
    def root(verdict: Verdict = Depends(check)):
        return {"rating": verdict.rating}

    spoof = TestClient(app, client=("203.0.113.4", 5000))
    assert spoof.get("/", headers={"user-agent": GOOGLEBOT}).status_code == 403
    real = TestClient(app, client=("192.0.2.4", 5000))
    assert real.get("/", headers={"user-agent": GOOGLEBOT}).json() == {"rating": "claimed_matched"}
