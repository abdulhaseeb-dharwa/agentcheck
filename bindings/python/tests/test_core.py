"""The native core: signing, verifying, policy and card checks."""

import pytest

from agentvetted import CardChecker, Signer, Verifier

AGENT = "https://agent.example/keys"
URL = "https://shop.example/rooms"


def signer() -> Signer:
    return Signer(bytes([5] * 32), AGENT)


def verifier(policy='default = "allow"') -> Verifier:
    return Verifier(policy, keys=signer().key_directory(), authority="shop.example")


def test_signed_request_verifies():
    headers = signer().sign("GET", URL)
    verdict = verifier().verify("GET", URL, headers)
    assert verdict.decision == "allow"
    assert verdict.keyid == signer().keyid
    assert verdict.evidence[0]["status"] == "verified"


def test_changed_path_fails_and_is_denied():
    headers = signer().sign("GET", URL)
    verdict = verifier().verify("GET", "https://shop.example/admin", headers)
    assert verdict.decision == "deny"
    assert not verdict.proceeds


def test_unsigned_request_is_denied_when_signing_is_required():
    verdict = verifier("[require]\nsigned_request = true").verify("GET", URL, [])
    assert verdict.reason == "signed_request_required"


def test_bad_policy_is_a_value_error():
    with pytest.raises(ValueError):
        Verifier("default = 'maybe'")


def test_seed_must_be_32_bytes():
    with pytest.raises(ValueError):
        Signer(b"short", AGENT)


def test_plain_http_target_card_is_not_present():
    verdict = CardChecker('default = "ask"').check("http://127.0.0.1:9/")
    assert verdict.decision == "ask"
    assert verdict.evidence[0]["status"] == "not_present"
