//! The request verifier: trusted keys, nonces, authority, key fetch off.

mod common;

use agentvetted_core::EvidenceStatus;
use agentvetted_inspect::request::{RequestVerifier, head_of};
use agentvetted_sig::reason;
use http::Request;
use time::OffsetDateTime;

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

#[tokio::test]
async fn trusted_key_verifies_and_names_the_key_but_no_operator() {
    let verifier = RequestVerifier::new().with_keys(common::keys());
    let seen = verifier
        .verify(&common::signed("shop.example", now(), "n1"), now())
        .await;
    assert_eq!(seen.evidence.status, EvidenceStatus::Verified);
    assert_eq!(seen.keyid.as_deref(), Some(common::keyid().as_str()));
    assert!(
        seen.operator.is_none(),
        "trusted keys vouch for the key, not a host"
    );
    assert!(seen.key_source.is_none());
}

#[tokio::test]
async fn unsigned_request_is_not_present() {
    let verifier = RequestVerifier::new();
    let req = Request::get("https://shop.example/").body(()).unwrap();
    let seen = verifier.verify(&req, now()).await;
    assert_eq!(seen.evidence.status, EvidenceStatus::NotPresent);
    assert!(seen.keyid.is_none());
}

#[tokio::test]
async fn replay_is_caught_across_requests() {
    let verifier = RequestVerifier::new().with_keys(common::keys());
    let req = common::signed("shop.example", now(), "same");
    assert_eq!(
        verifier.verify(&req, now()).await.evidence.status,
        EvidenceStatus::Verified
    );
    let again = verifier.verify(&req, now()).await;
    assert_eq!(again.evidence.status, EvidenceStatus::Failed);
    assert_eq!(
        again.evidence.reason.as_deref(),
        Some(reason::REPLAYED_NONCE)
    );
    assert!(again.keyid.is_none());
}

#[tokio::test]
async fn without_nonces_a_repeat_passes() {
    let verifier = RequestVerifier::new()
        .with_keys(common::keys())
        .without_nonces();
    let req = common::signed("shop.example", now(), "same");
    for _ in 0..2 {
        assert_eq!(
            verifier.verify(&req, now()).await.evidence.status,
            EvidenceStatus::Verified
        );
    }
}

#[tokio::test]
async fn wrong_authority_fails() {
    let verifier = RequestVerifier::new()
        .with_keys(common::keys())
        .expect_authority("bank.example");
    let seen = verifier
        .verify(&common::signed("shop.example", now(), "n2"), now())
        .await;
    assert_eq!(seen.evidence.status, EvidenceStatus::Failed);
    assert_eq!(
        seen.evidence.reason.as_deref(),
        Some(reason::WRONG_AUTHORITY)
    );
}

#[tokio::test]
async fn key_fetch_off_says_why() {
    let verifier = RequestVerifier::new().without_key_fetch();
    let seen = verifier
        .verify(&common::signed("shop.example", now(), "n3"), now())
        .await;
    assert_eq!(
        seen.evidence.reason.as_deref(),
        Some(reason::KEY_UNAVAILABLE)
    );
    let detail = seen.evidence.detail.unwrap_or_default();
    assert!(detail.contains("key fetch is off"), "{detail}");
}

#[test]
fn head_keeps_method_uri_and_headers() {
    let req = Request::post("https://shop.example/a?b=1")
        .header("x-one", "1")
        .body(vec![1_u8, 2])
        .unwrap();
    let head = head_of(&req);
    assert_eq!(head.method(), req.method());
    assert_eq!(head.uri(), req.uri());
    assert_eq!(head.headers(), req.headers());
}

#[test]
fn verify_future_is_send() {
    fn send<T: Send>(_: T) {}
    let verifier = RequestVerifier::new();
    let req = Request::get("https://shop.example/").body(()).unwrap();
    send(verifier.verify(&req, now()));
}
