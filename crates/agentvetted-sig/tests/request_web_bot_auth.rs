//! Web Bot Auth request signatures: the happy path and the negative suite.
#![allow(clippy::unwrap_used)]

mod common;

use agentvetted_core::{EvidenceStatus as S, EvidenceType};
use agentvetted_sig::request::{KeySource, MemoryNonces, RequestCheck, RequestKeys, inspect};
use common::NOW;
use common::request::{T, expect, keys, params, run, signed};
use http::Request;

#[test]
fn signed_request_verifies() {
    assert_eq!(NOW.unix_timestamp(), T);
    let req = signed("shop.example", &params(T - 10, T + 300, "n1"));
    let r = run(
        &req,
        Some(&keys()),
        &RequestCheck::new(NOW).expect_authority("shop.example"),
    );
    expect(&r, S::Verified, None);
    assert_eq!(r.evidence_type, EvidenceType::KeyPossession);
    assert_eq!(r.method, "web_bot_auth");
    assert_eq!(r.host.as_deref(), Some("signer.example"));
    assert_eq!(r.expires_at.unwrap().unix_timestamp(), T + 300);
}

#[test]
fn key_directory_comes_from_signature_agent() {
    let req = signed("shop.example", &params(T - 10, T + 300, "n1"));
    let signed = inspect(&req).ok().unwrap();
    let want = "https://signer.example/.well-known/http-message-signatures-directory";
    assert_eq!(
        signed.key_sources(),
        [KeySource::Directory(want.parse().unwrap())]
    );
    assert_eq!(signed.keyid(), Some(common::request::keyid().as_str()));
}

#[test]
fn replayed_nonce_is_refused() {
    let store = MemoryNonces::default();
    let check = RequestCheck::new(NOW).with_nonces(&store);
    let req = signed("shop.example", &params(T - 10, T + 300, "same"));
    expect(&run(&req, Some(&keys()), &check), S::Verified, None);
    expect(
        &run(&req, Some(&keys()), &check),
        S::Failed,
        Some("replayed_nonce"),
    );
}

#[test]
fn wrong_authority_is_refused() {
    let req = signed("evil.example", &params(T - 10, T + 300, "n1"));
    let check = RequestCheck::new(NOW).expect_authority("shop.example");
    expect(
        &run(&req, Some(&keys()), &check),
        S::Failed,
        Some("wrong_authority"),
    );
}

#[test]
fn tampered_request_fails() {
    let mut req = signed("shop.example", &params(T - 10, T + 300, "n1"));
    *req.uri_mut() = "https://other.example/rooms".parse().unwrap();
    expect(
        &run(&req, Some(&keys()), &RequestCheck::new(NOW)),
        S::Failed,
        Some("bad_signature"),
    );
}

#[test]
fn unknown_key_fails_and_missing_keys_warn() {
    let req = signed("shop.example", &params(T - 10, T + 300, "n1"));
    let mut other = RequestKeys::default();
    let x = common::b64(&[3; 32]);
    let set = serde_json::json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": x}]});
    other.add_key_set(set.to_string().as_bytes()).unwrap();
    expect(
        &run(&req, Some(&other), &RequestCheck::new(NOW)),
        S::Failed,
        Some("unknown_key"),
    );
    expect(
        &run(&req, None, &RequestCheck::new(NOW)),
        S::Warning,
        Some("key_unavailable"),
    );
}

#[test]
fn unsigned_and_untagged_requests_are_not_present() {
    let plain = Request::get("https://shop.example/")
        .body(Vec::new())
        .unwrap();
    expect(
        &run(&plain, None, &RequestCheck::new(NOW)),
        S::NotPresent,
        Some("not_signed"),
    );
    let p = params(T - 10, T + 300, "n1").replace("web-bot-auth", "other");
    let untagged = signed("shop.example", &p);
    expect(
        &run(&untagged, None, &RequestCheck::new(NOW)),
        S::NotPresent,
        Some("not_web_bot_auth"),
    );
}

#[test]
fn missing_expires_is_malformed() {
    let p = params(T - 10, T + 300, "n1").replace(&format!(";expires={}", T + 300), "");
    let req = signed("shop.example", &p);
    expect(
        &run(&req, Some(&keys()), &RequestCheck::new(NOW)),
        S::Failed,
        Some("malformed_signature"),
    );
}
