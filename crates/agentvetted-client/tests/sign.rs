//! A signed request verifies with the signer's published key directory.
#![allow(clippy::unwrap_used)]

use agentvetted_client::{ClientError, Signer, sign};
use agentvetted_core::EvidenceStatus;
use agentvetted_inspect::request::{RequestInspection, RequestVerifier};
use agentvetted_sig::request::RequestKeys;
use http::Request;
use time::OffsetDateTime;

fn signer() -> Signer {
    Signer::new([9; 32], "https://agent.example/keys".parse().unwrap()).unwrap()
}

fn verifier(signer: &Signer) -> RequestVerifier {
    let mut keys = RequestKeys::default();
    keys.add_key_set(signer.key_directory().as_bytes()).unwrap();
    RequestVerifier::new()
        .with_keys(keys)
        .expect_authority("shop.example")
}

async fn check(req: &Request<()>, signer: &Signer) -> RequestInspection {
    verifier(signer)
        .verify(req, OffsetDateTime::now_utc())
        .await
}

fn signed(uri: &str) -> Request<()> {
    let mut req = Request::post(uri).body(()).unwrap();
    sign(&mut req, &signer()).unwrap();
    req
}

#[tokio::test]
async fn signed_request_verifies_with_the_key_directory() {
    let got = check(&signed("https://shop.example/rooms?day=1"), &signer()).await;
    assert_eq!(
        got.evidence.status,
        EvidenceStatus::Verified,
        "{:?}",
        got.evidence
    );
    assert_eq!(got.keyid.as_deref(), Some(signer().keyid()));
}

#[tokio::test]
async fn changed_path_fails() {
    let mut req = signed("https://shop.example/rooms");
    *req.uri_mut() = "https://shop.example/admin".parse().unwrap();
    let got = check(&req, &signer()).await;
    assert_eq!(got.evidence.status, EvidenceStatus::Failed);
}

#[tokio::test]
async fn changed_method_fails() {
    let mut req = signed("https://shop.example/rooms");
    *req.method_mut() = http::Method::DELETE;
    assert_eq!(
        check(&req, &signer()).await.evidence.status,
        EvidenceStatus::Failed
    );
}

#[tokio::test]
async fn other_host_fails_the_authority_check() {
    let got = check(&signed("https://other.example/rooms"), &signer()).await;
    assert_ne!(got.evidence.status, EvidenceStatus::Verified);
}

#[tokio::test]
async fn each_signature_has_a_fresh_nonce() {
    let (a, b) = (
        signed("https://shop.example/"),
        signed("https://shop.example/"),
    );
    assert_ne!(
        a.headers()["signature-input"],
        b.headers()["signature-input"]
    );
    let verifier = verifier(&signer());
    let now = OffsetDateTime::now_utc();
    for req in [&a, &b] {
        let got = verifier.verify(req, now).await;
        assert_eq!(got.evidence.status, EvidenceStatus::Verified);
    }
}

#[test]
fn plain_http_key_directory_is_refused() {
    let got = Signer::new([9; 32], "http://agent.example/keys".parse().unwrap());
    assert!(matches!(got, Err(ClientError::AgentUrl(_))));
}

#[test]
fn request_without_host_is_refused() {
    let mut req = Request::get("/rooms").body(()).unwrap();
    assert!(matches!(
        sign(&mut req, &signer()),
        Err(ClientError::NoAuthority)
    ));
}

#[test]
fn debug_output_hides_the_key() {
    let shown = format!("{:?}", signer());
    assert!(shown.contains("keyid") && !shown.contains("seed"));
}
