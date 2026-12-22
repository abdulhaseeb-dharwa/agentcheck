//! Key files: made, read back, refused when wrong, and never shown.
#![allow(clippy::unwrap_used)]

use agentvetted_client::{AgentKey, ClientError, Signer, sign};
use agentvetted_core::EvidenceStatus;
use agentvetted_inspect::request::RequestVerifier;
use agentvetted_sig::request::RequestKeys;
use time::OffsetDateTime;

/// Why `text` was refused as a key file.
fn refused(text: &str) -> String {
    let err = AgentKey::from_jwk(text).err().unwrap();
    assert!(matches!(err, ClientError::KeyFile(_)), "{err}");
    err.to_string()
}

#[test]
fn a_saved_key_reads_back_as_the_same_key() {
    let key = AgentKey::generate().unwrap();
    let again = AgentKey::from_jwk(&key.private_jwk()).unwrap();
    assert_eq!(again.keyid(), key.keyid());
    assert_eq!(again.key_directory(), key.key_directory());
}

#[test]
fn each_new_key_is_different() {
    let a = AgentKey::generate().unwrap();
    let b = AgentKey::generate().unwrap();
    assert_ne!(a.keyid(), b.keyid());
}

#[test]
fn the_private_part_stays_out_of_public_output() {
    let key = AgentKey::from_seed([1; 32]);
    let jwk: serde_json::Value = serde_json::from_str(&key.private_jwk()).unwrap();
    let d = jwk["d"].as_str().unwrap();
    assert!(!key.key_directory().contains(d));
    assert!(!format!("{key:?}").contains(d));
    let signer = Signer::from_key(key, "https://agent.example".parse().unwrap()).unwrap();
    assert!(!format!("{signer:?}").contains(d));
}

#[test]
fn a_public_or_wrong_key_is_refused() {
    let key = AgentKey::from_seed([2; 32]);
    let mut jwk: serde_json::Value = serde_json::from_str(&key.private_jwk()).unwrap();
    let public = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": jwk["x"]});
    assert!(refused(&public.to_string()).contains("`d`"));
    assert!(refused(r#"{"kty":"EC","crv":"P-256","d":"AA"}"#).contains("Ed25519"));
    assert!(refused(r#"{"kty":"OKP","crv":"Ed25519","d":"AAAA"}"#).contains("32 bytes"));
    assert!(refused("not json").contains("JSON"));
    assert!(refused(&" ".repeat(5000)).contains("4 KiB"));
    jwk["x"] = "AAAA".into();
    assert!(refused(&jwk.to_string()).contains("does not match"));
}

#[tokio::test]
async fn the_published_directory_verifies_what_the_key_signs() {
    let key = AgentKey::generate().unwrap();
    let mut trusted = RequestKeys::default();
    trusted.add_key_set(key.key_directory().as_bytes()).unwrap();
    let signer = Signer::from_key(key, "https://agent.example".parse().unwrap()).unwrap();
    let mut req = http::Request::get("https://shop.example/rooms")
        .body(())
        .unwrap();
    sign(&mut req, &signer).unwrap();
    let verifier = RequestVerifier::new()
        .with_keys(trusted)
        .expect_authority("shop.example");
    let got = verifier.verify(&req, OffsetDateTime::now_utc()).await;
    assert_eq!(
        got.evidence.status,
        EvidenceStatus::Verified,
        "{:?}",
        got.evidence
    );
}
