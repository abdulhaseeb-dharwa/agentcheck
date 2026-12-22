//! Signed Agent Cards that should verify, and cards with no signature.
#![allow(clippy::unwrap_used)]

mod common;

use agentvetted_core::{EvidenceStatus as S, EvidenceType};
use common::{card, check, ec_jwk, ed_jwk, key_set, sign, signed};
use serde_json::json;

#[test]
fn eddsa_signature_verifies() {
    let header = json!({"alg": "EdDSA", "kid": "k1", "typ": "JOSE"});
    let c = signed(card(), vec![sign(&card(), &header)]);
    let out = check(&c, Some(&key_set(&[ed_jwk("k1")])));
    assert_eq!(out[0].status, S::Verified, "{out:?}");
    assert_eq!(out[0].evidence_type, EvidenceType::CardSignature);
    assert_eq!(out[0].method, "jws");
    assert!(
        out[0]
            .detail
            .as_deref()
            .unwrap()
            .contains("kid=k1 alg=EdDSA")
    );
    assert_eq!(out[0].verified_at, Some(common::NOW));
}

#[test]
fn es256_signature_verifies() {
    let header = json!({"alg": "ES256", "kid": "ec"});
    let c = signed(card(), vec![sign(&card(), &header)]);
    let out = check(&c, Some(&key_set(&[ed_jwk("k1"), ec_jwk("ec")])));
    assert_eq!(out[0].status, S::Verified, "{out:?}");
}

#[test]
fn signature_over_defaults_removed_form_verifies() {
    let mut served = card();
    served["skills"][0]["examples"] = json!([]);
    served["documentationUrl"] = json!("");
    let header = json!({"alg": "EdDSA", "kid": "k1"});
    let c = signed(served, vec![sign(&card(), &header)]);
    let out = check(&c, Some(&key_set(&[ed_jwk("k1")])));
    assert_eq!(out[0].status, S::Verified, "{out:?}");
    assert!(
        out[0]
            .detail
            .as_deref()
            .unwrap()
            .contains("jcs_defaults_removed")
    );
}

#[test]
fn edited_card_fails() {
    let header = json!({"alg": "EdDSA", "kid": "k1"});
    let mut c = signed(card(), vec![sign(&card(), &header)]);
    c["url"] = json!("https://evil.example/a2a");
    let out = check(&c, Some(&key_set(&[ed_jwk("k1")])));
    assert_eq!(out[0].status, S::Failed);
    assert_eq!(out[0].reason.as_deref(), Some("bad_signature"));
}

#[test]
fn no_keys_is_a_warning_not_a_failure() {
    let header = json!({"alg": "EdDSA", "kid": "k1"});
    let c = signed(card(), vec![sign(&card(), &header)]);
    let out = check(&c, None);
    assert_eq!(out[0].status, S::Warning);
    assert_eq!(out[0].reason.as_deref(), Some("key_unavailable"));
}

#[test]
fn jku_host_is_recorded() {
    let header = json!({"alg": "EdDSA", "kid": "k1", "jku": "https://keys.acme.com/jwks.json"});
    let c = signed(card(), vec![sign(&card(), &header)]);
    let out = check(&c, Some(&key_set(&[ed_jwk("k1")])));
    assert_eq!(out[0].status, S::Verified);
    assert_eq!(out[0].host.as_deref(), Some("keys.acme.com"));
}

#[test]
fn card_without_signatures_reports_not_signed() {
    let (list, skipped) = agentvetted_sig::card::signatures(&card());
    assert!(list.is_empty() && !skipped);
    let record = agentvetted_sig::card::not_signed();
    assert_eq!(record.status, S::NotPresent);
    assert_eq!(record.reason.as_deref(), Some("not_signed"));
}
