//! The negative suite for signed cards: every trick should fail, never pass.
#![allow(clippy::unwrap_used)]

mod common;

use agentvetted_core::EvidenceStatus as S;
use common::{b64, card, check, ec_jwk, ed_jwk, key_set, sign, signed};
use serde_json::{Value, json};

fn reason_for(entries: Vec<Value>, keys: &[Value]) -> (S, String) {
    let out = check(&signed(card(), entries), Some(&key_set(keys)));
    (out[0].status, out[0].reason.clone().unwrap_or_default())
}

fn failed(entries: Vec<Value>, keys: &[Value], why: &str) {
    assert_eq!(reason_for(entries, keys), (S::Failed, why.to_owned()));
}

#[test]
fn alg_none_is_refused() {
    for alg in ["none", "None", "NONE"] {
        let entry = json!({"protected": b64(json!({"alg": alg, "kid": "k1"}).to_string().as_bytes()), "signature": ""});
        failed(vec![entry], &[ed_jwk("k1")], "malformed_signature");
        let entry = json!({"protected": b64(json!({"alg": alg, "kid": "k1"}).to_string().as_bytes()), "signature": "AA"});
        failed(vec![entry], &[ed_jwk("k1")], "alg_none");
    }
}

#[test]
fn hmac_and_rsa_are_not_on_the_allowlist() {
    for alg in ["HS256", "RS256", "ES384", "PS256"] {
        let entry = sign(&card(), &json!({"alg": alg, "kid": "k1"}));
        let out = check(
            &signed(card(), vec![entry]),
            Some(&key_set(&[ed_jwk("k1")])),
        );
        assert_eq!(out[0].status, S::Warning, "{alg} is never verified");
        assert_eq!(out[0].reason.as_deref(), Some("unsupported_algorithm"));
        let detail = out[0].detail.clone().unwrap_or_default();
        assert!(detail.contains(&format!("alg={alg}")), "{detail}");
    }
}

#[test]
fn key_confusion_is_refused() {
    let entry = sign(&card(), &json!({"alg": "ES256", "kid": "k1"}));
    failed(vec![entry], &[ed_jwk("k1")], "key_algorithm_mismatch");
    let entry = sign(&card(), &json!({"alg": "EdDSA", "kid": "ec"}));
    failed(vec![entry], &[ec_jwk("ec")], "key_algorithm_mismatch");
    let mut pinned = ed_jwk("k1");
    pinned["alg"] = json!("ES256");
    let entry = sign(&card(), &json!({"alg": "EdDSA", "kid": "k1"}));
    failed(vec![entry], &[pinned], "key_algorithm_mismatch");
}

#[test]
fn wrong_kid_is_refused() {
    let entry = sign(&card(), &json!({"alg": "EdDSA", "kid": "other"}));
    failed(vec![entry], &[ed_jwk("k1")], "unknown_kid");
}

#[test]
fn right_kid_wrong_key_is_refused() {
    let mut wrong = ec_jwk("k1");
    wrong["kty"] = json!("OKP");
    wrong["crv"] = json!("Ed25519");
    wrong["x"] = json!(b64(&[1; 32]));
    let entry = sign(&card(), &json!({"alg": "EdDSA", "kid": "k1"}));
    failed(vec![entry], &[wrong], "bad_signature");
}

#[test]
fn expired_signature_is_expired() {
    let entry = sign(
        &card(),
        &json!({"alg": "EdDSA", "kid": "k1", "exp": 1_700_000_000}),
    );
    let (status, why) = reason_for(vec![entry], &[ed_jwk("k1")]);
    assert_eq!((status, why.as_str()), (S::Expired, "signature_expired"));
}

#[test]
fn missing_kid_and_unprotected_kid_are_refused() {
    let mut entry = sign(&card(), &json!({"alg": "EdDSA"}));
    failed(vec![entry.clone()], &[ed_jwk("k1")], "missing_kid");
    entry["header"] = json!({"kid": "k1"});
    failed(vec![entry], &[ed_jwk("k1")], "missing_kid");
}

#[test]
fn critical_headers_are_refused() {
    let entry = sign(
        &card(),
        &json!({"alg": "EdDSA", "kid": "k1", "crit": ["b64"], "b64": false}),
    );
    failed(vec![entry], &[ed_jwk("k1")], "unsupported_critical_header");
}

#[test]
fn plain_http_key_url_is_refused() {
    let entry = sign(
        &card(),
        &json!({"alg": "EdDSA", "kid": "k1", "jku": "http://acme.com/jwks"}),
    );
    failed(vec![entry], &[ed_jwk("k1")], "insecure_key_url");
}

#[test]
fn garbage_entries_are_malformed() {
    for entry in [
        json!({}),
        json!("text"),
        json!({"protected": "!!", "signature": "AA"}),
    ] {
        failed(vec![entry], &[ed_jwk("k1")], "malformed_signature");
    }
}

#[test]
fn too_many_signatures_are_capped() {
    let entry = sign(&card(), &json!({"alg": "EdDSA", "kid": "k1"}));
    let c = signed(card(), vec![entry; 9]);
    let (list, skipped) = agentvetted_sig::card::signatures(&c);
    assert_eq!(
        (list.len(), skipped),
        (agentvetted_sig::card::MAX_SIGNATURES, true)
    );
    assert_eq!(agentvetted_sig::card::too_many().status, S::Warning);
}
