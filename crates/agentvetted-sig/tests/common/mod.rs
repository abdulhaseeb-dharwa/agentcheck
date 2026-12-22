//! Test keys and signers. Fixed seeds, so every run signs the same bytes.
#![allow(dead_code, clippy::unwrap_used)]

pub mod request;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ed25519_dalek::Signer as _;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;

/// The time every check in these tests runs at.
pub const NOW: OffsetDateTime = datetime!(2026-12-15 12:00 UTC);
pub const ED_SEED: [u8; 32] = [7; 32];
pub const EC_SCALAR: [u8; 32] = [9; 32];

pub fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub fn ed_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&ED_SEED)
}

pub fn ec_key() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&EC_SCALAR).unwrap()
}

pub fn ed_jwk(kid: &str) -> Value {
    let x = b64(ed_key().verifying_key().as_bytes());
    json!({"kty": "OKP", "crv": "Ed25519", "x": x, "kid": kid})
}

pub fn ec_jwk(kid: &str) -> Value {
    let point = ec_key().verifying_key().to_sec1_point(false);
    let (x, y) = (point.x().unwrap(), point.y().unwrap());
    json!({"kty": "EC", "crv": "P-256", "x": b64(x), "y": b64(y), "kid": kid})
}

pub fn key_set(keys: &[Value]) -> agentvetted_sig::KeySet {
    agentvetted_sig::KeySet::parse(json!({ "keys": keys }).to_string().as_bytes()).unwrap()
}

pub fn card() -> Value {
    json!({
        "name": "Acme Booking",
        "description": "Books rooms",
        "version": "1.0.0",
        "url": "https://agent.acme.com/a2a",
        "skills": [{"id": "book", "name": "Book", "description": "Books a room", "tags": ["booking"]}]
    })
}

/// A JWS entry for `card` signed with `header` (which must name `alg`).
pub fn sign(card: &Value, header: &Value) -> Value {
    let protected = b64(header.to_string().as_bytes());
    let payload = agentvetted_sig::Payloads::new(card);
    let (_, bytes) = payload.iter().next().unwrap();
    let input = format!("{protected}.{}", b64(bytes));
    let sig = match header["alg"].as_str().unwrap() {
        "EdDSA" => ed_key().sign(input.as_bytes()).to_bytes().to_vec(),
        "ES256" => {
            let s: p256::ecdsa::Signature =
                p256::ecdsa::signature::Signer::sign(&ec_key(), input.as_bytes());
            s.to_bytes().to_vec()
        }
        _ => vec![0; 64],
    };
    json!({"protected": protected, "signature": b64(&sig)})
}

/// `card` with `signatures` set to `entries`.
pub fn signed(mut card: Value, entries: Vec<Value>) -> Value {
    card["signatures"] = Value::Array(entries);
    card
}

/// Check every signature on `card` against `keys`.
pub fn check(
    card: &Value,
    keys: Option<&agentvetted_sig::KeySet>,
) -> Vec<agentvetted_core::EvidenceRecord> {
    let payloads = agentvetted_sig::Payloads::new(card);
    let (list, _) = agentvetted_sig::card::signatures(card);
    list.iter().map(|s| s.check(&payloads, keys, NOW)).collect()
}
