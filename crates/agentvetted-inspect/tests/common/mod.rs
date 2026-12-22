//! A hand-rolled Web Bot Auth signer with a fixed key, as in agentvetted-sig's tests.
#![allow(dead_code, clippy::unwrap_used)]

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ed25519_dalek::Signer as _;
use http::Request;
use serde_json::json;
use time::OffsetDateTime;

pub const AGENT: &str = "https://signer.example";

pub fn key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[7; 32])
}

/// The test key as a key directory.
pub fn directory() -> Vec<u8> {
    let x = URL_SAFE_NO_PAD.encode(key().verifying_key().as_bytes());
    json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": x}]})
        .to_string()
        .into_bytes()
}

pub fn keys() -> agentvetted_sig::request::RequestKeys {
    let mut keys = agentvetted_sig::request::RequestKeys::default();
    keys.add_key_set(&directory()).unwrap();
    keys
}

/// The JWK thumbprint of the test key.
pub fn keyid() -> String {
    let x = URL_SAFE_NO_PAD.encode(key().verifying_key().as_bytes());
    let crv = "Ed25519".into();
    web_bot_auth::keyring::Thumbprintable::OKP { crv, x }.b64_thumbprint()
}

/// A GET to `authority`, signed at `now` for five minutes with `nonce`.
pub fn signed(authority: &str, now: OffsetDateTime, nonce: &str) -> Request<()> {
    let (created, expires) = (now.unix_timestamp(), now.unix_timestamp() + 300);
    let components = r#"("@authority" "signature-agent";key="agent1")"#;
    let params = format!(
        ";created={created};expires={expires};keyid=\"{}\";nonce=\"{nonce}\";tag=\"web-bot-auth\"",
        keyid()
    );
    let base = format!(
        "\"@authority\": {authority}\n\"signature-agent\";key=\"agent1\": \"{AGENT}\"\n\
         \"@signature-params\": {components}{params}"
    );
    let sig = STANDARD.encode(key().sign(base.as_bytes()).to_bytes());
    Request::get(format!("https://{authority}/rooms"))
        .header("signature-agent", format!("agent1=\"{AGENT}\""))
        .header("signature-input", format!("sig1={components}{params}"))
        .header("signature", format!("sig1=:{sig}:"))
        .body(())
        .unwrap()
}
