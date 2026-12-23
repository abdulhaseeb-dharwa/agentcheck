//! A hand-rolled Web Bot Auth signer with fixed timestamps.
#![allow(dead_code, clippy::unwrap_used)]

use super::{b64, ed_key};
use agentvetted_core::{EvidenceRecord, EvidenceStatus};
use agentvetted_sig::request::{RequestCheck, RequestKeys, inspect};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::Signer as _;
use http::Request;
use serde_json::json;
use web_bot_auth::keyring::Thumbprintable;

pub const AGENT: &str = "https://signer.example";
/// `NOW` as a unix time.
pub const T: i64 = 1_797_336_000;

/// The thumbprint key id of the test Ed25519 key.
pub fn keyid() -> String {
    let x = b64(ed_key().verifying_key().as_bytes());
    Thumbprintable::OKP {
        crv: "Ed25519".into(),
        x,
    }
    .b64_thumbprint()
}

/// The test key as a key directory.
pub fn directory() -> Vec<u8> {
    let x = b64(ed_key().verifying_key().as_bytes());
    json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": x}]})
        .to_string()
        .into_bytes()
}

pub fn keys() -> agentvetted_sig::request::RequestKeys {
    let mut keys = agentvetted_sig::request::RequestKeys::default();
    keys.add_key_set(&directory()).unwrap();
    keys
}

/// Signature parameters with the given window and nonce.
pub fn params(created: i64, expires: i64, nonce: &str) -> String {
    let id = keyid();
    format!(
        ";created={created};expires={expires};keyid=\"{id}\";nonce=\"{nonce}\";tag=\"web-bot-auth\""
    )
}

/// A GET to `authority` signed over `@authority` and the Signature-Agent
/// member, with `params` as the signature parameters.
pub fn signed(authority: &str, params: &str) -> Request<Vec<u8>> {
    let components = r#"("@authority" "signature-agent";key="agent1")"#;
    let base = format!(
        "\"@authority\": {authority}\n\"signature-agent\";key=\"agent1\": \"{AGENT}\"\n\
         \"@signature-params\": {components}{params}"
    );
    let sig = STANDARD.encode(ed_key().sign(base.as_bytes()).to_bytes());
    Request::get(format!("https://{authority}/rooms"))
        .header("signature-agent", format!("agent1=\"{AGENT}\""))
        .header("signature-input", format!("sig1={components}{params}"))
        .header("signature", format!("sig1=:{sig}:"))
        .body(Vec::new())
        .unwrap()
}

pub fn run(
    req: &Request<Vec<u8>>,
    keys: Option<&RequestKeys>,
    check: &RequestCheck<'_>,
) -> EvidenceRecord {
    match inspect(req) {
        Ok(signed) => signed.verify(keys, check),
        Err(done) => *done,
    }
}

pub fn expect(r: &EvidenceRecord, status: EvidenceStatus, why: Option<&str>) {
    assert_eq!((r.status, r.reason.as_deref()), (status, why), "{r:?}");
}
