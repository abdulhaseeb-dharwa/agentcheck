//! Signed fixtures written to a temporary directory, and the binary runner.
#![allow(dead_code, clippy::unwrap_used)]

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Numbers each written file, so tests running in parallel never share one.
static NEXT: AtomicUsize = AtomicUsize::new(0);

fn key() -> SigningKey {
    SigningKey::from_bytes(&[5; 32])
}

pub fn run(args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentvetted"));
    cmd.args(args).env("NO_COLOR", "1").output().unwrap()
}

pub fn json(args: &[&str]) -> (i32, Value) {
    let out = run(args);
    (
        out.status.code().unwrap(),
        serde_json::from_slice(&out.stdout).unwrap(),
    )
}

/// Write `bytes` to a new file under the temp directory. Each call gets its
/// own file: tests run in parallel and would otherwise read each other's
/// half-written files.
pub fn write(name: &str, bytes: &[u8]) -> String {
    let dir = std::env::temp_dir().join(format!("agentvetted-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let path: PathBuf = dir.join(format!("{n}-{name}"));
    std::fs::write(&path, bytes).unwrap();
    path.display().to_string()
}

/// The test key as a JWK Set, with `kid` "k1".
pub fn jwks() -> String {
    let x = B64.encode(key().verifying_key().as_bytes());
    let set = json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": x, "kid": "k1"}]});
    write("keys.json", set.to_string().as_bytes())
}

/// A valid v1.0 card signed with the test key, as a file.
pub fn signed_card(name: &str, tamper: bool) -> String {
    let mut card = json!({
        "name": "Acme", "description": "Books rooms", "version": "1.0.0",
        "supportedInterfaces": [{"url": "https://agent.example.com/a2a",
            "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
        "provider": {"organization": "Acme", "url": "https://example.com"},
        "capabilities": {}, "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [{"id": "book", "name": "Book", "description": "Books", "tags": ["rooms"]}]
    });
    let protected = B64.encode(json!({"alg": "EdDSA", "kid": "k1"}).to_string());
    let payload = agentvetted_sig::Payloads::new(&card);
    let (_, bytes) = payload.iter().next().unwrap();
    let input = format!("{protected}.{}", B64.encode(bytes));
    let sig = B64.encode(key().sign(input.as_bytes()).to_bytes());
    card["signatures"] = json!([{"protected": protected, "signature": sig}]);
    if tamper {
        card["name"] = json!("Evil");
    }
    write(name, card.to_string().as_bytes())
}

/// A request to `authority` signed now with the test key, as a `.http` file.
pub fn signed_request(name: &str, authority: &str) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let x = B64.encode(key().verifying_key().as_bytes());
    let thumb = web_bot_auth_thumbprint(&x);
    let params = format!(
        ";created={};expires={};keyid=\"{thumb}\";tag=\"web-bot-auth\"",
        now - 5,
        now + 300
    );
    let base =
        format!("\"@authority\": {authority}\n\"@signature-params\": (\"@authority\"){params}");
    let sig = STANDARD.encode(key().sign(base.as_bytes()).to_bytes());
    let text = format!(
        "GET /rooms HTTP/1.1\r\nHost: {authority}\r\n\
         Signature-Input: sig1=(\"@authority\"){params}\r\nSignature: sig1=:{sig}:\r\n\r\n"
    );
    write(name, text.as_bytes())
}

/// The RFC 7638 thumbprint of an Ed25519 key.
fn web_bot_auth_thumbprint(x: &str) -> String {
    let jwk = web_bot_auth::keyring::Thumbprintable::OKP {
        crv: "Ed25519".into(),
        x: x.into(),
    };
    jwk.b64_thumbprint()
}
