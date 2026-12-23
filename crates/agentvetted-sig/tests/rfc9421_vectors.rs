//! RFC 9421 appendix B test vectors, through our request parser and
//! component lookup.
#![allow(clippy::unwrap_used)]

use agentvetted_sig::request::{Message, parse_request};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use web_bot_auth::keyring::{Algorithm, KeyRing};
use web_bot_auth::message_signatures::MessageVerifier;

/// RFC 9421 B.2, the test request, as a captured `.http` file.
const REQUEST: &str = "POST /foo?param=Value&Pet=dog HTTP/1.1\r\n\
    Host: example.com\r\n\
    Date: Tue, 20 Apr 2021 02:07:55 GMT\r\n\
    Content-Type: application/json\r\n\
    Content-Digest: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:\r\n\
    Content-Length: 18\r\n\
    Signature-Input: sig-b26=(\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \"content-length\");created=1618884473;keyid=\"test-key-ed25519\"\r\n\
    Signature: sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:\r\n\
    \r\n\
    {\"hello\": \"world\"}";

/// RFC 9421 B.1.4, the `test-key-ed25519` public key (SPKI DER, base64).
const ED25519_SPKI: &str = "MCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=";

fn ring() -> KeyRing {
    let spki = STANDARD.decode(ED25519_SPKI).unwrap();
    let raw = spki[spki.len() - 32..].to_vec();
    let mut ring = KeyRing::default();
    ring.import_raw("test-key-ed25519".into(), Algorithm::Ed25519, raw);
    ring
}

fn verify(request: &str) -> bool {
    let req = parse_request(request.as_bytes()).unwrap();
    let verifier = MessageVerifier::parse(&Message(&req), |_| true).unwrap();
    verifier.verify(&ring(), None).is_ok()
}

#[test]
fn b26_ed25519_signature_verifies() {
    assert!(verify(REQUEST));
}

#[test]
fn b26_verifies_with_bare_lf_line_ends() {
    assert!(verify(&REQUEST.replace("\r\n", "\n")));
}

#[test]
fn b26_fails_when_a_covered_header_changes() {
    assert!(!verify(
        &REQUEST.replace("Content-Length: 18", "Content-Length: 19")
    ));
    assert!(!verify(&REQUEST.replace("POST /foo", "PUT /foo")));
    assert!(!verify(
        &REQUEST.replace("Host: example.com", "Host: example.org")
    ));
}

#[test]
fn b26_ignores_uncovered_headers() {
    assert!(verify(&REQUEST.replace(
        "Content-Digest: sha-512=:W",
        "Content-Digest: sha-512=:X"
    )));
}
