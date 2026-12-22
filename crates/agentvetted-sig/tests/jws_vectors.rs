//! Published JWS test vectors, checked with the same verifier as cards.
#![allow(clippy::unwrap_used)]

use agentvetted_sig::Jwk;
use agentvetted_sig::jws::{Alg, verify};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;

fn jwk(value: serde_json::Value) -> Jwk {
    serde_json::from_value(value).unwrap()
}

fn check(alg: Alg, key: &Jwk, compact: &str) -> bool {
    let (input, sig) = compact.rsplit_once('.').unwrap();
    verify(alg, key, input.as_bytes(), &B64.decode(sig).unwrap()).unwrap()
}

/// RFC 7515 appendix A.3: ECDSA P-256 SHA-256.
const RFC7515_A3: &str = "eyJhbGciOiJFUzI1NiJ9.\
    eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.\
    DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

/// RFC 8037 appendix A.4: Ed25519.
const RFC8037_A4: &str = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.\
    hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";

fn ec_key() -> Jwk {
    jwk(serde_json::json!({"kty": "EC", "crv": "P-256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}))
}

fn ed_key() -> Jwk {
    jwk(serde_json::json!({"kty": "OKP", "crv": "Ed25519",
        "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}))
}

#[test]
fn rfc7515_es256_vector_verifies() {
    assert!(check(Alg::Es256, &ec_key(), RFC7515_A3));
}

#[test]
fn rfc8037_ed25519_vector_verifies() {
    assert!(check(Alg::EdDsa, &ed_key(), RFC8037_A4));
}

#[test]
fn vectors_fail_with_one_byte_changed() {
    let tampered = RFC8037_A4.replacen("RXhh", "RXhi", 1);
    assert!(!check(Alg::EdDsa, &ed_key(), &tampered));
    let tampered = RFC7515_A3.replacen("eyJpc3", "eyJpc4", 1);
    assert!(!check(Alg::Es256, &ec_key(), &tampered));
}

#[test]
fn vectors_fail_under_the_other_algorithm() {
    assert!(verify(Alg::EdDsa, &ec_key(), b"x", &[0; 64]).is_err());
    assert!(verify(Alg::Es256, &ed_key(), b"x", &[0; 64]).is_err());
}
