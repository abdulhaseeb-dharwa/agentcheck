//! Raw signature checks. Malformed keys or signatures verify as `false`.

use ed25519_dalek::{Signature as EdSignature, VerifyingKey};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature as EcSignature, VerifyingKey as EcKey};

/// Ed25519 over `msg` with a 32-byte public key and a 64-byte signature.
pub(crate) fn ed25519(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(public), Ok(sig)) = (<[u8; 32]>::try_from(public), <[u8; 64]>::try_from(sig)) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&public) else {
        return false;
    };
    key.verify_strict(msg, &EdSignature::from_bytes(&sig))
        .is_ok()
}

/// ES256 over `msg`: P-256 point `(x, y)`, signature as raw `r || s` (64 bytes,
/// as JWS requires; DER is refused).
pub(crate) fn p256(x: &[u8], y: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if x.len() != 32 || y.len() != 32 || sig.len() != 64 {
        return false;
    }
    let mut point = Vec::with_capacity(65);
    point.push(0x04);
    point.extend_from_slice(x);
    point.extend_from_slice(y);
    let (Ok(key), Ok(sig)) = (EcKey::from_sec1_bytes(&point), EcSignature::from_slice(sig)) else {
        return false;
    };
    key.verify(msg, &sig).is_ok()
}
