//! Machine-readable reasons on signature evidence.

/// The card declares no signatures, or the request carries none.
pub const NOT_SIGNED: &str = "not_signed";
/// A signature or its header could not be decoded.
pub const MALFORMED: &str = "malformed_signature";
/// `alg` is `none`.
pub const ALG_NONE: &str = "alg_none";
/// `alg` is not on the allowlist (`EdDSA`, `ES256`; Ed25519 for requests).
pub const UNSUPPORTED_ALG: &str = "unsupported_algorithm";
/// The header marks an extension critical (`crit`), which is not supported.
pub const UNSUPPORTED_CRIT: &str = "unsupported_critical_header";
/// The protected header has no `kid`.
pub const MISSING_KID: &str = "missing_kid";
/// Keys were available, but none has the signature's key id.
pub const UNKNOWN_KID: &str = "unknown_kid";
/// The key does not match the algorithm (key confusion).
pub const KEY_MISMATCH: &str = "key_algorithm_mismatch";
/// No keys could be obtained to check the signature.
pub const KEY_UNAVAILABLE: &str = "key_unavailable";
/// The `jku` is not an `https` URL.
pub const BAD_JKU: &str = "insecure_key_url";
/// The signature does not verify.
pub const BAD_SIGNATURE: &str = "bad_signature";
/// The signature's validity window has passed.
pub const EXPIRED: &str = "signature_expired";
/// `created` is in the future.
pub const NOT_YET_VALID: &str = "created_in_future";
/// `expires - created` is longer than the verifier allows.
pub const TOO_LONG: &str = "validity_too_long";
/// The nonce was seen before.
pub const REPLAYED_NONCE: &str = "replayed_nonce";
/// The request's authority is not the one the verifier serves.
pub const WRONG_AUTHORITY: &str = "wrong_authority";
/// More signatures than are checked; the rest were skipped.
pub const TOO_MANY: &str = "too_many_signatures";
/// No key with the signature's key id is known.
pub const UNKNOWN_KEY: &str = "unknown_key";
/// The request carries HTTP message signatures, none for Web Bot Auth.
pub const NOT_WEB_BOT_AUTH: &str = "not_web_bot_auth";
