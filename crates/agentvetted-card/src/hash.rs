//! SHA-256 over the JCS (RFC 8785) canonical form of a card.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt::Write;

/// Lowercase hex SHA-256 of the JCS-canonical JSON of `card`.
///
/// Key order and insignificant whitespace do not change the hash.
///
/// # Errors
/// If the value cannot be canonicalized (never for values from [`crate::parse`]).
pub fn canonical_sha256(card: &Value) -> Result<String, serde_json::Error> {
    let canonical = serde_json_canonicalizer::to_vec(card)?;
    let digest = Sha256::digest(&canonical);
    Ok(digest
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        }))
}
