//! JSON Web Keys for card signatures: Ed25519 (`OKP`) and P-256 (`EC`) only.

use crate::error::SigError;
use serde::Deserialize;

/// Most keys read from one key set.
pub const MAX_KEYS: usize = 16;

/// A public JSON Web Key. Private members are never read.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Jwk {
    /// Key type: `OKP` or `EC`.
    pub kty: String,
    /// Curve: `Ed25519` or `P-256`.
    #[serde(default)]
    pub crv: Option<String>,
    /// Public key (`OKP`) or x coordinate (`EC`), base64url.
    #[serde(default)]
    pub x: Option<String>,
    /// y coordinate (`EC`), base64url.
    #[serde(default)]
    pub y: Option<String>,
    /// Key id.
    #[serde(default)]
    pub kid: Option<String>,
    /// Algorithm the key is meant for, if the key set says.
    #[serde(default)]
    pub alg: Option<String>,
    /// Intended use; a key marked other than `sig` is never used.
    #[serde(default, rename = "use")]
    pub key_use: Option<String>,
}

/// A JSON Web Key Set, as served at a `jku` URL or kept as a trust store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeySet {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct RawSet {
    keys: Vec<serde_json::Value>,
}

impl KeySet {
    /// Parse a JWKS document. Entries that are not keys are skipped.
    ///
    /// # Errors
    /// When the bytes are not a JSON object with a `keys` array, or the
    /// array holds more than [`MAX_KEYS`] entries.
    pub fn parse(bytes: &[u8]) -> Result<Self, SigError> {
        let raw: RawSet =
            serde_json::from_slice(bytes).map_err(|e| SigError::KeySet(e.to_string()))?;
        if raw.keys.len() > MAX_KEYS {
            return Err(SigError::TooManyKeys(MAX_KEYS));
        }
        let keys = raw
            .keys
            .into_iter()
            .filter_map(|k| serde_json::from_value(k).ok())
            .collect();
        Ok(Self { keys })
    }

    /// Add every key of `other`.
    pub fn extend(&mut self, other: KeySet) {
        self.keys.extend(other.keys);
    }

    /// Whether the set holds no keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Signing keys whose `kid` is `kid`.
    pub fn by_kid<'a>(&'a self, kid: &'a str) -> impl Iterator<Item = &'a Jwk> {
        let signing = |k: &&Jwk| k.key_use.as_deref().is_none_or(|u| u == "sig");
        self.keys
            .iter()
            .filter(move |k| k.kid.as_deref() == Some(kid))
            .filter(signing)
    }
}
