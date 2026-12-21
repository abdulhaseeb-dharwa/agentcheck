//! An agent's Ed25519 key pair, kept as a private JWK file.

use crate::ClientError;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use std::fmt;
use web_bot_auth::keyring::Thumbprintable;
use zeroize::Zeroizing;

/// Largest private key file read.
pub const MAX_KEY_FILE_BYTES: usize = 4 * 1024;

/// An Ed25519 key pair. The private half is wiped from memory on drop and
/// never shown by `Debug`.
pub struct AgentKey {
    seed: Zeroizing<[u8; 32]>,
    x: String,
    keyid: String,
}

impl AgentKey {
    /// A new random key pair.
    ///
    /// # Errors
    ///
    /// [`ClientError::Random`] when the system has no randomness.
    pub fn generate() -> Result<Self, ClientError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|e| ClientError::Random(e.to_string()))?;
        Ok(Self::from_seed(*seed))
    }

    /// The key pair for the 32-byte Ed25519 private key `seed`.
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let seed = Zeroizing::new(seed);
        let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
        let x = URL_SAFE_NO_PAD.encode(public.as_bytes());
        let crv = "Ed25519".to_owned();
        let keyid = Thumbprintable::OKP { crv, x: x.clone() }.b64_thumbprint();
        Self { seed, x, keyid }
    }

    /// Read a private JWK (`kty` `OKP`, `crv` `Ed25519`, with `d`), as
    /// written by [`AgentKey::private_jwk`]. When `x` is present it must
    /// match `d`.
    ///
    /// # Errors
    ///
    /// [`ClientError::KeyFile`] naming what is missing or wrong.
    pub fn from_jwk(text: &str) -> Result<Self, ClientError> {
        if text.len() > MAX_KEY_FILE_BYTES {
            return Err(bad("larger than 4 KiB"));
        }
        let jwk: Value = serde_json::from_str(text).map_err(|_| bad("not JSON"))?;
        let field = |name| jwk.get(name).and_then(Value::as_str);
        if field("kty") != Some("OKP") || field("crv") != Some("Ed25519") {
            return Err(bad("not an Ed25519 (OKP) key"));
        }
        let d = field("d").ok_or_else(|| bad("no private part `d`"))?;
        let d = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(d)
                .map_err(|_| bad("`d` is not base64url"))?,
        );
        let seed: [u8; 32] = d
            .as_slice()
            .try_into()
            .map_err(|_| bad("`d` is not 32 bytes"))?;
        let key = Self::from_seed(seed);
        match field("x") {
            Some(x) if x != key.x => Err(bad("`x` does not match `d`")),
            _ => Ok(key),
        }
    }

    /// The key pair as a private JWK, to save to a file only the agent can
    /// read. Never serve or log it.
    #[must_use]
    pub fn private_jwk(&self) -> Zeroizing<String> {
        let d = Zeroizing::new(URL_SAFE_NO_PAD.encode(self.seed.as_slice()));
        let jwk = json!({"kty": "OKP", "crv": "Ed25519", "x": self.x, "d": *d, "kid": self.keyid});
        Zeroizing::new(format!("{jwk:#}\n"))
    }

    /// The key id: the public key's JWK thumbprint (RFC 7638).
    #[must_use]
    pub fn keyid(&self) -> &str {
        &self.keyid
    }

    /// The public key as a key directory, to serve at the agent's
    /// `/.well-known/http-message-signatures-directory` with content type
    /// `application/http-message-signatures-directory+json`.
    #[must_use]
    pub fn key_directory(&self) -> String {
        let key = json!({"kty": "OKP", "crv": "Ed25519", "x": self.x, "kid": self.keyid});
        format!("{:#}\n", json!({ "keys": [key] }))
    }

    pub(crate) fn seed(&self) -> &[u8; 32] {
        &self.seed
    }
}

fn bad(why: &str) -> ClientError {
    ClientError::KeyFile(why.to_owned())
}

impl fmt::Debug for AgentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentKey")
            .field("keyid", &self.keyid)
            .finish_non_exhaustive()
    }
}
