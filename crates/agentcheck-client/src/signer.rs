//! An agent's signing key and where its public key is published.

use crate::ClientError;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use std::fmt;
use std::time::Duration;
use url::Url;
use web_bot_auth::keyring::Thumbprintable;

/// How long a signature stays valid unless set otherwise.
pub const DEFAULT_VALIDITY: Duration = Duration::from_mins(5);

/// An Ed25519 private key, its key id (the JWK thumbprint), and the key
/// directory URL that servers fetch the public key from. That URL is sent
/// in `Signature-Agent`, so it also names the agent's operator.
pub struct Signer {
    seed: [u8; 32],
    x: String,
    keyid: String,
    agent: Url,
    validity: Duration,
}

impl Signer {
    /// A signer for the Ed25519 private key `seed` whose key directory is
    /// served at `agent`.
    ///
    /// # Errors
    ///
    /// [`ClientError::AgentUrl`] when `agent` is not `https`.
    pub fn new(seed: [u8; 32], agent: Url) -> Result<Self, ClientError> {
        if agent.scheme() != "https" {
            return Err(ClientError::AgentUrl(agent.into()));
        }
        let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
        let x = URL_SAFE_NO_PAD.encode(public.as_bytes());
        let crv = "Ed25519".to_owned();
        let keyid = Thumbprintable::OKP { crv, x: x.clone() }.b64_thumbprint();
        Ok(Self {
            seed,
            x,
            keyid,
            agent,
            validity: DEFAULT_VALIDITY,
        })
    }

    /// Keep signatures valid for `validity` after signing.
    #[must_use]
    pub fn with_validity(mut self, validity: Duration) -> Self {
        self.validity = validity;
        self
    }

    /// The key id sent in each signature.
    #[must_use]
    pub fn keyid(&self) -> &str {
        &self.keyid
    }

    /// The key directory URL sent in `Signature-Agent`.
    #[must_use]
    pub fn agent(&self) -> &Url {
        &self.agent
    }

    /// The public key as a key directory, to serve at [`Signer::agent`]
    /// with content type `application/http-message-signatures-directory+json`.
    #[must_use]
    pub fn key_directory(&self) -> String {
        let key = json!({"kty": "OKP", "crv": "Ed25519", "x": self.x, "kid": self.keyid});
        json!({ "keys": [key] }).to_string()
    }

    pub(crate) fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub(crate) fn validity(&self) -> Duration {
        self.validity
    }
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signer")
            .field("keyid", &self.keyid)
            .field("agent", &self.agent.as_str())
            .finish_non_exhaustive()
    }
}
