//! Signer keys for Web Bot Auth: where to find them and how to load them.

use crate::error::SigError;
use crate::jwk::MAX_KEYS;
use serde_json::Value;
use url::Url;
use web_bot_auth::SignatureAgentLink;
use web_bot_auth::keyring::{KeyRing, Thumbprintable};

/// Where a signer publishes its key directory, under its origin.
pub const DIRECTORY_PATH: &str = "/.well-known/http-message-signatures-directory";

/// A place to fetch a signer's keys from.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeySource {
    /// A key directory at the signer's well-known path.
    Directory(Url),
    /// A JWK Set named directly by `Signature-Agent`.
    KeySet(Url),
}

impl KeySource {
    /// The URL to fetch.
    #[must_use]
    pub fn url(&self) -> &Url {
        match self {
            Self::Directory(url) | Self::KeySet(url) => url,
        }
    }

    pub(crate) fn from_link(link: &SignatureAgentLink) -> Option<Self> {
        match link {
            SignatureAgentLink::Directory(s) | SignatureAgentLink::LegacyDirectory(s) => {
                let mut url = Url::parse(s).ok()?;
                url.set_path(DIRECTORY_PATH);
                url.set_query(None);
                Some(Self::Directory(url))
            }
            SignatureAgentLink::JwksUri(s) => Url::parse(s).ok().map(Self::KeySet),
            SignatureAgentLink::Cimd(_) => None,
        }
    }
}

/// Verification keys for requests, named by their JWK thumbprint.
#[derive(Default)]
pub struct RequestKeys {
    pub(crate) ring: KeyRing,
    count: usize,
}

impl RequestKeys {
    /// Add the usable keys of a JWK Set or key directory. Keys of a type the
    /// verifier does not support are skipped.
    ///
    /// # Errors
    ///
    /// [`SigError::KeySet`] if `bytes` is not a JSON object with a `keys`
    /// array, [`SigError::TooManyKeys`] past the limit.
    pub fn add_key_set(&mut self, bytes: &[u8]) -> Result<usize, SigError> {
        let value: Value =
            serde_json::from_slice(bytes).map_err(|e| SigError::KeySet(e.to_string()))?;
        let keys = value
            .get("keys")
            .and_then(Value::as_array)
            .ok_or_else(|| SigError::KeySet("no `keys` array".to_owned()))?;
        if keys.len() > MAX_KEYS {
            return Err(SigError::TooManyKeys(keys.len()));
        }
        let added = keys.iter().filter(|k| self.import(k)).count();
        self.count += added;
        Ok(added)
    }

    fn import(&mut self, key: &Value) -> bool {
        serde_json::from_value::<Thumbprintable>(key.clone())
            .is_ok_and(|jwk| self.ring.try_import_jwk(&jwk).is_ok())
    }

    /// How many keys were loaded.
    #[must_use]
    pub fn len(&self) -> usize {
        self.count
    }

    /// Whether no keys were loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}
