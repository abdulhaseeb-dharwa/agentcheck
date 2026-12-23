//! An agent's signing key and the origin its key directory is served from.

use crate::{AgentKey, ClientError};
use std::fmt;
use std::time::Duration;
use url::Url;

/// How long a signature stays valid unless set otherwise.
pub const DEFAULT_VALIDITY: Duration = Duration::from_mins(5);

/// An Ed25519 key and the agent's `https` URL, sent in `Signature-Agent`.
/// Servers fetch the public key from that URL's origin, at
/// `/.well-known/http-message-signatures-directory`, so the URL also names
/// the agent's operator.
pub struct Signer {
    key: AgentKey,
    agent: Url,
    validity: Duration,
}

impl Signer {
    /// A signer for the Ed25519 private key `seed`, for the agent at `agent`.
    ///
    /// # Errors
    ///
    /// [`ClientError::AgentUrl`] when `agent` is not `https`.
    pub fn new(seed: [u8; 32], agent: Url) -> Result<Self, ClientError> {
        Self::from_key(AgentKey::from_seed(seed), agent)
    }

    /// A signer for `key`, as made by `agentvetted keygen`, for the agent at
    /// `agent`.
    ///
    /// # Errors
    ///
    /// [`ClientError::AgentUrl`] when `agent` is not `https`.
    pub fn from_key(key: AgentKey, agent: Url) -> Result<Self, ClientError> {
        if agent.scheme() != "https" {
            return Err(ClientError::AgentUrl(agent.into()));
        }
        Ok(Self {
            key,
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
        self.key.keyid()
    }

    /// The agent URL sent in `Signature-Agent`.
    #[must_use]
    pub fn agent(&self) -> &Url {
        &self.agent
    }

    /// The public key as a key directory, to serve at the agent's origin;
    /// see [`AgentKey::key_directory`].
    #[must_use]
    pub fn key_directory(&self) -> String {
        self.key.key_directory()
    }

    pub(crate) fn seed(&self) -> &[u8; 32] {
        self.key.seed()
    }

    pub(crate) fn validity(&self) -> Duration {
        self.validity
    }
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signer")
            .field("keyid", &self.keyid())
            .field("agent", &self.agent.as_str())
            .finish_non_exhaustive()
    }
}
