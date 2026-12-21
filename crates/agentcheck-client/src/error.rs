//! What can go wrong on the agent side.

use thiserror::Error;

/// Why a request could not be signed or was not sent.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ClientError {
    /// The key directory URL must be `https`.
    #[error("the key directory URL must be https: {0}")]
    AgentUrl(String),
    /// The request has no host to sign for.
    #[error("the request has no authority (host) to sign")]
    NoAuthority,
    /// A header value could not be built.
    #[error("bad header value: {0}")]
    Header(#[from] http::header::InvalidHeaderValue),
    /// No random nonce could be made.
    #[error("no randomness for a nonce: {0}")]
    Random(String),
    /// The signing library refused.
    #[error("signing failed: {0}")]
    Sign(String),
    /// A private key file could not be read as an Ed25519 key.
    #[error("bad key file: {0}")]
    KeyFile(String),
    /// The policy denied the target agent, so nothing was sent.
    #[error("blocked by policy ({reason}): {target}")]
    Blocked {
        /// The target origin.
        target: String,
        /// The policy reason code.
        reason: &'static str,
    },
}
