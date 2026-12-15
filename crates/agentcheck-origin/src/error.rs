//! Errors for host names, domain claims and challenges.

use thiserror::Error;

/// Why a host, claim or challenge was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum OriginError {
    /// An IP address where a host name is needed. IP literals never match.
    #[error("`{0}` is an IP address, not a host name")]
    IpLiteral(String),
    /// Not a valid host name.
    #[error("invalid host `{host}`: {message}")]
    InvalidHost {
        /// The host as given (clipped).
        host: String,
        /// Why it was refused.
        message: String,
    },
    /// The URL has no host.
    #[error("url has no host")]
    MissingHost,
    /// A claim on a public suffix such as `com` or `github.io`.
    #[error("`{0}` is a public suffix and cannot be claimed")]
    PublicSuffix(String),
    /// A challenge not in `TOKEN:VALUE` form, or with unsafe characters.
    #[error("invalid challenge: {0}")]
    BadChallenge(String),
}

/// Clip untrusted text for messages (200 chars).
pub(crate) fn clip(text: &str) -> String {
    text.chars().take(200).collect()
}
