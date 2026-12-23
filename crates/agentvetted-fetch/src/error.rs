//! Errors the fetcher returns. Every refusal names what was refused and why.

use std::net::IpAddr;

/// Why a fetch was refused or failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FetchError {
    /// The URL could not be parsed.
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    /// Only `https` is allowed.
    #[error("scheme `{0}` is not allowed, only https")]
    UnsupportedScheme(String),
    /// URLs with a user name or password are refused.
    #[error("URL must not contain credentials")]
    CredentialsInUrl,
    /// The host name is refused before any DNS lookup.
    #[error("host `{host}` is not allowed: {reason}")]
    ForbiddenHost {
        /// The host as written in the URL.
        host: String,
        /// Why it is refused.
        reason: &'static str,
    },
    /// The host is or resolves to an address agentvetted will not connect to.
    #[error("address {ip} for host `{host}` is not allowed: {reason}")]
    ForbiddenAddress {
        /// The host as written in the URL.
        host: String,
        /// The refused address.
        ip: IpAddr,
        /// Why it is refused.
        reason: &'static str,
    },
    /// DNS lookup failed or returned nothing.
    #[error("DNS lookup for `{host}` failed: {message}")]
    Dns {
        /// The host looked up.
        host: String,
        /// Resolver message.
        message: String,
    },
    /// The whole fetch took longer than the configured limit.
    #[error("fetch timed out")]
    Timeout,
    /// The server answered with a non-success status.
    #[error("server answered HTTP {0}")]
    HttpStatus(u16),
    /// A redirect was returned but following redirects is off.
    #[error("redirect to `{0}` not followed (redirects are off)")]
    RedirectNotFollowed(String),
    /// More redirects than allowed.
    #[error("more than {0} redirects")]
    TooManyRedirects(u8),
    /// A redirect without a usable `Location`.
    #[error("bad redirect: {0}")]
    BadRedirect(String),
    /// The response has a media type this fetch does not accept.
    #[error("content type `{0}` is not allowed here")]
    ContentType(String),
    /// The body is larger than the configured cap.
    #[error("response body is larger than {0} bytes")]
    BodyTooLarge(usize),
    /// Any other transport error.
    #[error("HTTP error: {0}")]
    Transport(String),
}

impl From<reqwest::Error> for FetchError {
    fn from(err: reqwest::Error) -> Self {
        if err.is_timeout() {
            FetchError::Timeout
        } else {
            FetchError::Transport(chain(&err))
        }
    }
}

/// The error and its causes, joined, so "error sending request" comes with
/// the reason underneath it (refused, reset, TLS).
fn chain(err: &dyn std::error::Error) -> String {
    let mut text = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        let line = cause.to_string();
        if !text.contains(&line) {
            text.push_str(": ");
            text.push_str(&line);
        }
        source = cause.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::chain;
    use std::io::{Error, ErrorKind};

    #[derive(Debug, thiserror::Error)]
    #[error("error sending request")]
    struct Outer(#[source] Error);

    #[test]
    fn causes_are_kept() {
        let err = Outer(Error::new(
            ErrorKind::ConnectionRefused,
            "connection refused",
        ));
        assert_eq!(chain(&err), "error sending request: connection refused");
    }
}
