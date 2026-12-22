//! Host names normalized for matching.

use crate::error::{OriginError, clip};
use url::{Host, Url};

/// A host name ready for matching: IDNA (punycode), lowercase, no trailing
/// dot, never an IP address.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HostName(String);

impl HostName {
    /// Normalize a host name.
    ///
    /// # Errors
    /// IP literals in any notation, and names that are not valid hosts.
    pub fn parse(raw: &str) -> Result<Self, OriginError> {
        let trimmed = raw.strip_suffix('.').unwrap_or(raw);
        match Host::parse(trimmed) {
            Ok(Host::Domain(d)) => Self::from_domain(d, raw),
            Ok(Host::Ipv4(_) | Host::Ipv6(_)) => Err(OriginError::IpLiteral(clip(raw))),
            Err(e) => Err(invalid(raw, &e.to_string())),
        }
    }

    /// The host of a URL.
    ///
    /// # Errors
    /// When the URL has no host or its host is an IP address.
    pub fn from_url(url: &Url) -> Result<Self, OriginError> {
        match url.host() {
            Some(Host::Domain(d)) => Self::parse(d),
            Some(other) => Err(OriginError::IpLiteral(clip(&other.to_string()))),
            None => Err(OriginError::MissingHost),
        }
    }

    fn from_domain(domain: String, raw: &str) -> Result<Self, OriginError> {
        if domain.split('.').any(str::is_empty) {
            return Err(invalid(raw, "empty label"));
        }
        Ok(Self(domain))
    }

    /// The normalized name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// True when this host is `domain` or sits under it by whole labels, so
    /// `api.acme.com` is within `acme.com` but `notacme.com` is not.
    #[must_use]
    pub fn is_within(&self, domain: &HostName) -> bool {
        self.0 == domain.0
            || self
                .0
                .strip_suffix(&domain.0)
                .is_some_and(|rest| rest.ends_with('.'))
    }
}

impl std::fmt::Display for HostName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn invalid(raw: &str, message: &str) -> OriginError {
    OriginError::InvalidHost {
        host: clip(raw),
        message: message.to_owned(),
    }
}
