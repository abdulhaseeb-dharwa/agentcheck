//! Domain claims: the domains an agent says it belongs to.

use crate::error::OriginError;
use crate::host::HostName;
use std::fmt;
use std::str::FromStr;
use url::Url;

/// How much of the DNS tree a claim covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// The domain itself only.
    Exact,
    /// The domain and every name under it.
    Subdomains,
}

/// Where a claim came from, so evidence can say how strong it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimSource {
    /// Given by the caller (`--domain`).
    Given,
    /// The registrable domain of the card's `provider.url`.
    ProviderUrl,
    /// The registrable domain of the card URL's host.
    CardHost,
}

/// One domain an agent belongs to. Never a public suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainClaim {
    /// The claimed domain, normalized.
    pub domain: HostName,
    /// Exact host or the whole subtree.
    pub scope: Scope,
    /// Where it came from.
    pub source: ClaimSource,
}

impl DomainClaim {
    /// A claim on `domain`.
    ///
    /// # Errors
    /// When the domain is invalid, an IP address, or a public suffix
    /// (Public Suffix List, private section included).
    pub fn new(domain: &str, scope: Scope, source: ClaimSource) -> Result<Self, OriginError> {
        let domain = HostName::parse(domain)?;
        if psl::domain_str(domain.as_str()).is_none() {
            return Err(OriginError::PublicSuffix(domain.to_string()));
        }
        Ok(Self {
            domain,
            scope,
            source,
        })
    }

    /// A subdomain-scoped claim on the registrable domain of `url`'s host,
    /// so `invoice.acme.com` gives `acme.com` and `bot.fly.dev` stays itself.
    ///
    /// # Errors
    /// When the URL has no usable host or the host is a public suffix.
    pub fn registrable(url: &Url, source: ClaimSource) -> Result<Self, OriginError> {
        let host = HostName::from_url(url)?;
        let domain = psl::domain_str(host.as_str())
            .ok_or_else(|| OriginError::PublicSuffix(host.to_string()))?;
        Self::new(domain, Scope::Subdomains, source)
    }

    /// True when the claim covers `host`.
    #[must_use]
    pub fn covers(&self, host: &HostName) -> bool {
        match self.scope {
            Scope::Exact => host == &self.domain,
            Scope::Subdomains => host.is_within(&self.domain),
        }
    }
}

/// `acme.com` and `*.acme.com` both cover `acme.com` and every name under it.
impl FromStr for DomainClaim {
    type Err = OriginError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let domain = s.strip_prefix("*.").unwrap_or(s);
        Self::new(domain, Scope::Subdomains, ClaimSource::Given)
    }
}

impl fmt::Display for DomainClaim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scope = match self.scope {
            Scope::Exact => "",
            Scope::Subdomains => "*.",
        };
        let source = match self.source {
            ClaimSource::Given => "given",
            ClaimSource::ProviderUrl => "from provider.url",
            ClaimSource::CardHost => "from card host",
        };
        write!(f, "{scope}{} ({source})", self.domain)
    }
}

/// The claims to check against: the given ones if any, else the provider
/// URL's registrable domain, else the card host's. Unusable sources are
/// skipped, and so is a provider URL on a shared site such as github.com.
#[must_use]
pub fn derive_claims(
    given: Vec<DomainClaim>,
    provider_url: Option<&str>,
    card_url: Option<&Url>,
) -> Vec<DomainClaim> {
    if !given.is_empty() {
        return given;
    }
    let provider = provider_url
        .and_then(|u| Url::parse(u).ok())
        .and_then(|u| DomainClaim::registrable(&u, ClaimSource::ProviderUrl).ok())
        .filter(|c| !crate::shared::is_shared(c.domain.as_str()));
    let card = || card_url.and_then(|u| DomainClaim::registrable(u, ClaimSource::CardHost).ok());
    provider.or_else(card).into_iter().collect()
}
