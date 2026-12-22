//! URL vetting before any network activity.

use crate::config::Escapes;
use crate::error::FetchError;
use crate::ip::forbidden_reason;
use std::net::IpAddr;
use url::{Host, Url};

/// Where a vetted URL points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    /// A literal IP that passed the address policy.
    Ip(IpAddr),
    /// A host name that still has to be resolved and vetted.
    Name(String),
}

/// Suffixes that only ever name internal hosts.
const INTERNAL_SUFFIXES: &[&str] = &["localhost", "local", "internal", "home.arpa", "localdomain"];

/// Parse and vet a URL: scheme, credentials and host.
pub(crate) fn parse_and_vet(raw: &str, esc: Escapes) -> Result<(Url, Target), FetchError> {
    let url = Url::parse(raw).map_err(|e| FetchError::InvalidUrl(e.to_string()))?;
    let target = vet(&url, esc)?;
    Ok((url, target))
}

/// Vet an already parsed URL (used again for every redirect hop).
pub(crate) fn vet(url: &Url, esc: Escapes) -> Result<Target, FetchError> {
    let scheme_ok = url.scheme() == "https" || (esc.allow_http && url.scheme() == "http");
    if !scheme_ok {
        return Err(FetchError::UnsupportedScheme(url.scheme().to_owned()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(FetchError::CredentialsInUrl);
    }
    match url.host() {
        Some(Host::Ipv4(ip)) => vet_ip(&ip.to_string(), IpAddr::V4(ip), esc).map(Target::Ip),
        Some(Host::Ipv6(ip)) => vet_ip(&ip.to_string(), IpAddr::V6(ip), esc).map(Target::Ip),
        Some(Host::Domain(name)) => vet_name(name).map(Target::Name),
        None => Err(FetchError::InvalidUrl("URL has no host".to_owned())),
    }
}

/// Apply the address policy to one IP.
pub(crate) fn vet_ip(host: &str, ip: IpAddr, esc: Escapes) -> Result<IpAddr, FetchError> {
    if esc.allow_loopback && ip.is_loopback() {
        return Ok(ip);
    }
    match forbidden_reason(ip) {
        None => Ok(ip),
        Some(reason) => Err(FetchError::ForbiddenAddress {
            host: host.to_owned(),
            ip,
            reason,
        }),
    }
}

fn vet_name(name: &str) -> Result<String, FetchError> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let refuse = |reason| {
        Err(FetchError::ForbiddenHost {
            host: name.clone(),
            reason,
        })
    };
    if name.is_empty() {
        return refuse("empty host");
    }
    if !name.contains('.') {
        return refuse("single-label host names can resolve to internal hosts");
    }
    let internal = INTERNAL_SUFFIXES
        .iter()
        .any(|s| name == *s || name.ends_with(&format!(".{s}")));
    if internal {
        return refuse("reserved for internal networks");
    }
    Ok(name)
}
