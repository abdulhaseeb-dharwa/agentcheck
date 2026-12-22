//! URLs in card text that point outside the agent's claimed domains, and
//! hosts that look like a claimed domain without being it.

use agentvetted_core::Finding;
use agentvetted_origin::{DomainClaim, HostName};
use unicode_security::skeleton;
use url::Url;

/// Endpoint URLs; their hosts already get origin evidence.
fn is_endpoint(pointer: &str) -> bool {
    let parent = pointer.strip_suffix("/url");
    parent.is_some_and(|p| {
        p.is_empty()
            || p.starts_with("/supportedInterfaces/")
            || p.starts_with("/additionalInterfaces/")
    })
}

/// Extension URIs name a spec; nothing is sent to them.
fn is_extension_uri(pointer: &str) -> bool {
    pointer
        .strip_prefix("/capabilities/extensions/")
        .and_then(|rest| rest.strip_suffix("/uri"))
        .is_some_and(|index| index.bytes().all(|b| b.is_ascii_digit()))
}

/// Findings for every http(s) URL inside `text`.
pub(crate) fn check(pointer: &str, text: &str, claims: &[DomainClaim]) -> Vec<Finding> {
    if claims.is_empty() || is_endpoint(pointer) || is_extension_uri(pointer) {
        return Vec::new();
    }
    candidates(text)
        .filter_map(|raw| check_one(pointer, raw, claims))
        .collect()
}

fn candidates(text: &str) -> impl Iterator<Item = &str> {
    let separators = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')');
    text.split(separators).filter_map(|token| {
        let start = token.find("https://").or_else(|| token.find("http://"))?;
        Some(token[start..].trim_end_matches(['.', ',', ';', '!', '?']))
    })
}

fn check_one(pointer: &str, raw: &str, claims: &[DomainClaim]) -> Option<Finding> {
    let url = Url::parse(raw).ok()?;
    let Ok(host) = HostName::from_url(&url) else {
        let msg = format!("URL `{}` uses an IP address", crate::script::clip(raw));
        return Some(Finding::warning("external_url", pointer, msg));
    };
    if claims.iter().any(|c| c.covers(&host)) {
        return None;
    }
    let raw_host = raw
        .split("://")
        .nth(1)?
        .split(['/', ':', '?', '#'])
        .next()?;
    if let Some(claim) = claims.iter().find(|c| looks_like(raw_host, &c.domain)) {
        let msg = format!("host `{host}` looks like `{}`", claim.domain);
        return Some(Finding::warning("lookalike_host", pointer, msg));
    }
    let msg = format!("URL host `{host}` is outside the agent's claimed domains");
    if pointer == "/iconUrl" {
        // Icons are often served from a CDN; worth knowing, not a warning.
        return Some(Finding::info("external_url", pointer, msg));
    }
    Some(Finding::warning("external_url", pointer, msg))
}

/// Same confusable skeleton as the domain, or the domain with a label added
/// in front of its suffix boundary, such as `acme.com.evil.net`.
fn looks_like(raw_host: &str, domain: &HostName) -> bool {
    let a: String = skeleton(&raw_host.to_lowercase()).collect();
    let b: String = skeleton(domain.as_str()).collect();
    a == b || a.starts_with(&format!("{b}.")) || a.starts_with(&format!("{b}-"))
}
