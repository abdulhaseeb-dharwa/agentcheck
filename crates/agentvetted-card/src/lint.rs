//! Checks the schema cannot express: endpoint URLs and protocol versions.

use crate::normalize::NormalizedCard;
use agentvetted_core::Finding;
use url::Url;

/// Protocol versions the pinned schemas describe.
const KNOWN_PROTOCOLS: &[&str] = &["1.0", "0.3.0", "0.3"];

/// Findings about the interfaces of a schema-valid card.
#[must_use]
pub fn lint(card: &NormalizedCard) -> Vec<Finding> {
    card.interfaces
        .iter()
        .flat_map(|i| {
            let (url_at, version_at) = &i.pointers;
            let version = protocol_finding(&i.protocol_version, version_at);
            url_findings(&i.url, url_at).into_iter().chain(version)
        })
        .collect()
}

fn url_findings(raw: &str, path: &str) -> Vec<Finding> {
    match Url::parse(raw) {
        Err(e) => vec![Finding::error(
            "bad_url",
            path,
            format!("endpoint URL `{raw}`: {e}"),
        )],
        Ok(url) if url.scheme() != "https" => vec![Finding::warning(
            "insecure_endpoint",
            path,
            format!("endpoint `{raw}` does not use https"),
        )],
        Ok(_) => Vec::new(),
    }
}

fn protocol_finding(version: &str, path: &str) -> Option<Finding> {
    let known = KNOWN_PROTOCOLS.contains(&version) || version.starts_with("1.0.");
    (!known).then(|| {
        let msg = format!("protocol version `{version}` is not one of the pinned versions");
        Finding::warning("unpinned_protocol_version", path, msg)
    })
}
