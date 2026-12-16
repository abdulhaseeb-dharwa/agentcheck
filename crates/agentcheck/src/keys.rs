//! Reading key sets from disk and fetching them through the safe fetcher.

use agentcheck_core::EvidenceRecord;
use agentcheck_fetch::{FetchConfig, Fetcher};
use agentcheck_sig::reason;
use std::path::Path;
use url::Url;

/// Largest key set read or fetched.
pub const MAX_KEY_BYTES: usize = 64 * 1024;

/// Read a key set file, capped at [`MAX_KEY_BYTES`].
pub fn read(path: &Path) -> Result<Vec<u8>, String> {
    crate::input::read_capped(path, MAX_KEY_BYTES)
}

/// Fetch a JWK Set or key directory: HTTPS only, no redirects, key-set
/// media types only, capped at [`MAX_KEY_BYTES`].
pub async fn fetch(url: &Url) -> Result<Vec<u8>, String> {
    let mut config = FetchConfig::default()
        .with_max_redirects(0)
        .accept_key_set();
    config.max_body_bytes = MAX_KEY_BYTES;
    let client = Fetcher::new(config).map_err(|e| e.to_string())?;
    let fetched = client
        .fetch(url.as_str())
        .await
        .map_err(|e| e.to_string())?;
    Ok(fetched.body)
}

/// Longest explanation added to a record.
const MAX_WHY: usize = 200;

/// Add `why` to a `key_unavailable` record's detail, so a network failure
/// and an empty key set read differently. Other records pass unchanged.
pub fn explain(mut record: EvidenceRecord, why: Option<&str>) -> EvidenceRecord {
    let unavailable = record.reason.as_deref() == Some(reason::KEY_UNAVAILABLE);
    if let Some(why) = why.filter(|_| unavailable) {
        let why: String = why.chars().take(MAX_WHY).collect();
        record.detail = Some(match record.detail.take() {
            Some(detail) => format!("{detail}; {why}"),
            None => why,
        });
    }
    record
}
