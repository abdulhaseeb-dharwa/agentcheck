//! Reading key sets from disk and fetching them through the safe fetcher.

use agentcheck_fetch::{FetchConfig, Fetcher};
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
