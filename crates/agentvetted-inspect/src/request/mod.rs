//! Verify Web Bot Auth signed requests, with the signer's keys fetched and
//! cached, nonces remembered, and an expected `@authority`.

mod cache;
mod verify;

pub use verify::{RequestInspection, head_of};

use agentvetted_sig::request::{MemoryNonces, RequestKeys};
use cache::KeyCache;
use std::sync::Arc;

/// Checks signed requests. Build one and share it: it holds the key cache
/// and the nonce store, so replays are caught across requests.
pub struct RequestVerifier {
    trusted: Option<Arc<RequestKeys>>,
    fetch: bool,
    cache: KeyCache,
    nonces: Option<MemoryNonces>,
    authority: Option<String>,
}

impl Default for RequestVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl RequestVerifier {
    /// Fetch keys from each request's `Signature-Agent` (through the safe
    /// fetcher, cached), remember nonces, accept any `@authority`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            trusted: None,
            fetch: true,
            cache: KeyCache::default(),
            nonces: Some(MemoryNonces::default()),
            authority: None,
        }
    }

    /// Verify with these keys only; nothing is fetched.
    #[must_use]
    pub fn with_keys(mut self, keys: RequestKeys) -> Self {
        self.trusted = Some(Arc::new(keys));
        self
    }

    /// Never fetch keys: without trusted keys, every signature reports
    /// `key_unavailable`.
    #[must_use]
    pub fn without_key_fetch(mut self) -> Self {
        self.fetch = false;
        self
    }

    /// Fail requests not signed for `authority` (host, plus port unless 443).
    #[must_use]
    pub fn expect_authority(mut self, authority: impl Into<String>) -> Self {
        self.authority = Some(authority.into());
        self
    }

    /// Do not remember nonces, for checking a single captured request.
    #[must_use]
    pub fn without_nonces(mut self) -> Self {
        self.nonces = None;
        self
    }
}
