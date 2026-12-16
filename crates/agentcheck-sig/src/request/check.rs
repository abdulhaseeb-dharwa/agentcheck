//! What a verifier expects of a signed request besides a good signature.

use super::nonce::NonceStore;
use time::OffsetDateTime;

/// Allowed clock difference for `created`, in seconds.
pub(crate) const CLOCK_SKEW: i64 = 60;
/// Longest validity window accepted without a warning, in seconds.
pub(crate) const MAX_VALIDITY: i64 = 24 * 60 * 60;

/// The verifier's side of a request check: the time, the host the request
/// should have been sent to, and where nonces are remembered.
#[derive(Clone, Copy)]
pub struct RequestCheck<'a> {
    pub(crate) now: OffsetDateTime,
    pub(crate) authority: Option<&'a str>,
    pub(crate) nonces: Option<&'a dyn NonceStore>,
}

impl<'a> RequestCheck<'a> {
    /// Check at time `now`, with no expected authority and no nonce store.
    #[must_use]
    pub fn new(now: OffsetDateTime) -> Self {
        Self {
            now,
            authority: None,
            nonces: None,
        }
    }

    /// Fail requests whose `@authority` is not `authority` (host, plus port
    /// when not 443), compared without regard to case.
    #[must_use]
    pub fn expect_authority(mut self, authority: &'a str) -> Self {
        self.authority = Some(authority);
        self
    }

    /// Record nonces in `store` and fail a request whose nonce was seen.
    #[must_use]
    pub fn with_nonces(mut self, store: &'a dyn NonceStore) -> Self {
        self.nonces = Some(store);
        self
    }
}
