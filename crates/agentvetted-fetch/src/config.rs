//! Fetcher limits. Defaults follow the v0.1.0 release plan.

use std::time::Duration;

/// Hard upper bound on redirects, whatever the config says.
pub const MAX_REDIRECTS_CAP: u8 = 3;

/// Limits and switches for one [`crate::Fetcher`].
#[derive(Debug, Clone)]
pub struct FetchConfig {
    /// TCP + TLS connect timeout. Default 5 s.
    pub connect_timeout: Duration,
    /// Deadline for the whole fetch, redirects included. Default 10 s.
    pub total_timeout: Duration,
    /// Largest body accepted. Default 256 KiB.
    pub max_body_bytes: usize,
    /// Redirects to follow, each re-vetted. Default 0 (off); capped at 3.
    pub max_redirects: u8,
    /// `User-Agent` header sent.
    pub user_agent: String,
    pub(crate) media: Media,
    pub(crate) escapes: Escapes,
}

/// Which media types a fetch accepts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Media {
    /// Agent Cards: JSON only.
    #[default]
    Card,
    /// Origin proof files: `text/plain` only.
    PlainText,
    /// Key sets: JSON, JWK Set or a Web Bot Auth key directory.
    KeySet,
    /// Any type: the caller parses the body strictly instead.
    Any,
}

/// Test-only escape hatches. Both stay `false` unless `test-util` is on.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Escapes {
    pub(crate) allow_loopback: bool,
    pub(crate) allow_http: bool,
}

impl Default for FetchConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            total_timeout: Duration::from_secs(10),
            max_body_bytes: 256 * 1024,
            max_redirects: 0,
            user_agent: concat!("agentvetted/", env!("CARGO_PKG_VERSION")).to_owned(),
            media: Media::Card,
            escapes: Escapes::default(),
        }
    }
}

impl FetchConfig {
    /// Redirects to follow, clamped to [`MAX_REDIRECTS_CAP`].
    #[must_use]
    pub fn redirect_limit(&self) -> u8 {
        self.max_redirects.min(MAX_REDIRECTS_CAP)
    }

    /// Set how many redirects to follow (clamped to [`MAX_REDIRECTS_CAP`]).
    #[must_use]
    pub fn with_max_redirects(mut self, redirects: u8) -> Self {
        self.max_redirects = redirects.min(MAX_REDIRECTS_CAP);
        self
    }

    /// Accept `text/plain` instead of JSON, for small proof files such as an
    /// origin challenge. Every other rule still applies.
    #[must_use]
    pub fn accept_plain_text(mut self) -> Self {
        self.media = Media::PlainText;
        self
    }

    /// Accept a JSON Web Key Set (`application/jwk-set+json`) or a Web Bot
    /// Auth key directory (`application/http-message-signatures-directory+json`)
    /// as well as `application/json`. Every other rule still applies.
    #[must_use]
    pub fn accept_key_set(mut self) -> Self {
        self.media = Media::KeySet;
        self
    }

    /// Accept any content type, for documents whose servers label them
    /// loosely (vendor IP range lists are served as
    /// `application/octet-stream`). The caller must parse the body
    /// strictly; every other rule, the body cap included, still applies.
    #[must_use]
    pub fn accept_any_content_type(mut self) -> Self {
        self.media = Media::Any;
        self
    }

    /// TEST ONLY: allow `127.0.0.0/8` and `::1`. Every other rule still applies.
    #[cfg(feature = "test-util")]
    #[must_use]
    pub fn danger_allow_loopback(mut self) -> Self {
        self.escapes.allow_loopback = true;
        self
    }

    /// TEST ONLY: allow plain `http`.
    #[cfg(feature = "test-util")]
    #[must_use]
    pub fn danger_allow_http(mut self) -> Self {
        self.escapes.allow_http = true;
        self
    }
}
