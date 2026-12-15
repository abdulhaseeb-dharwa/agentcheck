//! The fetch loop: vet, resolve, pin, send, follow redirects if allowed.

use crate::body::{check_content_type, read_capped};
use crate::config::FetchConfig;
use crate::error::FetchError;
use crate::hop::{Pinned, send};
use crate::resolve::{Resolve, SystemResolver, resolve_and_vet};
use crate::target::{Target, parse_and_vet, vet, vet_ip};
use reqwest::Response;
use reqwest::header::LOCATION;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::time::Instant;
use url::Url;

/// A fetched document and how it was reached.
#[derive(Debug, Clone)]
pub struct Fetched {
    /// The URL the body came from, after any redirects.
    pub url: Url,
    /// Every URL that redirected, in order.
    pub redirects: Vec<Url>,
    /// The address the body came from.
    pub peer: Option<IpAddr>,
    /// Media type without parameters.
    pub content_type: String,
    /// The body, at most `max_body_bytes` long.
    pub body: Vec<u8>,
}

/// Fetches Agent Cards under a [`FetchConfig`].
#[derive(Clone)]
pub struct Fetcher {
    config: FetchConfig,
    resolver: Arc<dyn Resolve>,
}

impl Fetcher {
    /// A fetcher using the system DNS configuration.
    ///
    /// # Errors
    /// When the system DNS configuration cannot be read.
    pub fn new(config: FetchConfig) -> Result<Self, FetchError> {
        Ok(Self::with_resolver(
            config,
            Arc::new(SystemResolver::new()?),
        ))
    }

    /// A fetcher with a custom resolver.
    #[must_use]
    pub fn with_resolver(config: FetchConfig, resolver: Arc<dyn Resolve>) -> Self {
        Self { config, resolver }
    }

    /// Fetch `url`, enforcing every rule in the config.
    ///
    /// # Errors
    /// Any refusal or failure, as a [`FetchError`].
    pub async fn fetch(&self, url: &str) -> Result<Fetched, FetchError> {
        let deadline = Instant::now() + self.config.total_timeout;
        tokio::time::timeout_at(deadline, self.fetch_until(url, deadline))
            .await
            .map_err(|_| FetchError::Timeout)?
    }

    async fn fetch_until(&self, raw: &str, deadline: Instant) -> Result<Fetched, FetchError> {
        let (mut url, mut target) = parse_and_vet(raw, self.config.escapes)?;
        let mut redirects = Vec::new();
        loop {
            let resp = self.one_hop(&url, &target, deadline).await?;
            let Some(next) = redirect_target(&url, &resp)? else {
                return self.finish(url, redirects, resp).await;
            };
            if redirects.len() >= usize::from(self.config.redirect_limit()) {
                return Err(self.redirect_refusal(&next));
            }
            target = vet(&next, self.config.escapes)?;
            redirects.push(std::mem::replace(&mut url, next));
        }
    }

    async fn one_hop(
        &self,
        url: &Url,
        target: &Target,
        deadline: Instant,
    ) -> Result<Response, FetchError> {
        let resolved = match target {
            Target::Ip(_) => Vec::new(),
            Target::Name(name) => {
                resolve_and_vet(self.resolver.as_ref(), name, self.config.escapes).await?
            }
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        let resp = send(url, &Pinned::new(target, resolved), &self.config, remaining).await?;
        if let Some(peer) = resp.remote_addr() {
            // Defence in depth: the socket must be on an allowed address too.
            vet_ip(url.host_str().unwrap_or(""), peer.ip(), self.config.escapes)?;
        }
        Ok(resp)
    }

    async fn finish(
        &self,
        url: Url,
        redirects: Vec<Url>,
        resp: Response,
    ) -> Result<Fetched, FetchError> {
        if !resp.status().is_success() {
            return Err(FetchError::HttpStatus(resp.status().as_u16()));
        }
        let content_type = check_content_type(&resp, self.config.plain_text)?;
        let peer = resp.remote_addr().map(|a| a.ip());
        let body = read_capped(resp, self.config.max_body_bytes).await?;
        Ok(Fetched {
            url,
            redirects,
            peer,
            content_type,
            body,
        })
    }

    fn redirect_refusal(&self, next: &Url) -> FetchError {
        match self.config.redirect_limit() {
            0 => FetchError::RedirectNotFollowed(next.to_string()),
            n => FetchError::TooManyRedirects(n),
        }
    }
}

/// The next URL if `resp` is a redirect.
fn redirect_target(base: &Url, resp: &Response) -> Result<Option<Url>, FetchError> {
    if !resp.status().is_redirection() {
        return Ok(None);
    }
    let location = resp
        .headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| FetchError::BadRedirect("missing or non-ASCII Location".to_owned()))?;
    base.join(location)
        .map(Some)
        .map_err(|e| FetchError::BadRedirect(e.to_string()))
}
