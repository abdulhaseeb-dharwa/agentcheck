//! Where range lists and DNS answers come from: the network by default,
//! anything that implements the traits in tests.

use agentvetted_claim::MAX_LIST_BYTES;
use agentvetted_fetch::{FetchConfig, Fetcher, SystemResolver};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::OnceLock;

/// A boxed, sendable future returned by [`ListSource`] and [`ClaimDns`].
pub type SourceFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>;

/// Reads a vendor's range list.
pub trait ListSource: Send + Sync {
    /// The bytes of the list at `url`.
    fn get<'a>(&'a self, url: &'a str) -> SourceFuture<'a, Vec<u8>>;
}

/// Answers the two lookups of a reverse DNS check. An absent name or
/// record is an empty list, not an error.
pub trait ClaimDns: Send + Sync {
    /// The PTR names for `ip`.
    fn reverse(&self, ip: IpAddr) -> SourceFuture<'_, Vec<String>>;
    /// The addresses `host` resolves to.
    fn forward<'a>(&'a self, host: &'a str) -> SourceFuture<'a, Vec<IpAddr>>;
}

/// Range lists through the safe fetcher: HTTPS, up to 3 redirects (each
/// vetted again), capped at [`MAX_LIST_BYTES`]. Any content type is
/// accepted, since vendors serve these lists loosely labelled (OpenAI as
/// `application/octet-stream`); the body must still parse as a range list.
pub(super) struct FetchLists;

impl ListSource for FetchLists {
    fn get<'a>(&'a self, url: &'a str) -> SourceFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let mut config = FetchConfig::default()
                .with_max_redirects(3)
                .accept_any_content_type();
            config.max_body_bytes = MAX_LIST_BYTES;
            let client = Fetcher::new(config).map_err(|e| e.to_string())?;
            let fetched = client.fetch(url).await.map_err(|e| e.to_string())?;
            Ok(fetched.body)
        })
    }
}

/// The system resolver, built on first use.
#[derive(Default)]
pub(super) struct SystemDns(OnceLock<Result<SystemResolver, String>>);

impl SystemDns {
    fn resolver(&self) -> Result<&SystemResolver, String> {
        let made = self
            .0
            .get_or_init(|| SystemResolver::new().map_err(|e| e.to_string()));
        made.as_ref().map_err(Clone::clone)
    }
}

impl ClaimDns for SystemDns {
    fn reverse(&self, ip: IpAddr) -> SourceFuture<'_, Vec<String>> {
        Box::pin(async move {
            let resolver = self.resolver()?;
            resolver.reverse(ip).await.map_err(|e| e.to_string())
        })
    }

    fn forward<'a>(&'a self, host: &'a str) -> SourceFuture<'a, Vec<IpAddr>> {
        Box::pin(async move {
            let resolver = self.resolver()?;
            resolver.forward(host).await.map_err(|e| e.to_string())
        })
    }
}
