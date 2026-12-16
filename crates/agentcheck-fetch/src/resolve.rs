//! DNS resolution. Each host is resolved once per hop and every returned
//! address is vetted; the connection is then pinned to those addresses, so a
//! second (rebinding) answer is never used.

use crate::config::Escapes;
use crate::error::FetchError;
use crate::target::vet_ip;
use hickory_resolver::TokioResolver;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

/// A boxed, sendable future returned by [`Resolve`].
pub type ResolveFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>>;

/// Turns a host name into addresses. Swap it out in tests.
pub trait Resolve: Send + Sync {
    /// Resolve `host` (already lowercased, no trailing dot).
    fn resolve<'a>(&'a self, host: &'a str) -> ResolveFuture<'a>;
}

/// The default resolver: hickory with the system configuration.
pub struct SystemResolver(pub(crate) TokioResolver);

impl SystemResolver {
    /// Build from the system DNS configuration.
    ///
    /// # Errors
    /// When the system configuration cannot be read.
    pub fn new() -> Result<Self, FetchError> {
        let builder = TokioResolver::builder_tokio().map_err(|e| dns_err("system", &e))?;
        let resolver = builder.build().map_err(|e| dns_err("system", &e))?;
        Ok(Self(resolver))
    }
}

impl Resolve for SystemResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> ResolveFuture<'a> {
        Box::pin(async move {
            // Trailing dot: an absolute name, so no search-domain expansion.
            let fqdn = format!("{host}.");
            let lookup = self
                .0
                .lookup_ip(fqdn.as_str())
                .await
                .map_err(|e| describe(&e))?;
            Ok(lookup.iter().collect())
        })
    }
}

/// A lookup error in plain words. Hickory reports only the last query it
/// tried (often AAAA), which reads as if IPv4 was never asked.
fn describe(e: &hickory_resolver::net::NetError) -> String {
    if e.is_nx_domain() {
        "the name does not exist".to_owned()
    } else if e.is_no_records_found() {
        "no A or AAAA records".to_owned()
    } else {
        e.to_string()
    }
}

/// Resolve `host` and refuse the whole lookup if any address is forbidden.
pub(crate) async fn resolve_and_vet(
    resolver: &dyn Resolve,
    host: &str,
    esc: Escapes,
) -> Result<Vec<IpAddr>, FetchError> {
    let mut addrs = resolver
        .resolve(host)
        .await
        .map_err(|m| dns_err(host, &m))?;
    addrs.sort_unstable();
    addrs.dedup();
    if addrs.is_empty() {
        return Err(dns_err(host, &"no addresses"));
    }
    for ip in &addrs {
        vet_ip(host, *ip, esc)?;
    }
    Ok(addrs)
}

pub(crate) fn dns_err(host: &str, message: &dyn std::fmt::Display) -> FetchError {
    FetchError::Dns {
        host: host.to_owned(),
        message: message.to_string(),
    }
}
