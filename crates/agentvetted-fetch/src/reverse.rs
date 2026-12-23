//! Reverse DNS lookups and their forward check, used to confirm a
//! crawler's claimed vendor. Nothing here connects to the address.

use crate::error::FetchError;
use crate::resolve::{SystemResolver, dns_err};
use hickory_resolver::net::NetError;
use std::net::IpAddr;
use std::time::Duration;

/// Most PTR names read for one address.
const MAX_NAMES: usize = 8;
/// Most addresses read for one name.
const MAX_ADDRS: usize = 32;
/// Deadline for one lookup.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

impl SystemResolver {
    /// The PTR names for `ip`, lowercased without the trailing dot. An
    /// address with no PTR record gives an empty list.
    ///
    /// # Errors
    /// When the lookup fails or times out for any other reason.
    pub async fn reverse(&self, ip: IpAddr) -> Result<Vec<String>, FetchError> {
        let what = ip.to_string();
        let lookup = tokio::time::timeout(LOOKUP_TIMEOUT, self.0.reverse_lookup(ip)).await;
        let names = match lookup.map_err(|_| dns_err(&what, &"timed out"))? {
            Ok(found) => found,
            Err(e) if absent(&e) => return Ok(Vec::new()),
            Err(e) => return Err(dns_err(&what, &e)),
        };
        let names = names.answers().iter().filter_map(|r| match &r.data {
            hickory_resolver::proto::rr::RData::PTR(name) => Some(name.to_ascii()),
            _ => None,
        });
        let clean = names.map(|n| n.trim_end_matches('.').to_ascii_lowercase());
        Ok(clean.take(MAX_NAMES).collect())
    }

    /// The addresses `host` resolves to, A and AAAA. A name that does not
    /// exist gives an empty list. Addresses are not vetted: nothing
    /// connects to them.
    ///
    /// # Errors
    /// When the lookup fails or times out for any other reason.
    pub async fn forward(&self, host: &str) -> Result<Vec<IpAddr>, FetchError> {
        let fqdn = format!("{}.", host.trim_end_matches('.'));
        let lookup = tokio::time::timeout(LOOKUP_TIMEOUT, self.0.lookup_ip(fqdn.as_str())).await;
        match lookup.map_err(|_| dns_err(host, &"timed out"))? {
            Ok(found) => Ok(found.iter().take(MAX_ADDRS).collect()),
            Err(e) if absent(&e) => Ok(Vec::new()),
            Err(e) => Err(dns_err(host, &e)),
        }
    }
}

/// The name or record does not exist: an answer, not a failure.
fn absent(e: &NetError) -> bool {
    e.is_nx_domain() || e.is_no_records_found()
}
