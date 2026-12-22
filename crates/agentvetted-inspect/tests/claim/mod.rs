//! Fakes for the claim check: vendor lists, a DNS and a counting list source.
#![allow(dead_code, clippy::unwrap_used)]

use agentvetted_inspect::claim::{ClaimChecker, ClaimDns, ListSource, SourceFuture};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use time::OffsetDateTime;
use time::macros::datetime;

pub const NOW: OffsetDateTime = datetime!(2026-12-21 12:00 UTC);

/// Googlebot's list in the test: `192.0.2.0/24` and `2001:db8:1::/48`.
pub const GOOGLE: &str = r#"{"creationTime": "2026-12-21T00:00:00", "prefixes": [
  {"ipv4Prefix": "192.0.2.0/24"}, {"ipv6Prefix": "2001:db8:1::/48"}]}"#;
/// OpenAI's ChatGPT-User list in the test: `198.51.100.0/25`.
pub const OPENAI: &str = r#"{"prefixes": [{"ipv4Prefix": "198.51.100.0/25"}]}"#;
/// Anthropic's list in the test, shared by its agents: `198.51.100.128/25`.
pub const CLAUDE: &str = r#"{"prefixes": [{"ipv4Prefix": "198.51.100.128/25"}]}"#;
/// Bingbot's list in the test: `203.0.113.0/26`.
pub const BING: &str = r#"{"prefixes": [{"ipv4Prefix": "203.0.113.0/26"}]}"#;

pub const GOOGLEBOT_UA: &str =
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";

pub fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// A checker holding the test lists as of `at`, nothing fetched, and `dns`.
pub fn checker(at: OffsetDateTime, dns: FakeDns) -> ClaimChecker {
    ClaimChecker::new()
        .without_list_fetch()
        .with_dns(Arc::new(dns))
        .with_list("googlebot", GOOGLE.as_bytes(), at)
        .unwrap()
        .with_list("chatgpt-user", OPENAI.as_bytes(), at)
        .unwrap()
        .with_list("claudebot", CLAUDE.as_bytes(), at)
        .unwrap()
        .with_list("bingbot", BING.as_bytes(), at)
        .unwrap()
}

/// A DNS with fixed answers; addresses in `broken` fail to look up.
#[derive(Default, Clone)]
pub struct FakeDns {
    pub ptr: HashMap<IpAddr, Vec<String>>,
    pub addrs: HashMap<String, Vec<IpAddr>>,
    pub broken: Vec<IpAddr>,
}

impl FakeDns {
    pub fn with(mut self, ip_: &str, name: &str, back: &[&str]) -> Self {
        self.ptr.entry(ip(ip_)).or_default().push(name.to_owned());
        self.addrs
            .insert(name.to_owned(), back.iter().map(|a| ip(a)).collect());
        self
    }
}

impl ClaimDns for FakeDns {
    fn reverse(&self, ip: IpAddr) -> SourceFuture<'_, Vec<String>> {
        let found = if self.broken.contains(&ip) {
            Err("SERVFAIL".to_owned())
        } else {
            Ok(self.ptr.get(&ip).cloned().unwrap_or_default())
        };
        Box::pin(async move { found })
    }

    fn forward<'a>(&'a self, host: &'a str) -> SourceFuture<'a, Vec<IpAddr>> {
        Box::pin(async move { Ok(self.addrs.get(host).cloned().unwrap_or_default()) })
    }
}

/// Serves one list for every URL and counts the fetches.
pub struct Counting {
    pub body: Result<String, String>,
    pub calls: AtomicUsize,
}

impl Counting {
    pub fn new(body: Result<&str, &str>) -> Arc<Self> {
        Arc::new(Self {
            body: body.map(str::to_owned).map_err(str::to_owned),
            calls: AtomicUsize::new(0),
        })
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl ListSource for Counting {
    fn get<'a>(&'a self, _url: &'a str) -> SourceFuture<'a, Vec<u8>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let body = self.body.clone().map(String::into_bytes);
        Box::pin(async move { body })
    }
}
