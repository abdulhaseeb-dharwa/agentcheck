//! Forward-confirmed reverse DNS: the PTR name must be under the vendor's
//! domain and must resolve back to the address. Answers are cached.

use super::source::ClaimDns;
use agentvetted_claim::{KnownAgent, reverse_dns_matches};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use time::{Duration, OffsetDateTime};

/// How long a definite answer is reused.
const KEEP: Duration = Duration::minutes(10);
/// Most answers held at once.
const CAPACITY: usize = 1024;
/// Most matching PTR names resolved forward.
const MAX_FORWARD: usize = 2;

/// What reverse DNS says about one address and one agent.
#[derive(Debug, Clone)]
pub(super) enum Dns {
    /// Confirmed by this PTR name.
    Confirmed(String),
    /// Checked, and not the vendor's: why.
    Denied(String),
    /// No answer: why.
    NoAnswer(String),
}

type Key = (IpAddr, String);

#[derive(Default)]
pub(super) struct ReverseCache {
    map: Mutex<HashMap<Key, (OffsetDateTime, Dns)>>,
}

impl ReverseCache {
    /// Check `ip` for `agent`, from the cache when a definite answer is fresh.
    pub(super) async fn check(
        &self,
        dns: &dyn ClaimDns,
        agent: &KnownAgent,
        ip: IpAddr,
        now: OffsetDateTime,
    ) -> Dns {
        let key = (ip, agent.name().to_owned());
        if let Some(hit) = self.get(&key, now) {
            return hit;
        }
        let found = confirm(dns, agent.reverse_dns(), ip).await;
        if !matches!(found, Dns::NoAnswer(_)) {
            self.put(key, found.clone(), now);
        }
        found
    }

    fn get(&self, key: &Key, now: OffsetDateTime) -> Option<Dns> {
        let map = self.map.lock().ok()?;
        let (at, dns) = map.get(key)?;
        (now - *at < KEEP).then(|| dns.clone())
    }

    fn put(&self, key: Key, dns: Dns, now: OffsetDateTime) {
        let Ok(mut map) = self.map.lock() else { return };
        map.retain(|_, (at, _)| now - *at < KEEP);
        if map.len() < CAPACITY {
            map.insert(key, (now, dns));
        }
    }
}

async fn confirm(dns: &dyn ClaimDns, domains: &[String], ip: IpAddr) -> Dns {
    let ip = ip.to_canonical();
    let names = match dns.reverse(ip).await {
        Ok(names) => names,
        Err(why) => return Dns::NoAnswer(format!("reverse DNS failed: {}", clip(&why))),
    };
    let ours: Vec<&String> = names
        .iter()
        .filter(|n| reverse_dns_matches(n, domains))
        .collect();
    if ours.is_empty() {
        let shown = names.first().map_or("no PTR name".to_owned(), |n| clip(n));
        return Dns::Denied(format!("{shown} is not under {}", domains.join(" or ")));
    }
    let mut failed = None;
    for name in ours.into_iter().take(MAX_FORWARD) {
        match dns.forward(name).await {
            Ok(addrs) if addrs.iter().any(|a| a.to_canonical() == ip) => {
                return Dns::Confirmed(name.clone());
            }
            Ok(_) => {}
            Err(why) => failed = Some(format!("forward DNS failed: {}", clip(&why))),
        }
    }
    failed.map_or_else(
        || Dns::Denied("the PTR name does not resolve back to the address".to_owned()),
        Dns::NoAnswer,
    )
}

fn clip(text: &str) -> String {
    text.chars().take(200).collect()
}
