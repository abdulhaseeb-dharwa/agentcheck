//! The claim check for unsigned requests: is the agent named in
//! `User-Agent` sending from an address its vendor publishes?
//!
//! [`ClaimChecker`] fetches each vendor's range list through the safe
//! fetcher, refreshes it every 24 hours, and stops trusting it after 7
//! days without a successful refresh: a stale list makes the claim
//! `unknown`, never a match. Vendors that document reverse DNS are also
//! checked that way, forward-confirmed.

mod check;
mod lists;
mod reverse;
mod source;

pub use check::ClaimInspection;
pub use source::{ClaimDns, ListSource, SourceFuture};

use agentvetted_claim::{KnownAgent, RangeList, RangeListError};
use lists::Lists;
use reverse::ReverseCache;
use source::{FetchLists, SystemDns};
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

/// Checks `User-Agent` claims. Build one and share it: it holds the range
/// lists and the reverse DNS answers.
pub struct ClaimChecker {
    agents: Vec<KnownAgent>,
    lists: Lists,
    dns: Option<Arc<dyn ClaimDns>>,
    reverse: ReverseCache,
}

impl Default for ClaimChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl ClaimChecker {
    /// The built-in agents, lists fetched as needed, reverse DNS on.
    #[must_use]
    pub fn new() -> Self {
        Self {
            agents: KnownAgent::builtin(),
            lists: Lists::new(Arc::new(FetchLists)),
            dns: Some(Arc::new(SystemDns::default())),
            reverse: ReverseCache::default(),
        }
    }

    /// Check these agents instead of the built-in ones.
    #[must_use]
    pub fn with_agents(mut self, agents: Vec<KnownAgent>) -> Self {
        self.agents = agents;
        self
    }

    /// Read range lists from `source` instead of the network.
    #[must_use]
    pub fn with_list_source(mut self, source: Arc<dyn ListSource>) -> Self {
        self.lists.source = Some(source);
        self
    }

    /// Never fetch range lists; only lists given with [`Self::with_list`] count.
    #[must_use]
    pub fn without_list_fetch(mut self) -> Self {
        self.lists.source = None;
        self
    }

    /// Answer reverse DNS from `dns` instead of the system resolver.
    #[must_use]
    pub fn with_dns(mut self, dns: Arc<dyn ClaimDns>) -> Self {
        self.dns = Some(dns);
        self
    }

    /// Skip reverse DNS; only range lists count.
    #[must_use]
    pub fn without_reverse_dns(mut self) -> Self {
        self.dns = None;
        self
    }

    /// Refetch each list once it is this old (default 24 hours).
    #[must_use]
    pub fn refresh_every(mut self, every: Duration) -> Self {
        self.lists.refresh_every = every;
        self
    }

    /// Stop trusting a list this long after its last good fetch (default 7 days).
    #[must_use]
    pub fn max_age(mut self, age: Duration) -> Self {
        self.lists.max_age = age;
        self
    }

    /// Hold the list `bytes` for the list URL of the agent called `agent`,
    /// as if fetched at `at`. Agents that share the URL share the list.
    ///
    /// # Errors
    ///
    /// When the list does not parse, or no such agent has a list URL.
    pub fn with_list(
        self,
        agent: &str,
        bytes: &[u8],
        at: OffsetDateTime,
    ) -> Result<Self, RangeListError> {
        let list = RangeList::parse(bytes)?;
        let url = self
            .agents
            .iter()
            .find(|a| a.name() == agent)
            .and_then(KnownAgent::ranges);
        let url = url.ok_or_else(|| RangeListError::NoListUrl(agent.to_owned()))?;
        self.lists.put(url, list, at);
        Ok(self)
    }

    /// Fetch every agent's list now, as a schedule would. Gives each list
    /// URL with its prefix count or why it failed; old lists are kept.
    pub async fn refresh(&self, now: OffsetDateTime) -> Vec<(String, Result<usize, String>)> {
        let mut urls: Vec<&str> = self.agents.iter().filter_map(KnownAgent::ranges).collect();
        urls.sort_unstable();
        urls.dedup();
        let mut done = Vec::new();
        for url in urls {
            done.push((url.to_owned(), self.lists.refresh(url, now).await));
        }
        done
    }
}
