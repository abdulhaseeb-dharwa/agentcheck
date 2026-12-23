//! Range lists by URL: fetched when due, kept between refreshes, and
//! reported stale once too old to trust.

use super::source::ListSource;
use agentvetted_claim::RangeList;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use time::{Duration, OffsetDateTime};

/// How long a failed fetch waits before it is tried again.
const RETRY: Duration = Duration::minutes(1);
/// Most lists held at once.
const CAPACITY: usize = 64;

/// What a check can use from one list.
pub(super) enum ListState {
    /// Young enough to trust.
    Fresh(Arc<RangeList>),
    /// Held, but older than the maximum age: why.
    Stale(String),
    /// Never read: why.
    Missing(String),
}

#[derive(Default)]
struct Entry {
    list: Option<(Arc<RangeList>, OffsetDateTime)>,
    tried: Option<OffsetDateTime>,
    error: Option<String>,
}

pub(super) struct Lists {
    map: Mutex<HashMap<String, Entry>>,
    pub(super) source: Option<Arc<dyn ListSource>>,
    pub(super) refresh_every: Duration,
    pub(super) max_age: Duration,
}

impl Lists {
    pub(super) fn new(source: Arc<dyn ListSource>) -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
            source: Some(source),
            refresh_every: Duration::hours(24),
            max_age: Duration::days(7),
        }
    }

    /// The list at `url` as of `now`, fetched first if due.
    pub(super) async fn get(&self, url: &str, now: OffsetDateTime) -> ListState {
        if self.due(url, now) {
            // A failure is kept in the entry and reported by `state`.
            let _ = self.refresh(url, now).await;
        }
        self.state(url, now)
    }

    /// Fetch the list at `url` now, keeping the old one if that fails.
    pub(super) async fn refresh(&self, url: &str, now: OffsetDateTime) -> Result<usize, String> {
        let Some(source) = &self.source else {
            return Err("fetching range lists is off".to_owned());
        };
        let got = source.get(url).await;
        let parsed = got.and_then(|b| RangeList::parse(&b).map_err(|e| e.to_string()));
        let count = parsed.as_ref().map(RangeList::len).map_err(Clone::clone);
        self.store(url, parsed, now);
        count
    }

    /// Hold `list` for `url` as if fetched at `at`.
    pub(super) fn put(&self, url: &str, list: RangeList, at: OffsetDateTime) {
        self.store(url, Ok(list), at);
    }

    fn store(&self, url: &str, got: Result<RangeList, String>, now: OffsetDateTime) {
        let Ok(mut map) = self.map.lock() else { return };
        if map.len() >= CAPACITY && !map.contains_key(url) {
            return;
        }
        let entry = map.entry(url.to_owned()).or_default();
        entry.tried = Some(now);
        match got {
            Ok(list) => {
                entry.list = Some((Arc::new(list), now));
                entry.error = None;
            }
            Err(why) => entry.error = Some(why.chars().take(200).collect()),
        }
    }

    fn due(&self, url: &str, now: OffsetDateTime) -> bool {
        let Ok(map) = self.map.lock() else {
            return false;
        };
        let Some(entry) = map.get(url) else {
            return self.source.is_some();
        };
        let old = entry
            .list
            .as_ref()
            .is_none_or(|(_, at)| now - *at >= self.refresh_every);
        let rested = entry.tried.is_none_or(|t| now - t >= RETRY);
        self.source.is_some() && old && rested
    }

    fn state(&self, url: &str, now: OffsetDateTime) -> ListState {
        let Ok(map) = self.map.lock() else {
            return ListState::Missing("range list cache is unavailable".to_owned());
        };
        let entry = map.get(url);
        match entry.and_then(|e| e.list.as_ref()) {
            Some((list, at)) if now - *at <= self.max_age => ListState::Fresh(Arc::clone(list)),
            Some((_, at)) => ListState::Stale(format!(
                "range list is {} hours old, more than the {} allowed",
                (now - *at).whole_hours(),
                self.max_age.whole_hours()
            )),
            None => {
                let why = entry.and_then(|e| e.error.clone());
                ListState::Missing(why.unwrap_or_else(|| "no range list loaded".to_owned()))
            }
        }
    }
}
