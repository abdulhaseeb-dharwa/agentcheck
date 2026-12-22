//! A small time-bounded cache of fetched key sets, so a busy server does not
//! fetch a signer's keys on every request.

use agentvetted_sig::request::RequestKeys;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::Url;

/// How long a fetched key set is reused.
const KEEP_OK: Duration = Duration::from_mins(10);
/// How long a failed fetch is remembered, so a dead host is not hammered.
const KEEP_ERR: Duration = Duration::from_mins(1);
/// Most key sources held at once.
const CAPACITY: usize = 256;

/// A fetched key set, or why the fetch failed.
pub(super) type Got = Result<Arc<RequestKeys>, String>;

#[derive(Default)]
pub(super) struct KeyCache {
    map: Mutex<HashMap<Url, (Instant, Got)>>,
}

impl KeyCache {
    /// The cached result for `url`, if still fresh.
    pub(super) fn get(&self, url: &Url) -> Option<Got> {
        let map = self.map.lock().ok()?;
        let (at, got) = map.get(url)?;
        fresh(*at, got).then(|| got.clone())
    }

    /// Remember `got` for `url` and hand it back.
    pub(super) fn put(&self, url: Url, got: Got) -> Got {
        if let Ok(mut map) = self.map.lock() {
            map.retain(|_, (at, got)| fresh(*at, got));
            if map.len() >= CAPACITY {
                let oldest = map.iter().min_by_key(|(_, (at, _))| *at);
                let oldest = oldest.map(|(u, _)| u.clone());
                if let Some(oldest) = oldest {
                    map.remove(&oldest);
                }
            }
            map.insert(url, (Instant::now(), got.clone()));
        }
        got
    }
}

fn fresh(at: Instant, got: &Got) -> bool {
    let keep = if got.is_ok() { KEEP_OK } else { KEEP_ERR };
    at.elapsed() < keep
}
