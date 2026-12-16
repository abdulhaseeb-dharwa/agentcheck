//! Replay protection: remember nonces until their signature expires.

use std::collections::HashMap;
use std::sync::Mutex;

/// Somewhere to remember nonces already seen.
pub trait NonceStore {
    /// Record `nonce` for `keyid`, valid until unix time `expires`. Return
    /// `false` if it was already recorded (a replay) or cannot be recorded.
    fn insert(&self, keyid: &str, nonce: &str, expires: i64, now: i64) -> bool;
}

/// A bounded in-memory [`NonceStore`]. When full, the entry closest to
/// expiry is dropped first.
#[derive(Debug)]
pub struct MemoryNonces {
    seen: Mutex<HashMap<String, i64>>,
    capacity: usize,
}

impl MemoryNonces {
    /// A store holding at most `capacity` nonces (at least one).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
            capacity: capacity.max(1),
        }
    }
}

impl Default for MemoryNonces {
    fn default() -> Self {
        Self::new(10_000)
    }
}

impl NonceStore for MemoryNonces {
    fn insert(&self, keyid: &str, nonce: &str, expires: i64, now: i64) -> bool {
        let Ok(mut seen) = self.seen.lock() else {
            return false;
        };
        seen.retain(|_, until| *until > now);
        let key = format!("{keyid} {nonce}");
        if seen.contains_key(&key) {
            return false;
        }
        if seen.len() >= self.capacity {
            let oldest = seen
                .iter()
                .min_by_key(|(_, until)| **until)
                .map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                seen.remove(&oldest);
            }
        }
        seen.insert(key, expires);
        true
    }
}
