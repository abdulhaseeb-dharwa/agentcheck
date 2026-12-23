//! The in-memory nonce store.

use agentvetted_sig::request::{MemoryNonces, NonceStore};

#[test]
fn second_use_is_a_replay() {
    let store = MemoryNonces::default();
    assert!(store.insert("k", "n", 200, 100));
    assert!(!store.insert("k", "n", 200, 150));
    assert!(store.insert("other-key", "n", 200, 150));
}

#[test]
fn expired_nonces_are_forgotten() {
    let store = MemoryNonces::default();
    assert!(store.insert("k", "n", 200, 100));
    assert!(store.insert("k", "n", 400, 300));
}

#[test]
fn full_store_drops_the_entry_closest_to_expiry() {
    let store = MemoryNonces::new(2);
    assert!(store.insert("k", "a", 150, 100));
    assert!(store.insert("k", "b", 500, 100));
    assert!(store.insert("k", "c", 500, 100));
    assert!(!store.insert("k", "b", 500, 100));
    assert!(store.insert("k", "a", 150, 100));
}
