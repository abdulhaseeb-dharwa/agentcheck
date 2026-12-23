//! Any bytes through the full card check must never panic.
#![no_main]

use agentvetted_card::{SchemaVersion, check};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = check(data, None);
    let _ = check(data, Some(SchemaVersion::V0_3));
});
