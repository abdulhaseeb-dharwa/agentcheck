//! Schema messages keep their verdict when the offending value is long.
#![allow(clippy::unwrap_used)]

use agentvetted_card::{SchemaVersion, validate};
use serde_json::json;

#[test]
fn a_long_value_is_shortened_and_the_verdict_kept() {
    let names: Vec<String> = (0..40).map(|n| format!("capability-number-{n}")).collect();
    let card = json!({"capabilities": names});
    let found = validate(&card, SchemaVersion::V1_0);
    let caps = found.iter().find(|f| f.path == "/capabilities").unwrap();
    assert!(
        caps.message.ends_with("is not of type \"object\""),
        "{}",
        caps.message
    );
    assert!(caps.message.len() < 120, "{}", caps.message);
}

#[test]
fn a_short_value_is_quoted_whole() {
    let card = json!({"capabilities": ["chat"]});
    let found = validate(&card, SchemaVersion::V1_0);
    let caps = found.iter().find(|f| f.path == "/capabilities").unwrap();
    assert_eq!(caps.message, "[\"chat\"] is not of type \"object\"");
}
