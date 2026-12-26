//! Verdicts, as the Python and Node bindings return them, match the
//! published 1.x schema (`schema/v1.json`).
#![allow(clippy::unwrap_used)]

use agentvetted_core::{EvidenceRecord, EvidenceStatus, EvidenceType};
use agentvetted_origin::HostName;
use agentvetted_policy::{Identity, Policy};
use serde_json::{Value, json};

fn assert_matches_verdict(doc: &Value) {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../schema/v1.json");
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let root = json!({"$defs": schema["$defs"], "$ref": "#/$defs/verdict"});
    let validator = jsonschema::validator_for(&root).unwrap();
    let errors: Vec<String> = validator.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{errors:?}\n{doc:#}");
}

#[test]
fn verdicts_match_the_schema() {
    let policy = Policy::parse("[[agent]]\noperator = \"acme.com\"\ndecision = \"allow\"").unwrap();
    let signed = EvidenceRecord::new(
        EvidenceType::KeyPossession,
        "web_bot_auth",
        EvidenceStatus::Verified,
    )
    .with_host("acme.com");
    let operator = HostName::parse("acme.com").ok();
    let allowed = policy.judge(Some("k1".into()), operator, vec![signed]);
    let unsigned = EvidenceRecord::new(
        EvidenceType::CardSignature,
        "jws",
        EvidenceStatus::NotPresent,
    )
    .with_reason("not_signed");
    let denied = policy.judge(None, None, vec![unsigned.clone()]);
    let routed = Policy::parse("[[route]]\npath = \"/a\"").unwrap();
    let odd = routed.judge_route("GET", "/a/../b", Identity::default(), vec![unsigned]);
    for verdict in [allowed, denied, odd] {
        assert_matches_verdict(&serde_json::to_value(&verdict).unwrap());
    }
}
