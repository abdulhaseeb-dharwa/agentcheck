//! The browser check, run natively.
#![allow(clippy::unwrap_used)]

use agentvetted_core::{EvidenceStatus, EvidenceType, Outcome};
use agentvetted_wasm::{Input, check_card, inspect};
use serde_json::Value;

fn fixture(name: &str) -> String {
    let dir = env!("CARGO_MANIFEST_DIR");
    std::fs::read_to_string(format!("{dir}/../agentvetted-card/tests/fixtures/{name}")).unwrap()
}

fn input<'a>(text: &'a str, url: &'a str, domains: &'a str) -> Input<'a> {
    Input {
        text,
        requested: url,
        fetched: "",
        domains,
        now_ms: 1_797_000_000_000.0,
    }
}

const URL: &str = "https://invoice.example.com/.well-known/agent-card.json";

#[test]
fn fetched_card_gets_origin_and_content_evidence() {
    let card = fixture("v0.3-minimal.json");
    let report = inspect(&input(&card, URL, "")).unwrap();
    assert_eq!(report.card.outcome, Outcome::Pass);
    let origin = &report.evidence[0];
    assert_eq!(origin.evidence_type, EvidenceType::CardOriginControl);
    assert_eq!(origin.status, EvidenceStatus::Verified);
    assert_eq!(report.subject, URL);
}

#[test]
fn host_outside_given_domain_fails() {
    let card = fixture("v0.3-minimal.json");
    let report = inspect(&input(&card, URL, "other.org, more.org")).unwrap();
    assert_eq!(report.card.outcome, Outcome::Fail);
    assert_eq!(report.claims.len(), 2);
}

#[test]
fn pasted_card_has_no_card_origin() {
    let card = fixture("v0.3-origin-flags.json");
    let report = inspect(&input(&card, "", "")).unwrap();
    assert_eq!(report.subject, "pasted card");
    assert_eq!(report.evidence[0].status, EvidenceStatus::NotPresent);
    let flags = report
        .evidence
        .iter()
        .filter(|e| e.evidence_type == EvidenceType::ContentFlag);
    assert!(flags.count() >= 2);
}

#[test]
fn invalid_card_has_findings_and_no_evidence() {
    let card = fixture("v1-invalid.json");
    let report = inspect(&input(&card, "", "")).unwrap();
    assert_eq!(report.card.outcome, Outcome::Fail);
    assert_eq!(report.evidence, Vec::new());
}

#[test]
fn bad_input_is_an_error_report() {
    let json: Value = serde_json::from_str(&check_card("{}", "not a url", "", "", 0.0)).unwrap();
    assert_eq!(json["outcome"], "error");
    let json: Value = serde_json::from_str(&check_card("{}", "", "", "com", 0.0)).unwrap();
    assert_eq!(json["outcome"], "error");
}

#[test]
fn json_report_matches_the_cli_shape() {
    let card = fixture("v0.3-minimal.json");
    let json: Value = serde_json::from_str(&check_card(&card, URL, "", "", 0.0)).unwrap();
    assert_eq!(json["format_version"], "1.0");
    assert_eq!(json["outcome"], "pass");
    assert_eq!(json["card_sha256"].as_str().unwrap().len(), 64);
}
