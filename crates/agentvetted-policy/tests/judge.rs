//! Applying a policy: failures, requirements, rules, warnings, default.

use agentvetted_core::{EvidenceRecord, EvidenceStatus, EvidenceType};
use agentvetted_origin::HostName;
use agentvetted_policy::{Decision, Policy, reason};

fn record(kind: EvidenceType, status: EvidenceStatus) -> EvidenceRecord {
    EvidenceRecord::new(kind, "test", status)
}

fn signed() -> EvidenceRecord {
    record(EvidenceType::KeyPossession, EvidenceStatus::Verified)
}

fn host(name: &str) -> Option<HostName> {
    HostName::parse(name).ok()
}

const RULES: &str = r#"
default = "deny"
on_warning = "ask"
[[agent]]
operator = "acme.com"
decision = "allow"
[[agent]]
keyid = "bad-key"
decision = "deny"
"#;

#[test]
fn failed_evidence_is_denied_even_when_the_default_allows() {
    let p = Policy::parse("default = \"allow\"").unwrap();
    let unsigned = record(EvidenceType::KeyPossession, EvidenceStatus::NotPresent);
    assert_eq!(
        p.judge(None, None, vec![unsigned]).decision,
        Decision::Allow
    );
    let bad = record(EvidenceType::KeyPossession, EvidenceStatus::Failed);
    let v = p.judge(None, None, vec![bad]);
    assert_eq!(
        (v.decision, v.reason),
        (Decision::Deny, reason::EVIDENCE_FAILED)
    );
}

#[test]
fn expired_evidence_denies_even_with_an_allow_rule() {
    let p = Policy::parse(RULES).unwrap();
    let old = record(EvidenceType::KeyPossession, EvidenceStatus::Expired);
    assert_eq!(
        p.judge(None, host("api.acme.com"), vec![old]).decision,
        Decision::Deny
    );
}

#[test]
fn operator_rule_covers_subdomains_only_by_whole_labels() {
    let p = Policy::parse(RULES).unwrap();
    let v = p.judge(None, host("api.acme.com"), vec![signed()]);
    assert_eq!(
        (v.decision, v.reason),
        (Decision::Allow, reason::OPERATOR_RULE)
    );
    assert_eq!(v.operator.as_deref(), Some("api.acme.com"));
    let lookalike = p.judge(None, host("notacme.com"), vec![signed()]);
    assert_eq!(lookalike.reason, reason::DEFAULT);
}

#[test]
fn keyid_rule_wins_over_operator_rule() {
    let p = Policy::parse(RULES).unwrap();
    let v = p.judge(Some("bad-key".into()), host("acme.com"), vec![signed()]);
    assert_eq!((v.decision, v.reason), (Decision::Deny, reason::KEYID_RULE));
}

#[test]
fn warning_uses_on_warning_when_no_rule_matches() {
    let p = Policy::parse(RULES).unwrap();
    let warn = record(EvidenceType::ContentFlag, EvidenceStatus::Warning);
    let v = p.judge(None, None, vec![warn]);
    assert_eq!((v.decision, v.reason), (Decision::Ask, reason::WARNING));
    assert!(v.proceeds());
}

#[test]
fn required_signatures_deny_when_missing() {
    let p = "default = \"allow\"\n[require]\nsigned_request = true\nsigned_card = true";
    let p = Policy::parse(p).unwrap();
    let v = p.judge(None, None, Vec::new());
    assert_eq!(v.reason, reason::SIGNED_REQUEST_REQUIRED);
    let v = p.judge(None, None, vec![signed()]);
    assert_eq!(v.reason, reason::SIGNED_CARD_REQUIRED);
    let card = record(EvidenceType::CardSignature, EvidenceStatus::Verified);
    assert_eq!(
        p.judge(None, None, vec![signed(), card]).decision,
        Decision::Allow
    );
}

#[test]
fn verdict_serializes_with_snake_case_decision() {
    let v = Policy::default().judge(Some("k1".into()), None, vec![signed()]);
    let json = serde_json::to_value(&v).unwrap();
    assert_eq!(json["decision"], "deny");
    assert_eq!(json["keyid"], "k1");
    assert!(json.get("operator").is_none());
}
