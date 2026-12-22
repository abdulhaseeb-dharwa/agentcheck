//! The 1.x JSON contract: these names never change within 1.x. A rename
//! here is a breaking change and bumps the report format's major version.
#![allow(clippy::unwrap_used)]

use agentvetted_core::{
    Decision, EvidenceRecord, EvidenceStatus, EvidenceType, Outcome, REPORT_FORMAT_VERSION, Rating,
    Severity,
};
use serde::Serialize;
use time::macros::datetime;

fn name(value: impl Serialize) -> String {
    serde_json::to_value(value)
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn the_format_version_is_one_point_something() {
    assert!(REPORT_FORMAT_VERSION.starts_with("1."));
}

#[test]
fn evidence_types_keep_their_names() {
    let pinned = [
        (EvidenceType::CardOriginControl, "card_origin_control"),
        (
            EvidenceType::EndpointOriginControl,
            "endpoint_origin_control",
        ),
        (EvidenceType::CardSignature, "card_signature"),
        (EvidenceType::ContentFlag, "content_flag"),
        (EvidenceType::DomainControl, "domain_control"),
        (EvidenceType::KeyPossession, "key_possession"),
        (EvidenceType::AgentClaim, "agent_claim"),
    ];
    for (kind, text) in pinned {
        assert_eq!(name(kind), text);
    }
}

#[test]
fn evidence_statuses_keep_their_names() {
    let pinned = [
        (EvidenceStatus::Pending, "pending"),
        (EvidenceStatus::Verified, "verified"),
        (EvidenceStatus::Failed, "failed"),
        (EvidenceStatus::Expired, "expired"),
        (EvidenceStatus::Revoked, "revoked"),
        (EvidenceStatus::NotPresent, "not_present"),
        (EvidenceStatus::Warning, "warning"),
        (EvidenceStatus::Info, "info"),
        (EvidenceStatus::Acknowledged, "acknowledged"),
    ];
    for (status, text) in pinned {
        assert_eq!(name(status), text);
    }
}

#[test]
fn ratings_outcomes_severities_and_decisions_keep_their_names() {
    let ratings = [
        Rating::Verified,
        Rating::ClaimedMatched,
        Rating::ClaimedWrong,
    ];
    let names: Vec<_> = ratings
        .into_iter()
        .chain([Rating::Unknown])
        .map(name)
        .collect();
    assert_eq!(
        names,
        ["verified", "claimed_matched", "claimed_wrong", "unknown"]
    );
    let names: Vec<_> = [Outcome::Pass, Outcome::Warn, Outcome::Fail]
        .map(name)
        .into();
    assert_eq!(names, ["pass", "warn", "fail"]);
    let names: Vec<_> = [Severity::Info, Severity::Warning, Severity::Error]
        .map(name)
        .into();
    assert_eq!(names, ["info", "warning", "error"]);
    let names: Vec<_> = [Decision::Allow, Decision::Deny, Decision::Ask]
        .map(name)
        .into();
    assert_eq!(names, ["allow", "deny", "ask"]);
}

#[test]
fn a_full_evidence_record_keeps_its_shape() {
    let mut r = EvidenceRecord::new(
        EvidenceType::EndpointOriginControl,
        "label_match",
        EvidenceStatus::Warning,
    )
    .with_host("api.example.com")
    .with_reason("outside_claimed_domains")
    .with_detail("not under example.org");
    r.verified_at = Some(datetime!(2026-12-22 10:00:00 UTC));
    r.expires_at = Some(datetime!(2026-12-23 10:00:00 UTC));
    let expected = concat!(
        r#"{"type":"endpoint_origin_control","method":"label_match","status":"warning","#,
        r#""host":"api.example.com","reason":"outside_claimed_domains","#,
        r#""detail":"not under example.org","#,
        r#""verified_at":"2026-12-22T10:00:00Z","expires_at":"2026-12-23T10:00:00Z"}"#
    );
    assert_eq!(serde_json::to_string(&r).unwrap(), expected);
    assert_eq!(serde_json::from_str::<EvidenceRecord>(expected).unwrap(), r);
}
