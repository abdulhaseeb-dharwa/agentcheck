use agentcheck_core::{
    Decision, EvidenceRecord, EvidenceStatus, EvidenceType, Finding, Outcome, Severity,
};
use serde_json::json;
use time::macros::datetime;

#[test]
fn evidence_serializes_in_agentmesh_shape() {
    let mut r = EvidenceRecord::new(
        EvidenceType::CardOriginControl,
        "https_fetch",
        EvidenceStatus::Verified,
    );
    r.verified_at = Some(datetime!(2026-12-11 10:00:00 UTC));
    r.expires_at = Some(datetime!(2026-12-12 10:00:00 UTC));
    let v = serde_json::to_value(&r).unwrap();
    let expected = json!({
        "type": "card_origin_control",
        "method": "https_fetch",
        "status": "verified",
        "verified_at": "2026-12-11T10:00:00Z",
        "expires_at": "2026-12-12T10:00:00Z"
    });
    assert_eq!(v, expected);
    assert_eq!(serde_json::from_value::<EvidenceRecord>(v).unwrap(), r);
}

#[test]
fn optional_fields_are_omitted() {
    let r = EvidenceRecord::new(
        EvidenceType::CardSignature,
        "jws",
        EvidenceStatus::NotPresent,
    );
    let v = serde_json::to_value(r).unwrap();
    assert_eq!(
        v,
        json!({"type": "card_signature", "method": "jws", "status": "not_present"})
    );
}

#[test]
fn outcome_from_findings() {
    let w = Finding::warning("w", "", "warn");
    let e = Finding::error("e", "/name", "err");
    assert_eq!(e.severity, Severity::Error);
    assert_eq!(Outcome::from_findings(&[]), Outcome::Pass);
    assert_eq!(Outcome::from_findings([&w]), Outcome::Warn);
    assert_eq!(Outcome::from_findings([&w, &e]), Outcome::Fail);
}

#[test]
fn decision_names() {
    assert_eq!(serde_json::to_value(Decision::Ask).unwrap(), "ask");
    assert_eq!(serde_json::to_value(Decision::Deny).unwrap(), "deny");
}
