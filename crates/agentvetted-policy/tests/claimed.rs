//! Claimed-agent rules and the rating on a request's verdict.

use agentvetted_core::{EvidenceRecord, EvidenceStatus, EvidenceType, Rating};
use agentvetted_policy::{Decision, Identity, Policy, reason};

fn record(kind: EvidenceType, status: EvidenceStatus) -> EvidenceRecord {
    EvidenceRecord::new(kind, "test", status)
}

fn unsigned() -> EvidenceRecord {
    record(EvidenceType::KeyPossession, EvidenceStatus::NotPresent)
}

fn claim(status: EvidenceStatus) -> EvidenceRecord {
    record(EvidenceType::AgentClaim, status)
}

fn named(agent: &str) -> Identity {
    Identity {
        claimed: Some(agent.to_owned()),
        ..Identity::default()
    }
}

const POLICY: &str = "default = \"deny\"\n[[agent]]\nclaimed = \"googlebot\"\ndecision = \"allow\"";

#[test]
fn a_matched_claim_meets_a_claimed_rule() {
    let p = Policy::parse(POLICY).unwrap();
    let v = p.judge_agent(
        named("googlebot"),
        vec![unsigned(), claim(EvidenceStatus::Verified)],
    );
    assert_eq!(v.decision, Decision::Allow);
    assert_eq!(v.reason, reason::CLAIMED_RULE);
    assert_eq!(v.rating, Some(Rating::ClaimedMatched));
    assert_eq!(v.claimed.as_deref(), Some("googlebot"));
}

#[test]
fn an_unproved_name_never_meets_a_claimed_rule() {
    let p = Policy::parse(POLICY).unwrap();
    let v = p.judge_agent(
        Identity::default(),
        vec![unsigned(), claim(EvidenceStatus::Info)],
    );
    assert_eq!(v.decision, Decision::Deny);
    assert_eq!(v.reason, reason::DEFAULT);
    assert_eq!(v.rating, Some(Rating::Unknown));
}

#[test]
fn a_spoofed_claim_is_denied_even_where_everyone_is_allowed() {
    let p = Policy::parse("default = \"allow\"").unwrap();
    let v = p.judge_agent(
        Identity::default(),
        vec![unsigned(), claim(EvidenceStatus::Failed)],
    );
    assert_eq!(v.decision, Decision::Deny);
    assert_eq!(v.reason, reason::CLAIM_MISMATCH);
    assert_eq!(v.rating, Some(Rating::ClaimedWrong));
}

#[test]
fn a_matched_claim_is_not_a_signature() {
    let p = Policy::parse("default = \"allow\"\n[require]\nsigned_request = true").unwrap();
    let v = p.judge_agent(
        named("googlebot"),
        vec![unsigned(), claim(EvidenceStatus::Verified)],
    );
    assert_eq!(v.reason, reason::SIGNED_REQUEST_REQUIRED);
}

#[test]
fn card_verdicts_carry_no_rating() {
    let card = record(EvidenceType::CardSignature, EvidenceStatus::Verified);
    let v = Policy::default().judge(None, None, vec![card]);
    assert_eq!(v.rating, None);
    let json = serde_json::to_value(&v).unwrap();
    assert!(json.get("rating").is_none() && json.get("claimed").is_none());
}

#[test]
fn claimed_rules_must_name_one_agent() {
    let bad = [
        "[[agent]]\nclaimed = \"Googlebot\"\ndecision = \"allow\"",
        "[[agent]]\nclaimed = \"\"\ndecision = \"allow\"",
        "[[agent]]\nclaimed = \"googlebot\"\nkeyid = \"k\"\ndecision = \"allow\"",
        "[[agent]]\ndecision = \"allow\"",
    ];
    for text in bad {
        assert!(Policy::parse(text).is_err(), "{text}");
    }
}
