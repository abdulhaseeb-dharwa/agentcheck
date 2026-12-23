//! The card checker applies the policy to what it can learn about a target.

use agentvetted_client::{CardChecker, Decision, Policy};
use agentvetted_core::EvidenceStatus;
use agentvetted_policy::reason;

fn checker(policy: &str) -> CardChecker {
    CardChecker::new(Policy::parse(policy).unwrap_or_default())
}

#[tokio::test]
async fn plain_http_target_has_no_card_and_gets_the_default() {
    let target = "http://127.0.0.1:3000/rooms".parse().unwrap_or_default();
    let got = checker(r#"default = "ask""#).check(&target).await;
    assert_eq!(got.decision, Decision::Ask);
    assert_eq!(got.reason, reason::DEFAULT);
    assert_eq!(got.evidence[0].status, EvidenceStatus::NotPresent);
    assert!(got.operator.is_none());
}

#[tokio::test]
async fn signed_card_requirement_denies_a_target_without_one() {
    let target = "http://127.0.0.1:3000/".parse().unwrap_or_default();
    let policy = "[require]\nsigned_card = true";
    let got = checker(policy).check(&target).await;
    assert_eq!(got.decision, Decision::Deny);
    assert_eq!(got.reason, reason::SIGNED_CARD_REQUIRED);
}
