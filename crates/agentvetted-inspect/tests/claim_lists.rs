//! Range lists: fetched when due, refreshed on schedule, and never
//! trusted once stale.
#![allow(clippy::unwrap_used)]

mod claim;

use agentvetted_core::{EvidenceStatus, Rating};
use agentvetted_inspect::claim::ClaimChecker;
use claim::{Counting, GOOGLE, GOOGLEBOT_UA, NOW, ip};
use time::Duration;

fn rating(found: &agentvetted_inspect::claim::ClaimInspection) -> Rating {
    Rating::from_evidence(std::slice::from_ref(&found.evidence))
}

#[tokio::test]
async fn a_list_is_fetched_once_and_reused_until_due() {
    let source = Counting::new(Ok(GOOGLE));
    let checker = ClaimChecker::new()
        .without_reverse_dns()
        .with_list_source(source.clone());
    let peer = Some(ip("192.0.2.77"));
    for hours in [0, 1, 23] {
        let found = checker
            .check(Some(GOOGLEBOT_UA), peer, NOW + Duration::hours(hours))
            .await;
        assert_eq!(rating(&found), Rating::ClaimedMatched);
    }
    assert_eq!(source.calls(), 1);
    checker
        .check(Some(GOOGLEBOT_UA), peer, NOW + Duration::hours(25))
        .await;
    assert_eq!(source.calls(), 2);
}

#[tokio::test]
async fn failures_are_not_retried_within_a_minute() {
    let failing = Counting::new(Err("timed out"));
    let checker = ClaimChecker::new()
        .without_reverse_dns()
        .with_list_source(failing.clone());
    let peer = Some(ip("192.0.2.77"));
    let found = checker.check(Some(GOOGLEBOT_UA), peer, NOW).await;
    assert_eq!(
        found.evidence.reason.as_deref(),
        Some("range_list_unavailable")
    );
    assert!(found.evidence.detail.unwrap().contains("timed out"));
    checker
        .check(Some(GOOGLEBOT_UA), peer, NOW + Duration::seconds(30))
        .await;
    assert_eq!(failing.calls(), 1);
    checker
        .check(Some(GOOGLEBOT_UA), peer, NOW + Duration::seconds(61))
        .await;
    assert_eq!(failing.calls(), 2);
}

#[tokio::test]
async fn a_garbled_list_is_not_trusted() {
    let source = Counting::new(Ok(r#"{"prefixes": [{"ipv4Prefix": "0.0.0.0/0"}]}"#));
    let checker = ClaimChecker::new()
        .without_reverse_dns()
        .with_list_source(source);
    let found = checker
        .check(Some(GOOGLEBOT_UA), Some(ip("203.0.113.1")), NOW)
        .await;
    assert_eq!(found.evidence.status, EvidenceStatus::Info);
    assert_eq!(
        found.evidence.reason.as_deref(),
        Some("range_list_unavailable")
    );
}

#[tokio::test]
async fn refresh_fetches_each_list_url_once() {
    let source = Counting::new(Ok(GOOGLE));
    let checker = ClaimChecker::new().with_list_source(source.clone());
    let done = checker.refresh(NOW).await;
    assert_eq!(done.len(), source.calls());
    assert!(done.iter().all(|(_, got)| got == &Ok(2)));
    let urls: std::collections::HashSet<_> = done.iter().map(|(u, _)| u).collect();
    assert_eq!(urls.len(), done.len());
}

#[test]
fn a_list_for_an_agent_without_a_url_is_refused() {
    assert!(
        ClaimChecker::new()
            .with_list("nobody", GOOGLE.as_bytes(), NOW)
            .is_err()
    );
}

#[tokio::test]
async fn a_body_that_is_not_a_range_list_is_not_trusted() {
    for body in [
        "\u{0}\u{1}binary",
        "<html>not found</html>",
        r#"{"keys": []}"#,
    ] {
        let source = Counting::new(Ok(body));
        let checker = ClaimChecker::new()
            .without_reverse_dns()
            .with_list_source(source);
        let found = checker
            .check(Some(GOOGLEBOT_UA), Some(ip("192.0.2.77")), NOW)
            .await;
        assert_eq!(
            found.evidence.reason.as_deref(),
            Some("range_list_unavailable"),
            "{body}"
        );
        assert_eq!(rating(&found), Rating::Unknown, "{body}");
    }
}
