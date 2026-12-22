//! A stale range list is never trusted on its own.
#![allow(clippy::unwrap_used)]

mod claim;

use agentvetted_core::Rating;
use claim::{Counting, FakeDns, GOOGLEBOT_UA, NOW, checker, ip};
use time::Duration;

fn rating(found: &agentvetted_inspect::claim::ClaimInspection) -> Rating {
    Rating::from_evidence(std::slice::from_ref(&found.evidence))
}

#[tokio::test]
async fn a_stale_list_lowers_a_match_to_unknown() {
    let old = NOW - Duration::days(8);
    let found = checker(old, FakeDns::default())
        .without_reverse_dns()
        .check(Some(GOOGLEBOT_UA), Some(ip("192.0.2.77")), NOW)
        .await;
    assert_eq!(rating(&found), Rating::Unknown);
    assert_eq!(found.evidence.reason.as_deref(), Some("range_list_stale"));
}

#[tokio::test]
async fn with_a_stale_list_reverse_dns_alone_can_still_catch_a_spoof() {
    let old = NOW - Duration::days(8);
    let dns = FakeDns::default().with("203.0.113.9", "host.isp.example", &["203.0.113.9"]);
    let found = checker(old, dns)
        .check(Some(GOOGLEBOT_UA), Some(ip("203.0.113.9")), NOW)
        .await;
    assert_eq!(rating(&found), Rating::ClaimedWrong);
    assert_eq!(found.evidence.method, "reverse_dns");
}

#[tokio::test]
async fn a_stale_list_never_calls_an_address_spoofed_by_itself() {
    let old = NOW - Duration::days(8);
    let found = checker(old, FakeDns::default())
        .check(Some("ChatGPT-User/1.0"), Some(ip("203.0.113.1")), NOW)
        .await;
    assert_eq!(rating(&found), Rating::Unknown);
}

#[tokio::test]
async fn reverse_dns_still_confirms_when_the_list_is_stale() {
    let old = NOW - Duration::days(8);
    let dns = FakeDns::default().with("192.0.2.77", "crawl-1.googlebot.com", &["192.0.2.77"]);
    let found = checker(old, dns)
        .check(Some(GOOGLEBOT_UA), Some(ip("192.0.2.77")), NOW)
        .await;
    assert_eq!(rating(&found), Rating::ClaimedMatched);
    assert_eq!(found.evidence.method, "reverse_dns");
}

#[tokio::test]
async fn a_failed_refresh_keeps_the_old_list_until_it_is_stale() {
    let failing = Counting::new(Err("connection refused"));
    let checker = checker(NOW, FakeDns::default())
        .without_reverse_dns()
        .with_list_source(failing.clone());
    let peer = Some(ip("192.0.2.77"));
    let day2 = checker
        .check(Some(GOOGLEBOT_UA), peer, NOW + Duration::days(2))
        .await;
    assert_eq!(rating(&day2), Rating::ClaimedMatched);
    let day8 = checker
        .check(Some(GOOGLEBOT_UA), peer, NOW + Duration::days(8))
        .await;
    assert_eq!(rating(&day8), Rating::Unknown);
    assert_eq!(failing.calls(), 2);
}
