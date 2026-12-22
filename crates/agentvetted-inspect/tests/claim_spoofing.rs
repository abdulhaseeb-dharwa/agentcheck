//! The spoofed User-Agent suite: each request gets the right rating.
#![allow(clippy::unwrap_used)]

mod claim;

use agentvetted_core::{EvidenceStatus, Rating};
use agentvetted_inspect::claim::ClaimInspection;
use claim::{FakeDns, GOOGLEBOT_UA, NOW, checker, ip};

async fn rate(ua: &str, peer: &str, dns: FakeDns) -> (Rating, ClaimInspection) {
    let found = checker(NOW, dns).check(Some(ua), Some(ip(peer)), NOW).await;
    (
        Rating::from_evidence(std::slice::from_ref(&found.evidence)),
        found,
    )
}

#[tokio::test]
async fn a_real_googlebot_address_matches() {
    let (rating, found) = rate(GOOGLEBOT_UA, "192.0.2.77", FakeDns::default()).await;
    assert_eq!(rating, Rating::ClaimedMatched);
    assert_eq!(found.evidence.method, "ip_range");
    assert_eq!(found.agent.as_deref(), Some("googlebot"));
}

#[tokio::test]
async fn googlebot_from_a_home_address_is_spoofed() {
    let dns = FakeDns::default().with("203.0.113.200", "host-7.isp.example", &["203.0.113.200"]);
    let (rating, found) = rate(GOOGLEBOT_UA, "203.0.113.200", dns).await;
    assert_eq!(rating, Rating::ClaimedWrong);
    assert_eq!(found.evidence.reason.as_deref(), Some("claim_mismatch"));
    assert_eq!(found.agent, None);
}

#[tokio::test]
async fn forward_confirmed_reverse_dns_matches_outside_the_list() {
    let name = "crawl-203-0-113-201.googlebot.com";
    let dns = FakeDns::default().with("203.0.113.201", name, &["203.0.113.201"]);
    let (rating, found) = rate(GOOGLEBOT_UA, "203.0.113.201", dns).await;
    assert_eq!(rating, Rating::ClaimedMatched);
    assert_eq!(found.evidence.method, "reverse_dns");
    assert_eq!(found.evidence.host.as_deref(), Some(name));
}

#[tokio::test]
async fn a_ptr_record_that_does_not_resolve_back_is_spoofed() {
    let dns = FakeDns::default().with("203.0.113.202", "crawl.googlebot.com", &["192.0.2.1"]);
    let (rating, _) = rate(GOOGLEBOT_UA, "203.0.113.202", dns).await;
    assert_eq!(rating, Rating::ClaimedWrong);
}

#[tokio::test]
async fn look_alike_ptr_names_are_spoofed() {
    for name in ["crawl.googlebot.com.evil.example", "crawl.notgooglebot.com"] {
        let dns = FakeDns::default().with("203.0.113.203", name, &["203.0.113.203"]);
        let (rating, _) = rate(GOOGLEBOT_UA, "203.0.113.203", dns).await;
        assert_eq!(rating, Rating::ClaimedWrong, "{name}");
    }
}

#[tokio::test]
async fn case_and_version_changes_do_not_dodge_the_check() {
    for ua in ["GOOGLEBOT/9.9", "googlebot", "x (Googlebot) y"] {
        let (rating, _) = rate(ua, "203.0.113.204", FakeDns::default()).await;
        assert_eq!(rating, Rating::ClaimedWrong, "{ua}");
    }
}

#[tokio::test]
async fn an_ipv4_mapped_peer_is_checked_as_ipv4() {
    let (rating, _) = rate(GOOGLEBOT_UA, "::ffff:192.0.2.77", FakeDns::default()).await;
    assert_eq!(rating, Rating::ClaimedMatched);
    let (rating, _) = rate(GOOGLEBOT_UA, "2001:db8:1::9", FakeDns::default()).await;
    assert_eq!(rating, Rating::ClaimedMatched);
}

#[tokio::test]
async fn ai_agents_without_reverse_dns_are_checked_by_list() {
    let chatgpt = "Mozilla/5.0; compatible; ChatGPT-User/1.0; +https://openai.com/bot";
    assert_eq!(
        rate(chatgpt, "198.51.100.5", FakeDns::default()).await.0,
        Rating::ClaimedMatched
    );
    assert_eq!(
        rate(chatgpt, "198.51.100.200", FakeDns::default()).await.0,
        Rating::ClaimedWrong
    );
    let claude_user = "Mozilla/5.0 (compatible; Claude-User/1.0)";
    assert_eq!(
        rate(claude_user, "198.51.100.200", FakeDns::default())
            .await
            .0,
        Rating::ClaimedMatched
    );
}

#[tokio::test]
async fn naming_a_second_agent_does_not_launder_a_spoof() {
    let ua = "Googlebot/2.1 ChatGPT-User/1.0";
    assert_eq!(
        rate(ua, "203.0.113.205", FakeDns::default()).await.0,
        Rating::ClaimedWrong
    );
    let (rating, found) = rate(ua, "198.51.100.5", FakeDns::default()).await;
    assert_eq!(rating, Rating::ClaimedMatched);
    assert_eq!(found.agent.as_deref(), Some("chatgpt-user"));
}

#[tokio::test]
async fn browsers_and_unknown_bots_are_not_claims() {
    for ua in [
        "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0",
        "NotGooglebot/1.0",
        "curl/8.0",
    ] {
        let (rating, found) = rate(ua, "203.0.113.9", FakeDns::default()).await;
        assert_eq!(rating, Rating::Unknown, "{ua}");
        assert_eq!(found.evidence.status, EvidenceStatus::NotPresent);
    }
}

#[tokio::test]
async fn no_peer_address_is_unknown() {
    let found = checker(NOW, FakeDns::default())
        .check(Some(GOOGLEBOT_UA), None, NOW)
        .await;
    assert_eq!(found.evidence.reason.as_deref(), Some("no_peer_address"));
    assert_eq!(found.evidence.status, EvidenceStatus::Info);
}

#[tokio::test]
async fn a_dns_failure_outside_the_list_is_still_a_mismatch() {
    let dns = FakeDns {
        broken: vec![ip("203.0.113.206")],
        ..FakeDns::default()
    };
    let (rating, found) = rate(GOOGLEBOT_UA, "203.0.113.206", dns).await;
    assert_eq!(rating, Rating::ClaimedWrong);
    assert_eq!(found.evidence.method, "ip_range");
}
