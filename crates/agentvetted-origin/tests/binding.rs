//! Per-agent binding, following the AgentMesh v0.2 section 10a cases.
#![allow(clippy::unwrap_used)]

use agentvetted_core::{EvidenceRecord, EvidenceStatus as S, EvidenceType};
use agentvetted_origin::{Binder, CardFetch, DomainClaim, HostName, HostProof, ProofMethod};
use time::macros::datetime;
use url::Url;

fn claims(list: &[&str]) -> Vec<DomainClaim> {
    list.iter().map(|c| c.parse().unwrap()).collect()
}

fn fetch(requested: &str, hops: &[&str]) -> CardFetch {
    let url = |u: &str| Url::parse(u).unwrap();
    let mut all: Vec<Url> = std::iter::once(requested)
        .chain(hops.iter().copied())
        .map(url)
        .collect();
    let final_url = all.pop().unwrap();
    CardFetch {
        requested: url(requested),
        final_url,
        redirects: all,
    }
}

fn binder<'a>(claims: &'a [DomainClaim], proofs: &'a [HostProof]) -> Binder<'a> {
    Binder {
        claims,
        proofs,
        now: datetime!(2026-12-15 10:00 UTC),
    }
}

fn summary(r: &EvidenceRecord) -> (S, &str, Option<&str>) {
    (r.status, r.method.as_str(), r.reason.as_deref())
}

#[test]
fn card_host_under_claim_is_verified_with_expiry() {
    let c = claims(&["*.acme.com"]);
    let rec = binder(&c, &[]).card(Some(&fetch("https://invoice.acme.com/card.json", &[])));
    assert_eq!(rec.evidence_type, EvidenceType::CardOriginControl);
    assert_eq!(summary(&rec), (S::Verified, "label_match", None));
    assert_eq!(rec.host.as_deref(), Some("invoice.acme.com"));
    assert_eq!(rec.expires_at, Some(datetime!(2026-12-16 10:00 UTC)));
}

#[test]
fn card_host_outside_claim_fails() {
    let c = claims(&["*.acme.com"]);
    let rec = binder(&c, &[]).card(Some(&fetch("https://acme.com.evil.net/card.json", &[])));
    assert_eq!(
        summary(&rec),
        (S::Failed, "label_match", Some("outside_claimed_domains"))
    );
}

#[test]
fn cross_host_redirect_fails_even_inside_the_claim() {
    let c = claims(&["*.acme.com"]);
    let f = fetch(
        "https://acme.com/card.json",
        &["https://cdn.acme.com/card.json"],
    );
    let rec = binder(&c, &[]).card(Some(&f));
    assert_eq!(
        summary(&rec),
        (S::Failed, "https_fetch", Some("cross_host_redirect"))
    );
    let same = fetch("https://acme.com/a", &["https://acme.com/b"]);
    assert_eq!(binder(&c, &[]).card(Some(&same)).status, S::Verified);
}

#[test]
fn file_cards_have_no_origin() {
    let rec = binder(&[], &[]).card(None);
    assert_eq!(
        summary(&rec),
        (S::NotPresent, "https_fetch", Some("no_card_url"))
    );
}

#[test]
fn each_endpoint_host_gets_one_record() {
    let c = claims(&["*.acme.com"]);
    let urls = [
        "https://api.acme.com/a2a",
        "https://api.acme.com:8443/grpc",
        "https://acme-agent.fly.dev/a2a",
        "https://notacme.com/a2a",
    ];
    let recs = binder(&c, &[]).endpoints(urls);
    let hosts: Vec<_> = recs.iter().map(|r| r.host.as_deref().unwrap()).collect();
    assert_eq!(hosts, ["api.acme.com", "acme-agent.fly.dev", "notacme.com"]);
    assert!(
        recs.iter()
            .all(|r| r.evidence_type == EvidenceType::EndpointOriginControl)
    );
    assert_eq!(recs[0].status, S::Verified);
    assert_eq!(
        summary(&recs[1]),
        (S::Failed, "label_match", Some("outside_claimed_domains"))
    );
    assert_eq!(recs[2].status, S::Failed);
}

#[test]
fn ip_and_invalid_endpoints_fail() {
    let c = claims(&["*.acme.com"]);
    let recs = binder(&c, &[]).endpoints(["https://203.0.113.7/a2a", "::not a url::"]);
    assert_eq!(recs[0].reason.as_deref(), Some("ip_literal"));
    assert_eq!(recs[1].reason.as_deref(), Some("invalid_url"));
}

#[test]
fn proof_binds_only_the_exact_host() {
    let c = claims(&["*.acme.com"]);
    let proved = HostProof {
        host: HostName::parse("acme-agent.fly.dev").unwrap(),
        method: ProofMethod::OriginChallenge,
    };
    let proofs = [proved];
    let recs = binder(&c, &proofs).endpoints(["https://acme-agent.fly.dev/", "https://x.fly.dev/"]);
    assert_eq!(summary(&recs[0]), (S::Verified, "origin_challenge", None));
    assert_eq!(recs[1].status, S::Failed);
}

#[test]
fn no_claim_means_not_present_not_failed() {
    let recs = binder(&[], &[]).endpoints(["https://api.acme.com/"]);
    assert_eq!(
        summary(&recs[0]),
        (S::NotPresent, "label_match", Some("no_claimed_domain"))
    );
}
