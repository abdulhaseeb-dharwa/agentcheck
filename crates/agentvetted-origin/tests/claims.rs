//! Domain claims: scope, public suffixes and derivation.
#![allow(clippy::unwrap_used)]

use agentvetted_origin::{ClaimSource, DomainClaim, HostName, OriginError, Scope, derive_claims};
use url::Url;

fn host(h: &str) -> HostName {
    HostName::parse(h).unwrap()
}

#[test]
fn bare_domain_covers_its_subdomains() {
    let claim: DomainClaim = "acme.com".parse().unwrap();
    assert_eq!(claim, "*.acme.com".parse().unwrap());
    assert!(claim.covers(&host("api.acme.com")));
    assert!(!claim.covers(&host("notacme.com")));
    assert!(!claim.covers(&host("acme.com.evil.net")));
}

#[test]
fn exact_scope_covers_only_the_domain() {
    let claim = DomainClaim::new("acme.com", Scope::Exact, ClaimSource::Given).unwrap();
    assert!(claim.covers(&host("acme.com")));
    assert!(!claim.covers(&host("api.acme.com")));
}

#[test]
fn subdomain_scope_covers_the_tree() {
    let claim: DomainClaim = "*.acme.com".parse().unwrap();
    assert_eq!(claim.scope, Scope::Subdomains);
    assert!(claim.covers(&host("acme.com")));
    assert!(claim.covers(&host("a.b.acme.com")));
    assert_eq!(claim.to_string(), "*.acme.com (given)");
}

#[test]
fn public_suffix_claims_are_rejected() {
    for suffix in [
        "com",
        "co.uk",
        "github.io",
        "vercel.app",
        "*.fly.dev",
        "*.com",
    ] {
        let err = suffix.parse::<DomainClaim>().unwrap_err();
        assert!(matches!(err, OriginError::PublicSuffix(_)), "{suffix}");
    }
    assert!("acme.co.uk".parse::<DomainClaim>().is_ok());
    assert!("*.myagent.fly.dev".parse::<DomainClaim>().is_ok());
}

#[test]
fn registrable_domain_stops_at_the_public_suffix() {
    let url = |u: &str| Url::parse(u).unwrap();
    let c = DomainClaim::registrable(&url("https://invoice.acme.co.uk/x"), ClaimSource::CardHost);
    assert_eq!(c.unwrap().domain.as_str(), "acme.co.uk");
    let c = DomainClaim::registrable(&url("https://bot.fly.dev/"), ClaimSource::CardHost).unwrap();
    assert_eq!(c.domain.as_str(), "bot.fly.dev");
    assert!(!c.covers(&host("other.fly.dev")));
    assert!(DomainClaim::registrable(&url("https://10.0.0.1/"), ClaimSource::CardHost).is_err());
}

#[test]
fn derivation_prefers_given_then_provider_then_card_host() {
    let card = Url::parse("https://agent.host.net/card.json").unwrap();
    let given = vec!["acme.com".parse().unwrap()];
    let c = derive_claims(given, Some("https://other.org"), Some(&card));
    assert_eq!(c[0].domain.as_str(), "acme.com");
    let c = derive_claims(vec![], Some("https://www.acme.com/about"), Some(&card));
    assert_eq!(
        (c[0].domain.as_str(), c[0].source),
        ("acme.com", ClaimSource::ProviderUrl)
    );
    let c = derive_claims(vec![], Some("not a url"), Some(&card));
    assert_eq!(
        (c[0].domain.as_str(), c[0].source),
        ("host.net", ClaimSource::CardHost)
    );
    assert_eq!(derive_claims(vec![], None, None), Vec::<DomainClaim>::new());
}

#[test]
fn mismatch_with_a_derived_claim_is_a_warning() {
    let card = Url::parse("https://acme.com/card.json").unwrap();
    let c = derive_claims(vec![], Some("https://www.acme.com"), Some(&card));
    let recs = agentvetted_origin::Binder {
        claims: &c,
        proofs: &[],
        now: time::OffsetDateTime::UNIX_EPOCH,
    }
    .endpoints(["https://api.acme.com/", "https://acme.net/"]);
    assert_eq!(recs[0].status, agentvetted_core::EvidenceStatus::Verified);
    assert_eq!(recs[1].status, agentvetted_core::EvidenceStatus::Warning);
    assert_eq!(recs[1].reason.as_deref(), Some("outside_claimed_domains"));
    assert_eq!(
        recs[1].detail.as_deref(),
        Some("not under *.acme.com (from provider.url)")
    );
}

#[test]
fn provider_url_on_a_shared_site_falls_back_to_the_card_host() {
    let card = Url::parse("https://papertrade.pages.dev/.well-known/agent-card.json").unwrap();
    for provider in [
        "https://github.com/someone/repo",
        "https://gitlab.com/x",
        "https://x.com/y",
    ] {
        let c = derive_claims(vec![], Some(provider), Some(&card));
        assert_eq!(
            (c[0].domain.as_str(), c[0].source),
            ("papertrade.pages.dev", ClaimSource::CardHost),
            "{provider}"
        );
    }
}
