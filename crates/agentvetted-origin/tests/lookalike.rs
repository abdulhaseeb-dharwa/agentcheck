//! The look-alike domain suite: hosts that must never match `acme.com`.
#![allow(clippy::unwrap_used)]

use agentvetted_origin::{DomainClaim, HostName, OriginError};

fn covers(claim: &str, host: &str) -> bool {
    let claim: DomainClaim = claim.parse().unwrap();
    HostName::parse(host).is_ok_and(|h| claim.covers(&h))
}

#[test]
fn whole_labels_only() {
    for host in [
        "notacme.com",
        "acme.com.evil.net",
        "acme.co",
        "acmecom",
        "xacme.com",
    ] {
        assert!(!covers("*.acme.com", host), "{host} must not match");
    }
    assert!(!covers("*.acme.com", "acme.com-evil.net"));
    assert!(!covers("*.acme.com", "evil.net"));
}

#[test]
fn idn_homographs_never_match() {
    // Cyrillic а (U+0430), Greek ο (U+03BF), fullwidth letters.
    for host in ["аcme.com", "acmе.com", "αcme.com", "acme.cοm"] {
        assert!(!covers("*.acme.com", host), "{host} must not match");
    }
    // IDNA maps fullwidth letters and U+212F to ASCII: the same name, as a
    // browser would resolve it, so these do match.
    assert!(covers("*.acme.com", "ａｃｍｅ.com"));
    assert!(covers("*.acme.com", "acmℯ.com"));
}

#[test]
fn normalization_case_trailing_dot_and_punycode() {
    assert!(covers("acme.com", "ACME.COM"));
    assert!(covers("acme.com", "acme.com."));
    assert_eq!(
        HostName::parse("Bücher.example").unwrap().as_str(),
        "xn--bcher-kva.example"
    );
    assert!(covers("bücher.example", "xn--bcher-kva.example"));
}

#[test]
fn ip_literals_never_match_in_any_notation() {
    for ip in ["1.2.3.4", "0x7f.1", "2130706433", "[::1]", "017700000001"] {
        assert!(matches!(
            HostName::parse(ip),
            Err(OriginError::IpLiteral(_))
        ));
    }
}

#[test]
fn invalid_hosts_are_refused() {
    for bad in ["", "a..b", "acme.com..", "exa mple.com", "acme.com:443"] {
        assert!(HostName::parse(bad).is_err(), "{bad:?} must be refused");
    }
}

#[test]
fn url_tricks_resolve_to_the_real_host() {
    use agentvetted_origin::HostName as H;
    let host = |u: &str| H::from_url(&url::Url::parse(u).unwrap()).unwrap();
    let claim: DomainClaim = "*.acme.com".parse().unwrap();
    assert!(!claim.covers(&host("https://acme.com@evil.net/")));
    assert!(!claim.covers(&host("https://acme.com%2eevil.net/")));
    assert!(!claim.covers(&host("https://evil.net\\@acme.com/")));
    assert!(claim.covers(&host("https://API.Acme.com:8443/a2a")));
}
