#![allow(clippy::unwrap_used)]

use agentvetted_claim::{MAX_LIST_BYTES, RangeList, RangeListError};
use std::net::IpAddr;

const LIST: &str = include_str!("fixtures/vendor.json");

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn a_vendor_list_parses_and_matches_v4_and_v6() {
    let list = RangeList::parse(LIST.as_bytes()).unwrap();
    assert_eq!(list.len(), 3);
    assert_eq!(list.creation_time(), Some("2026-12-20T23:00:00.000000"));
    assert!(list.contains(ip("192.0.2.10")));
    assert!(list.contains(ip("198.51.100.200")));
    assert!(list.contains(ip("2001:db8:1::42")));
    assert!(!list.contains(ip("203.0.113.5")));
    assert!(!list.contains(ip("2001:db8:2::1")));
}

#[test]
fn an_ipv4_mapped_address_matches_its_ipv4_prefix() {
    let list = RangeList::parse(LIST.as_bytes()).unwrap();
    assert!(list.contains(ip("::ffff:192.0.2.10")));
    assert!(!list.contains(ip("::ffff:203.0.113.5")));
}

#[test]
fn unknown_fields_are_ignored() {
    let text =
        r#"{"syncToken": "1", "prefixes": [{"ipv4Prefix": "192.0.2.0/24", "service": "x"}]}"#;
    assert!(RangeList::parse(text.as_bytes()).is_ok());
}

fn err(text: &str) -> RangeListError {
    RangeList::parse(text.as_bytes()).unwrap_err()
}

#[test]
fn broken_lists_are_refused() {
    assert!(matches!(err("not json"), RangeListError::Json(_)));
    assert!(matches!(err(r#"{"ranges": []}"#), RangeListError::Json(_)));
    assert_eq!(err(r#"{"prefixes": []}"#), RangeListError::Empty);
    let bad = [
        r#"{"prefixes": [{"ipv4Prefix": "192.0.2.0/33"}]}"#,
        r#"{"prefixes": [{"ipv4Prefix": "2001:db8::/32"}]}"#,
        r#"{"prefixes": [{"ipv6Prefix": "192.0.2.0/24"}]}"#,
        r#"{"prefixes": [{"ipv4Prefix": "192.0.2.0/24", "ipv6Prefix": "2001:db8::/32"}]}"#,
        r#"{"prefixes": [{}]}"#,
    ];
    for text in bad {
        assert!(
            matches!(err(text), RangeListError::Prefix { index: 1, .. }),
            "{text}"
        );
    }
}

#[test]
fn prefixes_too_broad_for_one_vendor_are_refused() {
    for net in [
        r#"{"ipv4Prefix": "0.0.0.0/0"}"#,
        r#"{"ipv4Prefix": "10.0.0.0/7"}"#,
        r#"{"ipv6Prefix": "::/0"}"#,
    ] {
        let text = format!(r#"{{"prefixes": [{net}]}}"#);
        assert!(matches!(err(&text), RangeListError::Prefix { .. }), "{net}");
    }
}

#[test]
fn oversized_lists_are_refused() {
    let big = " ".repeat(MAX_LIST_BYTES + 1);
    assert_eq!(err(&big), RangeListError::TooBig(MAX_LIST_BYTES + 1));
    let entry = r#"{"ipv4Prefix": "192.0.2.0/24"},"#.repeat(20_001);
    let text = format!(r#"{{"prefixes": [{}]}}"#, entry.trim_end_matches(','));
    assert!(matches!(
        RangeList::parse(text.as_bytes()),
        Err(RangeListError::TooBig(_) | RangeListError::TooManyPrefixes(_))
    ));
}
