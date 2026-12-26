//! `[[route]]` blocks: which route applies to a method and path.
#![allow(clippy::unwrap_used)]

use agentvetted_core::{EvidenceRecord, EvidenceStatus, EvidenceType};
use agentvetted_policy::{Decision, Identity, Policy, reason};

/// A hotel API: open reads of rooms, signed bookings, deny otherwise.
const HOTEL: &str = r#"
[require]
signed_request = true

[[agent]]
keyid = "blocked-key"
decision = "deny"

[[route]]
path = "/rooms"
methods = ["GET", "HEAD"]
default = "allow"
[route.require]
signed_request = false

[[route]]
path = "/rooms/private"
default = "deny"

[[route]]
path = "/book/"
default = "allow"
"#;

fn unsigned() -> Vec<EvidenceRecord> {
    let e = EvidenceRecord::new(
        EvidenceType::KeyPossession,
        "web_bot_auth",
        EvidenceStatus::NotPresent,
    );
    vec![e]
}

fn signed() -> Vec<EvidenceRecord> {
    let e = EvidenceRecord::new(
        EvidenceType::KeyPossession,
        "web_bot_auth",
        EvidenceStatus::Verified,
    );
    vec![e]
}

fn judge(method: &str, path: &str, evidence: Vec<EvidenceRecord>) -> (Decision, &'static str) {
    let p = Policy::parse(HOTEL).unwrap();
    let v = p.judge_route(method, path, Identity::default(), evidence);
    (v.decision, v.reason)
}

#[test]
fn open_route_lets_unsigned_reads_in() {
    let open = (Decision::Allow, reason::DEFAULT);
    assert_eq!(judge("GET", "/rooms", unsigned()), open);
    assert_eq!(judge("GET", "/rooms/12?view=sea", unsigned()), open);
    assert_eq!(judge("HEAD", "/rooms/", unsigned()), open);
}

#[test]
fn method_not_listed_falls_back_to_the_top_level() {
    let required = (Decision::Deny, reason::SIGNED_REQUEST_REQUIRED);
    assert_eq!(judge("POST", "/rooms", unsigned()), required);
    assert_eq!(judge("get", "/rooms", unsigned()), required);
    assert_eq!(judge("POST", "/rooms", signed()).0, Decision::Deny);
}

#[test]
fn longest_matching_prefix_wins() {
    let v = judge("GET", "/rooms/private/1", signed());
    assert_eq!(v, (Decision::Deny, reason::DEFAULT));
}

#[test]
fn prefixes_match_whole_segments_only() {
    let required = (Decision::Deny, reason::SIGNED_REQUEST_REQUIRED);
    assert_eq!(judge("GET", "/roomsx", unsigned()), required);
    assert_eq!(judge("POST", "/bookings", unsigned()), required);
    assert_eq!(judge("POST", "/bookings", signed()).0, Decision::Deny);
    assert_eq!(judge("POST", "/book/1", signed()).0, Decision::Allow);
}

#[test]
fn routes_keep_the_top_level_requirements_they_do_not_change() {
    let v = judge("POST", "/book", unsigned());
    assert_eq!(v, (Decision::Deny, reason::SIGNED_REQUEST_REQUIRED));
}

#[test]
fn no_match_uses_the_top_level_which_denies_by_default() {
    assert_eq!(
        judge("GET", "/", signed()),
        (Decision::Deny, reason::DEFAULT)
    );
    assert_eq!(judge("GET", "/admin", signed()).0, Decision::Deny);
}

#[test]
fn rules_still_apply_on_routes() {
    let p = Policy::parse(HOTEL).unwrap();
    let who = Identity {
        keyid: Some("blocked-key".into()),
        ..Identity::default()
    };
    let v = p.judge_route("GET", "/rooms", who, signed());
    assert_eq!((v.decision, v.reason), (Decision::Deny, reason::KEYID_RULE));
}

#[test]
fn paths_that_read_more_than_one_way_are_denied() {
    let odd = [
        "/rooms/../admin",
        "/rooms/./1",
        "//rooms",
        "/rooms//1",
        "/rooms%2F..%2Fadmin",
        "/rooms/%2e%2e/admin",
        "/rooms\\1",
        "rooms",
        "*",
    ];
    for path in odd {
        let v = judge("GET", path, unsigned());
        assert_eq!(v, (Decision::Deny, reason::PATH_NOT_CANONICAL), "{path}");
    }
}

#[test]
fn a_root_route_covers_every_path() {
    let p = Policy::parse("[[route]]\npath = \"/\"\ndefault = \"allow\"").unwrap();
    for path in ["/", "/anything/at/all"] {
        let v = p.judge_route("GET", path, Identity::default(), unsigned());
        assert_eq!(v.decision, Decision::Allow, "{path}");
    }
}

#[test]
fn a_policy_without_routes_ignores_the_path() {
    let p = Policy::parse("default = \"allow\"").unwrap();
    for path in ["/rooms", "/rooms/../admin", "*"] {
        let by_route = p.judge_route("POST", path, Identity::default(), unsigned());
        let today = p.judge_agent(Identity::default(), unsigned());
        assert_eq!(by_route, today, "{path}");
    }
}
