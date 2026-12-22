//! Challenge parsing, locations and checks.
#![allow(clippy::unwrap_used)]

use agentvetted_origin::{Challenge, HostName};

#[test]
fn challenge_parses_token_and_value() {
    let c: Challenge = "tok_12345678:val-abcdefgh".parse().unwrap();
    let host = HostName::parse("Agent.Fly.dev").unwrap();
    let url = c.url(&host).unwrap();
    assert_eq!(
        url.as_str(),
        "https://agent.fly.dev/.well-known/agentmesh-challenge/tok_12345678"
    );
    assert_eq!(c.txt_name(&host), "_agentmesh-challenge.agent.fly.dev");
}

#[test]
fn unsafe_challenges_are_refused() {
    for bad in [
        "novalue",
        "short:val-abcdefgh",
        "tok_12345678:../../etc",
        "a/b/c/d/e:val-abcdefgh",
    ] {
        assert!(bad.parse::<Challenge>().is_err(), "{bad}");
    }
}

#[test]
fn file_and_txt_must_hold_the_exact_value() {
    let c: Challenge = "tok_12345678:val-abcdefgh".parse().unwrap();
    assert!(c.file_holds(b"val-abcdefgh\n"));
    assert!(!c.file_holds(b"val-abcdefgh-extra"));
    assert!(!c.file_holds(&[0xff, 0xfe]));
    assert!(c.txt_holds(&["other".to_owned(), " val-abcdefgh ".to_owned()]));
    assert!(!c.txt_holds(&[]));
}
