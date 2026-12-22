//! The `claim` command and `request --peer`, offline.
#![allow(clippy::unwrap_used)]

mod common;

use common::{json, run, write};

const LIST: &[u8] = br#"{"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]}"#;
const GOOGLEBOT: &str = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";

fn claim(ua: &str, ip: &str) -> (i32, serde_json::Value) {
    let ranges = write("ranges.json", LIST);
    let args = [
        "claim",
        "--user-agent",
        ua,
        "--ip",
        ip,
        "--ranges",
        &ranges,
        "--no-reverse-dns",
        "--json",
    ];
    json(&args)
}

#[test]
fn a_matching_address_passes() {
    let (code, v) = claim(GOOGLEBOT, "192.0.2.10");
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(v["rating"], "claimed_matched");
    assert_eq!(v["agent"], "googlebot");
    assert_eq!(v["evidence"][0]["type"], "agent_claim");
}

#[test]
fn a_spoofed_user_agent_fails() {
    let (code, v) = claim(GOOGLEBOT, "203.0.113.5");
    assert_eq!(code, 1, "{v:#}");
    assert_eq!(v["rating"], "claimed_wrong");
    assert_eq!(v["evidence"][0]["reason"], "claim_mismatch");
}

#[test]
fn a_user_agent_naming_no_known_agent_is_unknown() {
    let (code, v) = claim("curl/8.0", "203.0.113.5");
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(v["rating"], "unknown");
    assert_eq!(v["evidence"][0]["status"], "not_present");
}

#[test]
fn the_human_report_names_the_rating() {
    let ranges = write("ranges.json", LIST);
    let out = run(&[
        "claim",
        "--user-agent",
        GOOGLEBOT,
        "--ip",
        "203.0.113.5",
        "--ranges",
        &ranges,
        "--no-reverse-dns",
    ]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("claimed but wrong"), "{text}");
    assert!(text.contains("agent claim"), "{text}");
}

#[test]
fn a_bad_address_or_list_is_an_input_error() {
    let out = run(&["claim", "--user-agent", GOOGLEBOT, "--ip", "not-an-ip"]);
    assert_eq!(out.status.code(), Some(3));
    let ranges = write("bad.json", br#"{"prefixes": []}"#);
    let out = run(&[
        "claim",
        "--user-agent",
        GOOGLEBOT,
        "--ip",
        "192.0.2.1",
        "--ranges",
        &ranges,
    ]);
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn request_with_peer_rates_an_unsigned_request() {
    let req = write(
        "plain.http",
        b"GET / HTTP/1.1\r\nHost: shop.example\r\nUser-Agent: curl/8.0\r\n\r\n",
    );
    let (code, v) = json(&["request", "--from", &req, "--peer", "203.0.113.5", "--json"]);
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(v["rating"], "unknown");
    assert_eq!(v["evidence"][1]["type"], "agent_claim");
    let (_, v) = json(&["request", "--from", &req, "--json"]);
    assert_eq!(v["evidence"].as_array().unwrap().len(), 1);
}
