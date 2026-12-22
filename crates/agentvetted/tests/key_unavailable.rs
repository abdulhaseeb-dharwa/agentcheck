//! A missing key says why it is missing.

mod common;

use common::{json, signed_card, signed_request};

#[test]
fn card_without_jku_says_so() {
    let card = signed_card("no-jku.json", false);
    let (code, v) = json(&["card", "--file", &card, "--json"]);
    assert_eq!(code, 0, "{v:#}");
    let record = &v["evidence"][2];
    assert_eq!(record["reason"], "key_unavailable");
    let detail = record["detail"].as_str().unwrap_or_default();
    assert!(detail.ends_with("; no jku to fetch keys from"), "{detail}");
}

#[test]
fn request_without_signature_agent_says_so() {
    let req = signed_request("no-agent.http", "shop.example");
    let (code, v) = json(&["request", "--from", &req, "--json"]);
    assert_eq!(code, 0, "{v:#}");
    let record = &v["evidence"][0];
    assert_eq!(record["reason"], "key_unavailable");
    let detail = record["detail"].as_str().unwrap_or_default();
    assert!(
        detail.ends_with("; no Signature-Agent to fetch keys from"),
        "{detail}"
    );
}

#[test]
fn offline_card_adds_nothing() {
    let card = signed_card("offline.json", false);
    let (_, v) = json(&["card", "--file", &card, "--no-key-fetch", "--json"]);
    let detail = v["evidence"][2]["detail"].as_str().unwrap_or_default();
    assert!(!detail.contains(';'), "{detail}");
}
