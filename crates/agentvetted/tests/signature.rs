//! Card signature evidence and the `request` command, end to end.
#![allow(clippy::unwrap_used)]

mod common;

use common::{json, jwks, run, signed_card, signed_request, write};

#[test]
fn signed_card_verifies_with_trusted_keys() {
    let card = signed_card("signed.json", false);
    let (code, v) = json(&["card", "--file", &card, "--keys", &jwks(), "--json"]);
    let sig = v["evidence"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(sig["type"], "card_signature");
    assert_eq!(sig["status"], "verified");
    assert_eq!(v["card"]["signatures"], 1);
}

#[test]
fn tampered_card_fails() {
    let card = signed_card("tampered.json", true);
    let (code, v) = json(&["card", "--file", &card, "--keys", &jwks(), "--json"]);
    let sig = v["evidence"].as_array().unwrap().last().unwrap().clone();
    assert_eq!((code, sig["reason"].as_str()), (1, Some("bad_signature")));
    let finding = &v["findings"][0];
    assert_eq!(finding["code"], "evidence_failed", "{v:#}");
    assert!(
        finding["message"]
            .as_str()
            .unwrap()
            .starts_with("card_signature: bad_signature")
    );
    let text = run(&["card", "--file", &card, "--keys", &jwks()]);
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(!text.contains("evidence_failed"), "{text}");
}

#[test]
fn signed_card_without_keys_warns() {
    let card = signed_card("nokeys.json", false);
    let (code, v) = json(&["card", "--file", &card, "--json"]);
    let sig = v["evidence"].as_array().unwrap().last().unwrap().clone();
    assert_eq!((code, sig["reason"].as_str()), (0, Some("key_unavailable")));
    assert_eq!(
        run(&["card", "--file", &card, "--strict"]).status.code(),
        Some(2)
    );
}

#[test]
fn unsigned_card_says_not_signed() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let card = format!("{dir}/../agentvetted-card/tests/fixtures/v0.3-minimal.json");
    let out = run(&["card", "--file", &card]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("not present card signature [not_signed]"),
        "{text}"
    );
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn bad_key_file_is_an_input_error() {
    let card = signed_card("badkeys.json", false);
    let keys = write("bad-keys.json", b"[]");
    assert_eq!(
        run(&["card", "--file", &card, "--keys", &keys])
            .status
            .code(),
        Some(3)
    );
}

#[test]
fn signed_request_verifies() {
    let req = signed_request("ok.http", "shop.example");
    let args = [
        "request",
        "--from",
        &req,
        "--keys",
        &jwks(),
        "--authority",
        "shop.example",
    ];
    let (code, v) = json(&[&args[..], &["--json"]].concat());
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(v["authority"], "shop.example");
    assert_eq!(v["evidence"][0]["type"], "key_possession");
    assert_eq!(v["evidence"][0]["method"], "web_bot_auth");
    assert_eq!(v["evidence"][0]["status"], "verified");
}

#[test]
fn request_for_another_host_fails() {
    let req = signed_request("other.http", "evil.example");
    let args = [
        "request",
        "--from",
        &req,
        "--keys",
        &jwks(),
        "--authority",
        "shop.example",
    ];
    let (code, v) = json(&[&args[..], &["--json"]].concat());
    assert_eq!(
        (code, v["evidence"][0]["reason"].as_str()),
        (1, Some("wrong_authority"))
    );
}

#[test]
fn unsigned_request_is_not_present() {
    let req = write("plain.http", b"GET / HTTP/1.1\nHost: shop.example\n\n");
    let out = run(&["request", "--from", &req]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("not present request signature [not_signed]"),
        "{text}"
    );
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn unreadable_request_is_an_input_error() {
    let bad = write("bad.http", b"not a request");
    assert_eq!(run(&["request", "--from", &bad]).status.code(), Some(3));
    assert_eq!(
        run(&["request", "--from", "/no/such.http"]).status.code(),
        Some(3)
    );
}
