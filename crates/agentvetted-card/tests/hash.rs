//! Canonical hashing (JCS, RFC 8785) and duplicate-key parsing.
#![allow(clippy::unwrap_used)]

use agentvetted_card::{canonical_sha256, parse};

#[test]
fn known_vector() {
    // sha256 of {"a":"x","b":[1,2.5,true,null],"c":{"d":"é"}}
    let v = parse(br#"{ "c": {"d": "\u00e9"}, "b": [1, 2.50, true, null], "a": "x" }"#).unwrap();
    let want = "adf52b4ac96c48633c1e15da44336be73a980cd0eec3a6d038ffba55a86b8fa4";
    assert_eq!(canonical_sha256(&v).unwrap(), want);
}

#[test]
fn key_order_and_whitespace_do_not_change_the_hash() {
    let a = parse(br#"{"name":"n","skills":[{"id":"1","tags":["t"]}]}"#).unwrap();
    let b =
        parse(b"{\n  \"skills\" : [ { \"tags\":[\"t\"], \"id\":\"1\" } ],\n  \"name\":\"n\"\n}")
            .unwrap();
    assert_eq!(canonical_sha256(&a).unwrap(), canonical_sha256(&b).unwrap());
}

#[test]
fn different_content_changes_the_hash() {
    let a = parse(br#"{"name":"n"}"#).unwrap();
    let b = parse(br#"{"name":"m"}"#).unwrap();
    assert_ne!(canonical_sha256(&a).unwrap(), canonical_sha256(&b).unwrap());
}

#[test]
fn duplicate_keys_are_rejected_at_any_depth() {
    assert!(parse(br#"{"a":1,"a":1}"#).is_err());
    assert!(parse(br#"{"x":[{"b":1,"c":2,"b":3}]}"#).is_err());
    assert!(
        parse(br#"{"a":{"a":1}}"#).is_ok(),
        "same key at different levels is fine"
    );
}
