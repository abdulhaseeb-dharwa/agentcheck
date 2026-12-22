//! Reading policy files: good files, bad files and limits.

use agentvetted_policy::{Decision, MAX_POLICY_BYTES, Policy, PolicyError, Require};

#[test]
fn example_policies_parse() {
    let known = include_str!("../../../examples/policies/allow-known-operators.toml");
    let card = include_str!("../../../examples/policies/require-signed-card.toml");
    assert!(Policy::parse(known).unwrap().require().signed_request);
    assert!(Policy::parse(card).unwrap().require().signed_card);
}

#[test]
fn empty_policy_requires_nothing() {
    assert_eq!(Policy::parse("").unwrap().require(), Require::default());
}

#[test]
fn unknown_key_is_refused() {
    let err = Policy::parse("defualt = \"deny\"").unwrap_err();
    assert!(matches!(err, PolicyError::Toml(_)), "{err}");
}

#[test]
fn unknown_decision_is_refused() {
    assert!(Policy::parse("default = \"maybe\"").is_err());
}

#[test]
fn rule_needs_exactly_one_of_keyid_or_operator() {
    let neither = "[[agent]]\ndecision = \"allow\"";
    let both = "[[agent]]\nkeyid = \"k\"\noperator = \"acme.com\"\ndecision = \"allow\"";
    for text in [neither, both] {
        let err = Policy::parse(text).unwrap_err();
        assert!(matches!(err, PolicyError::Rule { index: 1, .. }), "{err}");
    }
}

#[test]
fn operator_must_not_be_a_public_suffix() {
    let text = "[[agent]]\noperator = \"co.uk\"\ndecision = \"allow\"";
    assert!(matches!(Policy::parse(text), Err(PolicyError::Rule { .. })));
}

#[test]
fn oversized_policy_is_refused() {
    let text = format!("# {}", "x".repeat(MAX_POLICY_BYTES));
    assert!(matches!(Policy::parse(&text), Err(PolicyError::TooBig(_))));
}

#[test]
fn decision_names_are_snake_case() {
    let p = Policy::parse("default = \"deny\"\non_warning = \"ask\"").unwrap();
    let v = p.judge(None, None, Vec::new());
    assert_eq!(v.decision, Decision::Deny);
}

#[test]
fn policy_without_a_default_denies() {
    let v = Policy::parse("").unwrap().judge(None, None, Vec::new());
    assert_eq!(v.decision, Decision::Deny);
    assert_eq!(
        Policy::default().judge(None, None, Vec::new()).decision,
        Decision::Deny
    );
}
