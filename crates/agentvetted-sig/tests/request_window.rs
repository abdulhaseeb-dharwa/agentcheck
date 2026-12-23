//! The Web Bot Auth validity window: created, expires and its length.

mod common;

use agentvetted_core::EvidenceStatus as S;
use agentvetted_sig::request::RequestCheck;
use common::NOW;
use common::request::{T, expect, keys, params, run, signed};

#[test]
fn expired_and_future_signatures_are_refused() {
    let check = RequestCheck::new(NOW);
    let old = signed("shop.example", &params(T - 600, T - 1, "n1"));
    expect(
        &run(&old, Some(&keys()), &check),
        S::Expired,
        Some("signature_expired"),
    );
    let early = signed("shop.example", &params(T + 3600, T + 7200, "n1"));
    expect(
        &run(&early, Some(&keys()), &check),
        S::Failed,
        Some("created_in_future"),
    );
}

#[test]
fn long_validity_is_a_warning() {
    let req = signed("shop.example", &params(T - 10, T + 2 * 86_400, "n1"));
    expect(
        &run(&req, Some(&keys()), &RequestCheck::new(NOW)),
        S::Warning,
        Some("validity_too_long"),
    );
}
