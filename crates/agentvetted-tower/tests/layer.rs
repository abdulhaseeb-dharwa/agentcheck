//! The layer verifies, judges, refuses denied agents and hands on the verdict.
#![allow(clippy::unwrap_used)]

use agentvetted_client::{Signer, sign};
use agentvetted_sig::request::RequestKeys;
use agentvetted_tower::{AgentVettedLayer, Decision, Policy, RequestVerifier, Verdict};
use http::{Request, Response, StatusCode};
use std::convert::Infallible;
use tower::{Layer, Service, ServiceExt, service_fn};

fn signer() -> Signer {
    Signer::new([3; 32], "https://agent.example/keys".parse().unwrap()).unwrap()
}

fn layer(policy: &str) -> AgentVettedLayer {
    let mut keys = RequestKeys::default();
    keys.add_key_set(signer().key_directory().as_bytes())
        .unwrap();
    let verifier = RequestVerifier::new()
        .with_keys(keys)
        .expect_authority("shop.example");
    AgentVettedLayer::new(verifier, Policy::parse(policy).unwrap())
}

/// A handler that echoes the verdict it was given.
async fn echo(req: Request<String>) -> Result<Response<String>, Infallible> {
    let verdict = req.extensions().get::<Verdict>().unwrap();
    Ok(Response::new(format!(
        "{:?} {}",
        verdict.decision, verdict.reason
    )))
}

fn signed() -> Request<String> {
    let mut req = Request::get("https://shop.example/rooms")
        .body(String::new())
        .unwrap();
    sign(&mut req, &signer()).unwrap();
    req
}

async fn send(layer: &AgentVettedLayer, req: Request<String>) -> Response<String> {
    layer.layer(service_fn(echo)).oneshot(req).await.unwrap()
}

#[tokio::test]
async fn unsigned_request_gets_the_default() {
    let req = Request::get("https://shop.example/")
        .body(String::new())
        .unwrap();
    let res = send(&layer(r#"default = "ask""#), req).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.body(), "Ask default");
}

#[tokio::test]
async fn unsigned_request_is_refused_when_signing_is_required() {
    let req = Request::get("https://shop.example/")
        .body(String::new())
        .unwrap();
    let res = send(&layer("[require]\nsigned_request = true"), req).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(res.body(), "");
}

#[tokio::test]
async fn signed_request_passes_a_signing_requirement() {
    let policy = "default = \"allow\"\n[require]\nsigned_request = true";
    let res = send(&layer(policy), signed()).await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn keyid_rule_applies_to_a_verified_signer() {
    let policy = format!(
        "default = \"deny\"\n[[agent]]\nkeyid = \"{}\"\ndecision = \"allow\"",
        signer().keyid()
    );
    let res = send(&layer(&policy), signed()).await;
    assert_eq!(res.body(), &format!("{:?} keyid_rule", Decision::Allow));
}

#[tokio::test]
async fn replayed_request_is_refused() {
    let layer = layer(r#"default = "allow""#);
    let mut service = layer.layer(service_fn(echo));
    let first = signed();
    let mut again = Request::get(first.uri().clone())
        .body(String::new())
        .unwrap();
    again.headers_mut().clone_from(first.headers());
    let ok = service.ready().await.unwrap().call(first).await.unwrap();
    let replay = service.ready().await.unwrap().call(again).await.unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(replay.status(), StatusCode::FORBIDDEN);
}
