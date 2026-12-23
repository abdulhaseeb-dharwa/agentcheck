//! Unsigned requests that name a known agent are checked against its
//! vendor's addresses, and every verdict carries a rating.
#![allow(clippy::unwrap_used)]

use agentvetted_client::{Signer, sign};
use agentvetted_sig::request::RequestKeys;
use agentvetted_tower::{AgentVettedLayer, ClaimChecker, Policy, RequestVerifier, Verdict};
use http::{Request, Response, StatusCode, header::USER_AGENT};
use std::convert::Infallible;
use std::net::IpAddr;
use time::OffsetDateTime;
use tower::{Layer, ServiceExt, service_fn};

/// The peer address, as a server would put it in the extensions.
#[derive(Clone, Copy)]
struct Peer(IpAddr);

const GOOGLE: &str = r#"{"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]}"#;
const GOOGLEBOT: &str = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";

fn signer() -> Signer {
    Signer::new([3; 32], "https://agent.example/keys".parse().unwrap()).unwrap()
}

fn layer(policy: &str) -> AgentVettedLayer {
    let mut keys = RequestKeys::default();
    keys.add_key_set(signer().key_directory().as_bytes())
        .unwrap();
    let verifier = RequestVerifier::new().with_keys(keys);
    let checker = ClaimChecker::new()
        .without_list_fetch()
        .without_reverse_dns()
        .with_list("googlebot", GOOGLE.as_bytes(), OffsetDateTime::now_utc())
        .unwrap();
    AgentVettedLayer::new(verifier, Policy::parse(policy).unwrap())
        .with_claims(checker, |ext, _| ext.get::<Peer>().map(|p| p.0))
}

async fn echo(req: Request<String>) -> Result<Response<String>, Infallible> {
    let v = req.extensions().get::<Verdict>().unwrap();
    Ok(Response::new(format!(
        "{:?} {} {:?}",
        v.rating, v.reason, v.claimed
    )))
}

fn request(ua: &str, peer: Option<&str>) -> Request<String> {
    let mut req = Request::get("https://shop.example/").header(USER_AGENT, ua);
    if let Some(peer) = peer {
        req = req.extension(Peer(peer.parse().unwrap()));
    }
    req.body(String::new()).unwrap()
}

async fn send(policy: &str, req: Request<String>) -> Response<String> {
    layer(policy)
        .layer(service_fn(echo))
        .oneshot(req)
        .await
        .unwrap()
}

const ALLOW_GOOGLEBOT: &str =
    "default = \"deny\"\n[[agent]]\nclaimed = \"googlebot\"\ndecision = \"allow\"";

#[tokio::test]
async fn real_googlebot_meets_a_claimed_rule() {
    let res = send(ALLOW_GOOGLEBOT, request(GOOGLEBOT, Some("192.0.2.9"))).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.body(),
        "Some(ClaimedMatched) claimed_rule Some(\"googlebot\")"
    );
}

#[tokio::test]
async fn spoofed_googlebot_is_refused_even_when_all_are_allowed() {
    let res = send(
        "default = \"allow\"",
        request(GOOGLEBOT, Some("203.0.113.7")),
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn without_a_peer_address_the_claim_is_unknown() {
    let res = send("default = \"ask\"", request(GOOGLEBOT, None)).await;
    assert_eq!(res.body(), "Some(Unknown) default None");
    let res = send(ALLOW_GOOGLEBOT, request(GOOGLEBOT, None)).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_browser_is_unknown() {
    let res = send(
        "default = \"ask\"",
        request("Mozilla/5.0 Chrome/131.0", Some("203.0.113.7")),
    )
    .await;
    assert_eq!(res.body(), "Some(Unknown) default None");
}

#[tokio::test]
async fn a_signed_request_is_verified_whatever_its_user_agent_says() {
    let mut req = request(GOOGLEBOT, Some("203.0.113.7"));
    sign(&mut req, &signer()).unwrap();
    let res = send("default = \"allow\"", req).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.body(), "Some(Verified) default None");
}

#[tokio::test]
async fn without_claims_unsigned_requests_are_unknown() {
    let layer = AgentVettedLayer::new(
        RequestVerifier::new(),
        Policy::parse("default = \"ask\"").unwrap(),
    );
    let req = request(GOOGLEBOT, Some("192.0.2.9"));
    let res = layer.layer(service_fn(echo)).oneshot(req).await.unwrap();
    assert_eq!(res.body(), "Some(Unknown) default None");
}
