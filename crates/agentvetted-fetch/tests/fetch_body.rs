//! Body cap, content type and status checks.
#![allow(clippy::unwrap_used)]

mod common;

use agentvetted_fetch::{FetchConfig, FetchError};
use common::{Reply, local_fetcher, loopback_resolver, serve};

async fn fetch_one(reply: Reply) -> Result<agentvetted_fetch::Fetched, FetchError> {
    let (port, _) = serve(vec![("/card", reply)]).await;
    let f = local_fetcher(FetchConfig::default(), loopback_resolver());
    f.fetch(&format!("http://card.test:{port}/card")).await
}

#[tokio::test]
async fn oversized_body_with_length_is_refused() {
    let big = vec![b' '; 300 * 1024];
    let reply = Reply::new(200)
        .header("Content-Type", "application/json")
        .header("Content-Length", &big.len().to_string())
        .body(&big);
    assert!(matches!(
        fetch_one(reply).await,
        Err(FetchError::BodyTooLarge(262_144))
    ));
}

#[tokio::test]
async fn oversized_body_without_length_is_refused() {
    let big = vec![b' '; 300 * 1024];
    let reply = Reply::new(200)
        .header("Content-Type", "application/json")
        .body(&big);
    assert!(matches!(
        fetch_one(reply).await,
        Err(FetchError::BodyTooLarge(_))
    ));
}

#[tokio::test]
async fn body_at_the_cap_is_accepted() {
    let exact = vec![b' '; 256 * 1024];
    let reply = Reply::new(200)
        .header("Content-Type", "application/json")
        .body(&exact);
    assert_eq!(fetch_one(reply).await.unwrap().body.len(), 262_144);
}

#[tokio::test]
async fn only_json_content_types_are_accepted() {
    for ct in [
        "text/html",
        "text/plain",
        "application/javascript",
        "application/jsonx",
    ] {
        let reply = Reply::new(200).header("Content-Type", ct).body(b"{}");
        assert!(
            matches!(fetch_one(reply).await, Err(FetchError::ContentType(_))),
            "{ct}"
        );
    }
    let missing = Reply::new(200).body(b"{}");
    assert!(matches!(
        fetch_one(missing).await,
        Err(FetchError::ContentType(_))
    ));
    let a2a = Reply::new(200)
        .header("Content-Type", "Application/A2A+JSON; charset=utf-8")
        .body(b"{}");
    assert_eq!(
        fetch_one(a2a).await.unwrap().content_type,
        "application/a2a+json"
    );
}

#[tokio::test]
async fn error_statuses_are_reported() {
    assert!(matches!(
        fetch_one(Reply::new(404)).await,
        Err(FetchError::HttpStatus(404))
    ));
    assert!(matches!(
        fetch_one(Reply::new(500)).await,
        Err(FetchError::HttpStatus(500))
    ));
}

#[tokio::test]
async fn redirect_without_location_is_bad() {
    assert!(matches!(
        fetch_one(Reply::new(302)).await,
        Err(FetchError::BadRedirect(_))
    ));
}
