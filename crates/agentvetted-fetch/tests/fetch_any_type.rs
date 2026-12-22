//! The any-type mode used for vendor IP range lists.
#![allow(clippy::unwrap_used)]

mod common;

use agentvetted_fetch::{FetchConfig, FetchError};
use common::{Reply, local_fetcher, loopback_resolver, serve};

async fn fetch_any(reply: Reply) -> Result<agentvetted_fetch::Fetched, FetchError> {
    let (port, _) = serve(vec![("/list.json", reply)]).await;
    let config = FetchConfig::default().accept_any_content_type();
    let f = local_fetcher(config, loopback_resolver());
    f.fetch(&format!("http://card.test:{port}/list.json")).await
}

#[tokio::test]
async fn any_type_mode_accepts_octet_stream_and_no_type() {
    let body = br#"{"prefixes": []}"#;
    let octet = Reply::new(200)
        .header("Content-Type", "application/octet-stream")
        .body(body);
    let got = fetch_any(octet).await.unwrap();
    assert_eq!(got.content_type, "application/octet-stream");
    assert_eq!(got.body, body);
    let bare = fetch_any(Reply::new(200).body(body)).await.unwrap();
    assert_eq!(bare.content_type, "");
}

#[tokio::test]
async fn any_type_mode_keeps_the_body_cap() {
    let big = vec![b'a'; 300 * 1024];
    let reply = Reply::new(200)
        .header("Content-Type", "application/octet-stream")
        .body(&big);
    assert!(matches!(
        fetch_any(reply).await,
        Err(FetchError::BodyTooLarge(_))
    ));
}

#[tokio::test]
async fn the_default_mode_still_refuses_octet_stream() {
    let (port, _) = serve(vec![(
        "/card.json",
        Reply::new(200)
            .header("Content-Type", "application/octet-stream")
            .body(b"{}"),
    )])
    .await;
    let f = local_fetcher(FetchConfig::default(), loopback_resolver());
    let got = f.fetch(&format!("http://card.test:{port}/card.json")).await;
    assert!(matches!(got, Err(FetchError::ContentType(_))));
}
