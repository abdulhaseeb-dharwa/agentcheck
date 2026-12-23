//! The plain-text mode used for origin challenge files.
#![allow(clippy::unwrap_used)]

mod common;

use agentvetted_fetch::{FetchConfig, FetchError};
use common::{Reply, local_fetcher, loopback_resolver, serve};

async fn fetch_text(reply: Reply) -> Result<agentvetted_fetch::Fetched, FetchError> {
    let (port, _) = serve(vec![("/proof", reply)]).await;
    let config = FetchConfig::default().accept_plain_text();
    let f = local_fetcher(config, loopback_resolver());
    f.fetch(&format!("http://card.test:{port}/proof")).await
}

#[tokio::test]
async fn plain_text_mode_accepts_text_plain_only() {
    let ok = Reply::new(200)
        .header("Content-Type", "text/plain; charset=utf-8")
        .body(b"value-123");
    let got = fetch_text(ok).await.unwrap();
    assert_eq!(
        (got.content_type.as_str(), got.body.as_slice()),
        ("text/plain", &b"value-123"[..])
    );
    for ct in ["application/json", "text/html"] {
        let reply = Reply::new(200).header("Content-Type", ct).body(b"x");
        assert!(
            matches!(fetch_text(reply).await, Err(FetchError::ContentType(_))),
            "{ct}"
        );
    }
}

#[tokio::test]
async fn plain_text_mode_keeps_the_body_cap() {
    let big = vec![b'a'; 300 * 1024];
    let reply = Reply::new(200)
        .header("Content-Type", "text/plain")
        .body(&big);
    assert!(matches!(
        fetch_text(reply).await,
        Err(FetchError::BodyTooLarge(_))
    ));
}
