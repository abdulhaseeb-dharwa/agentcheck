//! The key-set mode used for JWKS and Web Bot Auth key directories.
#![allow(clippy::unwrap_used)]

mod common;

use agentvetted_fetch::{FetchConfig, FetchError};
use common::{Reply, local_fetcher, loopback_resolver, serve};

async fn fetch_keys(reply: Reply) -> Result<agentvetted_fetch::Fetched, FetchError> {
    let (port, _) = serve(vec![("/keys", reply)]).await;
    let config = FetchConfig::default().accept_key_set();
    let f = local_fetcher(config, loopback_resolver());
    f.fetch(&format!("http://card.test:{port}/keys")).await
}

#[tokio::test]
async fn key_set_mode_accepts_jwks_and_directory_types() {
    for ct in [
        "application/json",
        "application/jwk-set+json",
        "application/http-message-signatures-directory+json; charset=utf-8",
    ] {
        let reply = Reply::new(200).header("Content-Type", ct).body(b"{}");
        let got = fetch_keys(reply).await.unwrap();
        assert_eq!(got.content_type, ct.split(';').next().unwrap(), "{ct}");
    }
}

#[tokio::test]
async fn key_set_mode_refuses_other_types() {
    for ct in ["text/plain", "text/html", "application/a2a+json"] {
        let reply = Reply::new(200).header("Content-Type", ct).body(b"{}");
        assert!(
            matches!(fetch_keys(reply).await, Err(FetchError::ContentType(_))),
            "{ct}"
        );
    }
}

#[tokio::test]
async fn card_mode_still_refuses_key_set_types() {
    let (port, _) = serve(vec![(
        "/card",
        Reply::new(200)
            .header("Content-Type", "application/jwk-set+json")
            .body(b"{}"),
    )])
    .await;
    let f = local_fetcher(FetchConfig::default(), loopback_resolver());
    let got = f.fetch(&format!("http://card.test:{port}/card")).await;
    assert!(matches!(got, Err(FetchError::ContentType(_))));
}
