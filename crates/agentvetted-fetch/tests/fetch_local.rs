//! SSRF suite, part 2: behaviour against a live local server.
#![allow(clippy::unwrap_used)]

mod common;

use agentvetted_fetch::{FetchConfig, FetchError};
use common::{Reply, ScriptedResolver, cfg, local_fetcher, loopback_resolver, serve};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

const CARD: &str = r#"{"name":"x"}"#;

#[tokio::test]
async fn fetches_json_and_reports_peer() {
    let (port, seen) = serve(vec![("/card", Reply::json(CARD))]).await;
    let f = local_fetcher(FetchConfig::default(), loopback_resolver());
    let got = f
        .fetch(&format!("http://card.test:{port}/card"))
        .await
        .unwrap();
    assert_eq!(got.body, CARD.as_bytes());
    assert_eq!(got.content_type, "application/json");
    assert_eq!(got.peer, Some("127.0.0.1".parse().unwrap()));
    let head = seen.lock().unwrap()[0].to_ascii_lowercase();
    assert!(head.contains("user-agent: agentvetted/"));
    assert!(!head.contains("authorization") && !head.contains("cookie"));
}

#[tokio::test]
async fn dns_rebinding_is_blocked_by_pinning() {
    let (port, _) = serve(vec![("/card", Reply::json(CARD))]).await;
    let r =
        Arc::new(ScriptedResolver::default().with("card.test", &[&["127.0.0.1"], &["10.0.0.1"]]));
    let f = local_fetcher(FetchConfig::default(), r.clone());
    f.fetch(&format!("http://card.test:{port}/card"))
        .await
        .unwrap();
    assert_eq!(
        r.calls.load(Ordering::SeqCst),
        1,
        "resolved exactly once, then pinned"
    );
}

#[tokio::test]
async fn cookies_are_never_sent() {
    let set = Reply::redirect("/card").header("Set-Cookie", "sid=secret; Path=/");
    let (port, seen) = serve(vec![("/a", set), ("/card", Reply::json(CARD))]).await;
    let cfg = cfg(|c| c.max_redirects = 1);
    local_fetcher(cfg, loopback_resolver())
        .fetch(&format!("http://card.test:{port}/a"))
        .await
        .unwrap();
    let second = seen.lock().unwrap()[1].to_ascii_lowercase();
    assert!(
        !second.contains("cookie") && !second.contains("referer"),
        "{second}"
    );
}

#[tokio::test]
async fn slow_servers_time_out() {
    let slow = Reply {
        delay_ms: 2_000,
        ..Reply::json(CARD)
    };
    let (port, _) = serve(vec![("/card", slow)]).await;
    let cfg = cfg(|c| c.total_timeout = Duration::from_millis(300));
    let e = local_fetcher(cfg, loopback_resolver())
        .fetch(&format!("http://card.test:{port}/card"))
        .await;
    assert!(matches!(e, Err(FetchError::Timeout)), "{e:?}");
}
