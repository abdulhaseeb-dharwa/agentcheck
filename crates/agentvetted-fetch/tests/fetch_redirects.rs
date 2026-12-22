//! SSRF suite, part 3: redirects, each hop re-vetted.
#![allow(clippy::unwrap_used)]

mod common;

use agentvetted_fetch::{FetchConfig, FetchError};
use common::{Reply, ScriptedResolver, cfg, local_fetcher, loopback_resolver, serve};
use std::sync::Arc;

const CARD: &str = r#"{"name":"x"}"#;

#[tokio::test]
async fn rebinding_answer_on_redirect_hop_is_refused() {
    let r =
        Arc::new(ScriptedResolver::default().with("card.test", &[&["127.0.0.1"], &["10.0.0.1"]]));
    let (port, _) = serve(vec![
        ("/a", Reply::redirect("/card")),
        ("/card", Reply::json(CARD)),
    ])
    .await;
    let cfg = cfg(|c| c.max_redirects = 3);
    let e = local_fetcher(cfg, r)
        .fetch(&format!("http://card.test:{port}/a"))
        .await
        .unwrap_err();
    assert!(matches!(e, FetchError::ForbiddenAddress { .. }), "{e}");
}

#[tokio::test]
async fn redirects_are_off_by_default() {
    let (port, _) = serve(vec![("/a", Reply::redirect("/card"))]).await;
    let f = local_fetcher(FetchConfig::default(), loopback_resolver());
    let e = f
        .fetch(&format!("http://card.test:{port}/a"))
        .await
        .unwrap_err();
    assert!(matches!(e, FetchError::RedirectNotFollowed(_)), "{e}");
}

#[tokio::test]
async fn redirect_chains_to_internal_hosts_are_refused() {
    let r = Arc::new(
        ScriptedResolver::default()
            .with("card.test", &[&["127.0.0.1"]])
            .with("internal.test", &[&["10.0.0.5"]]),
    );
    let targets = [
        "http://169.254.169.254/latest",
        "http://internal.test/",
        "http://localhost/",
        "https://2852039166/",
        "file:///etc/passwd",
        "http://[::ffff:a9fe:a9fe]/",
    ];
    for to in targets {
        let (port, _) = serve(vec![
            ("/a", Reply::redirect("/b")),
            ("/b", Reply::redirect(to)),
        ])
        .await;
        let cfg = cfg(|c| c.max_redirects = 3);
        let e = local_fetcher(cfg, r.clone())
            .fetch(&format!("http://card.test:{port}/a"))
            .await;
        let refused = matches!(
            e,
            Err(FetchError::ForbiddenAddress { .. }
                | FetchError::ForbiddenHost { .. }
                | FetchError::UnsupportedScheme(_))
        );
        assert!(refused, "{to}: {e:?}");
    }
}

#[tokio::test]
async fn redirects_are_followed_and_capped_at_three() {
    let routes = vec![
        ("/1", Reply::redirect("/2")),
        ("/2", Reply::redirect("/3")),
        ("/3", Reply::redirect("/4")),
        ("/4", Reply::redirect("/card")),
        ("/card", Reply::json(CARD)),
    ];
    let (port, _) = serve(routes).await;
    let cfg = cfg(|c| c.max_redirects = 10);
    let f = local_fetcher(cfg, loopback_resolver());
    let ok = f
        .fetch(&format!("http://card.test:{port}/2"))
        .await
        .unwrap();
    assert_eq!(ok.redirects.len(), 3);
    assert!(ok.url.path().ends_with("/card"));
    let e = f
        .fetch(&format!("http://card.test:{port}/1"))
        .await
        .unwrap_err();
    assert!(matches!(e, FetchError::TooManyRedirects(3)), "{e}");
}
