//! SSRF suite, part 1: refusals decided before any connection is made.
#![allow(clippy::unwrap_used)]

mod common;

use agentvetted_fetch::{FetchConfig, FetchError, Fetcher};
use common::ScriptedResolver;
use std::sync::Arc;
use std::sync::atomic::Ordering;

fn strict(resolver: ScriptedResolver) -> (Fetcher, Arc<ScriptedResolver>) {
    let r = Arc::new(resolver);
    (Fetcher::with_resolver(FetchConfig::default(), r.clone()), r)
}

async fn err(url: &str) -> FetchError {
    let (f, _) = strict(ScriptedResolver::default());
    f.fetch(url).await.unwrap_err()
}

#[tokio::test]
async fn literal_internal_ips_in_every_notation_are_refused() {
    let urls = [
        "https://127.0.0.1/",
        "https://2130706433/",
        "https://0x7f000001/",
        "https://0177.0.0.1/",
        "https://0x7f.0.0.1/",
        "https://127.1/",
        "https://0/",
        "https://0.0.0.0/",
        "https://[::]/",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://[::ffff:7f00:1]/",
        "https://[0:0:0:0:0:ffff:a9fe:a9fe]/",
        "https://169.254.169.254/latest/meta-data/",
        "https://2852039166/",
        "https://0251.0376.0251.0376/",
        "https://0xa9fea9fe/",
        "https://[fd00:ec2::254]/",
        "https://10.0.0.1/",
        "https://192.168.0.1:8443/",
        "https://100.100.100.200/",
        "https://[64:ff9b::a9fe:a9fe]/",
        "https://[2002:a9fe:a9fe::1]/",
        "https://[fe80::1]/",
        "https://224.0.0.1/",
        "https://255.255.255.255/",
    ];
    for url in urls {
        let e = err(url).await;
        assert!(
            matches!(e, FetchError::ForbiddenAddress { .. }),
            "{url}: {e}"
        );
    }
}

#[tokio::test]
async fn internal_host_names_are_refused_without_dns() {
    let (f, r) = strict(ScriptedResolver::default());
    let hosts = [
        "localhost",
        "LOCALHOST.",
        "api.localhost",
        "intranet",
        "metadata.google.internal",
        "printer.local",
        "router.home.arpa",
        "box.localdomain",
    ];
    for host in hosts {
        let e = f
            .fetch(&format!("https://{host}/card.json"))
            .await
            .unwrap_err();
        assert!(matches!(e, FetchError::ForbiddenHost { .. }), "{host}: {e}");
    }
    assert_eq!(
        r.calls.load(Ordering::SeqCst),
        0,
        "no DNS lookups for refused names"
    );
}

#[tokio::test]
async fn non_https_schemes_are_refused() {
    for url in [
        "http://example.com/",
        "ftp://example.com/",
        "file:///etc/passwd",
        "gopher://example.com/",
        "data:application/json,{}",
        "javascript:alert(1)",
    ] {
        assert!(
            matches!(err(url).await, FetchError::UnsupportedScheme(_)),
            "{url}"
        );
    }
}

#[tokio::test]
async fn credentials_and_garbage_are_refused() {
    assert!(matches!(
        err("https://user:pw@example.com/").await,
        FetchError::CredentialsInUrl
    ));
    assert!(matches!(
        err("https://user@example.com/").await,
        FetchError::CredentialsInUrl
    ));
    assert!(matches!(err("not a url").await, FetchError::InvalidUrl(_)));
    assert!(matches!(
        err("https://[fe80::1%25eth0]/").await,
        FetchError::InvalidUrl(_)
    ));
}
