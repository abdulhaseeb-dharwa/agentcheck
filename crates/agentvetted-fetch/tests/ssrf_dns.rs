//! SSRF suite, part 1b: names whose DNS answers are internal.
#![allow(clippy::unwrap_used)]

mod common;

use agentvetted_fetch::{FetchConfig, FetchError, Fetcher};
use common::ScriptedResolver;
use std::sync::Arc;

fn strict(resolver: ScriptedResolver) -> (Fetcher, Arc<ScriptedResolver>) {
    let r = Arc::new(resolver);
    (Fetcher::with_resolver(FetchConfig::default(), r.clone()), r)
}

#[tokio::test]
async fn names_resolving_to_internal_addresses_are_refused() {
    let resolver = ScriptedResolver::default()
        .with("evil.example", &[&["127.0.0.1"]])
        .with("mixed.example", &[&["93.184.215.14", "10.0.0.1"]])
        .with("127.0.0.1.nip.io", &[&["127.0.0.1"]])
        .with("mapped.example", &[&["::ffff:169.254.169.254"]])
        .with("meta.example", &[&["169.254.169.254"]])
        .with("v6.example", &[&["fd00::1"]]);
    let (f, _) = strict(resolver);
    for host in [
        "evil.example",
        "mixed.example",
        "127.0.0.1.nip.io",
        "mapped.example",
        "meta.example",
        "v6.example",
    ] {
        let e = f.fetch(&format!("https://{host}/")).await.unwrap_err();
        assert!(
            matches!(e, FetchError::ForbiddenAddress { .. }),
            "{host}: {e}"
        );
    }
}

#[tokio::test]
async fn dns_failures_are_reported() {
    let (f, _) = strict(ScriptedResolver::default().with("empty.example", &[&[]]));
    assert!(matches!(
        f.fetch("https://empty.example/").await,
        Err(FetchError::Dns { .. })
    ));
    assert!(matches!(
        f.fetch("https://nx.example/").await,
        Err(FetchError::Dns { .. })
    ));
}
