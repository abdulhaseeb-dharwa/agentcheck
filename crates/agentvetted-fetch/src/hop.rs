//! One HTTP request to one vetted target, with no redirects followed.

use crate::config::FetchConfig;
use crate::error::FetchError;
use crate::target::Target;
use reqwest::header::{ACCEPT, HeaderValue};
use reqwest::{Client, Response, redirect};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use url::Url;

/// Addresses a hop may connect to.
pub(crate) struct Pinned {
    pub(crate) host: Option<String>,
    pub(crate) addrs: Vec<IpAddr>,
}

impl Pinned {
    pub(crate) fn new(target: &Target, resolved: Vec<IpAddr>) -> Self {
        match target {
            Target::Ip(ip) => Self {
                host: None,
                addrs: vec![*ip],
            },
            Target::Name(name) => Self {
                host: Some(name.clone()),
                addrs: resolved,
            },
        }
    }
}

/// Send a GET to `url`, connecting only to `pinned` addresses.
pub(crate) async fn send(
    url: &Url,
    pinned: &Pinned,
    cfg: &FetchConfig,
    remaining: Duration,
) -> Result<Response, FetchError> {
    let client = client(pinned, cfg, remaining)?;
    let accept = HeaderValue::from_static("application/json, application/a2a+json");
    Ok(client
        .get(url.clone())
        .header(ACCEPT, accept)
        .send()
        .await?)
}

fn client(pinned: &Pinned, cfg: &FetchConfig, remaining: Duration) -> Result<Client, FetchError> {
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(redirect::Policy::none())
        .referer(false)
        .https_only(!cfg.escapes.allow_http)
        .connect_timeout(cfg.connect_timeout)
        .timeout(remaining)
        .user_agent(cfg.user_agent.clone());
    if let Some(host) = &pinned.host {
        // Port 0 means "use the URL's port".
        let socks: Vec<SocketAddr> = pinned
            .addrs
            .iter()
            .map(|ip| SocketAddr::new(*ip, 0))
            .collect();
        builder = builder.resolve_to_addrs(host, &socks);
    }
    builder.build().map_err(FetchError::from)
}
