//! Test helpers: a scripted resolver and a tiny HTTP/1.1 server.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use agentvetted_fetch::{FetchConfig, Fetcher, Resolve, ResolveFuture};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Answers per host, one list per call; the last answer repeats.
#[derive(Default)]
pub struct ScriptedResolver {
    answers: HashMap<String, Vec<Vec<IpAddr>>>,
    pub calls: AtomicUsize,
}

impl ScriptedResolver {
    pub fn with(mut self, host: &str, answers: &[&[&str]]) -> Self {
        let parsed = answers
            .iter()
            .map(|a| a.iter().map(|s| s.parse().unwrap()).collect())
            .collect();
        self.answers.insert(host.to_owned(), parsed);
        self
    }
}

impl Resolve for ScriptedResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> ResolveFuture<'a> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        let answer = self
            .answers
            .get(host)
            .map(|list| list[n.min(list.len() - 1)].clone());
        Box::pin(async move { answer.ok_or_else(|| "NXDOMAIN".to_owned()) })
    }
}

/// A canned response.
#[derive(Clone)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub delay_ms: u64,
}

impl Reply {
    pub fn json(body: &str) -> Self {
        Self::new(200)
            .header("Content-Type", "application/json")
            .body(body.as_bytes())
    }
    pub fn new(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
            delay_ms: 0,
        }
    }
    pub fn header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.to_owned(), v.to_owned()));
        self
    }
    pub fn body(mut self, b: &[u8]) -> Self {
        self.body = b.to_vec();
        self
    }
    pub fn redirect(to: &str) -> Self {
        Self::new(302).header("Location", to)
    }
}

/// Requests seen by the server, as raw header blocks.
pub type Seen = Arc<Mutex<Vec<String>>>;

/// Serve `routes` (path -> reply) on 127.0.0.1; returns the port.
pub async fn serve(routes: Vec<(&'static str, Reply)>) -> (u16, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let routes: Arc<HashMap<_, _>> = Arc::new(routes.into_iter().collect());
    let seen: Seen = Arc::default();
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            tokio::spawn(handle(sock, routes.clone(), log.clone()));
        }
    });
    (port, seen)
}

async fn handle(mut sock: tokio::net::TcpStream, routes: Arc<HashMap<&str, Reply>>, seen: Seen) {
    let head = read_head(&mut sock).await;
    let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
    seen.lock().unwrap().push(head);
    let reply = routes
        .get(path.as_str())
        .cloned()
        .unwrap_or_else(|| Reply::new(404));
    tokio::time::sleep(std::time::Duration::from_millis(reply.delay_ms)).await;
    let mut out = format!("HTTP/1.1 {} X\r\nConnection: close\r\n", reply.status);
    for (k, v) in &reply.headers {
        out.extend([k.as_str(), ": ", v.as_str(), "\r\n"]);
    }
    out.push_str("\r\n");
    let _ = sock.write_all(out.as_bytes()).await;
    let _ = sock.write_all(&reply.body).await;
    let _ = sock.shutdown().await;
}

async fn read_head(sock: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") && sock.read(&mut byte).await.unwrap_or(0) == 1 {
        buf.push(byte[0]);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// A fetcher for local tests: loopback and plain HTTP allowed, nothing else.
pub fn local_fetcher(cfg: FetchConfig, resolver: Arc<ScriptedResolver>) -> Fetcher {
    Fetcher::with_resolver(cfg.danger_allow_loopback().danger_allow_http(), resolver)
}

/// "card.test" resolves to loopback.
pub fn loopback_resolver() -> Arc<ScriptedResolver> {
    Arc::new(ScriptedResolver::default().with("card.test", &[&["127.0.0.1"]]))
}

/// Default config with one change.
pub fn cfg(change: impl FnOnce(&mut FetchConfig)) -> FetchConfig {
    let mut c = FetchConfig::default();
    change(&mut c);
    c
}
