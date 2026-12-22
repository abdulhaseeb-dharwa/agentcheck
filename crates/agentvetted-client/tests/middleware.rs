//! The reqwest middleware signs by default and only skips signing when told.
#![allow(clippy::unwrap_used)]

use agentvetted_client::{AgentMiddleware, Signer};
use reqwest_middleware::ClientBuilder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn signer() -> Signer {
    Signer::new([4; 32], "https://agent.example".parse().unwrap()).unwrap()
}

/// Send one GET through `middleware` and return the request head the
/// server saw, lowercased.
async fn seen(middleware: AgentMiddleware) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/rooms", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 8192];
        let n = socket.read(&mut buf).await.unwrap();
        let reply = b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n";
        socket.write_all(reply).await.unwrap();
        String::from_utf8_lossy(&buf[..n]).to_lowercase()
    });
    let client = ClientBuilder::new(reqwest::Client::new())
        .with(middleware)
        .build();
    client.get(&url).send().await.unwrap();
    server.await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_middleware_signs_every_request() {
    let head = seen(AgentMiddleware::new(signer())).await;
    assert!(
        head.contains("signature-agent: sig1=\"https://agent.example/\""),
        "{head}"
    );
    assert!(head.contains("signature-input: sig1="), "{head}");
    assert!(head.contains("tag=\"web-bot-auth\""), "{head}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsigned_middleware_sends_no_signature() {
    let head = seen(AgentMiddleware::unsigned()).await;
    assert!(!head.contains("signature"), "{head}");
}
