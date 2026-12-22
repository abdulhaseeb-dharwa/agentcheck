//! The signed demo agent gets in; unsigned and replayed requests do not.
#![allow(clippy::unwrap_used)]

use agentvetted_example_axum::{app, demo_client, demo_signer};
use http::StatusCode;

/// Start the example on a free port and return its `/rooms` URL.
async fn serve() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let router = app(&addr).unwrap();
    let router = router.into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, router).await });
    format!("http://{addr}/rooms")
}

#[tokio::test]
async fn signed_agent_is_let_in() {
    let url = serve().await;
    let res = demo_client().unwrap().get(&url).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.text().await.unwrap();
    assert!(body.contains(r#""decision":"allow""#), "{body}");
    assert!(body.contains(r#""status":"verified""#), "{body}");
    assert!(body.contains(r#""rating":"verified""#), "{body}");
}

#[tokio::test]
async fn unsigned_request_is_refused() {
    let url = serve().await;
    let res = reqwest::get(&url).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn replayed_signature_is_refused() {
    let url = serve().await;
    let mut head = http::Request::get(&url).body(()).unwrap();
    agentvetted_client::sign(&mut head, &demo_signer().unwrap()).unwrap();
    let client = reqwest::Client::new();
    let send = || client.get(&url).headers(head.headers().clone()).send();
    assert_eq!(send().await.unwrap().status(), StatusCode::OK);
    assert_eq!(send().await.unwrap().status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn signature_for_another_path_is_refused() {
    let url = serve().await;
    let mut head = http::Request::get(url.replace("/rooms", "/other"))
        .body(())
        .unwrap();
    agentvetted_client::sign(&mut head, &demo_signer().unwrap()).unwrap();
    let res = reqwest::Client::new()
        .get(&url)
        .headers(head.headers().clone())
        .send();
    assert_eq!(res.await.unwrap().status(), StatusCode::FORBIDDEN);
}
