//! Captured `.http` requests: what parses and what is refused.
#![allow(clippy::unwrap_used)]

use agentvetted_sig::request::{MAX_REQUEST_BYTES, authority, parse_request};

#[test]
fn origin_form_with_host_parses() {
    let req =
        parse_request(b"\nGET /a?b=1 HTTP/1.1\nHost: Shop.Example:443\nX-A: 1\n\nbody").unwrap();
    assert_eq!(req.method(), "GET");
    assert_eq!(req.uri().path(), "/a");
    assert_eq!(authority(&req).as_deref(), Some("shop.example"));
    assert_eq!(req.body(), b"body");
}

#[test]
fn absolute_form_needs_no_host() {
    let req = parse_request(b"GET https://shop.example:8443/x HTTP/1.1\r\n\r\n").unwrap();
    assert_eq!(authority(&req).as_deref(), Some("shop.example:8443"));
}

#[test]
fn bad_requests_are_refused() {
    let big = vec![b'a'; MAX_REQUEST_BYTES + 1];
    let headers = "X-A: 1\n".repeat(101);
    let many = format!("GET / HTTP/1.1\nHost: a\n{headers}\n");
    for bad in [
        &b""[..],
        b"GET / HTTP/1.1\n\n",
        b"GET\nHost: a\n\n",
        b"GET / FTP/1.0\nHost: a\n\n",
        b"GET / HTTP/1.1\nHost a\n\n",
        b"GET / HTTP/1.1\nHost: a\n folded\n\n",
        b"GET / HTTP/1.1\nHost: \xff\n\n",
        &big,
        many.as_bytes(),
    ] {
        assert!(
            parse_request(bad).is_err(),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
}
