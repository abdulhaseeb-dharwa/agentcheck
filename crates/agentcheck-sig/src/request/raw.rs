//! Parse a captured HTTP/1.1 request (an `.http` file) into an `http::Request`.

use crate::error::{SigError, clip};
use http::Request;

/// Largest captured request accepted, head and body together.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 100;

/// Parse `bytes` as one HTTP/1.1 request: a request line, header lines and
/// an optional body after a blank line. CRLF and bare LF line ends are both
/// accepted. The target may be origin-form (`/path`, with a `Host` header)
/// or absolute-form (`https://host/path`).
///
/// # Errors
///
/// [`SigError::Request`] when the request is too big, is not UTF-8 in its
/// head, or does not follow the shape above.
pub fn parse_request(bytes: &[u8]) -> Result<Request<Vec<u8>>, SigError> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(bad(format!(
            "request is larger than {MAX_REQUEST_BYTES} bytes"
        )));
    }
    let (head, body) = split(bytes);
    let head = std::str::from_utf8(head).map_err(|_| bad("request head is not utf-8"))?;
    let mut lines = head
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .skip_while(|l| l.is_empty());
    let first = lines.next().ok_or_else(|| bad("request is empty"))?;
    let mut builder = request_line(first)?;
    let mut count = 0;
    for line in lines {
        count += 1;
        if count > MAX_HEADERS {
            return Err(bad(format!("more than {MAX_HEADERS} header lines")));
        }
        let (name, value) = header_line(line)?;
        builder = builder.header(name, value);
    }
    let req = builder
        .body(body.to_vec())
        .map_err(|e| bad(e.to_string()))?;
    if req.uri().authority().is_none() && !req.headers().contains_key(http::header::HOST) {
        return Err(bad("request has no Host header and no absolute target"));
    }
    Ok(req)
}

fn split(bytes: &[u8]) -> (&[u8], &[u8]) {
    for (sep, len) in [(&b"\r\n\r\n"[..], 4), (&b"\n\n"[..], 2)] {
        if let Some(at) = bytes.windows(len).position(|w| w == sep) {
            return (&bytes[..at], &bytes[at + len..]);
        }
    }
    (bytes, &[])
}

fn request_line(line: &str) -> Result<http::request::Builder, SigError> {
    let mut parts = line.split_ascii_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return Err(bad(format!("bad request line `{}`", clip(line))));
    };
    if parts.next().is_some_and(|v| !v.starts_with("HTTP/")) || parts.next().is_some() {
        return Err(bad(format!("bad request line `{}`", clip(line))));
    }
    Ok(Request::builder().method(method).uri(target))
}

fn header_line(line: &str) -> Result<(&str, &str), SigError> {
    if line.starts_with([' ', '\t']) {
        return Err(bad("folded header lines are not supported"));
    }
    let (name, value) = line
        .split_once(':')
        .ok_or_else(|| bad(format!("bad header line `{}`", clip(line))))?;
    Ok((name.trim(), value.trim()))
}

fn bad(why: impl Into<String>) -> SigError {
    SigError::Request(why.into())
}
