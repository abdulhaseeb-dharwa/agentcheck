//! Response checks: content type and a streamed, capped body read.

use crate::error::FetchError;
use reqwest::Response;
use reqwest::header::{CONTENT_LENGTH, CONTENT_TYPE};

/// Media types accepted for an Agent Card.
const ALLOWED_TYPES: &[&str] = &["application/json", "application/a2a+json"];

/// The media type, lowercased and without parameters, if it is allowed.
pub(crate) fn check_content_type(resp: &Response) -> Result<String, FetchError> {
    let raw = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let essence = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if ALLOWED_TYPES.contains(&essence.as_str()) {
        Ok(essence)
    } else {
        Err(FetchError::ContentType(raw.to_owned()))
    }
}

/// Read the body, refusing anything over `cap` bytes without buffering it.
pub(crate) async fn read_capped(mut resp: Response, cap: usize) -> Result<Vec<u8>, FetchError> {
    if declared_length(&resp).is_some_and(|len| len > cap as u64) {
        return Err(FetchError::BodyTooLarge(cap));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body.len() + chunk.len() > cap {
            return Err(FetchError::BodyTooLarge(cap));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn declared_length(resp: &Response) -> Option<u64> {
    resp.headers()
        .get(CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}
