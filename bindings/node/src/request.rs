//! Build a body-less `http::Request` from what JavaScript hands over.

use http::Request;
use napi::{Error, Status};

/// The request line and headers, as `[name, value]` pairs.
pub fn head(method: &str, url: &str, headers: &[Vec<String>]) -> napi::Result<Request<()>> {
    let mut builder = Request::builder().method(method).uri(url);
    for pair in headers {
        let [name, value] = pair.as_slice() else {
            return Err(invalid("each header must be a [name, value] pair"));
        };
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder
        .body(())
        .map_err(|e| invalid(format!("bad request: {e}")))
}

/// A JavaScript error with code `InvalidArg`, carrying `err`'s message.
pub fn invalid(err: impl std::fmt::Display) -> Error {
    Error::new(Status::InvalidArg, err.to_string())
}
