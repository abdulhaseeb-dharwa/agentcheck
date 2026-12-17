//! Build a body-less `http::Request` from what Python hands over.

use http::Request;
use pyo3::PyResult;
use pyo3::exceptions::PyValueError;

/// The request line and headers, as `(name, value)` pairs.
pub fn head(method: &str, url: &str, headers: &[(String, String)]) -> PyResult<Request<()>> {
    let mut builder = Request::builder().method(method).uri(url);
    for (name, value) in headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder
        .body(())
        .map_err(|e| PyValueError::new_err(format!("bad request: {e}")))
}

/// A Python `ValueError` carrying `err`'s message.
pub fn value_error(err: impl std::fmt::Display) -> pyo3::PyErr {
    PyValueError::new_err(err.to_string())
}
