//! One shared Tokio runtime for the blocking calls Python makes.

use pyo3::PyResult;
use pyo3::exceptions::PyRuntimeError;
use std::future::Future;
use std::sync::OnceLock;
use tokio::runtime::{Builder, Runtime};

static RUNTIME: OnceLock<Option<Runtime>> = OnceLock::new();

/// Run `work` to completion on the shared runtime.
pub fn block_on<F: Future>(work: F) -> PyResult<F::Output> {
    let runtime = RUNTIME.get_or_init(|| Builder::new_multi_thread().enable_all().build().ok());
    let runtime = runtime
        .as_ref()
        .ok_or_else(|| PyRuntimeError::new_err("could not start the async runtime"))?;
    Ok(runtime.block_on(work))
}
