//! The `agentvetted._native` Python extension. The Python package in
//! `python/agentvetted` wraps it for `FastAPI` and `httpx`.

mod checker;
mod claims;
mod request;
mod runtime;
mod signer;
mod verifier;

use pyo3::prelude::*;

#[pymodule]
#[pyo3(name = "_native")]
fn native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<verifier::Verifier>()?;
    m.add_class::<signer::Signer>()?;
    m.add_class::<checker::CardChecker>()?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
