//! agentvetted's card, origin and content checks, built for the browser.
//!
//! The page fetches the card itself (so the browser's own network rules
//! apply) and passes the text here with the URLs it asked for and got.
//! Card signatures are not checked here: that needs the key fetches the
//! CLI does.
#![warn(missing_docs)]

mod report;

pub use report::{Input, WebReport, inspect};

use wasm_bindgen::prelude::wasm_bindgen;

/// Check a card and return the report as JSON. `requested` and `fetched`
/// are the URL the page asked for and the one the body came from (empty for
/// pasted text); `domains` are claimed domains separated by spaces or
/// commas; `now_ms` is the current time from `Date.now()`.
#[wasm_bindgen(js_name = checkCard)]
#[must_use]
pub fn check_card(
    text: &str,
    requested: &str,
    fetched: &str,
    domains: &str,
    now_ms: f64,
) -> String {
    let input = Input {
        text,
        requested,
        fetched,
        domains,
        now_ms,
    };
    let json = match inspect(&input) {
        Ok(report) => serde_json::to_string(&report),
        Err(error) => serde_json::to_string(&serde_json::json!({
            "outcome": "error",
            "error": error,
        })),
    };
    json.unwrap_or_default()
}

/// The agentvetted version this build came from.
#[wasm_bindgen]
#[must_use]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}
