//! The claim check as the Python `Verifier` sets it up.

use crate::request::value_error;
use agentvetted_inspect::claim::ClaimChecker;
use pyo3::PyResult;
use std::collections::HashMap;
use time::OffsetDateTime;

/// A claim checker: lists fetched as needed, or only `ranges` (agent name
/// to list JSON) when given; reverse DNS unless turned off.
pub fn checker(
    ranges: Option<HashMap<String, String>>,
    reverse_dns: bool,
) -> PyResult<ClaimChecker> {
    let mut checker = ClaimChecker::new();
    if let Some(ranges) = ranges {
        checker = checker.without_list_fetch();
        let now = OffsetDateTime::now_utc();
        for (agent, list) in ranges {
            checker = checker
                .with_list(&agent, list.as_bytes(), now)
                .map_err(value_error)?;
        }
    }
    if !reverse_dns {
        checker = checker.without_reverse_dns();
    }
    Ok(checker)
}
