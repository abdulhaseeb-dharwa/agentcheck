//! Errors reading a vendor's range list.

/// Why a range list could not be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RangeListError {
    /// The list is larger than [`crate::MAX_LIST_BYTES`].
    #[error("range list is {0} bytes, more than the {max} allowed", max = crate::MAX_LIST_BYTES)]
    TooBig(usize),
    /// Not JSON in the `{"prefixes": [...]}` shape.
    #[error("range list is not valid: {0}")]
    Json(String),
    /// More than [`crate::MAX_PREFIXES`] prefixes.
    #[error("range list has {0} prefixes, more than the {max} allowed", max = crate::MAX_PREFIXES)]
    TooManyPrefixes(usize),
    /// The list has no prefixes.
    #[error("range list has no prefixes")]
    Empty,
    /// No known agent of that name has a range list URL.
    #[error("no range list URL for agent {0}")]
    NoListUrl(String),
    /// A prefix is not valid CIDR, or is too broad to be one vendor's.
    #[error("range list entry {index}: {why}")]
    Prefix {
        /// Position of the entry, from 1.
        index: usize,
        /// What is wrong with it.
        why: String,
    },
}
