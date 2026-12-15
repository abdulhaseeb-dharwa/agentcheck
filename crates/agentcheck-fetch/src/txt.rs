//! DNS TXT lookups, used for origin proofs.

use crate::error::FetchError;
use crate::resolve::{SystemResolver, dns_err};
use hickory_resolver::proto::rr::{RData, RecordType};

/// Most TXT records read for one name.
const MAX_RECORDS: usize = 32;

impl SystemResolver {
    /// The TXT records at `name`, each record's strings joined. Names are
    /// queried as absolute, so no search domain is appended.
    ///
    /// # Errors
    /// When the lookup fails, including when the name has no TXT records.
    pub async fn txt(&self, name: &str) -> Result<Vec<String>, FetchError> {
        let fqdn = format!("{}.", name.trim_end_matches('.'));
        let lookup = self
            .0
            .lookup(fqdn.as_str(), RecordType::TXT)
            .await
            .map_err(|e| dns_err(name, &e))?;
        let records = lookup.answers().iter().filter_map(|r| match &r.data {
            RData::TXT(txt) => Some(
                txt.txt_data
                    .iter()
                    .map(|s| String::from_utf8_lossy(s))
                    .collect(),
            ),
            _ => None,
        });
        Ok(records.take(MAX_RECORDS).collect())
    }
}
