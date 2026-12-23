//! Reading key sets from disk.

use agentvetted_inspect::keys::MAX_KEY_BYTES;
use std::path::Path;

/// Read a key set file, capped at [`MAX_KEY_BYTES`].
pub fn read(path: &Path) -> Result<Vec<u8>, String> {
    crate::input::read_capped(path, MAX_KEY_BYTES)
}
