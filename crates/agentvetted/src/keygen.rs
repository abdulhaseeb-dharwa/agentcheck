//! The `keygen` command: make an agent's Ed25519 key pair.

use crate::args::KeygenArgs;
use crate::{exit, output};
use agentvetted_client::AgentKey;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

/// Write a new private key to `args.out` and say what to do next. The
/// private key is never printed.
pub fn run(args: &KeygenArgs) -> u8 {
    let key = match AgentKey::generate() {
        Ok(key) => key,
        Err(e) => return output::fatal(&e.to_string()),
    };
    let path = &args.out;
    if let Err(e) = write_private(path, key.private_jwk().as_bytes()) {
        return output::fatal(&format!("cannot write {}: {e}", path.display()));
    }
    let mut out = anstream::stdout();
    let shown = path.display();
    let _ = writeln!(out, "wrote private key {shown} (key id {})", key.keyid());
    let _ = writeln!(out, "keep it secret: don't commit, share or upload it");
    let _ = writeln!(out, "next: agentvetted publish --key {shown} --out public");
    exit::OK
}

/// Create `path` (never replacing a file) readable only by its owner where
/// the platform allows, and write `bytes` to it.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}
