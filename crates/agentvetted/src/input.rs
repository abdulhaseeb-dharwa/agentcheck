//! Loading card bytes from a URL (through the safe fetcher) or a file.

use agentvetted_fetch::{FetchConfig, Fetcher};
use serde::Serialize;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Where the card comes from.
#[derive(Debug, Clone)]
pub enum Source {
    /// Fetched over HTTPS.
    Url(String),
    /// Read from disk.
    File(PathBuf),
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::Url(url) => f.write_str(url),
            Source::File(path) => write!(f, "{}", path.display()),
        }
    }
}

/// How the bytes were obtained, for the report.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Origin {
    /// Fetched.
    Url {
        /// URL after redirects.
        final_url: String,
        /// URLs that redirected, in order.
        redirects: Vec<String>,
        /// Address the body came from.
        peer: Option<String>,
        /// Media type of the response.
        content_type: String,
    },
    /// Read from a file.
    File,
}

/// Card bytes plus where they came from.
pub struct Loaded {
    pub bytes: Vec<u8>,
    pub origin: Origin,
}

/// Load the card. Files are capped at the same size as fetched bodies.
pub async fn load(source: &Source, redirects: u8) -> Result<Loaded, Box<dyn std::error::Error>> {
    match source {
        Source::File(path) => load_file(path),
        Source::Url(url) => load_url(url, redirects).await,
    }
}

fn load_file(path: &Path) -> Result<Loaded, Box<dyn std::error::Error>> {
    let bytes = read_capped(path, FetchConfig::default().max_body_bytes)?;
    Ok(Loaded {
        bytes,
        origin: Origin::File,
    })
}

/// Read a file, failing if it is larger than `cap` bytes.
pub fn read_capped(path: &Path, cap: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(cap as u64 + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > cap {
        return Err(format!("{}: larger than {cap} bytes", path.display()));
    }
    Ok(bytes)
}

async fn load_url(url: &str, redirects: u8) -> Result<Loaded, Box<dyn std::error::Error>> {
    let config = FetchConfig::default().with_max_redirects(redirects);
    let fetched = Fetcher::new(config)?.fetch(url).await?;
    let origin = Origin::Url {
        final_url: fetched.url.to_string(),
        redirects: fetched.redirects.iter().map(ToString::to_string).collect(),
        peer: fetched.peer.map(|ip| ip.to_string()),
        content_type: fetched.content_type,
    };
    Ok(Loaded {
        bytes: fetched.body,
        origin,
    })
}
