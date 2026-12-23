//! Corpus run: every card must be checked without a panic.
//!
//! Checks `tests/fixtures/` always, and any directory named in the
//! `AGENTVETTED_CORPUS` environment variable (for the public-card corpus).
#![allow(clippy::unwrap_used)]

use agentvetted_card::check;
use std::path::{Path, PathBuf};

fn json_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    files
}

fn run_dir(dir: &Path) -> usize {
    let files = json_files(dir);
    for path in &files {
        let bytes = std::fs::read(path).unwrap();
        let report = std::panic::catch_unwind(|| check(&bytes, None));
        assert!(report.is_ok(), "panic on {}", path.display());
    }
    files.len()
}

#[test]
fn fixtures_never_panic() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    assert!(run_dir(&dir) >= 6);
}

#[test]
fn external_corpus_never_panics() {
    let Some(dir) = std::env::var_os("AGENTVETTED_CORPUS") else {
        return;
    };
    let n = run_dir(Path::new(&dir));
    eprintln!("checked {n} cards from the external corpus");
}
