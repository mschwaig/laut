//! Fixture paths shared by the integration tests.

use std::path::PathBuf;

use laut_sign::attestation;

/// `<repo-root>/tests/data`.
pub fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("tests")
        .join("data")
}

/// The fixture traces, one JSON Lines Sigstore v0.3 bundle collection per input hash.
pub fn signatures_dir() -> PathBuf {
    data_dir()
        .join("traces")
        .join(attestation::NIX_RESOLVED_INPUT)
}

/// The fixture corpus lives at `<data>/traces/<scheme>/<hash>`; symlink
/// `<root>/laut` to `<data>/traces` so the runtime cache layout
/// `<root>/laut/<scheme>/<hash>` is exercised without moving the 157 fixtures.
pub fn fixture_cache_root() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let laut = dir.path().join(laut_sign::cache::CACHE_PREFIX);
    std::os::unix::fs::symlink(data_dir().join("traces"), &laut).expect("symlink fixtures");
    dir
}
