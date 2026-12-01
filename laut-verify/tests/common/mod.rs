//! Fixture paths shared by the integration tests.

use std::path::PathBuf;

/// `<repo-root>/tests/data`.
pub fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("tests")
        .join("data")
}

/// The fixture traces, one `{"signatures": [...]}` file per input hash.
pub fn signatures_dir() -> PathBuf {
    data_dir().join("traces").join("signatures")
}

/// The fixture corpus is laid out as `<data>/traces/signatures/<hash>`, but
/// caches are `<root>/traces/<hash>`. Build a tiny tree that satisfies that
/// layout with a symlink, so the fixtures stay untouched.
pub fn fixture_cache_root() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let traces = dir.path().join("traces");
    std::os::unix::fs::symlink(signatures_dir(), &traces).expect("symlink fixtures");
    dir
}
