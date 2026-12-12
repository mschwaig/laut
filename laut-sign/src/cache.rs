//! Remote signature caches, shared by signer and verifier: cache URL parsing,
//! the scheme-qualified `laut/<scheme>/<input_hash>` layout, and JSON Lines
//! bundle collections (one Sigstore Bundle v0.3 JSON object per line).
//!
//! `http(s)://` caches are uploaded to by [`crate::http_cache`]. `file://`
//! directories in the same layout (e.g. a copied cache) are read-only
//! sources for verification. A host's own signatures go to
//! [`crate::trace_db`] instead.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::attestation;

/// Top-level directory inside binary caches holding laut signature collections.
pub const CACHE_PREFIX: &str = "laut";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unsupported cache URL {0:?} (expected http://, https://, or file://)")]
    UnsupportedUrl(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Http(#[from] crate::http_cache::Error),
}

/// A parsed cache URL. Deserializes from its URL string.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "String")]
pub enum CacheTransport {
    /// Canonical base URL, see [`crate::http_cache::parse_http_cache_url`].
    Http(String),
    File(PathBuf),
}

impl TryFrom<String> for CacheTransport {
    type Error = Error;
    fn try_from(url: String) -> Result<Self, Error> {
        parse_cache_url(&url)
    }
}

/// Unknown schemes are an error — silently skipping them hides misconfiguration.
pub fn parse_cache_url(url: &str) -> Result<CacheTransport, Error> {
    if url.starts_with("http://") || url.starts_with("https://") {
        Ok(CacheTransport::Http(crate::http_cache::parse_http_cache_url(url)?))
    } else if let Some(rest) = url.strip_prefix("file://") {
        Ok(CacheTransport::File(PathBuf::from(rest)))
    } else {
        Err(Error::UnsupportedUrl(url.to_owned()))
    }
}

/// Cache-relative collection directory for an input identity scheme.
pub fn trace_directory(input_scheme: &str) -> String {
    format!("{CACHE_PREFIX}/{input_scheme}")
}

/// Cache-relative object path for an input identity under `input_scheme`.
pub fn trace_path(input_scheme: &str, input_hash: &str) -> String {
    format!("{}/{input_hash}", trace_directory(input_scheme))
}

/// Local directory holding signature collections for `input_scheme`.
pub fn traces_dir_for_scheme(cache_dir: &Path, input_scheme: &str) -> PathBuf {
    cache_dir.join(CACHE_PREFIX).join(input_scheme)
}

/// Local directory holding Nix resolved-input trace collections.
pub fn traces_dir(cache_dir: &Path) -> PathBuf {
    traces_dir_for_scheme(cache_dir, attestation::NIX_RESOLVED_INPUT)
}

/// Read `<cache_dir>/laut/<scheme>/<input_hash>`, or `None` if there is none.
pub fn read_file_traces_for_scheme(
    cache_dir: &Path,
    input_scheme: &str,
    input_hash: &str,
) -> Result<Option<Vec<u8>>, Error> {
    match fs::read(traces_dir_for_scheme(cache_dir, input_scheme).join(input_hash)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Read `<cache_dir>/laut/nix-ca-rdrv/<input_hash>`, or `None` if there is none.
pub fn read_file_traces(cache_dir: &Path, input_hash: &str) -> Result<Option<Vec<u8>>, Error> {
    read_file_traces_for_scheme(cache_dir, attestation::NIX_RESOLVED_INPUT, input_hash)
}

/// Split a JSON Lines bundle collection into individual non-empty bundle lines.
/// Returns empty if `body` is not valid UTF-8.
pub fn parse_signatures(body: &[u8]) -> Vec<String> {
    let Ok(text) = std::str::from_utf8(body) else {
        return Vec::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_paths_are_scheme_qualified() {
        assert_eq!(
            trace_directory(attestation::NIX_RESOLVED_INPUT),
            "laut/nix-ca-rdrv"
        );
        assert_eq!(
            trace_path(attestation::NIX_RESOLVED_INPUT, "hash"),
            "laut/nix-ca-rdrv/hash"
        );
        assert_eq!(
            trace_path(attestation::NIX_IA_DRV_MODULO, "hash"),
            "laut/nix-ia-drv-modulo/hash"
        );
        assert_eq!(
            trace_path("another-input", "hash"),
            "laut/another-input/hash"
        );
    }

    #[test]
    fn parses_jsonl_bundles() {
        let sigs = parse_signatures(b"{\"a\":1}\n\n  {\"b\":2}  \n");
        assert_eq!(sigs, vec!["{\"a\":1}", "{\"b\":2}"]);
        assert!(parse_signatures(&[0xff, 0xfe]).is_empty());
    }

    #[test]
    fn rejects_unknown_scheme() {
        assert!(matches!(
            parse_cache_url("s3://bucket"),
            Err(Error::UnsupportedUrl(_))
        ));
    }
}
