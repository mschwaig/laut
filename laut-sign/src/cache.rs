//! Remote signature caches, shared by signer and verifier: cache URL
//! parsing, the `traces/<input_hash>` layout and its
//! `{ "signatures": [...] }` document.
//!
//! `http(s)://` caches are uploaded to by [`crate::http_cache`]. `file://`
//! directories in the same layout (e.g. a copied cache) are read-only
//! sources for verification. A host's own signatures go to
//! [`crate::trace_db`] instead.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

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

pub fn traces_dir(cache_dir: &Path) -> PathBuf {
    cache_dir.join("traces")
}

/// Read `<cache_dir>/traces/<input_hash>`, or `None` if there is none.
pub fn read_file_traces(cache_dir: &Path, input_hash: &str) -> Result<Option<Vec<u8>>, Error> {
    match fs::read(traces_dir(cache_dir).join(input_hash)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// The signatures in a traces document; none if it is malformed.
pub fn parse_signatures(body: &[u8]) -> Vec<String> {
    let doc: Option<Value> = serde_json::from_slice(body).ok();
    doc.as_ref()
        .and_then(|d| d.get("signatures"))
        .and_then(|s| s.as_array())
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().map(str::to_owned))
        .collect()
}

/// Add `signature` to an existing traces document (or start a new one).
/// Returns the new document body, or `None` if the signature is already there.
pub(crate) fn merge_signature(existing: Option<Value>, signature: &str) -> Option<String> {
    let mut signatures = match existing {
        Some(Value::Object(mut doc)) => match doc.remove("signatures") {
            Some(Value::Array(sigs)) => sigs,
            _ => Vec::new(),
        },
        _ => Vec::new(),
    };
    if signatures.iter().any(|s| s.as_str() == Some(signature)) {
        return None;
    }
    signatures.push(Value::String(signature.to_owned()));
    Some(json!({ "signatures": signatures }).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_appends_and_dedups() {
        let doc = merge_signature(None, "a").unwrap();
        let doc = merge_signature(Some(serde_json::from_str(&doc).unwrap()), "b").unwrap();
        let parsed: Value = serde_json::from_str(&doc).unwrap();
        assert_eq!(parsed, json!({ "signatures": ["a", "b"] }));
        assert!(merge_signature(Some(parsed), "a").is_none());
    }

    #[test]
    fn rejects_unknown_scheme() {
        assert!(matches!(parse_cache_url("s3://bucket"), Err(Error::UnsupportedUrl(_))));
    }
}
