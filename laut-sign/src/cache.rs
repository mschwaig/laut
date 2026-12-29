//! Remote signature caches, shared by signer and verifier: cache URL parsing,
//! the scheme-qualified `laut/<scheme>/<input_hash>` layout, and versioned JSON collections.
//!
//! `http(s)://` caches are uploaded to by [`crate::http_cache`]. `file://`
//! directories in the same layout (e.g. a copied cache) are read-only
//! sources for verification. A host's own signatures go to
//! [`crate::trace_db`] instead.

use crate::dsse;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Use the project name so users browsing a shared Nix cache can identify laut’s data.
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
        Ok(CacheTransport::Http(
            crate::http_cache::parse_http_cache_url(url)?,
        ))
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
    traces_dir_for_scheme(cache_dir, crate::statement::NIX_RESOLVED_INPUT)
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
    read_file_traces_for_scheme(cache_dir, crate::statement::NIX_RESOLVED_INPUT, input_hash)
}

pub(crate) type Nars = BTreeMap<String, Vec<Value>>;

/// Field order lets streaming clients read the download index before provenance.
/// Envelope objects are opaque here: a cache can contain other signers' profiles.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Collection {
    version: u8,
    pub(crate) nars: Nars,
    #[serde(skip_serializing_if = "Option::is_none")]
    outputs: Option<serde_json::Map<String, Value>>,
    pub provenance: Vec<Value>,
}

impl Collection {
    pub(crate) fn empty() -> Self {
        Self {
            version: 1,
            nars: Nars::new(),
            outputs: None,
            provenance: Vec::new(),
        }
    }

    pub fn parse(body: &[u8]) -> Result<Self, dsse::Error> {
        if body.len() as u64 > dsse::MAX_OBJECT_BYTES {
            return Err(dsse::Error::Invalid("cache collection too large"));
        }
        Self::from_value(dsse::parse_json(body)?)
    }

    pub fn from_value(doc: Value) -> Result<Self, dsse::Error> {
        if !doc.is_object() || doc.get("outputs").is_some_and(|v| !v.is_object()) {
            return Err(dsse::Error::Invalid("invalid cache collection"));
        }
        let collection: Self = serde_json::from_value(doc)?;
        if collection.version != 1
            || (collection.outputs.is_some() && !collection.provenance.is_empty())
            || !collection.provenance.iter().all(Value::is_object)
        {
            return Err(dsse::Error::Invalid("invalid cache collection"));
        }
        for (hash, files) in &collection.nars {
            if hash.len() != 64
                || data_encoding::HEXLOWER.decode(hash.as_bytes()).is_err()
                || files.is_empty()
                || files
                    .iter()
                    .any(|f| !f["url"].is_string() || !f["compression"].is_string())
            {
                return Err(dsse::Error::Invalid("invalid NAR index"));
            }
        }
        Ok(collection)
    }

    /// Refresh a URL in place, keeping the cache's preferred formats first.
    pub(crate) fn merge(&mut self, nars: &Nars, envelope: &Value) -> bool {
        let mut changed = false;
        for (hash, additions) in nars {
            let files = self.nars.entry(hash.clone()).or_default();
            for file in additions {
                if let Some(old) = files.iter_mut().find(|old| old["url"] == file["url"]) {
                    if old != file {
                        *old = file.clone();
                        changed = true;
                    }
                } else {
                    files.push(file.clone());
                    changed = true;
                }
            }
        }
        if !self.provenance.contains(envelope) {
            // An explicit output map is only valid for unattested collections.
            self.outputs = None;
            self.provenance.push(envelope.clone());
            changed = true;
        }
        changed
    }
}

/// Only provenance enters verification. A malformed cache object is a miss.
pub fn parse_signatures(body: &[u8]) -> Vec<String> {
    Collection::parse(body)
        .map(|c| c.provenance.into_iter().map(|v| v.to_string()).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_paths_are_scheme_qualified() {
        assert_eq!(
            trace_directory(crate::statement::NIX_RESOLVED_INPUT),
            "laut/nix-ca-rdrv"
        );
        assert_eq!(
            trace_path(crate::statement::NIX_RESOLVED_INPUT, "hash"),
            "laut/nix-ca-rdrv/hash"
        );
        assert_eq!(
            trace_path("another-input", "hash"),
            "laut/another-input/hash"
        );
    }

    #[test]
    fn only_provenance_supplies_envelopes() {
        let body = br#"{"version":1,"nars":{},"provenance":[{"a":1},{"b":2}]}"#;
        assert_eq!(parse_signatures(body), vec![r#"{"a":1}"#, r#"{"b":2}"#]);
        for invalid in [
            r#"{"version":2,"nars":{},"provenance":[]}"#,
            r#"{"version":1,"nars":{},"provenance":[{"a":1,"a":2}]}"#,
            r#"{"version":1,"nars":{},"outputs":{},"provenance":[{}]}"#,
            r#"{"version":1,"nars":{"bad":[]},"provenance":[]}"#,
        ] {
            assert!(Collection::parse(invalid.as_bytes()).is_err());
        }
    }

    #[test]
    fn publishing_preserves_preference_and_refreshes_downloads_even_for_known_envelopes() {
        let hash = "a".repeat(64);
        let mut collection = Collection::from_value(serde_json::json!({
            "version":1, "outputs":{"out":{}}, "provenance":[],
            "nars":{(hash.clone()):[{"url":"nar/first","compression":"future"}]}
        }))
        .unwrap();
        let envelope = serde_json::json!({"payload":"unchanged"});
        let mut additions = Nars::from([(
            hash.clone(),
            vec![serde_json::json!({
                "url":"nar/second", "compression":"xz"
            })],
        )]);
        assert!(collection.merge(&additions, &envelope));
        assert!(collection.outputs.is_none());
        assert!(!collection.merge(&additions, &envelope));
        additions.get_mut(&hash).unwrap()[0]["fileSize"] = 123.into();
        assert!(collection.merge(&additions, &envelope));
        assert_eq!(collection.provenance, [envelope]);
        assert_eq!(collection.nars[&hash].len(), 2);
        assert_eq!(collection.nars[&hash][0]["url"], "nar/first");
        assert_eq!(collection.nars[&hash][1]["fileSize"], 123);
    }

    #[test]
    fn rejects_unknown_scheme() {
        assert!(matches!(
            parse_cache_url("s3://bucket"),
            Err(Error::UnsupportedUrl(_))
        ));
    }
}
