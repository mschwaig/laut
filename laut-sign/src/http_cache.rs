//! HTTP signature cache: parse the cache URL and upload JSON envelope
//! collections.
//!
//! `upload_signature` performs a conditional create (`If-None-Match: *`)
//! followed by retries with `If-Match`. Concurrent uploads from other builders
//! for the same input hash collide on the cache object and are detected via
//! 412 Precondition Failed; the retry loop then GETs the now-populated
//! collection and appends.

use std::io::Read;

use crate::cache::{self, Collection, Nars};
use crate::dsse::{self, parse_json};
use data_encoding::HEXLOWER;
use serde_json::json;

const MAX_RETRIES: u32 = 5;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unsupported url scheme {0:?} (expected http or https)")]
    UnsupportedScheme(String),
    #[error("invalid url: {0}")]
    InvalidUrl(String),
    #[error("http error: {0}")]
    Http(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("dsse: {0}")]
    Dsse(#[from] dsse::Error),
    #[error("cache response is missing a strong ETag")]
    MissingEtag,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("exceeded {0} retries while uploading signature")]
    MaxRetries(u32),
}

/// Validate an HTTP(S) URL and return the canonical base used for
/// `/laut/...` requests: `scheme://host[:port][/path]`, with any trailing
/// slash on the path stripped.
pub fn parse_http_cache_url(store_url: &str) -> Result<String, Error> {
    let (scheme, after_scheme) = if let Some(rest) = store_url.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = store_url.strip_prefix("http://") {
        ("http", rest)
    } else {
        let bad = store_url.split("://").next().unwrap_or("");
        return Err(Error::UnsupportedScheme(bad.to_owned()));
    };
    let (netloc, path) = match after_scheme.find('/') {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, ""),
    };
    if netloc.is_empty() {
        return Err(Error::InvalidUrl(store_url.to_owned()));
    }
    let path = path.trim_end_matches('/');
    if path.is_empty() {
        Ok(format!("{}://{}", scheme, netloc))
    } else {
        Ok(format!("{}://{}{}", scheme, netloc, path))
    }
}

/// Fetch the JSON collection and its exact strong ETag, or None on 404.
fn get_existing(url: &str) -> Result<Option<(String, String)>, Error> {
    match ureq::get(url).call() {
        Ok(resp) => {
            let etag = resp
                .header("ETag")
                .filter(|s| s.starts_with('"') && s.ends_with('"'))
                .ok_or(Error::MissingEtag)?
                .to_owned();
            let mut body = String::new();
            resp.into_reader()
                .take(dsse::MAX_OBJECT_BYTES + 1)
                .read_to_string(&mut body)?;
            if body.len() as u64 > dsse::MAX_OBJECT_BYTES {
                return Err(Error::Http("cache object too large".into()));
            }
            Ok(Some((body, etag)))
        }
        Err(ureq::Error::Status(404, _)) => Ok(None),
        Err(e) => Err(Error::Http(format!("{}", e))),
    }
}

/// `nix copy` may have published some or all outputs before the hook runs.
/// Only index representations of the original, registered NARs (never the
/// synthetic IA hashes). A trace-only cache need not serve narinfo at all.
pub(crate) fn downloads(base: &str, outputs: &[(String, [u8; 32])]) -> Nars {
    let mut nars = Nars::new();
    for (path, hash) in outputs {
        let Ok(key) = crate::store_path::extract_store_hash(path) else {
            continue;
        };
        let Ok(response) = ureq::get(&format!("{base}/{key}.narinfo")).call() else {
            continue;
        };
        let mut body = String::new();
        if response
            .into_reader()
            .take(1024 * 1024 + 1)
            .read_to_string(&mut body)
            .is_err()
            || body.len() > 1024 * 1024
        {
            continue;
        }
        let Ok(info) = nix_compat::narinfo::NarInfo::parse(&body) else {
            continue;
        };
        if info.store_path.to_absolute_path() != *path || info.nar_hash != *hash {
            continue;
        }
        let mut file = json!({"url":info.url,"compression":info.compression.unwrap_or("none")});
        if let Some(hash) = info.file_hash {
            file["fileHash"] = format!("sha256:{}", HEXLOWER.encode(&hash)).into();
        }
        if let Some(size) = info.file_size {
            file["fileSize"] = size.into();
        }
        nars.entry(HEXLOWER.encode(&info.nar_hash))
            .or_default()
            .push(file);
    }
    nars
}

/// Upload `signature` (a serialized DSSE envelope JSON object) to
/// `<store_url>/laut/<input_scheme>/<input_hash>`. If another builder is
/// publishing the same input hash concurrently, ETag-based optimistic
/// concurrency merges the JSON collections across retries.
pub(crate) fn upload_signature_for_scheme(
    store_url: &str,
    input_scheme: &str,
    input_hash: &str,
    signature: &str,
    nars: &Nars,
) -> Result<(), Error> {
    let base_url = parse_http_cache_url(store_url)?;
    let url = format!(
        "{}/{}",
        base_url,
        cache::trace_path(input_scheme, input_hash)
    );

    let incoming = parse_json(signature.as_bytes())?;
    dsse::DsseEnvelope::parse(signature.as_bytes())?;
    for _ in 0..MAX_RETRIES {
        let put = ureq::request("PUT", &url).set("Content-Type", "application/json");
        let (mut collection, put) = match get_existing(&url)? {
            None => (Collection::empty(), put.set("If-None-Match", "*")),
            Some((body, etag)) => (
                Collection::parse(body.as_bytes())?,
                put.set("If-Match", &etag),
            ),
        };
        if !collection.merge(nars, &incoming) {
            return Ok(());
        }
        let body = serde_json::to_vec(&collection)?;
        if body.len() as u64 > dsse::MAX_OBJECT_BYTES {
            return Err(Error::Http("cache object too large".into()));
        }
        let response = put.send_bytes(&body);
        match response {
            Ok(_) => return Ok(()),
            Err(ureq::Error::Status(412, _)) | Err(ureq::Error::Status(409, _)) => continue,
            Err(e) => return Err(Error::Http(format!("{}", e))),
        }
    }
    Err(Error::MaxRetries(MAX_RETRIES))
}

/// Upload `signature` to `<store_url>/laut/nix-ca-rdrv/<input_hash>`.
pub fn upload_signature(store_url: &str, input_hash: &str, signature: &str) -> Result<(), Error> {
    upload_signature_for_scheme(
        store_url,
        crate::statement::NIX_RESOLVED_INPUT,
        input_hash,
        signature,
        &Nars::new(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::Keypair;

    #[test]
    fn indexes_only_matching_registered_nars() {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/cache", listener.local_addr().unwrap());
        let key = "0".repeat(32);
        let path = format!("/nix/store/{key}-example");
        let body = format!(
            "StorePath: {path}\nURL: nar/example.nar.xz\nCompression: xz\nFileHash: sha256:{}\nFileSize: 123\nNarHash: sha256:{}\nNarSize: 456\nReferences: \n",
            nix_compat::nixbase32::encode(&[7; 32]),
            nix_compat::nixbase32::encode(&[8; 32])
        );
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().unwrap();
                let mut lines = BufReader::new(&socket).lines();
                assert_eq!(
                    lines.next().unwrap().unwrap(),
                    format!("GET /cache/{key}.narinfo HTTP/1.1")
                );
                while !lines.next().unwrap().unwrap().is_empty() {}
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        let index = downloads(&base, &[(path.clone(), [8; 32])]);
        assert!(downloads(&base, &[(path, [9; 32])]).is_empty());
        server.join().unwrap();
        assert_eq!(
            index[&"08".repeat(32)],
            [json!({
                "url":"nar/example.nar.xz", "compression":"xz", "fileSize":123,
                "fileHash":format!("sha256:{}", "07".repeat(32))
            })]
        );
    }

    #[test]
    fn conditional_conflict_merges_without_losing_other_publishers() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/cache/", listener.local_addr().unwrap());
        let key = crate::keyfiles::SigningKey::from_seed(&[7; 32].into());
        let statement = crate::statement::build_trace_statement(
            &crate::statement::test_build(),
            None,
            42,
            None,
            None,
            &crate::keyfiles::builder_id(&key.verifying_key()).unwrap(),
        )
        .unwrap();
        let envelope = dsse::DsseEnvelope::sign(&statement, &key).unwrap();
        let serialized = serde_json::to_string(&envelope).unwrap();
        let other = json!({"version":1,"nars":{"a".repeat(64):[{"url":"nar/a","compression":"xz"}]},"provenance":[{"preserve":true}]});
        let mut merged = other.clone();
        merged["provenance"]
            .as_array_mut()
            .unwrap()
            .push(json!(envelope));
        let expected = merged.clone();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for (status, headers, body) in [
                ("404 Not Found", "", String::new()),
                ("412 Precondition Failed", "", String::new()),
                ("200 OK", "ETag: \"other\"\r\n", other.to_string()),
                ("200 OK", "", String::new()),
                ("200 OK", "ETag: \"merged\"\r\n", expected.to_string()),
            ] {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                    .unwrap();
                let mut reader = BufReader::new(&mut socket);
                let mut header = String::new();
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = n.trim().parse().unwrap();
                    }
                    header.push_str(&line);
                }
                let mut received = vec![0; length];
                reader.read_exact(&mut received).unwrap();
                requests.push((header, String::from_utf8(received).unwrap()));
                write!(
                    socket,
                    "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
            requests
        });
        upload_signature(&url, &"0".repeat(32), &serialized).unwrap();
        // A retry of the exact published envelope performs only the final GET.
        upload_signature(&url, &"0".repeat(32), &serialized).unwrap();
        let requests = server.join().unwrap();
        for (header, _) in &requests {
            assert_eq!(
                header.split_whitespace().nth(1),
                Some(
                    format!(
                        "/cache/laut/{}/{}",
                        crate::statement::NIX_RESOLVED_INPUT,
                        "0".repeat(32)
                    )
                    .as_str()
                )
            );
        }
        assert!(requests[1].0.to_lowercase().contains("if-none-match: *"));
        assert!(requests[3].0.to_lowercase().contains("if-match: \"other\""));
        assert!(
            requests[1]
                .0
                .to_lowercase()
                .contains("content-type: application/json")
        );
        assert!(
            requests[1]
                .1
                .starts_with(r#"{"version":1,"nars":{},"provenance":["#)
        );
        assert_eq!(parse_json(requests[3].1.as_bytes()).unwrap(), merged);
    }

    #[test]
    fn strips_trailing_slash() {
        assert_eq!(
            parse_http_cache_url("http://cache:9000/").unwrap(),
            "http://cache:9000"
        );
        assert_eq!(
            parse_http_cache_url("http://cache:9000").unwrap(),
            "http://cache:9000"
        );
    }

    #[test]
    fn preserves_path_no_trailing_slash() {
        assert_eq!(
            parse_http_cache_url("https://example.com/cache/").unwrap(),
            "https://example.com/cache"
        );
        assert_eq!(
            parse_http_cache_url("https://example.com/cache").unwrap(),
            "https://example.com/cache"
        );
    }

    #[test]
    fn rejects_non_http_scheme() {
        let err = parse_http_cache_url("s3://bucket").unwrap_err();
        assert!(matches!(err, Error::UnsupportedScheme(s) if s == "s3"));
    }

    #[test]
    fn rejects_missing_host() {
        let err = parse_http_cache_url("http:///path").unwrap_err();
        assert!(matches!(err, Error::InvalidUrl(_)));
    }
}
