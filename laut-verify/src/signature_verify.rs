//! Fetch JWS signatures from remote caches and verify them against trusted keys.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::Signature;
use std::io::Read;

use laut_sign::cache::{self, CacheTransport};

use crate::trust_model::TrustedKey;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid jwt structure")]
    InvalidJwtStructure,
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("json parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid signature length: expected 64, got {0}")]
    InvalidSignatureLength(usize),
}

/// The signatures `cache` holds for `input_hash`. A miss, an unreachable
/// cache and a malformed document all yield none, so one bad cache doesn't
/// fail the whole verification.
pub fn fetch_remote_signatures(cache: &CacheTransport, input_hash: &str) -> Vec<String> {
    let body = match cache {
        CacheTransport::Http(base_url) => fetch_http_traces(base_url, input_hash),
        CacheTransport::File(dir) => cache::read_file_traces(dir, input_hash).ok().flatten(),
    };
    body.map(|b| cache::parse_signatures(&b)).unwrap_or_default()
}

/// `base_url` is canonical (see `CacheTransport::Http`).
fn fetch_http_traces(base_url: &str, input_hash: &str) -> Option<Vec<u8>> {
    let resp = ureq::get(&format!("{base_url}/traces/{input_hash}")).call().ok()?;
    let mut buf = Vec::new();
    resp.into_reader().read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// Verify an EdDSA JWS compact serialization against the trusted key whose kid
/// equals the header `kid` exactly (name included), and return the parsed
/// payload + that kid. Returns `None` if no trusted key has that kid or the
/// signature doesn't validate.
fn verify_jws_eddsa(
    jws: &str,
    trusted_keys: &[TrustedKey],
) -> Result<Option<(serde_json::Value, String)>, Error> {
    let mut parts = jws.split('.');
    let header_b64 = parts.next().ok_or(Error::InvalidJwtStructure)?;
    let payload_b64 = parts.next().ok_or(Error::InvalidJwtStructure)?;
    let sig_b64 = parts.next().ok_or(Error::InvalidJwtStructure)?;
    if parts.next().is_some() {
        return Err(Error::InvalidJwtStructure);
    }

    let header_bytes = URL_SAFE_NO_PAD.decode(header_b64)?;
    let header: serde_json::Value = serde_json::from_slice(&header_bytes)?;
    let Some(trusted) = header
        .get("kid")
        .and_then(|v| v.as_str())
        .and_then(|kid| trusted_keys.iter().find(|k| k.kid == kid))
    else {
        return Ok(None);
    };

    let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64)?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidSignatureLength(sig_bytes.len()))?;
    let signature = Signature::from_bytes(&sig_arr);

    let signed_message = format!("{}.{}", header_b64, payload_b64);
    if trusted
        .key
        .verify_strict(signed_message.as_bytes(), &signature)
        .is_err()
    {
        return Ok(None);
    }

    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64)?;
    let payload: serde_json::Value = serde_json::from_slice(&payload_bytes)?;
    Ok(Some((payload, trusted.kid.clone())))
}

/// Verify the JWS against the trusted key with its kid, and check that the
/// payload's `in.rdrv_aterm_ca` matches `input_hash` and `out.nix` is an
/// object. Returns `(payload, kid)` if the signature is accepted.
pub fn verify_resolved_trace_signature(
    input_hash: &str,
    signature: &str,
    trusted_keys: &[TrustedKey],
) -> Option<(serde_json::Value, String)> {
    let (payload, kid) = verify_jws_eddsa(signature, trusted_keys).ok().flatten()?;
    let rdrv = payload
        .get("in")
        .and_then(|v| v.get("rdrv_aterm_ca"))
        .and_then(|v| v.as_str());
    let has_outputs = payload
        .get("out")
        .and_then(|v| v.get("nix"))
        .is_some_and(|v| v.is_object());
    (rdrv == Some(input_hash) && has_outputs).then_some((payload, kid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use laut_sign::thumbprint;

    fn make_key() -> SigningKey {
        let seed = [7u8; 32];
        SigningKey::from_bytes(&seed)
    }

    fn trusted(name: &str, sk: &SigningKey) -> Vec<TrustedKey> {
        let key = sk.verifying_key();
        vec![TrustedKey { kid: thumbprint::kid(name, key.as_bytes()), key }]
    }

    fn payload(input_hash: &str) -> serde_json::Value {
        serde_json::json!({
            "in": { "rdrv_aterm_ca": input_hash },
            "out": { "nix": { "out": { "path": "/nix/store/x" } } },
        })
    }

    fn make_jws(signing_key: &SigningKey, header: &serde_json::Value, payload: &serde_json::Value) -> String {
        let header_b64 = URL_SAFE_NO_PAD.encode(header.to_string().as_bytes());
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
        let signing_input = format!("{}.{}", header_b64, payload_b64);
        let sig = signing_key.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("{}.{}", signing_input, sig_b64)
    }

    #[test]
    fn verify_round_trip() {
        let sk = make_key();
        let header = serde_json::json!({ "alg": "EdDSA", "kid": trusted("test", &sk)[0].kid });
        let jws = make_jws(&sk, &header, &payload("abc123"));

        assert!(verify_resolved_trace_signature("abc123", &jws, &trusted("test", &sk)).is_some());
        assert!(verify_resolved_trace_signature("wronghash", &jws, &trusted("test", &sk)).is_none());
    }

    #[test]
    fn verify_rejects_bad_signature() {
        let sk = make_key();
        let header = serde_json::json!({ "alg": "EdDSA", "kid": trusted("test", &sk)[0].kid });
        let mut jws = make_jws(&sk, &header, &payload("abc123"));
        // Flip a character in the signature.
        let last = jws.pop().unwrap();
        jws.push(if last == 'A' { 'B' } else { 'A' });

        assert!(verify_resolved_trace_signature("abc123", &jws, &trusted("test", &sk)).is_none());
    }

    /// Right key, wrong name in the kid: the signature names a different
    /// trust-model leaf than the one configured for this key.
    #[test]
    fn verify_rejects_kid_name_mismatch() {
        let sk = make_key();
        let header = serde_json::json!({ "alg": "EdDSA", "kid": trusted("other", &sk)[0].kid });
        let jws = make_jws(&sk, &header, &payload("abc123"));

        assert!(verify_resolved_trace_signature("abc123", &jws, &trusted("test", &sk)).is_none());
    }
}
