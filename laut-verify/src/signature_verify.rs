//! Fetch DSSE envelopes and admit authenticated build claims.
use crate::trust_model::TrustedKey;
use laut_sign::cache::{self, CacheTransport};
use laut_sign::{
    dsse::{self, DsseEnvelope},
    statement,
};
use std::io::Read;

/// The serialized envelopes `cache` holds for `input_hash` under `input_scheme`.
/// A miss, an unreachable cache, an oversized object, and a malformed document
/// all yield none, so one bad cache doesn't fail the whole verification.
pub fn fetch_remote_signatures_for_scheme(
    cache: &CacheTransport,
    input_scheme: &str,
    input_hash: &str,
) -> Vec<String> {
    let body = match cache {
        CacheTransport::Http(base_url) => fetch_http_traces(base_url, input_scheme, input_hash),
        CacheTransport::File(dir) => {
            cache::read_file_traces_for_scheme(dir, input_scheme, input_hash)
                .ok()
                .flatten()
        }
    };
    body.map(|b| cache::parse_signatures(&b))
        .unwrap_or_default()
}

/// The serialized envelopes `cache` holds for `input_hash` under `nix-ca-rdrv`.
pub fn fetch_remote_signatures(cache: &CacheTransport, input_hash: &str) -> Vec<String> {
    fetch_remote_signatures_for_scheme(cache, statement::NIX_RESOLVED_INPUT, input_hash)
}

/// `base_url` is canonical (see `CacheTransport::Http`).
fn fetch_http_traces(base_url: &str, input_scheme: &str, input_hash: &str) -> Option<Vec<u8>> {
    let url = format!(
        "{}/{}",
        base_url,
        cache::trace_path(input_scheme, input_hash)
    );
    let resp = ureq::get(&url).call().ok()?;
    let mut buf = Vec::new();
    resp.into_reader()
        .take(dsse::MAX_OBJECT_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > dsse::MAX_OBJECT_BYTES {
        return None;
    }
    Some(buf)
}

/// Only the configured key that verified the signature identifies the signer.
pub fn verify_resolved_trace_signature(
    input_hash: &str,
    serialized: &str,
    trusted_keys: &[TrustedKey],
) -> Option<(serde_json::Value, String)> {
    let envelope = DsseEnvelope::parse(serialized.as_bytes()).ok()?;
    let hint = &envelope.signatures[0].keyid;
    for trusted in trusted_keys
        .iter()
        .filter(|k| hint.is_empty() || k.kid == *hint)
    {
        let Ok(statement) = envelope.verify(&trusted.key) else {
            continue;
        };
        // No critical features are supported yet. Signature authentication
        // alone must not turn an unfamiliar execution contract into a vote.
        if statement["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"]
            .as_array()
            .is_some_and(|features| !features.is_empty())
        {
            return None;
        }
        if statement::nix_input_hash(&statement) != Some(input_hash) {
            return None;
        }
        // The format does not require these schemes. This reasoner does:
        // decline the whole atomic claim rather than dropping an output.
        if statement["subject"]
            .as_array()
            .expect("validated subjects")
            .iter()
            .any(|subject| statement::nix_output_path(subject).is_none())
        {
            return None;
        }
        return Some((statement, trusted.kid.clone()));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use laut_sign::keyfiles::{self, SigningKey};
    use ml_dsa::Keypair;
    use serde_json::json;
    fn trusted_entry(key: &SigningKey) -> Vec<TrustedKey> {
        let key = key.verifying_key();
        vec![TrustedKey {
            kid: keyfiles::key_id(&key).unwrap(),
            key,
        }]
    }

    fn claim(key: &SigningKey, hash: &str, from_ia: bool) -> serde_json::Value {
        let outputs = json!({"out": {
            "path": format!("/nix/store/{hash}-test"),
            "hash": format!("sha256:{}", "0".repeat(52)),
        }});
        statement::build_trace_statement(
            hash,
            None,
            &outputs,
            &json!({"out":"CgA"}),
            42,
            None,
            None,
            &keyfiles::builder_id(&key.verifying_key()).unwrap(),
            from_ia,
        )
        .unwrap()
    }

    #[test]
    fn hint_cannot_substitute_for_signature() {
        let key = SigningKey::from_seed(&[7; 32].into());
        let trusted = trusted_entry(&key);
        let other = trusted_entry(&SigningKey::from_seed(&[8; 32].into()));
        let hash = "0".repeat(32);
        let stmt = claim(&key, &hash, false);
        let mut env = DsseEnvelope::sign(&stmt, &key).unwrap();
        env.signatures[0].keyid.clear();
        assert!(
            verify_resolved_trace_signature(&hash, &serde_json::to_string(&env).unwrap(), &trusted)
                .is_some()
        );
        env.signatures[0].keyid = other[0].kid.clone();
        assert!(
            verify_resolved_trace_signature(&hash, &serde_json::to_string(&env).unwrap(), &other)
                .is_none()
        );
    }

    #[test]
    fn critical_features_gate_admission_not_authentication() {
        let key = SigningKey::from_seed(&[7; 32].into());
        let hash = "0".repeat(32);
        let trusted = trusted_entry(&key);
        for from_ia in [false, true] {
            let mut statement = claim(&key, &hash, from_ia);
            statement["predicate"]["runDetails"]["builder"]["example_host"] =
                json!({"extra": true});
            for features in [
                json!([]),
                json!([""]),
                json!(["gpu-access"]),
                json!(["a", "b"]),
                json!(null),
            ] {
                statement["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"] =
                    features.clone();
                let signed = DsseEnvelope::sign(&statement, &key).unwrap();
                assert_eq!(signed.verify(&key.verifying_key()).unwrap(), statement);
                let serialized = serde_json::to_string(&signed).unwrap();
                let claim = verify_resolved_trace_signature(&hash, &serialized, &trusted);
                let expect_ok = features.is_null() || features == json!([]);
                assert_eq!(claim.is_some(), expect_ok, "{features}");
                if expect_ok {
                    assert_eq!(claim.unwrap().0, statement);
                }
            }
            statement["predicate"]["buildDefinition"]["externalParameters"]
                .as_object_mut()
                .unwrap()
                .remove("criticalFeatures");
            let signed = DsseEnvelope::sign(&statement, &key).unwrap();
            assert!(
                verify_resolved_trace_signature(
                    &hash,
                    &serde_json::to_string(&signed).unwrap(),
                    &trusted,
                )
                .is_some()
            );
        }
    }

    #[test]
    fn identity_selection_gates_whole_claims_not_authentication() {
        use statement::{NIX_CA_STORE_PATH, NIX_RESOLVED_INPUT};

        let key = SigningKey::from_seed(&[7; 32].into());
        let hash = "0".repeat(32);
        let path = format!("/nix/store/{hash}-test");
        let trusted = trusted_entry(&key);
        let original = claim(&key, &hash, false);
        let input = json!({NIX_RESOLVED_INPUT: hash});
        let output = json!({"name": "out", "digest": {NIX_CA_STORE_PATH: path}});
        let unknown_output = json!({"name": "dev", "digest": {"future-store-path": path}});
        let malformed_output = json!({
            "name": "dev",
            "digest": {NIX_CA_STORE_PATH: "relative/path", "future-store-path": path},
        });
        let cases = [
            (
                "store path alone, no mediaType",
                input.clone(),
                json!([output]),
                true,
            ),
            (
                "alternative identities only",
                json!({"future-input": hash}),
                json!([unknown_output]),
                false,
            ),
            (
                "input values do not match across schemes",
                json!({"future-input": hash}),
                json!([output]),
                false,
            ),
            (
                "output values do not match across schemes",
                input.clone(),
                json!([unknown_output]),
                false,
            ),
            (
                "selected input must match cache key",
                json!({NIX_RESOLVED_INPUT: "1".repeat(32), "future-input": hash}),
                json!([output]),
                false,
            ),
            (
                "selected input must be valid base32",
                json!({NIX_RESOLVED_INPUT: "e".repeat(32), "future-input": hash}),
                json!([output]),
                false,
            ),
            (
                "selected input must have current length",
                json!({NIX_RESOLVED_INPUT: "0".repeat(31), "future-input": hash}),
                json!([output]),
                false,
            ),
            (
                "selected path must be absolute",
                input.clone(),
                json!([malformed_output]),
                false,
            ),
            (
                "selected path must be a store path",
                input.clone(),
                json!([{"name": "out", "digest": {NIX_CA_STORE_PATH: format!("/tmp/{hash}-test"), "future-store-path": path}}]),
                false,
            ),
            (
                "unknown output last rejects whole claim",
                input.clone(),
                json!([output, unknown_output]),
                false,
            ),
            (
                "unknown output first rejects whole claim",
                input.clone(),
                json!([unknown_output, output]),
                false,
            ),
            (
                "malformed output last rejects whole claim",
                input.clone(),
                json!([output, malformed_output]),
                false,
            ),
            (
                "malformed output first rejects whole claim",
                input.clone(),
                json!([malformed_output, output]),
                false,
            ),
        ];
        for (label, input, subjects, admitted) in cases {
            let mut statement = original.clone();
            statement["predicate"]["buildDefinition"]["externalParameters"]["resolvedInput"]["digest"] =
                input;
            statement["subject"] = subjects;
            let signed = DsseEnvelope::sign(&statement, &key).unwrap();
            assert_eq!(
                signed.verify(&key.verifying_key()).unwrap(),
                statement,
                "{label}"
            );
            let claim = verify_resolved_trace_signature(
                &hash,
                &serde_json::to_string(&signed).unwrap(),
                &trusted,
            );
            assert_eq!(claim.is_some(), admitted, "{label}");
        }
    }
}
