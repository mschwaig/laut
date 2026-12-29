//! Fetch DSSE envelopes and admit authenticated build claims.
use crate::trust_model::TrustedKey;
use laut_sign::cache::{self, CacheTransport};
use laut_sign::store_path::StoreIdentity;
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
    expected_input: &StoreIdentity,
    serialized: &str,
    trusted_keys: &[TrustedKey],
) -> Option<(serde_json::Value, String)> {
    let (s, kid) = authenticate(serialized, trusted_keys)?;
    (statement::check_resolution(&s).as_ref() == Some(expected_input)).then_some((s, kid))
}

pub(crate) fn authenticate(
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
        // The local fingerprint and path computations use this logical store.
        if statement["predicate"]["buildDefinition"]["externalParameters"]["storeDir"]
            != nix_compat::store_path::STORE_DIR
        {
            return None;
        }
        // No critical features are supported yet. Signature authentication
        // alone must not turn an unfamiliar execution contract into a vote.
        if statement["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"]
            .as_array()
            .is_some_and(|features| !features.is_empty())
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

    fn claim(key: &SigningKey, input: &StoreIdentity, from_ia: bool) -> serde_json::Value {
        let ca = format!("fixed:r:sha256:{}", "0".repeat(52));
        let path: nix_compat::store_path::StorePath<String> =
            nix_compat::store_path::build_ca_path(
                "test",
                &nix_compat::nixhash::CAHash::Nar(nix_compat::nixhash::NixHash::Sha256([0; 32])),
                Vec::<&str>::new(),
                false,
            )
            .unwrap();
        let build = statement::Build {
            input: input.clone(),
            ia: from_ia.then(|| statement::IaEvidence {
                reference_hashes: Default::default(),
                masked: "0".repeat(64),
                drv_path: input.path().to_string(),
            }),
            outputs: std::collections::BTreeMap::from([(
                "out".into(),
                statement::BuildOutput {
                    local: laut_sign::local_content::LocalContent::unreferenced([0; 32]),
                    resolved: statement::ResolvedOutput {
                        identity: StoreIdentity::content_addressed(
                            &path.to_absolute_path(),
                            &ca,
                            &[],
                        )
                        .unwrap(),
                        nar_sha256: [0; 32],
                        castore: "CgA".into(),
                    },
                    registered: statement::NarInfo {
                        hash: [0; 32],
                        size: 128,
                        references: vec![],
                        ca: (!from_ia).then_some(ca),
                    },
                },
            )]),
        };
        statement::build_trace_statement(
            &build,
            None,
            42,
            None,
            None,
            &keyfiles::builder_id(&key.verifying_key()).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn hint_cannot_substitute_for_signature() {
        let key = SigningKey::from_seed(&[7; 32].into());
        let trusted = trusted_entry(&key);
        let other = trusted_entry(&SigningKey::from_seed(&[8; 32].into()));
        let hash = StoreIdentity::from_hex("test.drv", &"0".repeat(64)).unwrap();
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
        let hash = StoreIdentity::from_hex("test.drv", &"0".repeat(64)).unwrap();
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
    fn another_logical_store_is_not_admitted_even_with_matching_digests() {
        let key = SigningKey::from_seed(&[7; 32].into());
        let trusted = trusted_entry(&key);
        let input = StoreIdentity::from_hex("test.drv", &"0".repeat(64)).unwrap();
        for from_ia in [false, true] {
            let mut statement = claim(&key, &input, from_ia);
            statement["predicate"]["buildDefinition"]["externalParameters"]["storeDir"] =
                json!("/other/store");
            let env = DsseEnvelope::sign(&statement, &key).unwrap();
            let serialized = serde_json::to_string(&env).unwrap();
            assert!(verify_resolved_trace_signature(&input, &serialized, &trusted).is_none());
        }
    }

    #[test]
    fn unknown_resolved_identifiers_do_not_ground_a_build() {
        let key = SigningKey::from_seed(&[7; 32].into());
        let trusted = trusted_entry(&key);
        let input = StoreIdentity::from_hex("test.drv", &"0".repeat(64)).unwrap();
        let mut s = claim(&key, &input, true);
        let sign = |s: &serde_json::Value| {
            serde_json::to_string(&DsseEnvelope::sign(s, &key).unwrap()).unwrap()
        };
        let original = sign(&s);
        assert!(verify_resolved_trace_signature(&input, &original, &trusted).is_some());
        for path in [
            "/predicate/buildDefinition/externalParameters/resolvedInput/digest",
            "/subject/0/annotations/resolvedOutput/digest",
        ] {
            let mut future = s.clone();
            *future.pointer_mut(path).unwrap() = json!({"future-id": "opaque"});
            let serialized = sign(&future);
            let (authenticated, _) = authenticate(&serialized, &trusted).unwrap();
            assert_eq!(
                statement::nar_info(&authenticated["subject"][0]),
                statement::nar_info(&s["subject"][0])
            );
            assert!(verify_resolved_trace_signature(&input, &serialized, &trusted).is_none());
        }
        s["subject"][0]["annotations"]["resolvedOutput"]["storePath"] = json!("wrong");
        assert!(verify_resolved_trace_signature(&input, &sign(&s), &trusted).is_none());
        s["subject"][0]["annotations"]["narinfo"]["references"] = json!(["invalid"]);
        assert!(DsseEnvelope::sign(&s, &key).is_err());
    }

    #[test]
    fn checks_the_entire_input_identity() {
        let key = SigningKey::from_seed(&[7; 32].into());
        let trusted = trusted_entry(&key);
        let hash = StoreIdentity::from_hex("test.drv", &"0".repeat(64)).unwrap();
        let env = DsseEnvelope::sign(&claim(&key, &hash, true), &key).unwrap();
        let serialized = serde_json::to_string(&env).unwrap();
        for wrong in [
            StoreIdentity::from_hex("other.drv", &"0".repeat(64)).unwrap(),
            StoreIdentity::from_hex("test.drv", &"1".repeat(64)).unwrap(),
        ] {
            assert!(verify_resolved_trace_signature(&wrong, &serialized, &trusted).is_none());
        }
    }
}
