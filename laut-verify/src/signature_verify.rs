//! Fetch Sigstore v0.3 SLSA provenance bundles from remote caches and admit
//! authenticated build claims from configured trusted keys.

use std::io::Read;

use laut_sign::attestation::{self, parse_bundle};
use laut_sign::cache::{self, CacheTransport};
use laut_sign::transparency::LogTrust;

use crate::nitro::{self, VerificationTime};
use crate::trust_model::{AttestationPolicy, TrustedKey};

/// The serialized bundles `cache` holds for `input_hash` under `input_scheme`.
/// A miss, an unreachable cache, an oversized object, and a malformed document
/// all yield none, so one bad cache doesn't fail the whole verification.
pub fn fetch_remote_signatures_for_scheme(
    cache: &CacheTransport,
    input_scheme: &str,
    input_hash: &str,
) -> Vec<String> {
    let body = match cache {
        CacheTransport::Http(base_url) => fetch_http_traces(base_url, input_scheme, input_hash),
        CacheTransport::File(dir) => cache::read_file_traces_for_scheme(dir, input_scheme, input_hash)
            .ok()
            .flatten(),
    };
    body.map(|b| cache::parse_signatures(&b)).unwrap_or_default()
}

/// The serialized bundles `cache` holds for `input_hash` under `nix-ca-rdrv`.
pub fn fetch_remote_signatures(cache: &CacheTransport, input_hash: &str) -> Vec<String> {
    fetch_remote_signatures_for_scheme(cache, attestation::NIX_RESOLVED_INPUT, input_hash)
}

/// `base_url` is canonical (see `CacheTransport::Http`).
fn fetch_http_traces(base_url: &str, input_scheme: &str, input_hash: &str) -> Option<Vec<u8>> {
    let url = format!("{}/{}", base_url, cache::trace_path(input_scheme, input_hash));
    let resp = ureq::get(&url).call().ok()?;
    let mut buf = Vec::new();
    resp.into_reader()
        .take(attestation::MAX_OBJECT_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > attestation::MAX_OBJECT_BYTES {
        return None;
    }
    Some(buf)
}

/// Filter `trusted_keys` using the envelope's non-authoritative key-routing
/// hint (O(1) lookup when a structured SPKI SHA-256 hint is present; tries all
/// keys when omitted).
fn candidate_keys<'a>(
    bundle: &attestation::Bundle,
    trusted_keys: &'a [TrustedKey],
) -> Vec<&'a TrustedKey> {
    match bundle.key_routing_hint() {
        attestation::KeyRoutingHint::Absent => trusted_keys.iter().collect(),
        attestation::KeyRoutingHint::Unmatched => Vec::new(),
        attestation::KeyRoutingHint::SpkiSha256(hint) => trusted_keys
            .iter()
            .filter(|tk| tk.key.spki_sha256().ok() == Some(hint))
            .collect(),
    }
}

/// Verify a serialized bundle (plain DSSE v1, Sigstore v2.0, or Sigstore v0.3)
/// against the configured trusted keys, enforce critical-feature and
/// Nix-identity admission, and (if required) verify its Rekor v2
/// transparency-log inclusion proof.
///
/// The returned identity is supplied by the caller's trust configuration,
/// never by unsigned hints or by a log's admission policy.
pub fn verify_resolved_trace_signature(
    input_hash: &str,
    serialized: &str,
    trusted_keys: &[TrustedKey],
    log_requirement: Option<&LogTrust>,
) -> Option<(serde_json::Value, String)> {
    let bundle = parse_bundle(serialized.as_bytes()).ok()?;
    for trusted in candidate_keys(&bundle, trusted_keys) {
        let Ok(statement) = bundle.verify(&trusted.key) else {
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
        if attestation::is_ia_direct(&statement) {
            return None;
        }
        if attestation::nix_input_hash(&statement) != Some(input_hash) {
            return None;
        }
        // The format does not require these schemes. This reasoner does:
        // decline the whole atomic claim rather than dropping an output.
        if statement["subject"]
            .as_array()
            .expect("validated subjects")
            .iter()
            .any(|subject| attestation::nix_output_path(subject).is_none())
        {
            return None;
        }
        if log_requirement.is_some_and(|trust| trust.verify(&bundle, &trusted.key).is_err()) {
            return None;
        }
        if let Some(policy) = &trusted.attestation {
            verify_hardware_attestation(&statement, input_hash, policy)?;
        }
        return Some((statement, trusted.kid.clone()));
    }
    None
}

/// Verify a serialized Sigstore bundle (v2.0 or v0.3) for a direct
/// input-addressed (`ia/v1`) derivation keyed by `drv_modulo_hash`
/// (`nix-ia-drv-modulo`).
///
/// Callers must pass only `KeyLegacy`-authorized keys: `ia/v1` commits to an
/// unresolved derivation hash and therefore carries legacy-flavor semantics.
pub fn verify_ia_direct_trace_signature(
    drv_modulo_hash: &str,
    serialized: &str,
    legacy_trusted_keys: &[TrustedKey],
    log_requirement: Option<&LogTrust>,
) -> Option<(serde_json::Value, String)> {
    let bundle = parse_bundle(serialized.as_bytes()).ok()?;
    for trusted in candidate_keys(&bundle, legacy_trusted_keys) {
        let Ok(statement) = bundle.verify(&trusted.key) else {
            continue;
        };
        if statement["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"]
            .as_array()
            .is_some_and(|features| !features.is_empty())
        {
            return None;
        }
        if !attestation::is_ia_direct(&statement) {
            return None;
        }
        if attestation::nix_ia_drv_modulo(&statement) != Some(drv_modulo_hash) {
            return None;
        }
        if statement["subject"]
            .as_array()
            .expect("validated subjects")
            .iter()
            .any(|subject| {
                attestation::nix_ia_output_path(subject).is_none()
                    || attestation::nix_nar_sha256(subject).is_none()
            })
        {
            return None;
        }
        if log_requirement.is_some_and(|trust| trust.verify(&bundle, &trusted.key).is_err()) {
            return None;
        }
        if let Some(policy) = &trusted.attestation {
            verify_hardware_attestation(&statement, drv_modulo_hash, policy)?;
        }
        return Some((statement, trusted.kid.clone()));
    }
    None
}

fn verify_hardware_attestation(
    statement: &serde_json::Value,
    input_hash: &str,
    policy: &AttestationPolicy,
) -> Option<()> {
    match policy {
        AttestationPolicy::AwsNitro(nitro_policy) => {
            let build_type = attestation::build_type(statement)?;
            let expected_pcr16 = attestation::nitro_pcr16_expected(build_type, input_hash);
            let expected_user_data = attestation::claim_commitment(statement).ok()?;
            let cose_bytes = attestation::extract_nitro_attestation(statement).ok()??;
            // TODO(timestamps): Once C2SP `cosignature/v1` witness timestamps
            // or RFC 3161 TSA verification are wired in, pass
            // `VerificationTime::Trusted(t_log)` here instead. Until then,
            // `DocumentSelfTimestamp` fails closed unless the policy
            // explicitly sets `allow_self_timestamp: true`.
            nitro::verify_attestation(
                &cose_bytes,
                nitro_policy,
                &expected_pcr16,
                &expected_user_data,
                VerificationTime::DocumentSelfTimestamp,
            )
            .ok()?;
            Some(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey as EdSigningKey;
    use laut_sign::keyfiles::LautSigningKey;
    use p384::ecdsa::SigningKey as P384SigningKey;
    use serde_json::json;

    fn trusted_entry(name: &str, sk: &LautSigningKey) -> Vec<TrustedKey> {
        let vk = sk.verifying_key();
        let fp = vk.spki_fingerprint().unwrap();
        vec![TrustedKey {
            kid: format!("{name}:{}", &fp[..16]),
            key: vk,
            attestation: None,
        }]
    }

    #[test]
    fn binds_lookup_and_configured_signer_not_hint_for_all_algorithms() {
        let keys = [
            laut_sign::keyfiles::mldsa65_from_seed([0x65; 32]),
            laut_sign::keyfiles::mldsa44_from_seed([0x44; 32]),
            LautSigningKey::Ed25519Ph(EdSigningKey::from_bytes(&[7; 32])),
            LautSigningKey::EcdsaP384(P384SigningKey::from_slice(&[11u8; 48]).unwrap()),
        ];
        for key in keys {
            let hash = "0".repeat(32);
            let mut bundle = attestation::create_trace_bundle(
                &hash,
                None,
                &json!({"out": {"path": format!("/nix/store/{hash}-test"), "hash": format!("sha256:{}", "0".repeat(52))}}),
                &json!({"out": "CgA"}),
                42,
                None,
                None,
                &key,
                false,
            )
            .unwrap();
            if let attestation::Bundle::V03(ref mut v03) = bundle {
                v03.verification_material.public_key.hint = "attacker".into();
                v03.dsse_envelope.signatures[0].keyid = "attacker".into();
            }
            let trusted = trusted_entry("configured", &key);
            let serialized = serde_json::to_string(&bundle).unwrap();
            let accepted =
                verify_resolved_trace_signature(&hash, &serialized, &trusted, None).unwrap();
            assert_eq!(accepted.1, trusted[0].kid);
            assert!(
                verify_resolved_trace_signature(&"1".repeat(32), &serialized, &trusted, None)
                    .is_none()
            );
            match &mut bundle {
                attestation::Bundle::Dsse(env) => {
                    env.signatures[0].sig = attestation::encode([0; 64]);
                }
                attestation::Bundle::V2(v2) => {
                    v2.verification_material =
                        attestation::VerificationMaterialV2::PublicKey(attestation::PublicKeyV2 {
                            timestamps: None,
                            signature: attestation::SignatureV2 {
                                signature: attestation::encode([0; 64]),
                            },
                        });
                }
                attestation::Bundle::V03(v03) => {
                    v03.dsse_envelope.signatures[0].sig = attestation::encode([0; 64]);
                }
            }
            assert!(
                verify_resolved_trace_signature(
                    &hash,
                    &serde_json::to_string(&bundle).unwrap(),
                    &trusted,
                    None,
                )
                .is_none()
            );
        }

        // Plain DSSE keyid routing: omitted keyid falls back, unknown keyid
        // skips, and spoofing a trusted key's keyid still fails crypto verification.
        let hash = "0".repeat(32);
        let k1 = laut_sign::keyfiles::mldsa65_from_seed([0x65; 32]);
        let k2 = laut_sign::keyfiles::mldsa65_from_seed([0x66; 32]);
        let trusted1 = trusted_entry("k1", &k1);
        let dsse1 = attestation::create_trace_bundle(
            &hash,
            None,
            &json!({"out": {"path": format!("/nix/store/{hash}-test"), "hash": format!("sha256:{}", "0".repeat(52))}}),
            &json!({"out": "CgA"}),
            42,
            None,
            None,
            &k1,
            false,
        )
        .unwrap();
        let mut omitted = dsse1.clone();
        if let attestation::Bundle::Dsse(ref mut env) = omitted {
            env.signatures[0].keyid.clear();
        }
        assert!(
            verify_resolved_trace_signature(
                &hash,
                &serde_json::to_string(&omitted).unwrap(),
                &trusted1,
                None,
            )
            .is_some()
        );
        let mut wrong_hint = dsse1;
        if let attestation::Bundle::Dsse(ref mut env) = wrong_hint {
            env.signatures[0].keyid = attestation::dsse_key_id(&k2.verifying_key()).unwrap();
        }
        assert!(
            verify_resolved_trace_signature(
                &hash,
                &serde_json::to_string(&wrong_hint).unwrap(),
                &trusted1,
                None,
            )
            .is_none()
        );
        let mut spoofed = attestation::create_trace_bundle(
            &hash,
            None,
            &json!({"out": {"path": format!("/nix/store/{hash}-test"), "hash": format!("sha256:{}", "0".repeat(52))}}),
            &json!({"out": "CgA"}),
            42,
            None,
            None,
            &k2,
            false,
        )
        .unwrap();
        if let attestation::Bundle::Dsse(ref mut env) = spoofed {
            env.signatures[0].keyid = attestation::dsse_key_id(&k1.verifying_key()).unwrap();
        }
        assert!(
            verify_resolved_trace_signature(
                &hash,
                &serde_json::to_string(&spoofed).unwrap(),
                &trusted1,
                None,
            )
            .is_none()
        );
    }

    #[test]
    fn critical_features_gate_admission_not_authentication() {
        let key = LautSigningKey::Ed25519Ph(EdSigningKey::from_bytes(&[7; 32]));
        let hash = "0".repeat(32);
        let trusted = trusted_entry("configured", &key);
        for from_ia in [false, true] {
            let bundle = attestation::create_trace_bundle(
                &hash,
                None,
                &json!({"out": {"path": format!("/nix/store/{hash}-test"), "hash": format!("sha256:{}", "0".repeat(52))}}),
                &json!({"out": "CgA"}),
                42,
                None,
                None,
                &key,
                from_ia,
            )
            .unwrap();
            let mut statement = bundle.verify(&key.verifying_key()).unwrap();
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
                let signed = attestation::Bundle::sign(&statement, &key).unwrap();
                assert_eq!(signed.verify(&key.verifying_key()).unwrap(), statement);
                let serialized = serde_json::to_string(&signed).unwrap();
                let claim = verify_resolved_trace_signature(&hash, &serialized, &trusted, None);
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
            let signed = attestation::Bundle::sign(&statement, &key).unwrap();
            assert!(
                verify_resolved_trace_signature(
                    &hash,
                    &serde_json::to_string(&signed).unwrap(),
                    &trusted,
                    None,
                )
                .is_some()
            );
        }
    }

    #[test]
    fn identity_selection_gates_whole_claims_not_authentication() {
        use attestation::{NIX_CA_STORE_PATH, NIX_RESOLVED_INPUT};

        let key = LautSigningKey::Ed25519Ph(EdSigningKey::from_bytes(&[7; 32]));
        let hash = "0".repeat(32);
        let path = format!("/nix/store/{hash}-test");
        let trusted = trusted_entry("configured", &key);
        let bundle = attestation::create_trace_bundle(
            &hash,
            None,
            &json!({"out": {"path": path, "hash": format!("sha256:{}", "0".repeat(52))}}),
            &json!({"out": "CgA"}),
            42,
            None,
            None,
            &key,
            false,
        )
        .unwrap();
        let original = bundle.verify(&key.verifying_key()).unwrap();
        let input = json!({NIX_RESOLVED_INPUT: hash});
        let output = json!({"name": "out", "digest": {NIX_CA_STORE_PATH: path}});
        let unknown_output = json!({"name": "dev", "digest": {"future-store-path": path}});
        let malformed_output = json!({
            "name": "dev",
            "digest": {NIX_CA_STORE_PATH: "relative/path", "future-store-path": path},
        });
        let cases = [
            ("store path alone, no mediaType", input.clone(), json!([output]), true),
            ("alternative identities only", json!({"future-input": hash}), json!([unknown_output]), false),
            ("input values do not match across schemes", json!({"future-input": hash}), json!([output]), false),
            ("output values do not match across schemes", input.clone(), json!([unknown_output]), false),
            ("selected input must match cache key", json!({NIX_RESOLVED_INPUT: "1".repeat(32), "future-input": hash}), json!([output]), false),
            ("selected input must be valid base32", json!({NIX_RESOLVED_INPUT: "e".repeat(32), "future-input": hash}), json!([output]), false),
            ("selected input must have current length", json!({NIX_RESOLVED_INPUT: "0".repeat(31), "future-input": hash}), json!([output]), false),
            ("selected path must be absolute", input.clone(), json!([malformed_output]), false),
            ("selected path must be a store path", input.clone(), json!([{"name": "out", "digest": {NIX_CA_STORE_PATH: format!("/tmp/{hash}-test"), "future-store-path": path}}]), false),
            ("unknown output last rejects whole claim", input.clone(), json!([output, unknown_output]), false),
            ("unknown output first rejects whole claim", input.clone(), json!([unknown_output, output]), false),
            ("malformed output last rejects whole claim", input.clone(), json!([output, malformed_output]), false),
            ("malformed output first rejects whole claim", input.clone(), json!([malformed_output, output]), false),
        ];
        for (label, input, subjects, admitted) in cases {
            let mut statement = original.clone();
            statement["predicate"]["buildDefinition"]["externalParameters"]["resolvedInput"]["digest"] =
                input;
            statement["subject"] = subjects;
            let signed = attestation::Bundle::sign(&statement, &key).unwrap();
            assert_eq!(signed.verify(&key.verifying_key()).unwrap(), statement, "{label}");
            let claim = verify_resolved_trace_signature(
                &hash,
                &serde_json::to_string(&signed).unwrap(),
                &trusted,
                None,
            );
            assert_eq!(claim.is_some(), admitted, "{label}");
        }
    }

    #[test]
    fn nitro_attestation_necessary_but_not_sufficient_and_defeats_replay_and_forgery() {
        use std::collections::BTreeMap;

        use crate::nitro::{NitroPolicy, test_pki::TestNitroPki};

        const NOW: u64 = 1_797_000_000;
        let pki = TestNitroPki::generate(NOW);
        let pcr0 = [0xaa; 48];
        let hash = "0".repeat(32);
        let other_hash = "1".repeat(32);
        let op1_key = laut_sign::keyfiles::mldsa65_from_seed([0x65; 32]);
        let op2_key = laut_sign::keyfiles::mldsa65_from_seed([0x66; 32]);
        let outputs = json!({
            "out": {
                "path": format!("/nix/store/{hash}-test"),
                "hash": format!("sha256:{}", "0".repeat(52)),
            }
        });
        let castore = json!({"out": "CgA"});

        // Build statement for op1, compute non-circular claim commitment C,
        // mint real Nitro COSE_Sign1 with PCR0 + pre-build PCR16 + user_data=C,
        // attach to byproducts, and sign DSSE with op1_key.
        let mut stmt = attestation::build_trace_statement(
            &hash,
            None,
            &outputs,
            &castore,
            42,
            Some("nix"),
            Some("2.34"),
            &attestation::builder_id(&op1_key.verifying_key()).unwrap(),
            false,
        )
        .unwrap();
        let commitment = attestation::claim_commitment(&stmt).unwrap();
        let pcr16 = attestation::nitro_pcr16_expected(attestation::CA_BUILD_TYPE, &hash);
        let pcrs = BTreeMap::from([(0, pcr0), (16, pcr16)]);
        let cose = pki.mint_attestation(NOW * 1000, &pcrs, Some(&commitment));
        attestation::attach_nitro_attestation(&mut stmt, &cose).unwrap();
        let bundle = attestation::Bundle::sign(&stmt, &op1_key).unwrap();
        let serialized = serde_json::to_string(&bundle).unwrap();

        let make_trusted = |name: &str, sk: &LautSigningKey, att: Option<AttestationPolicy>| {
            let vk = sk.verifying_key();
            let fp = vk.spki_fingerprint().unwrap();
            vec![TrustedKey {
                kid: format!("{name}:{}", &fp[..16]),
                key: vk,
                attestation: att,
            }]
        };

        let strict_policy = NitroPolicy {
            root_cert_der: pki.root_cert_der.clone(),
            expected_pcrs: BTreeMap::from([(0, pcr0)]),
            allow_self_timestamp: false,
        };
        let self_ts_policy = NitroPolicy {
            allow_self_timestamp: true,
            ..strict_policy.clone()
        };

        // 1. Gradual verification: non-TEE verifier accepts the bundle as-is.
        let plain_trusted = make_trusted("op1", &op1_key, None);
        assert!(verify_resolved_trace_signature(&hash, &serialized, &plain_trusted, None).is_some());

        // 2. Fail-closed default: without trusted timestamp, allow_self_timestamp=false rejects.
        let strict_trusted = make_trusted(
            "op1",
            &op1_key,
            Some(AttestationPolicy::AwsNitro(strict_policy)),
        );
        assert!(verify_resolved_trace_signature(&hash, &serialized, &strict_trusted, None).is_none());

        // 3. With allow_self_timestamp=true, valid K_op + Nitro COSE_Sign1 passes.
        let nitro_trusted = make_trusted(
            "op1",
            &op1_key,
            Some(AttestationPolicy::AwsNitro(self_ts_policy.clone())),
        );
        let admitted =
            verify_resolved_trace_signature(&hash, &serialized, &nitro_trusted, None).unwrap();
        assert_eq!(admitted.1, nitro_trusted[0].kid);

        // 4. K_op alone is NOT sufficient: omitting the Nitro byproduct fails.
        let unattested = attestation::create_trace_bundle(
            &hash, None, &outputs, &castore, 42, None, None, &op1_key, false,
        )
        .unwrap();
        assert!(
            verify_resolved_trace_signature(
                &hash,
                &serde_json::to_string(&unattested).unwrap(),
                &nitro_trusted,
                None,
            )
            .is_none()
        );

        // 5. Output tampering by compromised parent holding K_op fails because
        //    user_data == claim_commitment(original) != claim_commitment(tampered).
        let mut tampered_stmt = stmt.clone();
        tampered_stmt["subject"][0]["digest"][attestation::NIX_CA_STORE_PATH] =
            format!("/nix/store/{other_hash}-evil").into();
        let tampered_bundle = attestation::Bundle::sign(&tampered_stmt, &op1_key).unwrap();
        assert!(
            verify_resolved_trace_signature(
                &hash,
                &serde_json::to_string(&tampered_bundle).unwrap(),
                &nitro_trusted,
                None,
            )
            .is_none()
        );

        // 6. Cross-operator replay: op2 steals op1's valid COSE_Sign1 and
        //    re-signs under K_op2 -> rejected because builder.id is in C.
        let mut replayed_stmt = stmt.clone();
        replayed_stmt["predicate"]["runDetails"]["builder"]["id"] =
            attestation::builder_id(&op2_key.verifying_key()).unwrap().into();
        let replayed_bundle = attestation::Bundle::sign(&replayed_stmt, &op2_key).unwrap();
        let op2_trusted = make_trusted(
            "op2",
            &op2_key,
            Some(AttestationPolicy::AwsNitro(self_ts_policy.clone())),
        );
        assert!(
            verify_resolved_trace_signature(
                &hash,
                &serde_json::to_string(&replayed_bundle).unwrap(),
                &op2_trusted,
                None,
            )
            .is_none()
        );

        // 7. Cross-derivation forgery: popped D_evil (PCR16 locked to other_hash)
        //    tries to forge a trace for hash -> rejected even if user_data matches!
        let wrong_pcr16 =
            attestation::nitro_pcr16_expected(attestation::CA_BUILD_TYPE, &other_hash);
        let cose_wrong_pcr16 = pki.mint_attestation(
            NOW * 1000,
            &BTreeMap::from([(0, pcr0), (16, wrong_pcr16)]),
            Some(&commitment),
        );
        let mut forged_stmt = stmt.clone();
        forged_stmt["predicate"]["runDetails"]
            .as_object_mut()
            .unwrap()
            .remove("byproducts");
        attestation::attach_nitro_attestation(&mut forged_stmt, &cose_wrong_pcr16).unwrap();
        let forged_bundle = attestation::Bundle::sign(&forged_stmt, &op1_key).unwrap();
        assert!(
            verify_resolved_trace_signature(
                &hash,
                &serde_json::to_string(&forged_bundle).unwrap(),
                &nitro_trusted,
                None,
            )
            .is_none()
        );

        // 8. Wrong PCR0 policy rejected.
        let wrong_pcr0_trusted = make_trusted(
            "op1",
            &op1_key,
            Some(AttestationPolicy::AwsNitro(NitroPolicy {
                expected_pcrs: BTreeMap::from([(0, [0xff; 48])]),
                ..self_ts_policy
            })),
        );
        assert!(
            verify_resolved_trace_signature(&hash, &serialized, &wrong_pcr0_trusted, None)
                .is_none()
        );
    }
}
