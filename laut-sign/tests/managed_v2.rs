#![cfg(feature = "experimental-bundle-v2")]

use laut_sign::bundle_v2::{SigningKey, TrustedKey, sign, verify};
use laut_sign::{dsse, keyfiles};
use ml_dsa::Keypair;
use serde_json::{Value, json};
use std::path::Path;

fn bundle(payload: &[u8], signature: &Value) -> Value {
    json!({
        "mediaType": "application/vnd.dev.sigstore.bundle.v2.0+json",
        "verificationMaterial": {"publicKey": {"signature": {"signature": signature}}},
        "payload": {"payloadType": "application/vnd.in-toto+json", "payload": dsse::encode(payload)}
    })
}

fn check(vector: &str, secret: SigningKey, trusted: TrustedKey) {
    let vector: Value = serde_json::from_str(vector).unwrap();
    let statement = &vector["statement"];
    let expected = bundle(
        &serde_json_canonicalizer::to_vec(statement).unwrap(),
        &vector["signature"],
    );
    assert_eq!(
        verify(&serde_json::to_vec(&expected).unwrap(), trusted).unwrap(),
        *statement
    );
    let signed = sign(statement, secret).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&signed).unwrap(), expected);
}

#[test]
fn openssl_vectors() {
    let ed = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
    check(
        include_str!("managed_v2/ed25519.json"),
        SigningKey::Ed25519(&ed),
        TrustedKey::Ed25519(&ed.verifying_key()),
    );
    let ml = keyfiles::parse_private_key_file(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../testkeys/builderA_key.private")
            .as_path(),
    )
    .unwrap();
    check(
        include_str!("managed_v2/ml-dsa-65.json"),
        SigningKey::MlDsa65(&ml),
        TrustedKey::MlDsa65(&ml.verifying_key()),
    );
}

#[test]
fn reject_mixed_evidence_wrong_key_and_changed_payload() {
    let ed = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
    let public = ed.verifying_key();
    let vector: Value = serde_json::from_str(include_str!("managed_v2/ed25519.json")).unwrap();
    let bytes = sign(&vector["statement"], SigningKey::Ed25519(&ed)).unwrap();
    let other = ed25519_dalek::SigningKey::from_bytes(&[43; 32]);
    assert!(verify(&bytes, TrustedKey::Ed25519(&other.verifying_key())).is_err());
    let original: Value = serde_json::from_slice(&bytes).unwrap();
    for (pointer, value) in [
        ("/mediaType", json!("other")),
        ("/payload/payloadType", json!("other")),
        ("/payload/payload", json!("e30=")),
        (
            "/verificationMaterial",
            json!({"publicKey": original["verificationMaterial"]["publicKey"], "transparencyLogProof": {}}),
        ),
    ] {
        let mut changed = original.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        assert!(
            verify(
                &serde_json::to_vec(&changed).unwrap(),
                TrustedKey::Ed25519(&public)
            )
            .is_err()
        );
    }
}
