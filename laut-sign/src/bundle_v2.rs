//! Experimental offline managed-key profile. See docs/managed-bundle-v2.md.
//! No format detection: callers select this protocol and a trusted key explicitly.
use crate::{dsse, keyfiles, statement};
use ed25519_dalek::{Signer as _, pkcs8::EncodePublicKey};
use ml_dsa::{
    Keypair, MlDsa65, Signature,
    signature::{Signer, Verifier},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

const MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v2.0+json";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid managed-key bundle: {0}")]
    Invalid(&'static str),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Statement(#[from] statement::Error),
    #[error(transparent)]
    Payload(#[from] dsse::Error),
    #[error(transparent)]
    Key(#[from] keyfiles::Error),
}

pub enum SigningKey<'a> {
    MlDsa65(&'a keyfiles::SigningKey),
    Ed25519(&'a ed25519_dalek::SigningKey),
}

pub enum TrustedKey<'a> {
    MlDsa65(&'a keyfiles::VerifyingKey),
    Ed25519(&'a ed25519_dalek::VerifyingKey),
}

impl TrustedKey<'_> {
    pub fn builder_id(&self) -> Result<String, Error> {
        match self {
            Self::MlDsa65(key) => Ok(keyfiles::builder_id(key)?),
            Self::Ed25519(key) => {
                let der = key
                    .to_public_key_der()
                    .map_err(|_| Error::Invalid("Ed25519 SPKI"))?;
                let digest = data_encoding::HEXLOWER.encode(&Sha256::digest(der.as_bytes()));
                Ok(format!("urn:laut:builder:sha256:{digest}"))
            }
        }
    }
}

// Strict subset of sigstore_bundle_v2.proto, pinned in docs/managed-bundle-v2.md.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Bundle {
    media_type: String,
    verification_material: Material,
    payload: Payload,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Payload {
    payload_type: String,
    payload: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Material {
    public_key: PublicKey,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicKey {
    signature: BundleSignature,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleSignature {
    signature: String,
}

fn message(payload: &[u8]) -> Vec<u8> {
    let mut msg = b"sigstore.dev/v1\0".to_vec();
    let digest = Sha256::digest(dsse::pae(dsse::PAYLOAD_TYPE, payload));
    msg.extend_from_slice(&Sha256::digest(digest));
    msg
}

fn canonical(statement: &Value, builder: &str) -> Result<Vec<u8>, Error> {
    statement::validate_statement_structure(statement)?;
    if statement["predicate"]["runDetails"]["builder"]["id"] != builder {
        return Err(Error::Invalid("builder does not match key"));
    }
    let features =
        statement["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"]
            .as_array()
            .ok_or(Error::Invalid("missing criticalFeatures array"))?;
    if !features.iter().map(Value::as_str).is_sorted()
        || !statement["subject"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["name"].as_str())
            .is_sorted()
    {
        return Err(Error::Invalid("unsorted features or subjects"));
    }
    let bytes = serde_json_canonicalizer::to_vec(statement)?;
    // Do not silently change integer-valued claims through JCS binary64 conversion.
    if dsse::parse_json(&bytes)? != *statement {
        return Err(Error::Invalid("lossy canonicalization"));
    }
    Ok(bytes)
}

/// Sign a structurally valid statement for this key and return compact ProtoJSON.
pub fn sign(statement: &Value, key: SigningKey<'_>) -> Result<Vec<u8>, Error> {
    let (payload, signature) = match key {
        SigningKey::MlDsa65(key) => {
            let payload = canonical(statement, &keyfiles::builder_id(&key.verifying_key())?)?;
            let sig = key.sign(&message(&payload));
            (payload, dsse::encode(sig.encode()))
        }
        SigningKey::Ed25519(key) => {
            let id = TrustedKey::Ed25519(&key.verifying_key()).builder_id()?;
            let payload = canonical(statement, &id)?;
            let sig = key.sign(&message(&payload));
            (payload, dsse::encode(sig.to_bytes()))
        }
    };
    let bytes = serde_json::to_vec(&Bundle {
        media_type: MEDIA_TYPE.into(),
        verification_material: Material {
            public_key: PublicKey {
                signature: BundleSignature { signature },
            },
        },
        payload: Payload {
            payload_type: dsse::PAYLOAD_TYPE.into(),
            payload: dsse::encode(payload),
        },
    })?;
    check_size(&bytes)?;
    Ok(bytes)
}

fn check_size(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() as u64 > dsse::MAX_OBJECT_BYTES {
        return Err(Error::Invalid("bundle too large"));
    }
    Ok(())
}

/// Authenticate the exact embedded bytes before parsing. This does not admit
/// the claim under a trust model or validate any evidence in byproducts.
pub fn verify(bytes: &[u8], key: TrustedKey<'_>) -> Result<Value, Error> {
    check_size(bytes)?;
    let bundle: Bundle = serde_json::from_slice(bytes)?;
    if bundle.media_type != MEDIA_TYPE || bundle.payload.payload_type != dsse::PAYLOAD_TYPE {
        return Err(Error::Invalid("unexpected bundle or payload type"));
    }
    let payload = dsse::decode(&bundle.payload.payload)?;
    let sig = dsse::decode(&bundle.verification_material.public_key.signature.signature)?;
    let msg = message(&payload);
    let valid = match key {
        TrustedKey::MlDsa65(k) => {
            Signature::<MlDsa65>::try_from(sig.as_slice()).is_ok_and(|s| k.verify(&msg, &s).is_ok())
        }
        TrustedKey::Ed25519(k) => ed25519_dalek::Signature::from_slice(&sig)
            .is_ok_and(|s| k.verify_strict(&msg, &s).is_ok()),
    };
    if !valid {
        return Err(Error::Invalid("signature verification failed"));
    }
    let statement = dsse::parse_json(&payload)?;
    if canonical(&statement, &key.builder_id()?)? != payload {
        return Err(Error::Invalid("noncanonical statement"));
    }
    Ok(statement)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reject_valid_signatures_over_out_of_profile_statements() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let public = key.verifying_key();
        let statement = statement::build_trace_statement(
            &"0".repeat(32),
            None,
            &json!({"out": {"path": format!("/nix/store/{}-test", "0".repeat(32)),
                "hash": format!("sha256:{}", "0".repeat(52))}}),
            &json!({"out": "CgA"}),
            42,
            None,
            None,
            &TrustedKey::Ed25519(&public).builder_id().unwrap(),
            false,
        )
        .unwrap();
        let signed = sign(&statement, SigningKey::Ed25519(&key)).unwrap();
        let mut bundle: Bundle = serde_json::from_slice(&signed).unwrap();
        let mut reject = |payload: Vec<u8>| {
            bundle.verification_material.public_key.signature.signature =
                dsse::encode(key.sign(&message(&payload)).to_bytes());
            bundle.payload.payload = dsse::encode(payload);
            assert!(
                verify(
                    &serde_json::to_vec(&bundle).unwrap(),
                    TrustedKey::Ed25519(&public)
                )
                .is_err()
            );
        };
        reject(serde_json::to_vec_pretty(&statement).unwrap());
        for (path, value) in [
            (
                "/predicate/runDetails/builder/id",
                json!("urn:someone-else"),
            ),
            (
                "/predicate/buildDefinition/externalParameters/criticalFeatures",
                json!(["z", "a"]),
            ),
            (
                "/predicate/buildDefinition/externalParameters/criticalFeatures",
                Value::Null,
            ),
        ] {
            let mut changed = statement.clone();
            *changed.pointer_mut(path).unwrap() = value;
            reject(serde_json_canonicalizer::to_vec(&changed).unwrap());
        }
    }
}
