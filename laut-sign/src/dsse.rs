//! DSSE v1: sign the exact in-toto payload bytes with pure ML-DSA-65.
use crate::keyfiles::{SigningKey, VerifyingKey, builder_id, key_id};
use crate::statement::validate_statement_structure;
use base64::{
    Engine as _, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use ml_dsa::{
    Keypair, MlDsa65, Signature,
    signature::{Signer, Verifier},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const MAX_OBJECT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Statement(#[from] crate::statement::Error),
    #[error("invalid DSSE envelope: {0}")]
    Invalid(&'static str),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("base64: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("key/signature: {0}")]
    Key(#[from] crate::keyfiles::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeSignature {
    #[serde(default)]
    pub keyid: String,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DsseEnvelope {
    pub payload_type: String,
    pub payload: String,
    pub signatures: [EnvelopeSignature; 1],
}

pub fn encode(bytes: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn decode(text: &str) -> Result<Vec<u8>, Error> {
    // DSSE accepts either alphabet, with or without padding.
    let normalized = text.replace('-', "+").replace('_', "/");
    Ok(GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
    )
    .decode(normalized)?)
}

pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    bytes.extend_from_slice(payload);
    bytes
}

/// Reject duplicate object keys at every nesting level before interpreting a claim.
pub fn parse_json(bytes: &[u8]) -> Result<Value, Error> {
    struct Unique(Value);
    impl<'de> Deserialize<'de> for Unique {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = Unique;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("JSON without duplicate keys")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Unique, A::Error> {
                    let mut out = serde_json::Map::new();
                    while let Some((key, Unique(value))) = map.next_entry::<String, Unique>()? {
                        if out.insert(key, value).is_some() {
                            return Err(serde::de::Error::custom("duplicate JSON key"));
                        }
                    }
                    Ok(Unique(Value::Object(out)))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Unique, A::Error> {
                    let mut out = Vec::new();
                    while let Some(Unique(v)) = seq.next_element()? {
                        out.push(v);
                    }
                    Ok(Unique(Value::Array(out)))
                }
                fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Unique, E> {
                    Ok(Unique(json!(v)))
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_unit<E: serde::de::Error>(self) -> Result<Unique, E> {
                    Ok(Unique(Value::Null))
                }
            }
            d.deserialize_any(Visitor)
        }
    }
    Ok(serde_json::from_slice::<Unique>(bytes)?.0)
}

/// Validate the managed-key wire contract: statement structure plus explicit
/// signer-builder binding (`builder.id == urn:laut:builder:sha256:<spki>`).
fn validate_statement(s: &Value, key: &VerifyingKey) -> Result<(), Error> {
    validate_statement_structure(s)?;
    if s["predicate"]["runDetails"]["builder"]["id"] != builder_id(key)? {
        return Err(Error::Invalid(
            "statement builder.id does not match verifying key",
        ));
    }
    Ok(())
}

impl DsseEnvelope {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() as u64 > MAX_OBJECT_BYTES {
            return Err(Error::Invalid("envelope too large"));
        }
        let env: Self = serde_json::from_slice(bytes)?;
        if env.payload_type != PAYLOAD_TYPE {
            return Err(Error::Invalid("unexpected payload type"));
        }
        Ok(env)
    }

    pub fn sign(statement: &Value, key: &SigningKey) -> Result<Self, Error> {
        let public = key.verifying_key();
        validate_statement(statement, &public)?;
        let payload = serde_json::to_vec(statement)?;
        let signature = key.sign(&pae(PAYLOAD_TYPE, &payload));
        Ok(Self {
            payload_type: PAYLOAD_TYPE.into(),
            payload: encode(payload),
            signatures: [EnvelopeSignature {
                keyid: key_id(&public)?,
                sig: encode(signature.encode()),
            }],
        })
    }

    pub fn verify(&self, key: &VerifyingKey) -> Result<Value, Error> {
        let [entry] = &self.signatures;
        if self.payload_type != PAYLOAD_TYPE {
            return Err(Error::Invalid("unexpected payload type"));
        }
        let payload = decode(&self.payload)?;
        let signature = Signature::<MlDsa65>::try_from(decode(&entry.sig)?.as_slice())
            .map_err(|_| Error::Invalid("invalid signature encoding"))?;
        key.verify(&pae(PAYLOAD_TYPE, &payload), &signature)
            .map_err(|_| Error::Invalid("signature verification failed"))?;
        let statement = parse_json(&payload)?;
        validate_statement(&statement, key)?;
        Ok(statement)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statement::*;
    fn fixture() -> (SigningKey, DsseEnvelope) {
        let key = SigningKey::from_seed(&[0x65; 32].into());
        let outputs = json!({"out": {
            "path": format!("/nix/store/{}-test", "0".repeat(32)),
            "hash": format!("sha256:{}", "0".repeat(52)),
        }});
        let statement = build_trace_statement(
            &crate::statement::Build::Ca {
                input_hash: "0".repeat(32),
                outputs: outputs,
                castore: json!({"out": "CgA"}),
            },
            None,
            42,
            Some("nix"),
            Some("2.34"),
            &builder_id(&key.verifying_key()).unwrap(),
        )
        .unwrap();
        let env = DsseEnvelope::sign(&statement, &key).unwrap();
        (key, env)
    }

    #[test]
    fn binds_type_and_builder_to_the_signer() {
        let (key, mut env) = fixture();
        let public = key.verifying_key();
        let mut s = env.verify(&public).unwrap();
        s["predicate"]["runDetails"]["builder"]["id"] = "urn:other".into();
        assert!(DsseEnvelope::sign(&s, &key).is_err());
        env.payload_type = "other".into();
        assert!(env.verify(&public).is_err());
    }

    #[test]
    fn rejects_duplicate_fields_and_ambiguous_envelopes() {
        assert!(parse_json(br#"{"x":{"y":1,"y":2}}"#).is_err());
        let (_, envelope) = fixture();
        let mut container = serde_json::to_value(&envelope).unwrap();
        container["messageSignature"] = json!({});
        assert!(DsseEnvelope::parse(&serde_json::to_vec(&container).unwrap()).is_err());
        let mut multi = serde_json::to_value(&envelope).unwrap();
        multi["signatures"] = json!([envelope.signatures[0], envelope.signatures[0]]);
        assert!(DsseEnvelope::parse(&serde_json::to_vec(&multi).unwrap()).is_err());
    }

    #[test]
    fn critical_features_are_opaque_sets_not_signing_policy() {
        let (key, envelope) = fixture();
        let mut statement = envelope.verify(&key.verifying_key()).unwrap();
        for features in [
            Value::Null,
            json!([]),
            json!(["gpu-access"]),
            json!(["", "GPU", "gpu", " gpu ", "arbitrary:/feature.v2"]),
        ] {
            statement["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"] =
                features;
            let signed = DsseEnvelope::sign(&statement, &key).unwrap();
            assert_eq!(signed.verify(&key.verifying_key()).unwrap(), statement);
            if statement["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"]
                .as_array()
                .is_some_and(|features| !features.is_empty())
            {
                let mut stripped = statement.clone();
                stripped["predicate"]["buildDefinition"]["externalParameters"]
                    .as_object_mut()
                    .unwrap()
                    .remove("criticalFeatures");
                let mut tampered = signed;
                let env = &mut tampered;
                env.payload = encode(serde_json::to_vec(&stripped).unwrap());
                assert!(tampered.verify(&key.verifying_key()).is_err());
            }
        }
        for features in [
            json!("gpu-access"),
            json!({}),
            json!(false),
            json!([null]),
            json!([1]),
            json!(["gpu-access", "gpu-access"]),
        ] {
            statement["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"] =
                features.clone();
            assert!(DsseEnvelope::sign(&statement, &key).is_err(), "{features}");
            let mut malformed = envelope.clone();
            let env = &mut malformed;
            let bytes = serde_json::to_vec(&statement).unwrap();
            env.payload = encode(&bytes);
            let sig = key.sign(&pae(PAYLOAD_TYPE, &bytes)).encode();
            env.signatures[0].sig = encode(sig);
            assert!(matches!(
                malformed.verify(&key.verifying_key()),
                Err(super::Error::Statement(_))
            ));
        }
        statement["predicate"]["buildDefinition"]["externalParameters"]
            .as_object_mut()
            .unwrap()
            .remove("criticalFeatures");
        assert_eq!(
            DsseEnvelope::sign(&statement, &key)
                .unwrap()
                .verify(&key.verifying_key())
                .unwrap(),
            statement
        );
    }

    #[test]
    fn supplementary_evidence_and_representations_round_trip() {
        let (key, envelope) = fixture();
        let mut statement = envelope.verify(&key.verifying_key()).unwrap();
        statement["example_metadata"] = json!({"arbitrary": [1, null, true]});
        statement["predicate"]["runDetails"]["builder"]["example_host"] =
            json!({"hardwareEvidence": {"format": "experimental", "value": "opaque"}});
        statement["predicate"]["buildDefinition"]["externalParameters"]["resolvedInput"]["digest"]
            ["experimental-request"] = "opaque-request-id".into();
        statement["subject"][0]["digest"]["example-nar-sha512"] = "ab".repeat(64).into();
        statement["subject"][0]["digest"]["experimental-tree"] = "opaque-output-id".into();
        statement["subject"][0]["annotations"]["example_representation"] =
            json!({"format": "alternative-tree", "root": "opaque"});
        let signed = DsseEnvelope::sign(&statement, &key).unwrap();
        assert_eq!(signed.verify(&key.verifying_key()).unwrap(), statement);
        assert_eq!(
            nix_input_hash(&statement),
            Some("00000000000000000000000000000000")
        );
    }

    #[test]
    fn laut_requires_nix_identifiers_for_the_input_and_every_output() {
        let (key, envelope) = fixture();
        let mut statement = envelope.verify(&key.verifying_key()).unwrap();
        let digest = &mut statement["subject"][0]["digest"];
        digest.as_object_mut().unwrap().remove(SNIX_CASTORE_ENTRY);
        let mut dev = statement["subject"][0].clone();
        dev["name"] = json!("dev");
        statement["subject"].as_array_mut().unwrap().push(dev);
        let signed = DsseEnvelope::sign(&statement, &key).unwrap();
        assert_eq!(signed.verify(&key.verifying_key()).unwrap(), statement);

        for (resource, scheme, malformed) in [
            (
                "/predicate/buildDefinition/externalParameters/resolvedInput",
                NIX_RESOLVED_INPUT,
                "e".repeat(32),
            ),
            (
                "/predicate/buildDefinition/externalParameters/resolvedInput",
                NIX_RESOLVED_INPUT,
                "0".repeat(31),
            ),
            ("/subject/0", NIX_CA_STORE_PATH, "relative/path".into()),
            (
                "/subject/1",
                NIX_CA_STORE_PATH,
                format!("/tmp/{}-test", "0".repeat(32)),
            ),
            ("/subject/1", NIX_NAR_SHA256, "A".repeat(64)),
            ("/subject/0", NIX_NAR_SHA256, "0".repeat(63)),
        ] {
            let mut bad = statement.clone();
            let digest = &mut bad.pointer_mut(resource).unwrap()["digest"];
            digest["future-id"] = digest.as_object_mut().unwrap().remove(scheme).unwrap();
            assert!(DsseEnvelope::sign(&bad, &key).is_err(), "missing {scheme}");
            bad.pointer_mut(resource).unwrap()["digest"][scheme] = json!(malformed);
            assert!(DsseEnvelope::sign(&bad, &key).is_err(), "invalid {scheme}");
        }
    }

    #[test]
    fn pae_vector_and_base64_variants() {
        assert_eq!(
            pae("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
        );
        for value in ["+/8=", "-_8=", "+/8", "-_8"] {
            assert_eq!(decode(value).unwrap(), [251, 255]);
        }
    }
}
