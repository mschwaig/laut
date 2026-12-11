//! Managed-key Sigstore bundles and laut's SLSA provenance profile.
//! See docs/slsa-provenance-v1.md for the wire contract.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use base64::{
    Engine as _, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};

use crate::keyfiles::{LautSigningKey, LautVerifyingKey};

pub const BUNDLE_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";
// Versioned GitHub-namespaced build types for now; if adopted upstream these
// can move to `https://laut.nixos.org/slsa/build-types/{ca,synthetic-ia}/v1`.
pub const CA_BUILD_TYPE: &str = "https://github.com/mschwaig/laut/slsa/build-types/ca/v1";
pub const IA_BUILD_TYPE: &str = "https://github.com/mschwaig/laut/slsa/build-types/synthetic-ia/v1";
pub const NIX_RESOLVED_INPUT: &str = "nix-ca-rdrv";
pub const NIX_CA_STORE_PATH: &str = "nix-ca-store-path";
pub const NIX_NAR_SHA256: &str = "nix-nar-sha256";
pub const SNIX_CASTORE_ENTRY: &str = "snix-castore-entry";
pub const NITRO_ATTESTATION_BYPRODUCT: &str = "aws-nitro-nsm-attestation";
pub const COSE_SIGN1_MEDIA_TYPE: &str = "application/cose; cose-type=\"cose-sign1\"";
pub const MAX_OBJECT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid attestation: {0}")]
    Invalid(&'static str),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("base64: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("key/signature: {0}")]
    Key(#[from] crate::keyfiles::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Bundle {
    pub media_type: String,
    pub verification_material: VerificationMaterial,
    pub dsse_envelope: Envelope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerificationMaterial {
    pub public_key: PublicKeyHint,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tlog_entries: Vec<Value>,
    /// Optional RFC 3161 signed timestamp material defined by Sigstore Bundle
    /// v0.3. Preserved untouched on round-trip so timestamped v0.3 bundles are
    /// not rejected; not yet enforced by this managed-key verifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_verification_data: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyHint {
    pub hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Envelope {
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<EnvelopeSignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopeSignature {
    #[serde(default)]
    pub keyid: String,
    pub sig: String,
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

pub fn builder_id(key: &LautVerifyingKey) -> Result<String, Error> {
    Ok(key.builder_id()?)
}

/// Match `go-securesystemslib`'s default DSSE key hint. This is only a hint;
/// consensus and builder IDs still use the full SPKI fingerprint.
pub fn key_hint(key: &LautVerifyingKey) -> String {
    key.ssh_key_hint()
}

impl Bundle {
    pub fn sign(statement: &Value, key: &LautSigningKey) -> Result<Self, Error> {
        let verifying = key.verifying_key();
        validate_statement(statement, &verifying)?;
        let payload = serde_json::to_vec(statement)?;
        let sig_bytes = key.sign_pae(&pae(PAYLOAD_TYPE, &payload))?;
        let hint = key_hint(&verifying);
        Ok(Self {
            media_type: BUNDLE_TYPE.into(),
            verification_material: VerificationMaterial {
                public_key: PublicKeyHint { hint: hint.clone() },
                tlog_entries: Vec::new(),
                timestamp_verification_data: None,
            },
            dsse_envelope: Envelope {
                payload_type: PAYLOAD_TYPE.into(),
                payload: encode(payload),
                signatures: vec![EnvelopeSignature {
                    keyid: hint,
                    sig: encode(sig_bytes),
                }],
            },
        })
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(pae(
            &self.dsse_envelope.payload_type,
            &decode(&self.dsse_envelope.payload)?,
        ))
    }

    pub fn signature(&self) -> Result<Vec<u8>, Error> {
        if self.dsse_envelope.signatures.len() != 1 {
            return Err(Error::Invalid(
                "a bundle must have exactly one DSSE signature",
            ));
        }
        decode(&self.dsse_envelope.signatures[0].sig)
    }

    /// Authenticate the statement and validate its structure. Consumers must
    /// separately select usable identities and accept critical features before
    /// using it as build evidence.
    pub fn verify(&self, key: &LautVerifyingKey) -> Result<Value, Error> {
        if self.media_type != BUNDLE_TYPE
            && self.media_type != "application/vnd.dev.sigstore.bundle+json;version=0.3"
        {
            return Err(Error::Invalid("unsupported bundle version"));
        }
        if self.dsse_envelope.payload_type != PAYLOAD_TYPE {
            return Err(Error::Invalid("unexpected DSSE payload type"));
        }
        let sig_bytes = self.signature()?;
        // In Sigstore Bundle v0.3, DSSE `keyid` is optional when
        // `verificationMaterial.publicKey.hint` carries the hint. Reject
        // conflicting non-empty hints, but allow an omitted/empty `keyid`.
        let keyid = &self.dsse_envelope.signatures[0].keyid;
        if !keyid.is_empty() && keyid != &self.verification_material.public_key.hint {
            return Err(Error::Invalid("inconsistent key hints"));
        }
        let payload = decode(&self.dsse_envelope.payload)?;
        key.verify_pae(&pae(PAYLOAD_TYPE, &payload), &sig_bytes)?;
        let statement = parse_json(&payload)?;
        validate_statement(&statement, key)?;
        Ok(statement)
    }
}

/// Reject duplicate object keys at all depths, including otherwise opaque metadata.
/// Independent verifiers must interpret the same authenticated JSON identically.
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

pub fn parse_bundle(bytes: &[u8]) -> Result<Bundle, Error> {
    if bytes.len() as u64 > MAX_OBJECT_BYTES {
        return Err(Error::Invalid("bundle too large"));
    }
    Ok(serde_json::from_value(parse_json(bytes)?)?)
}

/// Select the complete-request identity supported by the Nix cache and reasoner.
/// Other schemes remain valid wire representations, but cannot serve this lookup.
pub fn nix_input_hash(statement: &Value) -> Option<&str> {
    let hash = statement
        .pointer("/predicate/buildDefinition/externalParameters/resolvedInput/digest")?
        .get(NIX_RESOLVED_INPUT)?
        .as_str()?;
    if hash.len() != 32 {
        return None;
    }
    let bytes = nix_compat::nixbase32::decode(hash).ok()?;
    (bytes.len() == 20 && nix_compat::nixbase32::encode(&bytes) == hash).then_some(hash)
}

/// Select an output identity usable for Nix dependency substitution and consensus.
pub fn nix_output_path(subject: &Value) -> Option<&str> {
    let path = subject.get("digest")?.get(NIX_CA_STORE_PATH)?.as_str()?;
    crate::store_path::extract_store_hash(path).ok()?;
    Some(path)
}

pub fn build_type(statement: &Value) -> Option<&str> {
    statement
        .pointer("/predicate/buildDefinition/buildType")
        .and_then(Value::as_str)
}

pub fn from_ia(statement: &Value) -> bool {
    build_type(statement) == Some(IA_BUILD_TYPE)
}

/// Validate the envelope-agnostic in-toto/SLSA statement structure without
/// binding `builder.id` to a specific managed signing key or imposing a
/// consumer's feature policy.
pub fn validate_statement_structure(s: &Value) -> Result<(), Error> {
    let invalid = || Error::Invalid("statement does not match laut's SLSA v1 profile");
    if s["_type"] != STATEMENT_TYPE || s["predicateType"] != PREDICATE_TYPE {
        return Err(invalid());
    }
    let build = &s["predicate"]["buildDefinition"];
    if build["buildType"] != CA_BUILD_TYPE && build["buildType"] != IA_BUILD_TYPE {
        return Err(invalid());
    }
    let params = build["externalParameters"]
        .as_object()
        .ok_or_else(invalid)?;
    if params
        .keys()
        .any(|name| name != "resolvedInput" && name != "criticalFeatures")
    {
        return Err(invalid());
    }
    if let Some(features) = params.get("criticalFeatures").filter(|v| !v.is_null()) {
        let mut seen = HashSet::new();
        for feature in features.as_array().ok_or_else(invalid)? {
            if !seen.insert(feature.as_str().ok_or_else(invalid)?) {
                return Err(invalid());
            }
        }
    }
    validate_identity_resource(params.get("resolvedInput").ok_or_else(invalid)?)?;
    let run = &s["predicate"]["runDetails"];
    if run["builder"]["id"]
        .as_str()
        .is_none_or(|id| id.is_empty())
    {
        return Err(invalid());
    }
    if let Some(versions) = run["builder"].get("version") {
        if !versions.is_null()
            && !versions
                .as_object()
                .is_some_and(|m| m.values().all(Value::is_string))
        {
            return Err(invalid());
        }
    }
    let invocation = run["metadata"]["invocationId"]
        .as_str()
        .ok_or_else(invalid)?;
    if invocation.len() != 32
        || !invocation
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid());
    }
    let subjects = s["subject"].as_array().ok_or_else(invalid)?;
    if subjects.is_empty() {
        return Err(invalid());
    }
    let mut names = HashSet::new();
    for subject in subjects {
        validate_identity_resource(subject)?;
        let name = subject["name"].as_str().ok_or_else(invalid)?;
        if name.is_empty() || !names.insert(name) {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Validate the managed-key wire contract: statement structure plus explicit
/// signer-builder binding (`builder.id == urn:laut:builder:sha256:<spki>`).
pub fn validate_statement(s: &Value, key: &LautVerifyingKey) -> Result<(), Error> {
    validate_statement_structure(s)?;
    if s["predicate"]["runDetails"]["builder"]["id"] != builder_id(key)? {
        return Err(Error::Invalid(
            "statement builder.id does not match verifying key",
        ));
    }
    Ok(())
}

/// Deterministic 48-byte SHA-384 commitment over the authenticated build claim
/// (`buildType`, `builder.id`, all `resolvedInput` digests, sorted
/// `criticalFeatures`, and all `subject` names and digests).
///
/// Explicitly excludes `byproducts` and `metadata.invocationId` so hardware
/// attestations (AWS Nitro `user_data`, SEV-SNP `report_data`, TDX
/// `reportdata`, TPM `qualifyingData`) can bind the exact build claim without
/// circular hashing when embedded in `predicate.runDetails.byproducts`.
pub fn claim_commitment(statement: &Value) -> Result<[u8; 48], Error> {
    validate_statement_structure(statement)?;

    fn update_len(h: &mut Sha384, n: usize) {
        h.update((n as u64).to_be_bytes());
    }
    fn update_str(h: &mut Sha384, s: &str) {
        update_len(h, s.len());
        h.update(s.as_bytes());
    }
    fn update_digest_set(h: &mut Sha384, map: &serde_json::Map<String, Value>) {
        let sorted: BTreeMap<&str, &str> = map
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str().expect("validated digest value")))
            .collect();
        update_len(h, sorted.len());
        for (scheme, value) in sorted {
            update_str(h, scheme);
            update_str(h, value);
        }
    }

    let mut hasher = Sha384::new();
    hasher.update(b"laut:claim:v1\0");

    let build = &statement["predicate"]["buildDefinition"];
    update_str(&mut hasher, build["buildType"].as_str().expect("validated buildType"));
    update_str(
        &mut hasher,
        statement["predicate"]["runDetails"]["builder"]["id"]
            .as_str()
            .expect("validated builder.id"),
    );

    let params = build["externalParameters"]
        .as_object()
        .expect("validated externalParameters");
    update_digest_set(
        &mut hasher,
        params["resolvedInput"]["digest"]
            .as_object()
            .expect("validated resolvedInput.digest"),
    );

    let mut features = BTreeSet::new();
    if let Some(arr) = params
        .get("criticalFeatures")
        .and_then(Value::as_array)
    {
        for f in arr {
            features.insert(f.as_str().expect("validated feature"));
        }
    }
    update_len(&mut hasher, features.len());
    for feature in features {
        update_str(&mut hasher, feature);
    }

    let mut subjects: BTreeMap<&str, &serde_json::Map<String, Value>> = BTreeMap::new();
    for subject in statement["subject"].as_array().expect("validated subjects") {
        let name = subject["name"].as_str().expect("validated subject name");
        let digests = subject["digest"]
            .as_object()
            .expect("validated subject digest");
        subjects.insert(name, digests);
    }
    update_len(&mut hasher, subjects.len());
    for (name, digests) in subjects {
        update_str(&mut hasher, name);
        update_digest_set(&mut hasher, digests);
    }

    Ok(hasher.finalize().into())
}

/// Exact payload extended into AWS Nitro `PCR16` (followed by `LockPCR(16)`)
/// before executing an untrusted derivation build.
pub fn nitro_pcr16_data(build_type: &str, input_hash: &str) -> Vec<u8> {
    let mut data = Vec::with_capacity(8 + build_type.len() + 1 + input_hash.len());
    data.extend_from_slice(b"laut:v1\0");
    data.extend_from_slice(build_type.as_bytes());
    data.push(0);
    data.extend_from_slice(input_hash.as_bytes());
    data
}

/// Expected AWS Nitro `PCR16` value after extending the zero initial PCR with
/// [`nitro_pcr16_data`]: `SHA-384(0^48 || "laut:v1\0" || buildType || "\0" || input_hash)`.
pub fn nitro_pcr16_expected(build_type: &str, input_hash: &str) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update([0u8; 48]);
    hasher.update(nitro_pcr16_data(build_type, input_hash));
    hasher.finalize().into()
}

/// Attach a raw CBOR `COSE_Sign1` AWS Nitro NSM attestation document under
/// `predicate.runDetails.byproducts`, preserving any existing byproducts (such
/// as `laut-debug-preimage`).
pub fn attach_nitro_attestation(statement: &mut Value, cose_doc: &[u8]) -> Result<(), Error> {
    if cose_doc.is_empty() {
        return Err(Error::Invalid("empty Nitro attestation document"));
    }
    let run = statement
        .pointer_mut("/predicate/runDetails")
        .and_then(Value::as_object_mut)
        .ok_or(Error::Invalid("statement missing runDetails"))?;
    let byproducts = run
        .entry("byproducts")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or(Error::Invalid("runDetails.byproducts must be an array"))?;
    if byproducts
        .iter()
        .any(|b| b.get("name").and_then(Value::as_str) == Some(NITRO_ATTESTATION_BYPRODUCT))
    {
        return Err(Error::Invalid("duplicate Nitro attestation byproduct"));
    }
    byproducts.push(json!({
        "name": NITRO_ATTESTATION_BYPRODUCT,
        "mediaType": COSE_SIGN1_MEDIA_TYPE,
        "content": encode(cose_doc),
    }));
    Ok(())
}

/// Extract the raw CBOR `COSE_Sign1` bytes of the `aws-nitro-nsm-attestation`
/// byproduct, if present. Rejects duplicate or malformed Nitro byproduct
/// entries.
pub fn extract_nitro_attestation(statement: &Value) -> Result<Option<Vec<u8>>, Error> {
    let Some(byproducts) = statement
        .pointer("/predicate/runDetails/byproducts")
        .filter(|v| !v.is_null())
    else {
        return Ok(None);
    };
    let arr = byproducts
        .as_array()
        .ok_or(Error::Invalid("runDetails.byproducts must be an array"))?;
    let mut found: Option<Vec<u8>> = None;
    for entry in arr {
        if entry.get("name").and_then(Value::as_str) != Some(NITRO_ATTESTATION_BYPRODUCT) {
            continue;
        }
        if found.is_some() {
            return Err(Error::Invalid("duplicate Nitro attestation byproduct"));
        }
        if entry.get("mediaType").and_then(Value::as_str) != Some(COSE_SIGN1_MEDIA_TYPE) {
            return Err(Error::Invalid("unexpected Nitro attestation mediaType"));
        }
        let content = entry
            .get("content")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(Error::Invalid("missing Nitro attestation content"))?;
        let bytes = decode(content)?;
        if bytes.is_empty() {
            return Err(Error::Invalid("empty Nitro attestation content"));
        }
        found = Some(bytes);
    }
    Ok(found)
}

fn validate_identity_resource(resource: &Value) -> Result<(), Error> {
    let invalid = || Error::Invalid("invalid resource descriptor");
    let fields = resource.as_object().ok_or_else(invalid)?;
    let digests = resource["digest"]
        .as_object()
        .filter(|m| !m.is_empty())
        .ok_or_else(invalid)?;
    if !digests
        .iter()
        .all(|(scheme, value)| !scheme.is_empty() && value.as_str().is_some_and(|s| !s.is_empty()))
    {
        return Err(invalid());
    }
    for name in ["name", "uri", "downloadLocation", "mediaType", "content"] {
        if fields
            .get(name)
            .is_some_and(|v| !v.is_null() && !v.is_string())
        {
            return Err(invalid());
        }
    }
    if fields
        .get("annotations")
        .is_some_and(|v| !v.is_null() && !v.is_object())
    {
        return Err(invalid());
    }
    if let Some(content) = resource["content"].as_str() {
        decode(content)?;
    }
    Ok(())
}

/// Build an unsigned in-toto Statement v1 / SLSA Provenance v1 JSON value.
///
/// Split out from [`create_trace_bundle`] so hardware-attested signers can
/// compute [`claim_commitment`], attach attestation evidence via
/// [`attach_nitro_attestation`], and sign with [`Bundle::sign`].
#[allow(clippy::too_many_arguments)]
pub fn build_trace_statement(
    input_hash: &str,
    debug: Option<&Value>,
    outputs: &Value,
    castore: &Value,
    invocation: u128,
    flavor: Option<&str>,
    version: Option<&str>,
    builder_id_str: &str,
    from_ia: bool,
) -> Result<Value, Error> {
    let mut subjects = Vec::new();
    for (name, output) in outputs
        .as_object()
        .ok_or(Error::Invalid("outputs must be an object"))?
    {
        let hash = output["hash"]
            .as_str()
            .and_then(|s| s.strip_prefix("sha256:"))
            .ok_or(Error::Invalid("expected a SHA-256 NAR hash"))?;
        let digest =
            nix_compat::nixbase32::decode(hash).map_err(|_| Error::Invalid("invalid NAR hash"))?;
        if digest.len() != 32 {
            return Err(Error::Invalid("expected a SHA-256 NAR hash"));
        }
        let mut metadata = output
            .as_object()
            .ok_or(Error::Invalid("invalid output"))?
            .clone();
        metadata.remove("path");
        metadata.remove("hash");
        subjects.push(json!({
            "name": name,
            "digest": {
                NIX_CA_STORE_PATH: output["path"],
                NIX_NAR_SHA256: data_encoding::HEXLOWER.encode(&digest),
                SNIX_CASTORE_ENTRY: encode(decode(castore[name].as_str().ok_or(Error::Invalid("missing castore entry"))?)?),
            },
            "annotations": {
                "laut_output": metadata,
            },
        }));
    }
    let mut versions = serde_json::Map::new();
    if let Some(f) = flavor {
        versions.insert("nixFlavor".into(), f.into());
    }
    if let Some(v) = version {
        versions.insert("nixVersion".into(), v.into());
    }
    let mut statement = json!({
        "_type": STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": if from_ia { IA_BUILD_TYPE } else { CA_BUILD_TYPE },
                "externalParameters": {
                    "resolvedInput": {"digest": {NIX_RESOLVED_INPUT: input_hash}},
                    "criticalFeatures": [],
                },
            },
            "runDetails": {
                "builder": {"id": builder_id_str, "version": versions},
                "metadata": {"invocationId": format!("{invocation:032x}")},
            },
        },
    });
    if let Some(debug) = debug {
        statement["predicate"]["runDetails"]["byproducts"] = json!([{
            "name": "laut-debug-preimage", "mediaType": "application/json",
            "content": encode(serde_json::to_vec(debug)?),
        }]);
    }
    Ok(statement)
}

#[allow(clippy::too_many_arguments)]
pub fn create_trace_bundle(
    input_hash: &str,
    debug: Option<&Value>,
    outputs: &Value,
    castore: &Value,
    invocation: u128,
    flavor: Option<&str>,
    version: Option<&str>,
    key: &LautSigningKey,
    from_ia: bool,
) -> Result<Bundle, Error> {
    let bid = builder_id(&key.verifying_key())?;
    let statement = build_trace_statement(
        input_hash,
        debug,
        outputs,
        castore,
        invocation,
        flavor,
        version,
        &bid,
        from_ia,
    )?;
    Bundle::sign(&statement, key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey as EdSigningKey};
    use p384::ecdsa::SigningKey as P384SigningKey;

    fn ed25519_fixture() -> (LautSigningKey, Bundle) {
        let key = LautSigningKey::Ed25519Ph(EdSigningKey::from_bytes(&[7; 32]));
        let bundle = create_trace_bundle(
            &"0".repeat(32),
            None,
            &json!({"out": {"path": format!("/nix/store/{}-test", "0".repeat(32)), "hash": format!("sha256:{}", "0".repeat(52))}}),
            &json!({"out": "CgA"}),
            42,
            Some("nix"),
            Some("2.34"),
            &key,
            false,
        )
        .unwrap();
        (key, bundle)
    }

    fn p384_fixture() -> (LautSigningKey, Bundle) {
        let key = LautSigningKey::EcdsaP384(P384SigningKey::random(&mut rand::rngs::OsRng));
        let bundle = create_trace_bundle(
            &"0".repeat(32),
            None,
            &json!({"out": {"path": format!("/nix/store/{}-test", "0".repeat(32)), "hash": format!("sha256:{}", "0".repeat(52))}}),
            &json!({"out": "CgA"}),
            42,
            Some("nix"),
            Some("2.34"),
            &key,
            false,
        )
        .unwrap();
        (key, bundle)
    }

    #[test]
    fn round_trip_ed25519ph_and_p384() {
        for (key, bundle) in [ed25519_fixture(), p384_fixture()] {
            let statement = bundle.verify(&key.verifying_key()).unwrap();
            assert_eq!(
                nix_input_hash(&statement),
                Some("00000000000000000000000000000000")
            );
            assert_eq!(
                statement["predicate"]["buildDefinition"]["externalParameters"]["resolvedInput"]["digest"],
                json!({NIX_RESOLVED_INPUT: "0".repeat(32)})
            );
            assert_eq!(
                statement["predicate"]["runDetails"]["builder"]["version"]["nixVersion"],
                "2.34"
            );
            assert_eq!(
                statement["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"],
                json!([])
            );
            assert_eq!(
                statement["subject"][0]["digest"],
                json!({
                    NIX_CA_STORE_PATH: format!("/nix/store/{}-test", "0".repeat(32)),
                    NIX_NAR_SHA256: "0".repeat(64),
                    SNIX_CASTORE_ENTRY: "CgA=",
                })
            );
            assert!(statement["subject"][0].get("mediaType").is_none());
            // Exact payload bytes are signed; pretty-printing breaks verification.
            let mut altered = bundle.clone();
            altered.dsse_envelope.payload = encode(serde_json::to_vec_pretty(&statement).unwrap());
            assert!(altered.verify(&key.verifying_key()).is_err());
        }

        // Pure Ed25519 is rejected under Ed25519ph.
        let (key, bundle) = ed25519_fixture();
        let LautSigningKey::Ed25519Ph(raw_ed) = &key else { unreachable!() };
        let mut altered = bundle.clone();
        altered.dsse_envelope.signatures[0].sig =
            encode(raw_ed.sign(&bundle.signing_bytes().unwrap()).to_bytes());
        assert!(
            altered.verify(&key.verifying_key()).is_err(),
            "pure Ed25519 is not Ed25519ph"
        );

        // Cross-algorithm verification fails cleanly.
        let (ed_key, ed_bundle) = ed25519_fixture();
        let (p384_key, p384_bundle) = p384_fixture();
        assert!(ed_bundle.verify(&p384_key.verifying_key()).is_err());
        assert!(p384_bundle.verify(&ed_key.verifying_key()).is_err());
    }

    #[test]
    fn bundle_v03_timestamp_material_and_empty_keyid_allowed() {
        let (key, mut bundle) = p384_fixture();
        // Empty DSSE keyid is allowed when publicKey.hint carries the hint.
        bundle.dsse_envelope.signatures[0].keyid.clear();
        assert!(bundle.verify(&key.verifying_key()).is_ok());

        // Optional v0.3 timestampVerificationData parses and round-trips intact.
        let mut raw = serde_json::to_value(&bundle).unwrap();
        raw["verificationMaterial"]["timestampVerificationData"] = json!({
            "rfc3161Timestamps": [{"signedTimestamp": "AAAA"}]
        });
        let parsed = parse_bundle(&serde_json::to_vec(&raw).unwrap()).unwrap();
        assert!(parsed.verification_material.timestamp_verification_data.is_some());
        assert!(parsed.verify(&key.verifying_key()).is_ok());
    }

    #[test]
    fn hints_are_not_authorities_and_type_is_authenticated() {
        let (key, mut bundle) = ed25519_fixture();
        bundle.dsse_envelope.signatures[0].keyid = "another-name".into();
        assert!(bundle.verify(&key.verifying_key()).is_err());
        bundle.verification_material.public_key.hint = "another-name".into();
        assert!(bundle.verify(&key.verifying_key()).is_ok());
        assert!(
            bundle
                .verify(&LautSigningKey::Ed25519Ph(EdSigningKey::from_bytes(&[8; 32])).verifying_key())
                .is_err()
        );
        bundle.dsse_envelope.payload_type = "application/json".into();
        assert!(bundle.verify(&key.verifying_key()).is_err());
    }

    #[test]
    fn rejects_ambiguous_or_incomplete_claims() {
        assert!(parse_json(br#"{"x":{"y":1,"y":2}}"#).is_err());
        let (key, bundle) = ed25519_fixture();
        let statement = bundle.verify(&key.verifying_key()).unwrap();
        for pointer in [
            "/_type",
            "/predicateType",
            "/subject",
            "/predicate/buildDefinition/buildType",
            "/predicate/buildDefinition/externalParameters",
            "/predicate/runDetails/builder/id",
            "/predicate/runDetails/metadata/invocationId",
        ] {
            let mut bad = statement.clone();
            *bad.pointer_mut(pointer).unwrap() = Value::Null;
            assert!(Bundle::sign(&bad, &key).is_err(), "{pointer}");
        }
        let mut ia = statement.clone();
        ia["predicate"]["buildDefinition"]["buildType"] = IA_BUILD_TYPE.into();
        assert!(from_ia(
            &Bundle::sign(&ia, &key)
                .unwrap()
                .verify(&key.verifying_key())
                .unwrap()
        ));
    }

    #[test]
    fn rejects_duplicate_subjects_unknown_parameters_and_ambiguous_containers() {
        let (key, bundle) = ed25519_fixture();
        let statement = bundle.verify(&key.verifying_key()).unwrap();
        let mut duplicate = statement.clone();
        duplicate["subject"]
            .as_array_mut()
            .unwrap()
            .push(statement["subject"][0].clone());
        assert!(Bundle::sign(&duplicate, &key).is_err());
        let mut extra = statement.clone();
        extra["predicate"]["buildDefinition"]["externalParameters"]["unresolvedDrv"] =
            "not-allowed".into();
        assert!(Bundle::sign(&extra, &key).is_err());
        let mut old = statement.clone();
        old["predicate"]["buildDefinition"]["externalParameters"] =
            json!({"resolvedInputHash": "0".repeat(32)});
        assert!(Bundle::sign(&old, &key).is_err(), "no old-shape fallback");
        let mut container = serde_json::to_value(&bundle).unwrap();
        container["messageSignature"] = json!({});
        assert!(parse_bundle(&serde_json::to_vec(&container).unwrap()).is_err());
        let mut multi = bundle;
        multi
            .dsse_envelope
            .signatures
            .push(multi.dsse_envelope.signatures[0].clone());
        assert!(multi.verify(&key.verifying_key()).is_err());
    }

    #[test]
    fn critical_features_are_opaque_sets_not_signing_policy() {
        let (key, bundle) = ed25519_fixture();
        let mut statement = bundle.verify(&key.verifying_key()).unwrap();
        for features in [
            Value::Null,
            json!([]),
            json!(["gpu-access"]),
            json!(["", "GPU", "gpu", " gpu ", "arbitrary:/feature.v2"]),
        ] {
            statement["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"] =
                features;
            let signed = Bundle::sign(&statement, &key).unwrap();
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
                tampered.dsse_envelope.payload = encode(serde_json::to_vec(&stripped).unwrap());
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
            assert!(Bundle::sign(&statement, &key).is_err(), "{features}");
            let mut malformed = bundle.clone();
            malformed.dsse_envelope.payload = encode(serde_json::to_vec(&statement).unwrap());
            let sig = key.sign_pae(&malformed.signing_bytes().unwrap()).unwrap();
            malformed.dsse_envelope.signatures[0].sig = encode(sig);
            assert!(matches!(
                malformed.verify(&key.verifying_key()),
                Err(Error::Invalid(_))
            ));
        }
        statement["predicate"]["buildDefinition"]["externalParameters"]
            .as_object_mut()
            .unwrap()
            .remove("criticalFeatures");
        assert_eq!(
            Bundle::sign(&statement, &key)
                .unwrap()
                .verify(&key.verifying_key())
                .unwrap(),
            statement
        );
    }

    #[test]
    fn supplementary_evidence_and_representations_round_trip() {
        let (key, bundle) = ed25519_fixture();
        let mut statement = bundle.verify(&key.verifying_key()).unwrap();
        statement["example_metadata"] = json!({"arbitrary": [1, null, true]});
        statement["predicate"]["runDetails"]["builder"]["example_host"] =
            json!({"hardwareEvidence": {"format": "experimental", "value": "opaque"}});
        statement["predicate"]["buildDefinition"]["externalParameters"]["resolvedInput"]["digest"]
            ["experimental-request"] = "opaque-request-id".into();
        statement["subject"][0]["digest"]["example-nar-sha512"] = "ab".repeat(64).into();
        statement["subject"][0]["digest"]["experimental-tree"] = "opaque-output-id".into();
        statement["subject"][0]["annotations"]["example_representation"] =
            json!({"format": "alternative-tree", "root": "opaque"});
        let signed = Bundle::sign(&statement, &key).unwrap();
        assert_eq!(signed.verify(&key.verifying_key()).unwrap(), statement);
        assert_eq!(
            nix_input_hash(&statement),
            Some("00000000000000000000000000000000")
        );
    }

    #[test]
    fn identity_resources_do_not_require_any_current_scheme() {
        let (key, bundle) = ed25519_fixture();
        let mut statement = bundle.verify(&key.verifying_key()).unwrap();
        statement["predicate"]["buildDefinition"]["externalParameters"]["resolvedInput"] =
            json!({"digest": {"future-request": "request-reference"}});
        statement["subject"] = json!([{
            "name": "out", "digest": {"future-output": "output-reference"}
        }]);
        let signed = Bundle::sign(&statement, &key).unwrap();
        assert_eq!(signed.verify(&key.verifying_key()).unwrap(), statement);
        assert!(nix_input_hash(&statement).is_none());
        assert!(nix_output_path(&statement["subject"][0]).is_none());

        let original = bundle.verify(&key.verifying_key()).unwrap();
        for scheme in [NIX_CA_STORE_PATH, NIX_NAR_SHA256, SNIX_CASTORE_ENTRY] {
            statement["subject"][0]["digest"] =
                json!({scheme: original["subject"][0]["digest"][scheme]});
            assert_eq!(
                Bundle::sign(&statement, &key)
                    .unwrap()
                    .verify(&key.verifying_key())
                    .unwrap(),
                statement
            );
        }
    }

    #[test]
    fn identity_resources_require_nonempty_string_digest_sets() {
        let (key, bundle) = ed25519_fixture();
        let statement = bundle.verify(&key.verifying_key()).unwrap();
        for pointer in [
            "/predicate/buildDefinition/externalParameters/resolvedInput",
            "/subject/0",
        ] {
            for digest in [
                Value::Null,
                json!({}),
                json!([]),
                json!("reference"),
                json!({"": "value"}),
                json!({"scheme": ""}),
                json!({"scheme": 1}),
            ] {
                let mut malformed = statement.clone();
                malformed.pointer_mut(pointer).unwrap()["digest"] = digest.clone();
                assert!(
                    Bundle::sign(&malformed, &key).is_err(),
                    "{pointer}: {digest}"
                );
            }
            let mut malformed = statement.clone();
            malformed
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove("digest");
            assert!(Bundle::sign(&malformed, &key).is_err());
        }
        let mut missing = statement;
        missing["predicate"]["buildDefinition"]["externalParameters"]
            .as_object_mut()
            .unwrap()
            .remove("resolvedInput");
        assert!(Bundle::sign(&missing, &key).is_err());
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

    #[test]
    fn validate_statement_structure_is_decoupled_from_managed_key() {
        let (key, bundle) = p384_fixture();
        let mut statement = bundle.verify(&key.verifying_key()).unwrap();
        // Custom non-key-derived builder.id passes structural validation, but
        // managed-key validation rejects the mismatch.
        statement["predicate"]["runDetails"]["builder"]["id"] =
            "urn:laut:builder:aws-nitro:pcr0:deadbeef".into();
        assert!(validate_statement_structure(&statement).is_ok());
        assert!(validate_statement(&statement, &key.verifying_key()).is_err());

        // Empty builder.id still fails structural validation.
        statement["predicate"]["runDetails"]["builder"]["id"] = "".into();
        assert!(validate_statement_structure(&statement).is_err());
    }

    #[test]
    fn claim_commitment_is_canonical_and_excludes_byproducts() {
        let (key_a, bundle_a) = p384_fixture();
        let (key_b, _) = p384_fixture();
        let mut base = bundle_a.verify(&key_a.verifying_key()).unwrap();
        // Two outputs + two critical features so we can test order invariance.
        base["subject"] = json!([
            {
                "name": "out",
                "digest": {
                    NIX_CA_STORE_PATH: format!("/nix/store/{}-a", "0".repeat(32)),
                    NIX_NAR_SHA256: "1".repeat(64),
                }
            },
            {
                "name": "dev",
                "digest": {
                    NIX_NAR_SHA256: "2".repeat(64),
                    NIX_CA_STORE_PATH: format!("/nix/store/{}-a-dev", "3".repeat(32)),
                }
            }
        ]);
        base["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"] =
            json!(["b-feat", "a-feat"]);

        let c_base = claim_commitment(&base).unwrap();

        // Reordering subjects, criticalFeatures, changing invocationId, and
        // attaching byproducts must NOT change the commitment (breaks circularity).
        let mut reordered = base.clone();
        reordered["subject"] = json!([base["subject"][1].clone(), base["subject"][0].clone()]);
        reordered["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"] =
            json!(["a-feat", "b-feat"]);
        reordered["predicate"]["runDetails"]["metadata"]["invocationId"] = "f".repeat(32).into();
        attach_nitro_attestation(&mut reordered, b"cose-bytes").unwrap();
        assert_eq!(claim_commitment(&reordered).unwrap(), c_base);

        // Absent / null / [] criticalFeatures all commit identically.
        let mut cf_empty = base.clone();
        cf_empty["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"] =
            json!([]);
        let mut cf_null = cf_empty.clone();
        cf_null["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"] =
            Value::Null;
        let mut cf_absent = cf_empty.clone();
        cf_absent["predicate"]["buildDefinition"]["externalParameters"]
            .as_object_mut()
            .unwrap()
            .remove("criticalFeatures");
        let c_empty = claim_commitment(&cf_empty).unwrap();
        assert_eq!(claim_commitment(&cf_null).unwrap(), c_empty);
        assert_eq!(claim_commitment(&cf_absent).unwrap(), c_empty);

        // Mutating any security-relevant field changes the commitment.
        let mut diff_builder = base.clone();
        diff_builder["predicate"]["runDetails"]["builder"]["id"] =
            builder_id(&key_b.verifying_key()).unwrap().into();
        assert_ne!(claim_commitment(&diff_builder).unwrap(), c_base);

        let mut diff_build_type = base.clone();
        diff_build_type["predicate"]["buildDefinition"]["buildType"] = IA_BUILD_TYPE.into();
        assert_ne!(claim_commitment(&diff_build_type).unwrap(), c_base);

        let mut diff_input = base.clone();
        diff_input["predicate"]["buildDefinition"]["externalParameters"]["resolvedInput"]["digest"]
            [NIX_RESOLVED_INPUT] = "1".repeat(32).into();
        assert_ne!(claim_commitment(&diff_input).unwrap(), c_base);

        let mut diff_output = base.clone();
        diff_output["subject"][0]["digest"][NIX_NAR_SHA256] = "9".repeat(64).into();
        assert_ne!(claim_commitment(&diff_output).unwrap(), c_base);

        assert_ne!(c_empty, c_base);
    }

    #[test]
    fn nitro_pcr16_and_byproduct_round_trip() {
        let pcr_ca = nitro_pcr16_expected(CA_BUILD_TYPE, &"0".repeat(32));
        let pcr_ia = nitro_pcr16_expected(IA_BUILD_TYPE, &"0".repeat(32));
        let pcr_other = nitro_pcr16_expected(CA_BUILD_TYPE, &"1".repeat(32));
        assert_ne!(pcr_ca, [0u8; 48]);
        assert_ne!(pcr_ca, pcr_ia);
        assert_ne!(pcr_ca, pcr_other);

        // Matches Nitro's extend(0^48, data) formula directly.
        let mut h = Sha384::new();
        h.update([0u8; 48]);
        h.update(nitro_pcr16_data(CA_BUILD_TYPE, &"0".repeat(32)));
        assert_eq!(pcr_ca, <[u8; 48]>::from(h.finalize()));

        // Byproduct attach/extract coexists with laut-debug-preimage and
        // rejects duplicates or wrong mediaType.
        let key = LautSigningKey::EcdsaP384(P384SigningKey::random(&mut rand::rngs::OsRng));
        let mut statement = build_trace_statement(
            &"0".repeat(32),
            Some(&json!({"drv_name": "test"})),
            &json!({"out": {"path": format!("/nix/store/{}-test", "0".repeat(32)), "hash": format!("sha256:{}", "0".repeat(52))}}),
            &json!({"out": "CgA"}),
            42,
            Some("nix"),
            Some("2.34"),
            &builder_id(&key.verifying_key()).unwrap(),
            false,
        )
        .unwrap();
        assert_eq!(extract_nitro_attestation(&statement).unwrap(), None);

        let cose = b"\xd2\x84synthetic-cose-bytes";
        attach_nitro_attestation(&mut statement, cose).unwrap();
        assert!(attach_nitro_attestation(&mut statement, cose).is_err());

        let bundle = Bundle::sign(&statement, &key).unwrap();
        let verified = bundle.verify(&key.verifying_key()).unwrap();
        assert_eq!(
            extract_nitro_attestation(&verified).unwrap().as_deref(),
            Some(cose.as_slice())
        );

        let mut bad_media = verified.clone();
        bad_media["predicate"]["runDetails"]["byproducts"][1]["mediaType"] =
            "application/octet-stream".into();
        assert!(extract_nitro_attestation(&bad_media).is_err());

        let mut dup = verified;
        let second = dup["predicate"]["runDetails"]["byproducts"][1].clone();
        dup["predicate"]["runDetails"]["byproducts"]
            .as_array_mut()
            .unwrap()
            .push(second);
        assert!(extract_nitro_attestation(&dup).is_err());
    }
}
