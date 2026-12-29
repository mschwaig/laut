//! Construction, structural validation and Nix identity selection for SLSA statements.
use crate::store_path::StoreIdentity;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid statement: {0}")]
    Invalid(&'static str),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("base64: {0}")]
    Base64(#[from] base64::DecodeError),
}

pub const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";
// Versioned GitHub-namespaced build types for now; if adopted upstream these
// can move to `https://laut.nixos.org/slsa/build-types/{ca,synthetic-ia}/v1`.
pub const CA_BUILD_TYPE: &str = "https://github.com/mschwaig/laut/slsa/build-types/ca/v1";
pub const IA_BUILD_TYPE: &str = "https://github.com/mschwaig/laut/slsa/build-types/ia/draft";
pub const IA_MASKED: &str = "nix-ia-drv-fully-masked";
pub const CONVERSION: &str = "synthetic-ia/experiment-1";
pub const NIX_CA_STORE_PATH: &str = "nix-ca-store-path";
pub const NIX_RESOLVED_INPUT: &str = "nix-ca-rdrv";
pub const NIX_STORE_FINGERPRINT: &str = "nix-store-fingerprint-sha256";
pub const NIX_NAR_SHA256: &str = "nix-nar-sha256";
// TODO: replace with `snix-castore-entry-cl31566` when we update Snix to use CL 31566
pub const SNIX_CASTORE_ENTRY: &str = "snix-castore-entry-tvl-cl12216";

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

/// Select an output identity usable for Nix dependency substitution and consensus
/// in CA / synthetic-IA modes.
pub fn nix_output_path(subject: &Value) -> Option<&str> {
    let path = subject.get("digest")?.get(NIX_CA_STORE_PATH)?.as_str()?;
    crate::store_path::extract_store_hash(path).ok()?;
    Some(path)
}

pub fn input_identity(statement: &Value) -> Option<StoreIdentity> {
    let params = statement.pointer("/predicate/buildDefinition/externalParameters")?;
    let name = params["name"].as_str().filter(|s| !s.is_empty())?;
    let digest = params["resolvedInput"]["digest"][NIX_STORE_FINGERPRINT].as_str()?;
    StoreIdentity::from_hex(&format!("{name}.drv"), digest)
}

pub fn output_identity(drv_name: &str, subject: &Value) -> Option<StoreIdentity> {
    let name = crate::store_path::output_store_name(drv_name, subject["name"].as_str()?);
    let digest = &subject["annotations"]["resolvedOutput"]["digest"];
    StoreIdentity::from_hex(&name, digest[NIX_STORE_FINGERPRINT].as_str()?)
}

pub struct Output {
    pub identity: StoreIdentity,
    pub nar_sha256: [u8; 32],
    pub castore: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NarInfo {
    pub hash: String,
    pub size: u64,
    pub references: Vec<String>,
}

pub struct IaEvidence {
    pub masked: String,
    pub drv_path: String,
    pub outputs: BTreeMap<String, (Output, NarInfo)>,
}

pub fn masked_input(s: &Value) -> Option<&str> {
    s.pointer("/predicate/buildDefinition/externalParameters/iaInput/digest")?[IA_MASKED].as_str()
}

fn sha256(value: &Value) -> Option<&str> {
    value
        .as_str()
        .filter(|s| s.len() == 64 && data_encoding::HEXLOWER.decode(s.as_bytes()).is_ok())
}

pub fn nar_info(subject: &Value) -> Option<NarInfo> {
    let info = &subject["annotations"]["narinfo"];
    let references: Vec<String> = serde_json::from_value(info["references"].clone()).ok()?;
    if references.windows(2).any(|p| p[0] >= p[1])
        || references
            .iter()
            .any(|r| nix_compat::store_path::StorePath::<String>::from_bytes(r.as_bytes()).is_err())
    {
        return None;
    }
    Some(NarInfo {
        hash: sha256(&subject["digest"][NIX_NAR_SHA256])?.into(),
        size: info["narSize"].as_u64().filter(|n| *n > 0)?,
        references,
    })
}

/// Direct consumers need not understand how a future conversion works.
/// Only resolved admission interprets its full identities and redundant paths.
pub fn check_resolution(s: &Value) -> Option<StoreIdentity> {
    let input = input_identity(s)?;
    if from_ia(s) {
        let params = &s["predicate"]["buildDefinition"]["externalParameters"];
        if params["conversion"] != CONVERSION
            || params["resolvedInput"]["storePath"] != input.path().to_string()
        {
            return None;
        }
        for subject in s["subject"].as_array()? {
            let output = &subject["annotations"]["resolvedOutput"];
            validate_identity_resource(output).ok()?;
            let id = output_identity(params["name"].as_str()?, subject)?;
            sha256(&output["digest"][NIX_NAR_SHA256])?;
            if output["storePath"] != id.path().to_string() {
                return None;
            }
        }
    }
    Some(input)
}

pub fn build_type(statement: &Value) -> Option<&str> {
    statement
        .pointer("/predicate/buildDefinition/buildType")
        .and_then(Value::as_str)
}

pub fn from_ia(statement: &Value) -> bool {
    build_type(statement) == Some(IA_BUILD_TYPE)
}

/// Validate the statement structure and the Nix identifiers laut relies on.
/// The build types themselves leave the choice of identifier schemes open.
/// Builder key binding and feature policy are checked separately.
pub fn validate_statement_structure(s: &Value) -> Result<(), Error> {
    let invalid = || Error::Invalid("statement does not match laut's SLSA v1 profile");
    if s["_type"] != STATEMENT_TYPE || s["predicateType"] != PREDICATE_TYPE {
        return Err(invalid());
    }
    let build = &s["predicate"]["buildDefinition"];
    let bt = build["buildType"].as_str().ok_or_else(invalid)?;
    if bt != CA_BUILD_TYPE && bt != IA_BUILD_TYPE {
        return Err(invalid());
    }
    let params = build["externalParameters"]
        .as_object()
        .ok_or_else(invalid)?;
    if params.keys().any(|key| {
        !matches!(key.as_str(), "resolvedInput" | "criticalFeatures")
            && !(from_ia(s)
                && matches!(key.as_str(), "conversion" | "iaInput" | "name" | "storeDir"))
    }) {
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
    if from_ia(s) {
        let drv_name = params
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(invalid)?;
        params
            .get("storeDir")
            .and_then(Value::as_str)
            .filter(|s| s.starts_with('/') && !s.contains('\0'))
            .ok_or_else(invalid)?;
        let ia = params.get("iaInput").ok_or_else(invalid)?;
        validate_identity_resource(ia)?;
        sha256(&ia["digest"][IA_MASKED]).ok_or_else(invalid)?;
        params
            .get("conversion")
            .and_then(Value::as_str)
            .filter(|c| !c.is_empty())
            .ok_or_else(invalid)?;
        let path = run["metadata"]["drvPath"].as_str().ok_or_else(invalid)?;
        let drv = nix_compat::store_path::StorePath::<String>::from_bytes(path.as_bytes())
            .map_err(|_| invalid())?;
        if *drv.name() != format!("{drv_name}.drv") {
            return Err(invalid());
        }
    } else {
        nix_input_hash(s).ok_or_else(invalid)?;
    }
    if run["builder"]["id"].as_str().is_none_or(|id| id.is_empty()) {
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
        if from_ia(s) {
            nar_info(subject).ok_or_else(invalid)?;
        } else {
            nix_output_path(subject).ok_or_else(invalid)?;
            sha256(&subject["digest"][NIX_NAR_SHA256]).ok_or_else(invalid)?;
        }
        let name = subject["name"].as_str().ok_or_else(invalid)?;
        if name.is_empty() || !names.insert(name) {
            return Err(invalid());
        }
    }
    Ok(())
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
        STANDARD.decode(content)?;
    }
    Ok(())
}

pub enum Build {
    Ca {
        input_hash: String,
        outputs: Value,
        castore: Value,
    },
    Ia {
        input: StoreIdentity,
        evidence: IaEvidence,
    },
}

/// Build an unsigned in-toto Statement v1 / SLSA Provenance v1 JSON value.
pub fn build_trace_statement(
    build: &Build,
    debug: Option<&Value>,
    invocation: u128,
    flavor: Option<&str>,
    version: Option<&str>,
    builder_id_str: &str,
) -> Result<Value, Error> {
    let mut subjects = Vec::new();
    let mut metadata = json!({"invocationId": format!("{invocation:032x}")});
    let (build_type, params) = match build {
        Build::Ia { input, evidence } => {
            for (slot, (output, info)) in &evidence.outputs {
                let digest = json!({
                    NIX_STORE_FINGERPRINT: output.identity.fingerprint_hex(),
                    NIX_NAR_SHA256: data_encoding::HEXLOWER.encode(&output.nar_sha256),
                    SNIX_CASTORE_ENTRY: STANDARD.encode(URL_SAFE_NO_PAD.decode(&output.castore)?),
                });
                subjects.push(json!({
                    "name": slot,
                    "digest": {NIX_NAR_SHA256: info.hash},
                    "annotations": {
                        "narinfo": {"narSize": info.size, "references": info.references},
                        "resolvedOutput": {"storePath": output.identity.path().to_string(), "digest": digest}
                    }
                }));
            }
            let name = input
                .name()
                .strip_suffix(".drv")
                .ok_or(Error::Invalid("expected derivation"))?;
            let params = json!({
                "storeDir": nix_compat::store_path::STORE_DIR,
                "name": name,
                "criticalFeatures": [],
                "conversion": CONVERSION,
                "iaInput": {"digest": {IA_MASKED: evidence.masked}},
                "resolvedInput": {
                    "digest": {NIX_STORE_FINGERPRINT: input.fingerprint_hex()},
                    "storePath": input.path().to_string()
                }
            });
            metadata["drvPath"] = evidence.drv_path.clone().into();
            (IA_BUILD_TYPE, params)
        }
        Build::Ca {
            input_hash,
            outputs,
            castore,
        } => {
            for (name, output) in outputs
                .as_object()
                .ok_or(Error::Invalid("outputs must be an object"))?
            {
                let hash = output["hash"]
                    .as_str()
                    .and_then(|s| s.strip_prefix("sha256:"))
                    .ok_or(Error::Invalid("expected a SHA-256 NAR hash"))?;
                let digest = nix_compat::nixbase32::decode(hash)
                    .map_err(|_| Error::Invalid("invalid NAR hash"))?;
                if digest.len() != 32 {
                    return Err(Error::Invalid("expected a SHA-256 NAR hash"));
                }
                let mut metadata = output
                    .as_object()
                    .ok_or(Error::Invalid("invalid output"))?
                    .clone();
                metadata.remove("path");
                metadata.remove("hash");
                let entry = castore[name]
                    .as_str()
                    .ok_or(Error::Invalid("missing castore entry"))?;
                subjects.push(json!({
                    "name": name,
                    "digest": {
                        NIX_CA_STORE_PATH: output["path"],
                        NIX_NAR_SHA256: data_encoding::HEXLOWER.encode(&digest),
                        SNIX_CASTORE_ENTRY: STANDARD.encode(URL_SAFE_NO_PAD.decode(entry)?),
                    },
                    "annotations": {"laut_output": metadata},
                }));
            }
            (
                CA_BUILD_TYPE,
                json!({"resolvedInput":{"digest":{NIX_RESOLVED_INPUT:input_hash}},"criticalFeatures":[]}),
            )
        }
    };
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
                "buildType": build_type,
                "externalParameters": params,
            },
            "runDetails": {
                "builder": {"id": builder_id_str, "version": versions},
                "metadata": metadata,
            },
        },
    });
    if let Some(debug) = debug {
        statement["predicate"]["runDetails"]["byproducts"] = json!([{
            "name": "laut-debug-preimage", "mediaType": "application/json",
            "content": STANDARD.encode(serde_json::to_vec(debug)?),
        }]);
    }
    Ok(statement)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Value {
        let path = format!("/nix/store/{}-test", "0".repeat(32));
        let outputs = json!({"out": {
            "path": path, "hash": format!("sha256:{}", "0".repeat(52)), "size": 7,
        }});
        let debug = json!({"drv_name":"test"});
        build_trace_statement(
            &Build::Ca {
                input_hash: "0".repeat(32),
                outputs,
                castore: json!({"out":"-_8"}),
            },
            Some(&debug),
            42,
            Some("nix"),
            Some("2.34"),
            "urn:example:test",
        )
        .unwrap()
    }

    #[test]
    fn ca_outputs_and_debug_preimage_use_the_profile_encodings() {
        let statement = fixture();
        let path = format!("/nix/store/{}-test", "0".repeat(32));
        let debug = json!({"drv_name":"test"});
        validate_statement_structure(&statement).unwrap();
        assert!(!from_ia(&statement));
        let subject = &statement["subject"][0];
        assert_eq!(
            subject["digest"],
            json!({
                NIX_CA_STORE_PATH: path,
                NIX_NAR_SHA256: "0".repeat(64),
                "snix-castore-entry-tvl-cl12216": "+/8=",
            })
        );
        assert_eq!(subject["annotations"]["laut_output"], json!({"size":7}));
        let run = &statement["predicate"]["runDetails"];
        assert_eq!(run["metadata"]["invocationId"], format!("{:032x}", 42));
        assert_eq!(
            run["byproducts"][0]["content"],
            STANDARD.encode(debug.to_string())
        );
    }

    #[test]
    fn rejects_incomplete_claims() {
        let statement = fixture();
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
            assert!(validate_statement_structure(&bad).is_err(), "{pointer}");
        }
    }

    #[test]
    fn rejects_duplicate_subjects_and_unknown_parameters() {
        let statement = fixture();
        let mut duplicate = statement.clone();
        duplicate["subject"]
            .as_array_mut()
            .unwrap()
            .push(statement["subject"][0].clone());
        assert!(validate_statement_structure(&duplicate).is_err());
        let mut extra = statement.clone();
        extra["predicate"]["buildDefinition"]["externalParameters"]["unresolvedDrv"] =
            "not-allowed".into();
        assert!(validate_statement_structure(&extra).is_err());
        let mut old = statement.clone();
        old["predicate"]["buildDefinition"]["externalParameters"] =
            json!({"resolvedInputHash": "0".repeat(32)});
        assert!(
            validate_statement_structure(&old).is_err(),
            "no old-shape fallback"
        );
    }

    #[test]
    fn identity_resources_require_nonempty_string_digest_sets() {
        let statement = fixture();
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
                    validate_statement_structure(&malformed).is_err(),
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
            assert!(validate_statement_structure(&malformed).is_err());
        }
        let mut missing = statement;
        missing["predicate"]["buildDefinition"]["externalParameters"]
            .as_object_mut()
            .unwrap()
            .remove("resolvedInput");
        assert!(validate_statement_structure(&missing).is_err());
    }
}
