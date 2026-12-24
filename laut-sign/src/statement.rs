//! Construction, structural validation and Nix identity selection for SLSA statements.
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};
use std::collections::HashSet;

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
pub const IA_BUILD_TYPE: &str = "https://github.com/mschwaig/laut/slsa/build-types/synthetic-ia/v1";
pub const NIX_RESOLVED_INPUT: &str = "nix-ca-rdrv";
pub const NIX_CA_STORE_PATH: &str = "nix-ca-store-path";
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
    nix_input_hash(s).ok_or(Error::Invalid("missing or invalid nix-ca-rdrv"))?;
    let run = &s["predicate"]["runDetails"];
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
        nix_output_path(subject).ok_or(Error::Invalid("missing or invalid nix-ca-store-path"))?;
        let nar = subject["digest"][NIX_NAR_SHA256]
            .as_str()
            .unwrap_or_default();
        if nar.len() != 64 || data_encoding::HEXLOWER.decode(nar.as_bytes()).is_err() {
            return Err(Error::Invalid("missing or invalid nix-nar-sha256"));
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

/// Build an unsigned in-toto Statement v1 / SLSA Provenance v1 JSON value.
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
                SNIX_CASTORE_ENTRY: STANDARD.encode(URL_SAFE_NO_PAD.decode(castore[name].as_str().ok_or(Error::Invalid("missing castore entry"))?)?),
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
            &"0".repeat(32),
            Some(&debug),
            &outputs,
            &json!({"out":"-_8"}),
            42,
            Some("nix"),
            Some("2.34"),
            "urn:example:test",
            true,
        )
        .unwrap()
    }

    #[test]
    fn synthetic_outputs_and_debug_preimage_use_the_profile_encodings() {
        let statement = fixture();
        let path = format!("/nix/store/{}-test", "0".repeat(32));
        let debug = json!({"drv_name":"test"});
        validate_statement_structure(&statement).unwrap();
        assert!(from_ia(&statement));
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
