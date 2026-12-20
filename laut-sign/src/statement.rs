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
pub const IA_BUILD_TYPE: &str = "https://github.com/mschwaig/laut/slsa/build-types/synthetic-ia/v1";
/// Cache namespace for the compressed lookup key, not a signed digest scheme.
pub const NIX_RESOLVED_INPUT: &str = "nix-ca-rdrv";
pub const NIX_STORE_FINGERPRINT: &str = "nix-store-fingerprint-sha256";
pub const NIX_NAR_SHA256: &str = "nix-nar-sha256";
pub const SNIX_CASTORE_ENTRY: &str = "snix-castore-entry";

pub fn input_identity(statement: &Value) -> Option<StoreIdentity> {
    let params = statement.pointer("/predicate/buildDefinition/externalParameters")?;
    let name = params["name"].as_str().filter(|s| !s.is_empty())?;
    let digest = params["resolvedInput"]["digest"][NIX_STORE_FINGERPRINT].as_str()?;
    StoreIdentity::from_hex(&format!("{name}.drv"), digest)
}

pub fn output_identity(drv_name: &str, subject: &Value) -> Option<StoreIdentity> {
    let name = crate::store_path::output_store_name(drv_name, subject["name"].as_str()?);
    StoreIdentity::from_hex(&name, subject["digest"][NIX_STORE_FINGERPRINT].as_str()?)
}

pub struct Output {
    pub identity: StoreIdentity,
    pub nar_sha256: [u8; 32],
    pub castore: Option<String>,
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
    let bt = build["buildType"].as_str().ok_or_else(invalid)?;
    if bt != CA_BUILD_TYPE && bt != IA_BUILD_TYPE {
        return Err(invalid());
    }
    let params = build["externalParameters"]
        .as_object()
        .ok_or_else(invalid)?;
    if params.keys().any(|key| {
        !matches!(
            key.as_str(),
            "storeDir" | "name" | "resolvedInput" | "criticalFeatures"
        )
    }) {
        return Err(invalid());
    }
    let store_dir = params
        .get("storeDir")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    if !store_dir.starts_with('/') || store_dir.contains('\0') {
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
    input_identity(s).ok_or_else(invalid)?;
    let drv_name = params["name"].as_str().ok_or_else(invalid)?;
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
        output_identity(drv_name, subject).ok_or_else(invalid)?;
        let nar = subject["digest"][NIX_NAR_SHA256]
            .as_str()
            .ok_or_else(invalid)?;
        if nar.len() != 64 || data_encoding::HEXLOWER.decode(nar.as_bytes()).is_err() {
            return Err(invalid());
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
    input: &StoreIdentity,
    debug: Option<&Value>,
    outputs: &BTreeMap<String, Output>,
    invocation: u128,
    flavor: Option<&str>,
    version: Option<&str>,
    builder_id_str: &str,
    from_ia: bool,
) -> Result<Value, Error> {
    // Only remove the suffix Nix appends. The producer of hello.drv can
    // itself be named hello.drv, with a store name of hello.drv.drv.
    let drv_name = input
        .name()
        .strip_suffix(".drv")
        .filter(|s| !s.is_empty())
        .ok_or(Error::Invalid("expected a derivation store name"))?;
    let mut subjects = Vec::new();
    for (name, output) in outputs {
        if output.identity.name() != crate::store_path::output_store_name(drv_name, name) {
            return Err(Error::Invalid(
                "store name does not match derivation and output slot",
            ));
        }
        let mut digest = json!({
            NIX_STORE_FINGERPRINT: output.identity.fingerprint_hex(),
            NIX_NAR_SHA256: data_encoding::HEXLOWER.encode(&output.nar_sha256),
        });
        if let Some(entry) = &output.castore {
            digest[SNIX_CASTORE_ENTRY] = STANDARD.encode(URL_SAFE_NO_PAD.decode(entry)?).into();
        }
        subjects.push(json!({"name": name, "digest": digest}));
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
                    "storeDir": nix_compat::store_path::STORE_DIR,
                    "name": drv_name,
                    "resolvedInput": {"digest": {NIX_STORE_FINGERPRINT: input.fingerprint_hex()}},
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
pub(crate) fn test_input() -> StoreIdentity {
    StoreIdentity::from_hex("test.drv", &"0".repeat(64)).unwrap()
}
#[cfg(test)]
pub(crate) fn test_outputs() -> BTreeMap<String, Output> {
    BTreeMap::from([(
        "out".into(),
        Output {
            identity: StoreIdentity::from_hex("test", &"0".repeat(64)).unwrap(),
            nar_sha256: [0; 32],
            castore: Some("-_8".into()),
        },
    )])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Value {
        let debug = json!({"rdrv_aterm_ca_preimage":"Derive(...)"});
        build_trace_statement(
            &test_input(),
            Some(&debug),
            &test_outputs(),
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

        let debug = json!({"rdrv_aterm_ca_preimage":"Derive(...)"});
        validate_statement_structure(&statement).unwrap();
        assert!(from_ia(&statement));
        let subject = &statement["subject"][0];
        assert_eq!(
            subject["digest"],
            json!({
                NIX_STORE_FINGERPRINT: "0".repeat(64), NIX_NAR_SHA256: "0".repeat(64), SNIX_CASTORE_ENTRY: "+/8=",
            })
        );
        assert!(subject.get("annotations").is_none());
        let run = &statement["predicate"]["runDetails"];
        assert_eq!(run["metadata"]["invocationId"], format!("{:032x}", 42));
        assert_eq!(
            run["byproducts"][0]["content"],
            STANDARD.encode(debug.to_string())
        );
    }

    #[test]
    fn dynamic_producer_preserves_the_drv_suffix_in_its_name() {
        // Nix-generated text-output producer and a possible generated drv.
        let input = StoreIdentity::from_hex(
            "hello.drv.drv",
            "8e24ffacb887f8bc6d5f96b1a157a7156332c96f478e7a7c73c009e0c31c330e",
        )
        .unwrap();
        let generated = StoreIdentity::from_hex(
            "hello.drv",
            "9be1be104fd40f03951ace0c5b7b2c8f274d05b8c8a8f9cd5ea007e5c261d73e",
        )
        .unwrap();
        let output = Output {
            identity: generated,
            nar_sha256: data_encoding::HEXLOWER
                .decode(b"cfc3a5607357890e8195e360966237a4c48600f33ab838eaae34ffee92057dd7")
                .unwrap()
                .try_into()
                .unwrap(),
            castore: None,
        };
        let s = build_trace_statement(
            &input,
            None,
            &BTreeMap::from([("out".into(), output)]),
            1,
            None,
            None,
            "urn:example:builder",
            false,
        )
        .unwrap();
        validate_statement_structure(&s).unwrap();
        let name = s["predicate"]["buildDefinition"]["externalParameters"]["name"]
            .as_str()
            .unwrap();
        assert_eq!(name, "hello.drv");
        assert_eq!(
            input_identity(&s).unwrap().path().to_absolute_path(),
            "/nix/store/dz4k4qqmlxbs3gx58fp5rwa7rg88ban9-hello.drv.drv"
        );
        assert_eq!(
            output_identity(name, &s["subject"][0])
                .unwrap()
                .path()
                .to_absolute_path(),
            "/nix/store/p02ls9wg5ixmnchrgdbyc23l27flfjak-hello.drv"
        );
    }

    #[test]
    fn rejects_malformed_or_misnamed_output_identities() {
        for (scheme, value) in [
            (NIX_NAR_SHA256, "A".repeat(64)),
            (NIX_NAR_SHA256, "0".repeat(63)),
            (NIX_STORE_FINGERPRINT, "a".repeat(32)),
            (NIX_STORE_FINGERPRINT, "A".repeat(64)),
            (
                NIX_STORE_FINGERPRINT,
                format!("{}:test-dev", "0".repeat(64)),
            ),
            (NIX_STORE_FINGERPRINT, format!("{}:/test", "0".repeat(64))),
        ] {
            let mut statement = fixture();
            statement["subject"][0]["digest"][scheme] = value.into();
            assert!(validate_statement_structure(&statement).is_err());
        }
    }

    #[test]
    fn requires_an_explicit_absolute_store_directory() {
        let mut statement = fixture();
        let params = "/predicate/buildDefinition/externalParameters";
        assert_eq!(statement.pointer(params).unwrap()["storeDir"], "/nix/store");
        statement
            .pointer_mut(params)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("storeDir");
        assert!(validate_statement_structure(&statement).is_err());
        for invalid in [json!(null), json!(1), json!(""), json!("nix/store")] {
            statement.pointer_mut(params).unwrap()["storeDir"] = invalid;
            assert!(validate_statement_structure(&statement).is_err());
        }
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
            "/predicate/buildDefinition/externalParameters/name",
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
