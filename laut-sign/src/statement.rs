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
// can move to `https://laut.nixos.org/slsa/build-types/{ca,ia}/v1`.
pub const CA_BUILD_TYPE: &str = "https://github.com/mschwaig/laut/slsa/build-types/ca/v1";
pub const IA_BUILD_TYPE: &str = "https://github.com/mschwaig/laut/slsa/build-types/ia/v1";
pub const IA_MASKED: &str = "nix-ia-drv-fully-masked";
/// Namespace of the compressed Nix lookup key, not a signed digest scheme.
pub const NIX_RESOLVED_INPUT: &str = "nix-ca-rdrv";
pub const NIX_STORE_FINGERPRINT: &str = "nix-store-fingerprint-sha256";
pub const NIX_NAR_SHA256: &str = "nix-nar-sha256";
// TODO: replace with `snix-castore-entry-cl31566` when we update Snix to use CL 31566
pub const SNIX_CASTORE_ENTRY: &str = "snix-castore-entry-tvl-cl12216";

fn identity(resource: &Value, name: &str) -> Option<StoreIdentity> {
    let digest = resource["digest"][NIX_STORE_FINGERPRINT].as_str()?;
    let id = StoreIdentity::from_hex(name, digest)?;
    (resource["storePath"] == id.path().to_string()).then_some(id)
}

/// CA produces the resolved object itself. IA describes a second, rewritten
/// object alongside the concrete subject. Both use the same descriptor.
pub fn resolved_output(
    drv_name: &str,
    subject: &Value,
    ia: bool,
) -> Option<(StoreIdentity, String)> {
    let name = crate::store_path::output_store_name(drv_name, subject["name"].as_str()?);
    let object = if ia {
        &subject["annotations"]["resolvedOutput"]
    } else {
        subject
    };
    validate_identity_resource(object).ok()?;
    let id = identity(object, &name)?;
    let nar = sha256(&object["digest"][NIX_NAR_SHA256])?;
    Some((id, data_encoding::HEXLOWER.encode(&nar)))
}

/// Native CA bytes or the rewritten representation of an IA output.
pub struct ResolvedOutput {
    pub identity: StoreIdentity,
    pub nar_sha256: [u8; 32],
    pub castore: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NarInfo {
    pub ca: Option<String>,
    pub hash: [u8; 32],
    pub size: u64,
    pub references: Vec<String>,
}

pub struct IaEvidence {
    pub masked: String,
    pub drv_path: String,
    /// Original basename -> resolved Nix hash part, across this build's outputs.
    pub reference_hashes: BTreeMap<String, String>,
}

pub struct BuildOutput {
    pub resolved: ResolvedOutput,
    pub registered: NarInfo,
    pub local: crate::local_content::LocalContent,
}

pub struct Build {
    pub input: StoreIdentity,
    pub outputs: BTreeMap<String, BuildOutput>,
    pub ia: Option<IaEvidence>,
}

pub fn masked_input(s: &Value) -> Option<&str> {
    s.pointer("/predicate/buildDefinition/externalParameters/iaInput/digest")?[IA_MASKED].as_str()
}

fn sha256(value: &Value) -> Option<[u8; 32]> {
    data_encoding::HEXLOWER
        .decode(value.as_str()?.as_bytes())
        .ok()?
        .try_into()
        .ok()
}

pub fn nar_info(subject: &Value) -> Option<NarInfo> {
    let info = &subject["annotations"]["narinfo"];
    let references: Vec<String> = serde_json::from_value(info["references"].clone()).ok()?;
    let mut seen = HashSet::new();
    for r in &references {
        let path = nix_compat::store_path::StorePath::<String>::from_bytes(r.as_bytes()).ok()?;
        if !seen.insert(*path.digest()) {
            return None;
        }
    }
    Some(NarInfo {
        ca: match info.get("ca") {
            Some(v) => Some(v.as_str()?.to_owned()),
            None => None,
        },
        hash: sha256(&subject["digest"][NIX_NAR_SHA256])?,
        size: info["narSize"].as_u64().filter(|n| *n > 0)?,
        references,
    })
}

/// Only the first-use prefix can be paired by position. Without the NAR we
/// can check the declared boundary, the sorted remainder and self placement,
/// but cannot independently discover the order of occurrences.
pub fn matched_references(subject: &Value, own: &str, refs: &[String]) -> Option<usize> {
    let external = refs.len() - usize::from(refs.last().is_some_and(|r| r == own));
    let own_hash = own.split_once('-')?.0;
    if refs[..external]
        .iter()
        .any(|r| r.split_once('-').is_some_and(|(h, _)| h == own_hash))
    {
        return None;
    }
    let unmatched = match subject["annotations"]["narinfo"].get("unmatchedCount") {
        Some(v) => usize::try_from(v.as_u64().filter(|n| *n > 0)?).ok()?,
        None => 0,
    };
    let matched = external.checked_sub(unmatched)?;
    if refs[matched..external].windows(2).any(|p| p[0] >= p[1]) {
        return None;
    }
    Some(matched)
}

fn validate_reference_hashes(resource: &Value, refs: &[String], own: &str) -> Option<()> {
    let hashes = resource["referenceHashes"].as_array()?;
    if hashes.len() != refs.len() {
        return None;
    }
    for (r, h) in refs.iter().zip(hashes) {
        if r == own {
            if h.as_str()? != resource["storePath"].as_str()?.split_once('-')?.0 {
                return None;
            }
        }
        if !h.is_null() {
            let hash = h.as_str()?;
            if hash.len() != 32 || nix_compat::nixbase32::decode(hash.as_bytes()).ok()?.len() != 20
            {
                return None;
            }
        }
    }
    Some(())
}

/// A direct IA check only needs the concrete subjects. Resolved verification
/// requires recognized identifiers for the input and every resolved output.
pub fn check_resolution(s: &Value) -> Option<StoreIdentity> {
    let params = &s["predicate"]["buildDefinition"]["externalParameters"];
    let ia = from_ia(s);
    let name = params["name"].as_str()?;
    let input = identity(&params["resolvedInput"], &format!("{name}.drv"))?;
    for subject in s["subject"].as_array()? {
        resolved_output(name, subject, ia)?;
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
    let ia = match build_type(s) {
        Some(IA_BUILD_TYPE) => true,
        Some(CA_BUILD_TYPE) => false,
        _ => return Err(invalid()),
    };
    let params = build["externalParameters"]
        .as_object()
        .ok_or_else(invalid)?;
    if params.keys().any(|key| {
        !matches!(
            key.as_str(),
            "resolvedInput" | "criticalFeatures" | "name" | "storeDir"
        ) && !(ia && key == "iaInput")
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
    if ia {
        let request = params.get("iaInput").ok_or_else(invalid)?;
        validate_identity_resource(request)?;
        sha256(&request["digest"][IA_MASKED]).ok_or_else(invalid)?;
    }
    let path = run["metadata"]["drvPath"].as_str().ok_or_else(invalid)?;
    let drv = nix_compat::store_path::StorePath::<String>::from_bytes(path.as_bytes())
        .map_err(|_| invalid())?;
    if *drv.name() != format!("{drv_name}.drv") {
        return Err(invalid());
    }
    if !ia
        && (params["resolvedInput"]["storePath"] != path
            || identity(&params["resolvedInput"], drv.name()).is_none())
    {
        return Err(invalid());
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
        let name = subject["name"].as_str().ok_or_else(invalid)?;
        if name.is_empty() || !names.insert(name) {
            return Err(invalid());
        }
        let info = nar_info(subject).ok_or_else(invalid)?;
        let own = if ia {
            let resolved = &subject["annotations"]["resolvedOutput"];
            validate_identity_resource(resolved)?;
            if info.ca.is_some() || subject.get("storePath").is_some() {
                return Err(invalid());
            }
            let own =
                StoreIdentity::ia_output(drv_name, name, masked_input(s).ok_or_else(invalid)?)
                    .map_err(|_| invalid())?
                    .path()
                    .to_string();
            validate_reference_hashes(resolved, &info.references, &own).ok_or_else(invalid)?;
            own
        } else {
            if subject["annotations"].get("resolvedOutput").is_some()
                || subject.get("referenceHashes").is_some()
            {
                return Err(invalid());
            }
            let (id, _) = resolved_output(drv_name, subject, false).ok_or_else(invalid)?;
            let ca = info.ca.as_deref().ok_or_else(invalid)?;
            let expected = StoreIdentity::content_addressed(
                &id.path().to_absolute_path(),
                ca,
                &info.references,
            )
            .map_err(|_| invalid())?;
            if expected != id {
                return Err(invalid());
            }
            id.path().to_string()
        };
        matched_references(subject, &own, &info.references).ok_or_else(invalid)?;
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
pub fn build_trace_statement(
    build: &Build,
    debug: Option<&Value>,
    invocation: u128,
    flavor: Option<&str>,
    version: Option<&str>,
    builder_id_str: &str,
) -> Result<Value, Error> {
    let name = build
        .input
        .name()
        .strip_suffix(".drv")
        .ok_or(Error::Invalid("expected derivation"))?;
    let metadata = json!({
        "invocationId": format!("{invocation:032x}"),
        "drvPath": build.ia.as_ref().map_or_else(|| build.input.path().to_string(), |ia| ia.drv_path.clone()),
    });
    let mut params = json!({
        "storeDir": nix_compat::store_path::STORE_DIR,
        "name": name,
        "criticalFeatures": [],
        "resolvedInput": {
            "digest": {NIX_STORE_FINGERPRINT: build.input.fingerprint_hex()},
            "storePath": build.input.path().to_string()
        }
    });
    let build_type = if let Some(ia) = &build.ia {
        params["iaInput"] = json!({"digest": {IA_MASKED: ia.masked}});
        IA_BUILD_TYPE
    } else {
        CA_BUILD_TYPE
    };
    let mut subjects = Vec::with_capacity(build.outputs.len());
    for (slot, item) in &build.outputs {
        let output = &item.resolved;
        let info = &item.registered;
        let refs: Vec<_> = item
            .local
            .order
            .iter()
            .map(|&i| &info.references[i])
            .collect();
        let mut resolved = json!({
            "storePath": output.identity.path().to_string(),
            "digest": {
                NIX_STORE_FINGERPRINT: output.identity.fingerprint_hex(),
                NIX_NAR_SHA256: data_encoding::HEXLOWER.encode(&output.nar_sha256),
                SNIX_CASTORE_ENTRY: STANDARD.encode(URL_SAFE_NO_PAD.decode(&output.castore)?),
            }
        });
        let mut subject = if let Some(ia) = &build.ia {
            resolved["referenceHashes"] = json!(
                refs.iter()
                    .map(|r| ia.reference_hashes.get(*r))
                    .collect::<Vec<_>>()
            );
            json!({
                "digest": {NIX_NAR_SHA256: data_encoding::HEXLOWER.encode(&info.hash)},
                "annotations": {"resolvedOutput": resolved},
            })
        } else {
            resolved
        };
        subject["name"] = slot.clone().into();
        let mut narinfo = json!({"narSize": info.size, "references": refs});
        if item.local.unmatched != 0 {
            narinfo["unmatchedCount"] = item.local.unmatched.into();
        }
        if let Some(ca) = &info.ca {
            narinfo["ca"] = ca.clone().into();
        }
        subject["annotations"]["narinfo"] = narinfo;
        let scheme = crate::local_content::SCHEME;
        subject["annotations"]["localContent"] = json!({
            "digest": {scheme: data_encoding::HEXLOWER.encode(&item.local.digest)},
        });
        subjects.push(subject);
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
pub(crate) fn test_build() -> Build {
    let identity =
        StoreIdentity::fingerprint("test", "source", [0; 32], Default::default(), false).unwrap();
    Build {
        input: StoreIdentity::from_hex("test.drv", &"0".repeat(64)).unwrap(),
        ia: None,
        outputs: BTreeMap::from([(
            "out".into(),
            BuildOutput {
                local: crate::local_content::LocalContent::unreferenced([0; 32]),
                resolved: ResolvedOutput {
                    identity,
                    nar_sha256: [0; 32],
                    castore: "-_8".into(),
                },
                registered: NarInfo {
                    ca: Some(format!("fixed:r:sha256:{}", "0".repeat(52))),
                    hash: [0; 32],
                    size: 128,
                    references: vec![],
                },
            },
        )]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Value {
        let debug = json!({"drv_name":"test"});
        build_trace_statement(
            &test_build(),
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
        let debug = json!({"drv_name":"test"});
        validate_statement_structure(&statement).unwrap();
        let subject = &statement["subject"][0];
        assert_eq!(subject["digest"]["snix-castore-entry-tvl-cl12216"], "+/8=");
        assert_eq!(subject["annotations"]["narinfo"]["narSize"], 128);
        assert_eq!(check_resolution(&statement), Some(test_build().input));
        let run = &statement["predicate"]["runDetails"];
        assert_eq!(run["metadata"]["invocationId"], format!("{:032x}", 42));
        assert_eq!(
            run["byproducts"][0]["content"],
            STANDARD.encode(debug.to_string())
        );
    }

    #[test]
    fn registered_ca_references_and_execution_path_must_match_the_fingerprints() {
        let reference = format!("{}-library", "1".repeat(32));
        for (pointer, value) in [
            (
                "/subject/0/annotations/narinfo/references",
                json!([reference]),
            ),
            (
                "/subject/0/annotations/narinfo/ca",
                json!("fixed:r:sha256:bad"),
            ),
            (
                "/subject/0/storePath",
                json!(format!("{}-test", "1".repeat(32))),
            ),
            (
                "/predicate/runDetails/metadata/drvPath",
                json!(format!("{}-test.drv", "1".repeat(32))),
            ),
        ] {
            let mut s = fixture();
            *s.pointer_mut(pointer).unwrap() = value;
            assert!(validate_statement_structure(&s).is_err(), "{pointer}");
        }
    }

    #[test]
    fn ia_preserves_the_concrete_subject_and_uses_the_same_resolved_descriptor_as_ca() {
        let ca = fixture();
        let mut build = test_build();
        build.ia = Some(IaEvidence {
            reference_hashes: BTreeMap::new(),
            masked: "a".repeat(64),
            drv_path: format!("{}-test.drv", "1".repeat(32)),
        });
        let info = &mut build.outputs.get_mut("out").unwrap().registered;
        info.ca = None;
        info.hash = [1; 32];
        let ia = build_trace_statement(&build, None, 1, None, None, "urn:example:test").unwrap();
        validate_statement_structure(&ia).unwrap();
        let params = "/predicate/buildDefinition/externalParameters";
        let mut shared = ia.pointer(params).unwrap().clone();
        shared.as_object_mut().unwrap().remove("iaInput").unwrap();
        assert_eq!(&shared, ca.pointer(params).unwrap());
        assert_ne!(
            ia["subject"][0]["digest"][NIX_NAR_SHA256],
            ca["subject"][0]["digest"][NIX_NAR_SHA256]
        );
        let resolved = &ia["subject"][0]["annotations"]["resolvedOutput"];
        for field in ["digest", "storePath"] {
            assert_eq!(resolved[field], ca["subject"][0][field]);
        }
        assert_eq!(check_resolution(&ia), check_resolution(&ca));
    }

    #[test]
    fn ia_reference_hashes_follow_first_use_with_unmatched_tail_and_self_last() {
        let masked = "a".repeat(64);
        let own = StoreIdentity::ia_output("test", "out", &masked)
            .unwrap()
            .path()
            .to_string();
        let a = format!("{}-a", "1".repeat(32));
        let b = format!("{}-b", "2".repeat(32));
        let c = format!("{}-c", "3".repeat(32));
        let d = format!("{}-d", "4".repeat(32));
        let mut build = test_build();
        let output = build.outputs.get_mut("out").unwrap();
        output.registered.ca = None;
        output.registered.references =
            vec![a.clone(), b.clone(), c.clone(), d.clone(), own.clone()];
        output.local.order = vec![3, 0, 1, 2, 4];
        output.local.unmatched = 2;
        let self_hash = output.resolved.identity.lookup_hash();
        build.ia = Some(IaEvidence {
            masked,
            drv_path: format!("{}-test.drv", "0".repeat(32)),
            reference_hashes: BTreeMap::from([
                (a.clone(), "5".repeat(32)),
                (d.clone(), "6".repeat(32)),
                (own.clone(), self_hash.clone()),
            ]),
        });
        let s = build_trace_statement(&build, None, 1, None, None, "urn:example:test").unwrap();
        validate_statement_structure(&s).unwrap();
        let annotations = &s["subject"][0]["annotations"];
        assert_eq!(
            annotations["narinfo"]["references"],
            json!([d, a, b, c, own])
        );
        assert_eq!(annotations["narinfo"]["unmatchedCount"], 2);
        assert_eq!(
            annotations["resolvedOutput"]["referenceHashes"],
            json!(["6".repeat(32), "5".repeat(32), null, null, self_hash])
        );
        assert!(annotations["localContent"].get("slots").is_none());
        for (field, bad) in [
            ("narinfo/references/1", json!(d)),
            (
                "narinfo/references/2",
                json!(format!("{}-x", "9".repeat(32))),
            ),
            ("narinfo/unmatchedCount", json!(5)),
            ("resolvedOutput/referenceHashes", json!([])),
            ("resolvedOutput/referenceHashes/0", json!("z".repeat(64))),
            ("resolvedOutput/referenceHashes/4", Value::Null),
        ] {
            let mut malformed = s.clone();
            *malformed
                .pointer_mut(&format!("/subject/0/annotations/{field}"))
                .unwrap() = bad;
            assert!(validate_statement_structure(&malformed).is_err(), "{field}");
        }
        let mut malformed = s;
        malformed["subject"][0]["annotations"]["narinfo"]["references"]
            .as_array_mut()
            .unwrap()
            .swap(0, 4);
        assert!(validate_statement_structure(&malformed).is_err());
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
            "/predicate/buildDefinition/externalParameters/storeDir",
            "/predicate/buildDefinition/externalParameters/name",
            "/predicate/runDetails/metadata/drvPath",
            "/subject/0/annotations/narinfo/narSize",
            "/subject/0/annotations/narinfo/references",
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
