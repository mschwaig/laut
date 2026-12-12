//! Sign-side orchestration: given a resolved derivation path and its
//! post-build out-paths, build a Sigstore v0.3 SLSA provenance bundle,
//! optionally submit it to Rekor v2, and upload/record it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use laut_compat::content_hash::format_nar_hash;
use nix_compat::nixhash::NixHash;
use nix_compat::store_path::{StorePath, hash_placeholder};
use rand::RngCore;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::attestation::{self, IaDirectOutput, NarInfoMetadata};
use crate::constructive_trace;
use crate::content_hash;
use crate::derivation;
use crate::drv_json::{self, DrvJson};
use crate::http_cache;
use crate::ia_closure;
use crate::keyfiles;
use crate::nix_cmd;
use crate::store_path;
use crate::trace_db::TraceDb;
use crate::transparency;

pub mod nix_version;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("nix command: {0}")]
    NixCmd(#[from] nix_cmd::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("store path: {0}")]
    StorePath(#[from] store_path::Error),
    #[error("keyfile: {0}")]
    Keyfile(#[from] keyfiles::Error),
    #[error("content hash: {0}")]
    ContentHash(#[from] content_hash::Error),
    #[error("attestation: {0}")]
    Attestation(#[from] attestation::Error),
    #[error("transparency: {0}")]
    Transparency(#[from] transparency::Error),
    #[error("derivation: {0}")]
    Derivation(#[from] derivation::Error),
    #[error("upload: {0}")]
    Upload(#[from] http_cache::Error),
    #[error("derivation {0:?} not found in `nix derivation show` output")]
    DrvNotFound(String),
    #[error("derivation JSON missing field {0:?}")]
    MissingField(&'static str),
    #[error("out-path {path:?} is unmatched and has no `path` set after assignment")]
    UnassignedOutput { path: String },
    #[error("ia closure: {0}")]
    IaClosure(#[from] ia_closure::Error),
    #[error("constructive trace: {0}")]
    ConstructiveTrace(#[from] constructive_trace::Error),
}

/// Which signature mode to produce for input-addressed derivations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IaSignMode {
    /// Existing synthetic-CA compatibility mode (`synthetic-ia/v1`, keyed by
    /// `nix-ca-rdrv`).
    #[default]
    Synthetic,
    /// Direct unresolved IA mode (`ia/v1`, keyed by `nix-ia-drv-modulo` with
    /// signed `.narinfo` metadata), acting as a drop-in replacement for legacy
    /// Nix signatures.
    Direct,
}

pub struct SignConfig {
    pub drv_path: String,
    pub out_paths: Vec<String>,
    pub secret_key_file: PathBuf,
    /// When true, embed the resolved drv name, path, computed path, and ATerm
    /// preimage as a `laut-debug-preimage` byproduct. Test/dev only —
    /// production signers should leave this off so preimages never enter
    /// shared caches.
    pub include_preimage: bool,
    /// When set, submit the signed DSSE metadata to this Rekor v2 log and
    /// verify its returned inclusion proof and checkpoint before publishing.
    pub rekor: Option<transparency::LogConfig>,
    /// How to sign input-addressed derivations (`Synthetic` vs `Direct`).
    pub ia_mode: IaSignMode,
}

/// Output of signing one derivation.
pub struct SignedTrace {
    /// Input digest scheme (`nix-ca-rdrv` or `nix-ia-drv-modulo`).
    pub input_scheme: &'static str,
    /// Lookup hash under `laut/<input_scheme>/<input_hash>`.
    pub input_hash: String,
    /// Compact single-line Sigstore Bundle JSON (v2.0 for ML-DSA, v0.3 for classical keys).
    pub bundle_json: String,
    /// Uncompressed NAR blobs `(relative_url, bytes)` produced in `IaSignMode::Direct`
    /// so `sign_and_upload` can upload them alongside the bundle when `--to` is set.
    pub nar_uploads: Vec<(String, Vec<u8>)>,
}

/// Build and sign a trace bundle (serialized as single-line JSON). Returns
/// `None` when the post-build hook fires on an unresolved CA derivation or on
/// a FOD — those are out-of-scope, not errors.
pub fn sign(cfg: &SignConfig) -> Result<Option<(String, String)>, Error> {
    Ok(sign_detailed(cfg)?.map(|s| (s.input_hash, s.bundle_json)))
}

/// Like [`sign`], returning the full [`SignedTrace`] (including scheme and any
/// NAR blobs to upload for `ia/v1`).
pub fn sign_detailed(cfg: &SignConfig) -> Result<Option<SignedTrace>, Error> {
    let drv_show_raw = nix_cmd::derivation_show(&cfg.drv_path)?;

    let drvs: BTreeMap<String, DrvJson> = serde_json::from_str(&drv_show_raw)?;
    let drv = drvs
        .get(&cfg.drv_path)
        .ok_or_else(|| Error::DrvNotFound(cfg.drv_path.clone()))?;

    let (is_fixed_output, is_content_addressed) = drv_json::classify(&drv.outputs);
    if is_fixed_output {
        // FODs: out of scope (future work, separate guarantees).
        return Ok(None);
    }
    if is_content_addressed && !drv.input_drvs.is_empty() {
        // CA: nix fires the post-build hook twice (once on the unresolved drv
        // with input placeholders, once on the resolved drv with input
        // placeholders substituted). Only act on the resolved invocation.
        // IA has no resolution step, so we run the IA branch even when
        // `input_drvs` is populated.
        return Ok(None);
    }
    let from_ia = !is_content_addressed;

    if from_ia && cfg.ia_mode == IaSignMode::Direct {
        return Ok(Some(sign_ia_direct(cfg, drv)?));
    }
    let drv_name = drv.name.clone();
    let output_names: Vec<String> = drv.outputs.keys().cloned().collect();

    let mut output_hashes_map = drv
        .outputs
        .iter()
        .map(|(name, output)| Ok((name.clone(), serde_json::to_value(output)?)))
        .collect::<Result<serde_json::Map<_, _>, serde_json::Error>>()?;

    for path in &cfg.out_paths {
        let matched = output_names.iter().find(|name| {
            path.ends_with(&format!("-{}", name))
                || (name.as_str() == "out"
                    && !output_names
                        .iter()
                        .any(|n| path.ends_with(&format!("-{}", n))))
        });
        if let Some(name) = matched {
            let hash = nix_cmd::output_hash_from_disk(path)?;
            let entry = output_hashes_map
                .get_mut(name)
                .and_then(|v| v.as_object_mut())
                .ok_or(Error::MissingField("outputs[name]"))?;
            entry.insert("path".into(), Value::String(path.clone()));
            entry.insert("hash".into(), Value::String(hash));
        }
    }

    let aterm = nix_cmd::derivation_aterm(&cfg.drv_path)?;
    let computed_drv_path =
        derivation::calculate_drv_path_from_aterm(&drv_name, aterm.as_bytes())?;

    let (input_hash, castore_outputs, debug_data) = if from_ia {
        sign_ia_outputs(
            cfg,
            drv,
            &drv_name,
            &computed_drv_path,
            &aterm,
            &mut output_hashes_map,
        )?
    } else {
        let mut castore_outputs = serde_json::Map::new();
        for (name, entry) in output_hashes_map.iter() {
            let path = entry
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| Error::UnassignedOutput {
                    path: name.clone(),
                })?;
            let encoded = content_hash::create_castore_entry(Path::new(path))?;
            castore_outputs.insert(name.clone(), Value::String(encoded));
        }
        let input_hash = store_path::extract_store_hash(&cfg.drv_path)?;
        let debug_data = if cfg.include_preimage {
            Some(json!({
                "drv_name": drv_name,
                "rdrv_path": cfg.drv_path,
                "rdrv_computed_path": computed_drv_path,
                "rdrv_aterm_ca_preimage": aterm,
            }))
        } else {
            None
        };
        (input_hash, Value::Object(castore_outputs), debug_data)
    };

    let mut buf = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    let invocation_id = u128::from_be_bytes(buf);

    let (flavor, version) = std::env::var("NIX_CONFIG")
        .ok()
        .map(|s| nix_version::extract_nix_version_from_nix_config(&s))
        .unwrap_or((None, None));

    let signing_key = keyfiles::parse_private_key_file(&cfg.secret_key_file)?;
    let builder_id = attestation::builder_id(&signing_key.verifying_key())?;

    let statement = attestation::build_trace_statement(
        &input_hash,
        debug_data.as_ref(),
        &Value::Object(output_hashes_map),
        &castore_outputs,
        invocation_id,
        flavor.as_deref(),
        version.as_deref(),
        &builder_id,
        from_ia,
    )?;

    let bundle = if let Some(rekor) = &cfg.rekor {
        transparency::sign_and_submit(&statement, &signing_key, rekor)?
    } else {
        attestation::Bundle::sign(&statement, &signing_key)?
    };

    Ok(Some(SignedTrace {
        input_scheme: attestation::NIX_RESOLVED_INPUT,
        input_hash,
        bundle_json: serde_json::to_string(&bundle)?,
        nar_uploads: Vec::new(),
    }))
}

/// Direct IA branch (`ia/v1`): compute `hashDerivationModulo` for `drv_path`,
/// collect `.narinfo`-equivalent metadata and uncompressed NAR bytes for every
/// output of the derivation, and sign a single `ia/v1` Sigstore Bundle (v2.0
/// for ML-DSA keys, v0.3 for classical keys) covering all outputs.
fn sign_ia_direct(cfg: &SignConfig, drv: &DrvJson) -> Result<SignedTrace, Error> {
    let drv_modulo_hash =
        derivation::compute_ia_drv_modulo_hash(&cfg.drv_path, nix_cmd::derivation_aterm)?;

    let mut outputs = Vec::with_capacity(drv.outputs.len());
    let mut nar_uploads = Vec::with_capacity(drv.outputs.len());
    let drv_basename = cfg
        .drv_path
        .strip_prefix("/nix/store/")
        .unwrap_or(&cfg.drv_path)
        .to_owned();

    // Sign all outputs declared on the derivation (matching `cfg.out_paths`
    // if given, or using the known IA output paths from the derivation itself
    // when invoked outside a post-build hook).
    for (name, out_ref) in &drv.outputs {
        let store_path = out_ref
            .path
            .clone()
            .ok_or_else(|| Error::UnassignedOutput { path: name.clone() })?;
        if !cfg.out_paths.is_empty() && !cfg.out_paths.iter().any(|p| p == &store_path) {
            continue;
        }
        let meta = nix_cmd::query_path_meta(&store_path)?;
        let nar_bytes = nix_cmd::dump_nar(&store_path)?;
        let nar_digest: [u8; 32] = Sha256::digest(&nar_bytes).into();
        let nar_sha256_hex = data_encoding::HEXLOWER.encode(&nar_digest);
        let nar_nix32 = nix_compat::nixbase32::encode(&nar_digest);
        let rel_url = format!("nar/{nar_nix32}.nar");
        let file_size = nar_bytes.len() as u64;

        outputs.push(IaDirectOutput {
            name: name.clone(),
            store_path,
            nar_sha256_hex: nar_sha256_hex.clone(),
            narinfo: NarInfoMetadata {
                nar_size: meta.nar_size,
                references: meta.references,
                deriver: meta.deriver.or_else(|| Some(drv_basename.clone())),
                url: Some(rel_url.clone()),
                compression: Some("none".into()),
                file_hash: Some(format!("sha256:{nar_sha256_hex}")),
                file_size: Some(file_size),
                ca: None,
            },
        });
        nar_uploads.push((rel_url, nar_bytes));
    }

    let mut buf = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    let invocation_id = u128::from_be_bytes(buf);

    let (flavor, version) = std::env::var("NIX_CONFIG")
        .ok()
        .map(|s| nix_version::extract_nix_version_from_nix_config(&s))
        .unwrap_or((None, None));

    let signing_key = keyfiles::parse_private_key_file(&cfg.secret_key_file)?;
    let builder_id = attestation::builder_id(&signing_key.verifying_key())?;
    let statement = attestation::build_ia_direct_statement(
        &drv_modulo_hash,
        &outputs,
        invocation_id,
        flavor.as_deref(),
        version.as_deref(),
        &builder_id,
    )?;

    let bundle = if let Some(rekor) = &cfg.rekor {
        transparency::sign_and_submit(&statement, &signing_key, rekor)?
    } else {
        attestation::Bundle::sign(&statement, &signing_key)?
    };

    Ok(SignedTrace {
        input_scheme: attestation::NIX_IA_DRV_MODULO,
        input_hash: drv_modulo_hash,
        bundle_json: serde_json::to_string(&bundle)?,
        nar_uploads,
    })
}

/// IA branch of [`sign`]: walks the runtime closure of every requested out-path,
/// substitutes synthetic CA paths into `output_hashes_map`, computes the
/// CA-equivalent drv path via [`constructive_trace::compute_resolved_input_hash_ia`],
/// and returns the trio the caller plugs into the provenance bundle.
fn sign_ia_outputs(
    cfg: &SignConfig,
    drv: &DrvJson,
    drv_name: &str,
    computed_ia_drv_path: &str,
    ia_aterm: &str,
    output_hashes_map: &mut serde_json::Map<String, Value>,
) -> Result<(String, Value, Option<Value>), Error> {
    let mut walker = ia_closure::Walker::new();

    let recursive_raw = nix_cmd::derivation_show_recursive(&cfg.drv_path)?;
    let recursive_drvs: BTreeMap<String, DrvJson> = serde_json::from_str(&recursive_raw)?;
    let mut global_hashes: BTreeSet<String> = BTreeSet::new();
    let mut hash_to_path: HashMap<String, String> = HashMap::new();
    for rec_drv in recursive_drvs.values() {
        let (rec_is_fod, _) = drv_json::classify(&rec_drv.outputs);
        for output in rec_drv.outputs.values() {
            if let Some(ref path) = output.path {
                let full = if path.starts_with("/nix/store/") {
                    path.clone()
                } else {
                    format!("/nix/store/{}", path)
                };
                if let Ok(hash) = store_path::extract_store_hash(&full) {
                    global_hashes.insert(hash.clone());
                    hash_to_path.entry(hash).or_insert(full.clone());
                }
                if rec_is_fod {
                    walker.register_fod(full);
                }
            }
        }
    }
    walker.set_global_candidates(global_hashes, hash_to_path);

    struct Synthetic {
        ia_path: String,
        synthetic_ca: StorePath<String>,
        castore_entry: String,
        nar_hash: NixHash,
    }
    let mut name_to_synthetic: HashMap<String, Synthetic> = HashMap::new();
    for (name, entry) in output_hashes_map.iter() {
        let ia_path = entry
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::UnassignedOutput {
                path: name.clone(),
            })?;
        let result = walker.root_result(ia_path)?;
        name_to_synthetic.insert(
            name.clone(),
            Synthetic {
                ia_path: ia_path.to_owned(),
                synthetic_ca: result.synthetic_ca_path,
                castore_entry: result.castore_entry_base64,
                nar_hash: result.nar_hash,
            },
        );
    }

    let mut substitutions: HashMap<String, String> = HashMap::new();
    let mut input_sources: Vec<StorePath<String>> = Vec::new();

    for (input_drv_path, input_drv_ref) in &drv.input_drvs {
        let input_show_raw = nix_cmd::derivation_show(input_drv_path)?;
        let input_drvs: BTreeMap<String, DrvJson> = serde_json::from_str(&input_show_raw)?;
        let input_drv = input_drvs
            .get(input_drv_path)
            .ok_or_else(|| Error::DrvNotFound(input_drv_path.clone()))?;
        let (input_is_fod, _) = drv_json::classify(&input_drv.outputs);
        for output_name in &input_drv_ref.outputs {
            let ia_path = input_drv
                .outputs
                .get(output_name)
                .and_then(|o| o.path.clone())
                .ok_or(Error::MissingField("input_drv outputs[name].path"))?;
            let synthetic_abs = if input_is_fod {
                ia_path.clone()
            } else {
                walker.synthetic_ca_path(&ia_path)?.to_absolute_path()
            };
            let synthetic_sp = StorePath::<String>::from_absolute_path(synthetic_abs.as_bytes())
                .map_err(|e| {
                    Error::StorePath(store_path::Error::Parse {
                        path: synthetic_abs.clone(),
                        source: e,
                    })
                })?;
            substitutions.insert(ia_path, synthetic_abs);
            input_sources.push(synthetic_sp);
        }
    }

    for (name, syn) in &name_to_synthetic {
        let placeholder = hash_placeholder(name);
        substitutions.insert(syn.ia_path.clone(), placeholder);
    }

    let (synthetic_drv_path, rewritten_aterm) = constructive_trace::compute_resolved_input_hash_ia(
        drv_name,
        ia_aterm.as_bytes(),
        input_sources,
        &substitutions,
    )?;
    let input_hash = store_path::extract_store_hash(&synthetic_drv_path)?;

    let mut castore_outputs = serde_json::Map::new();
    for (name, entry) in output_hashes_map.iter_mut() {
        let syn = name_to_synthetic
            .get(name)
            .ok_or(Error::MissingField("ia synthetic for output"))?;
        let entry_obj = entry
            .as_object_mut()
            .ok_or(Error::MissingField("outputs[name]"))?;
        entry_obj.insert(
            "path".into(),
            Value::String(syn.synthetic_ca.to_absolute_path()),
        );
        entry_obj.insert("hash".into(), Value::String(format_nar_hash(&syn.nar_hash)));
        castore_outputs.insert(name.clone(), Value::String(syn.castore_entry.clone()));
    }

    let debug_data = if cfg.include_preimage {
        Some(json!({
            "drv_name": drv_name,
            "rdrv_path": cfg.drv_path,
            "rdrv_computed_path": computed_ia_drv_path,
            "rdrv_aterm_ca_preimage": rewritten_aterm,
            "ia": true,
        }))
    } else {
        None
    };

    Ok((input_hash, Value::Object(castore_outputs), debug_data))
}

/// Sign, upload any NARs and the trace bundle to the HTTP cache `to` (a
/// canonical base URL, see [`http_cache::parse_http_cache_url`]) if given, and
/// record it in the local trace `db`. Recording is best effort: any user can
/// block the DB by holding a read open, and a failing post-build hook stops
/// the nix build loop. Silently no-ops on the same "out of scope" cases as
/// [`sign`].
pub fn sign_and_upload(cfg: &SignConfig, db: &Path, to: Option<&str>) -> Result<(), Error> {
    let Some(signed) = sign_detailed(cfg)? else {
        return Ok(());
    };
    if let Some(url) = to {
        // Upload NAR blobs before publishing the signed bundle so the cache
        // never advertises an output whose NAR is not yet present.
        for (rel_url, nar_bytes) in &signed.nar_uploads {
            http_cache::upload_nar(url, rel_url, nar_bytes)?;
        }
        http_cache::upload_signature_for_scheme(
            url,
            signed.input_scheme,
            &signed.input_hash,
            &signed.bundle_json,
        )?;
    }
    if let Err(e) = TraceDb::open(db)
        .and_then(|db| db.insert(&signed.input_hash, [signed.bundle_json.as_str()]))
    {
        eprintln!(
            "warning: trace for {} not recorded in {}: {e}",
            signed.input_hash,
            db.display()
        );
    }
    Ok(())
}
