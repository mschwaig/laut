//! Sign the resolved build and its outputs as DSSE-wrapped SLSA provenance.
use ml_dsa::Keypair;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use crate::statement::{Build, BuildOutput, IA_MASKED, IaEvidence, ResolvedOutput};
use crate::store_path::StoreIdentity;
use nix_compat::nixhash::NixHash;
use nix_compat::store_path::{StorePath, hash_placeholder};
use rand::RngCore;
use serde_json::{Value, json};

use crate::constructive_trace;
use crate::content_hash;
use crate::derivation;
use crate::drv_json::{self, DrvJson};
use crate::dsse;
use crate::http_cache;
use crate::ia_closure;
use crate::keyfiles;
use crate::nix_cmd;
use crate::store_path;
use crate::trace_db::TraceDb;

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
    #[error(transparent)]
    Statement(#[from] crate::statement::Error),
    #[error("dsse: {0}")]
    Dsse(#[from] dsse::Error),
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

pub struct SignConfig {
    pub drv_path: String,
    pub out_paths: Vec<String>,
    pub secret_key_file: PathBuf,
    /// When true, embed the resolved drv path, computed path, and ATerm
    /// preimage as a `laut-debug-preimage` byproduct. Test/dev only —
    /// production signers should leave this off so preimages never enter
    /// shared caches.
    pub include_preimage: bool,
}

/// Build and sign a trace envelope (serialized as single-line JSON). Returns
/// `None` when the post-build hook fires on an unresolved CA derivation or on
/// a FOD — those are out-of-scope, not errors.
pub fn sign(cfg: &SignConfig) -> Result<Option<SignedTrace>, Error> {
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
    let drv_name = drv.name.clone();
    let aterm = nix_cmd::derivation_aterm(&cfg.drv_path)?;
    let (build, debug_data) = if from_ia {
        sign_ia_outputs(cfg, drv, &drv_name, &aterm)?
    } else {
        let input = StoreIdentity::derivation(&drv_name, aterm.as_bytes())?;
        if input.path().to_absolute_path() != cfg.drv_path {
            return Err(store_path::Error::Identity(cfg.drv_path.clone()).into());
        }
        let mut outputs = BTreeMap::new();
        for path in &cfg.out_paths {
            let store_name = store_path::extract_store_name(path)?;
            let name = drv
                .outputs
                .keys()
                .find(|slot| store_name == store_path::output_store_name(&drv_name, slot))
                .ok_or_else(|| Error::UnassignedOutput { path: path.clone() })?;
            let info = nix_cmd::nar_info(path)?;
            let ca = info
                .ca
                .as_deref()
                .ok_or(Error::MissingField("registered content address"))?;
            let identity = StoreIdentity::content_addressed(path, ca, &info.references)?;
            let (castore, local) = content_hash::native_output(Path::new(path), &info)?;
            let output = BuildOutput {
                resolved: ResolvedOutput {
                    identity,
                    nar_sha256: info.hash,
                    castore,
                },
                registered: info,
                local,
            };
            if outputs.insert(name.clone(), output).is_some() {
                return Err(Error::UnassignedOutput { path: path.clone() });
            }
        }
        if outputs.len() != drv.outputs.len() {
            return Err(Error::MissingField("declared output in OUT_PATHS"));
        }
        let debug = cfg.include_preimage.then(|| json!({
            "drv_name":drv_name,"rdrv_path": cfg.drv_path,
            "rdrv_computed_path": input.path().to_absolute_path(), "rdrv_aterm_ca_preimage": aterm,
        }));
        (
            Build {
                input,
                outputs,
                ia: None,
            },
            debug,
        )
    };

    let mut buf = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    let invocation_id = u128::from_be_bytes(buf);

    let (flavor, version) = std::env::var("NIX_CONFIG")
        .ok()
        .map(|s| nix_version::extract_nix_version_from_nix_config(&s))
        .unwrap_or((None, None));

    let signing_key = keyfiles::parse_private_key_file(&cfg.secret_key_file)?;
    let builder_id = keyfiles::builder_id(&signing_key.verifying_key())?;

    let statement = crate::statement::build_trace_statement(
        &build,
        debug_data.as_ref(),
        invocation_id,
        flavor.as_deref(),
        version.as_deref(),
        &builder_id,
    )?;

    let envelope = dsse::DsseEnvelope::sign(&statement, &signing_key)?;

    let resolved = build.input.lookup_hash();
    let masked = build.ia.map(|ia| ia.masked);
    Ok(Some(SignedTrace {
        resolved,
        masked,
        registered_nars: build
            .outputs
            .into_iter()
            .map(|(slot, output)| {
                let path = if from_ia {
                    drv.outputs[&slot].path.clone().expect("checked IA path")
                } else {
                    output.resolved.identity.path().to_absolute_path()
                };
                (path, output.registered.hash)
            })
            .collect(),
        envelope: serde_json::to_string(&envelope)?,
    }))
}

pub struct SignedTrace {
    pub resolved: String,
    pub masked: Option<String>,
    pub envelope: String,
    registered_nars: Vec<(String, [u8; 32])>,
}

fn sign_ia_outputs(
    cfg: &SignConfig,
    drv: &DrvJson,
    drv_name: &str,
    ia_aterm: &str,
) -> Result<(Build, Option<Value>), Error> {
    let mut aterms = HashMap::new();
    let recursive_raw = nix_cmd::read_derivations(&cfg.drv_path, true, |path| {
        let raw = if path == cfg.drv_path {
            ia_aterm.to_owned()
        } else {
            nix_cmd::derivation_aterm(path)?
        };
        aterms.insert(path.to_owned(), raw.clone());
        Ok(raw)
    })?;
    let masked = derivation::IaHashes::default().fully_masked(&cfg.drv_path, |p| {
        aterms.remove(p).ok_or("missing input derivation")
    })?;
    let mut outputs = BTreeMap::new();
    let mut ia = IaEvidence {
        masked,
        reference_hashes: BTreeMap::new(),
        drv_path: StorePath::<String>::from_absolute_path(cfg.drv_path.as_bytes())
            .map_err(|_| store_path::Error::Identity(cfg.drv_path.clone()))?
            .to_string(),
    };
    let recursive_drvs: BTreeMap<String, DrvJson> = serde_json::from_str(&recursive_raw)?;
    let mut walker = ia_closure::Walker::from_derivations(recursive_drvs.values())?;

    if cfg.out_paths.len() != drv.outputs.len() {
        return Err(Error::MissingField("declared output in OUT_PATHS"));
    }
    let mut requested = Vec::new();
    for (name, entry) in &drv.outputs {
        let path = entry
            .path
            .as_deref()
            .ok_or_else(|| Error::UnassignedOutput { path: name.clone() })?;
        if !cfg.out_paths.iter().any(|p| p == path)
            || StoreIdentity::ia_output(drv_name, name, &ia.masked)?
                .path()
                .to_absolute_path()
                != path
        {
            return Err(Error::UnassignedOutput { path: path.into() });
        }
        let info = nix_cmd::nar_info(path)?;
        walker.track_output(path, &info);
        requested.push((name, path, info));
    }
    for (name, path, info) in requested {
        let result = walker.root_result(path)?;
        for reference in &info.references {
            if let Some(hash) = walker.reference_hash(reference) {
                ia.reference_hashes.insert(reference.clone(), hash);
            }
        }
        let NixHash::Sha256(nar_sha256) = result.nar_hash else {
            return Err(Error::MissingField("SHA-256 NAR hash"));
        };
        outputs.insert(
            name.clone(),
            BuildOutput {
                resolved: ResolvedOutput {
                    identity: result.identity,
                    nar_sha256,
                    castore: result.castore_entry_base64,
                },
                registered: info,
                local: walker.take_local_content(path),
            },
        );
    }

    // Build the IA→synthetic-CA substitution map covering this drv's outputs
    // and every input drv's outputs that the ATerm references. Also collect
    // the input drvs' synthetic CA paths to fold into inputSrcs.
    let mut substitutions: HashMap<String, String> = HashMap::new();
    let mut input_sources: Vec<StorePath<String>> = Vec::new();

    for (input_drv_path, input_drv_ref) in &drv.input_drvs {
        let input_drv = recursive_drvs
            .get(input_drv_path)
            .ok_or_else(|| Error::DrvNotFound(input_drv_path.clone()))?;
        let (input_is_fod, _) = drv_json::classify(&input_drv.outputs);
        for output_name in &input_drv_ref.outputs {
            let ia_path = input_drv
                .outputs
                .get(output_name)
                .and_then(|o| o.path.clone())
                .ok_or(Error::MissingField("input_drv outputs[name].path"))?;
            // FOD outputs are already content-addressed by their declared
            // hash — their `synthetic CA path` is just themselves. We must
            // NOT walk them via pass-1 (which would derive a NAR-mode CA
            // path that diverges from the FOD's actual flat/declared scheme).
            // The verifier mirrors this in its FOD branch.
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

    // Own outputs: substitute IA paths with downstream placeholders (matching
    // how CA Nix represents unresolved own outputs).
    for (name, entry) in &drv.outputs {
        let placeholder = hash_placeholder(name);
        substitutions.insert(entry.path.clone().expect("checked IA path"), placeholder);
    }

    // Synthetic CA-equivalent drv path → cache key for this trace.
    let (input, rewritten_aterm) = constructive_trace::compute_resolved_input_hash_ia(
        drv_name,
        ia_aterm.as_bytes(),
        input_sources,
        &substitutions,
    )?;
    let debug_data = if cfg.include_preimage {
        let computed_ia_drv_path =
            derivation::calculate_drv_path_from_aterm(drv_name, ia_aterm.as_bytes())?;
        Some(json!({
            "drv_name":drv_name,"rdrv_path": cfg.drv_path,
            "rdrv_computed_path": computed_ia_drv_path,
            "rdrv_aterm_ca_preimage": rewritten_aterm,
            "ia": true,
        }))
    } else {
        None
    };

    Ok((
        Build {
            input,
            outputs,
            ia: Some(ia),
        },
        debug_data,
    ))
}

/// Sign, upload the trace to the HTTP cache `to` (a canonical base URL, see
/// [`http_cache::parse_http_cache_url`]) if given, and record it in the local
/// trace `db`. Recording is best effort: any user can block the DB by holding
/// a read open, and a failing post-build hook stops the nix build loop.
/// Silently no-ops on the same "out of scope" cases as [`sign`].
pub fn sign_and_upload(cfg: &SignConfig, db: &Path, to: Option<&str>) -> Result<(), Error> {
    let Some(trace) = sign(cfg)? else {
        return Ok(());
    };
    if let Some(url) = to {
        let nars = http_cache::downloads(url, &trace.registered_nars);
        http_cache::upload_signature_for_scheme(
            url,
            crate::statement::NIX_RESOLVED_INPUT,
            &trace.resolved,
            &trace.envelope,
            &nars,
        )?;
        if let Some(masked) = &trace.masked {
            http_cache::upload_signature_for_scheme(
                url,
                IA_MASKED,
                masked,
                &trace.envelope,
                &nars,
            )?;
        }
    }
    if let Err(e) = TraceDb::open(db).and_then(|db| db.insert_trace(&trace)) {
        eprintln!(
            "warning: trace for {} not recorded in {}: {e}",
            trace.resolved,
            db.display()
        );
    }
    Ok(())
}
