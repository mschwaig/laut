//! Explicit legacy-style authorization of one complete, installed IA output map.
//! No call from the resolved verifier: failure to ground a build stays a failure.
use crate::{signature_verify, trust_model::TrustedKey};
use laut_sign::{
    cache::CacheTransport,
    derivation::IaHashes,
    drv_json::DrvJson,
    keyfiles, nix_cmd,
    statement::{self, IA_MASKED, NarInfo},
    store_path::StoreIdentity,
    trace_db::TraceDb,
};
use std::collections::BTreeMap;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Nix(#[from] nix_cmd::Error),
    #[error(transparent)]
    Address(#[from] laut_sign::derivation::Error),
    #[error(transparent)]
    Store(#[from] laut_sign::store_path::Error),
    #[error(transparent)]
    Key(#[from] keyfiles::Error),
    #[error(transparent)]
    Db(#[from] laut_sign::trace_db::Error),
    #[error("expected a regular IA derivation with consistent output paths")]
    Invalid,
}

fn matches(
    s: &serde_json::Value,
    name: &str,
    masked: &str,
    expected: &BTreeMap<String, NarInfo>,
) -> bool {
    let subjects = s["subject"].as_array().expect("authenticated statement");
    statement::from_ia(s)
        && statement::masked_input(s) == Some(masked)
        && s["predicate"]["buildDefinition"]["externalParameters"]["name"] == name
        && subjects.len() == expected.len()
        && subjects.iter().all(|subject| {
            let slot = subject["name"].as_str().expect("validated slot");
            let mut signed = statement::nar_info(subject).expect("validated NAR metadata");
            // Nix registers a set. Its sorted representation need not be the
            // first-appearance order used in the statement.
            signed.references.sort();
            expected.get(slot) == Some(&signed)
        })
}

/// The caller deliberately trusts this key for direct substitution. Nix's
/// registered NAR metadata is the target; this does not audit store integrity.
pub fn verify(
    drv_path: &str,
    key: keyfiles::VerifyingKey,
    db: Option<&TraceDb>,
    caches: &[CacheTransport],
) -> Result<bool, Error> {
    let trusted = [TrustedKey {
        kid: keyfiles::key_id(&key)?,
        key,
    }];
    let masked = IaHashes::default().fully_masked(drv_path, nix_cmd::derivation_aterm)?;
    let drvs: BTreeMap<String, DrvJson> =
        serde_json::from_str(&nix_cmd::derivation_show(drv_path)?).map_err(nix_cmd::Error::from)?;
    let drv = drvs.get(drv_path).ok_or(Error::Invalid)?;
    let mut outputs = BTreeMap::new();
    for (slot, output) in &drv.outputs {
        let path = StoreIdentity::ia_output(&drv.name, slot, &masked)?
            .path()
            .to_absolute_path();
        if output.path.as_ref() != Some(&path) {
            return Err(Error::Invalid);
        }
        outputs.insert(slot.clone(), nix_cmd::nar_info(&path)?);
    }
    let local = db
        .map(|db| db.signatures(&format!("{IA_MASKED}/{masked}")))
        .transpose()?
        .unwrap_or_default();
    let remote = caches.iter().flat_map(|cache| {
        signature_verify::fetch_remote_signatures_for_scheme(cache, IA_MASKED, &masked)
    });
    Ok(local.into_iter().chain(remote).any(|line| {
        signature_verify::authenticate(&line, &trusted)
            .is_some_and(|(s, _)| matches(&s, &drv.name, &masked, &outputs))
    }))
}
