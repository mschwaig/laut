//! Thin wrappers around snix's derivation-path primitives and IA
//! `hashDerivationModulo` computation.

use std::collections::HashMap;

use nix_compat::derivation::{Derivation, calculate_derivation_path_from_aterm};
use nix_compat::store_path::{self, StorePathRef};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("failed to compute upstream placeholder: {0}")]
    Placeholder(String),
    #[error("failed to compute derivation path from ATerm: {0}")]
    Path(String),
    #[error("failed to parse derivation ATerm for {path}: {reason}")]
    ParseAterm { path: String, reason: String },
    #[error("failed to read derivation ATerm for {path}: {reason}")]
    ReadAterm { path: String, reason: String },
    #[error("derivation {path} is not a regular input-addressed derivation")]
    NotRegularIa { path: String },
}

pub fn hash_upstream_placeholder(drv_path: &str, output_name: &str) -> Result<String, Error> {
    store_path::hash_upstream_placeholder("/nix/store/", drv_path, output_name)
        .map_err(Error::Placeholder)
}

pub fn calculate_drv_path_from_aterm(drv_name: &str, drv_aterm: &[u8]) -> Result<String, Error> {
    calculate_derivation_path_from_aterm(drv_name, drv_aterm)
        .map_err(|e| Error::Path(format!("{:?}", e)))
}

/// Compute Nix's `hashDerivationModulo(drv, maskOutputs=false)` (called
/// `derivation::masked::hashInput` in Nix >= 2.34) for a regular
/// input-addressed derivation, returning its lowercase 64-character hex
/// SHA-256 digest.
///
/// Rejects fixed-output derivations and floating content-addressed derivations
/// at the top level (FODs encountered as *inputs* are replaced by their
/// `fixed:out:...` digest, matching Nix's cache-invalidation boundary).
pub fn compute_ia_drv_modulo_hash<E, F>(
    drv_path: &str,
    mut read_aterm: F,
) -> Result<String, Error>
where
    E: std::fmt::Display,
    F: FnMut(&str) -> Result<String, E>,
{
    let mut memo: HashMap<String, [u8; 32]> = HashMap::new();
    let digest = compute_modulo_recursive(drv_path, true, &mut read_aterm, &mut memo)?;
    Ok(data_encoding::HEXLOWER.encode(&digest))
}

fn compute_modulo_recursive<E, F>(
    drv_path: &str,
    is_root: bool,
    read_aterm: &mut F,
    memo: &mut HashMap<String, [u8; 32]>,
) -> Result<[u8; 32], Error>
where
    E: std::fmt::Display,
    F: FnMut(&str) -> Result<String, E>,
{
    if !is_root {
        if let Some(&cached) = memo.get(drv_path) {
            return Ok(cached);
        }
    }

    let raw = read_aterm(drv_path).map_err(|e| Error::ReadAterm {
        path: drv_path.to_owned(),
        reason: e.to_string(),
    })?;
    let drv = Derivation::from_aterm_bytes_unchecked(raw.as_bytes()).map_err(|e| {
        Error::ParseAterm {
            path: drv_path.to_owned(),
            reason: format!("{e:?}"),
        }
    })?;

    if let Some(fod) = drv.fod_digest() {
        if is_root {
            return Err(Error::NotRegularIa {
                path: drv_path.to_owned(),
            });
        }
        memo.insert(drv_path.to_owned(), fod);
        return Ok(fod);
    }

    // Every output of a regular IA derivation has a concrete path and no CA
    // hash / floating CA algo.
    if drv.outputs.is_empty()
        || drv
            .outputs
            .values()
            .any(|o| o.path.is_none() || o.ca_hash.is_some() || o.ca_floating.is_some())
    {
        return Err(Error::NotRegularIa {
            path: drv_path.to_owned(),
        });
    }

    for input_drv_sp in drv.input_derivations.keys() {
        let abs = input_drv_sp.to_absolute_path();
        compute_modulo_recursive(&abs, false, read_aterm, memo)?;
    }

    let digest = drv.hash_derivation_modulo(|sp: &StorePathRef| {
        let abs = sp.to_absolute_path();
        *memo
            .get(&abs)
            .expect("all direct input_derivations precomputed")
    });
    memo.insert(drv_path.to_owned(), digest);
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ia_modulo_hash_is_invariant_to_fod_drv_path_changes() {
        let fod_hash = "0000000000000000000000000000000000000000000000000000000000000000";
        let fod_out = "/nix/store/22222222222222222222222222222222-src";
        let fod_drv_a = "/nix/store/11111111111111111111111111111111-src.drv";
        let fod_drv_b = "/nix/store/99999999999999999999999999999999-src.drv";
        let app_drv_a = "/nix/store/33333333333333333333333333333333-app.drv";
        let app_drv_b = "/nix/store/44444444444444444444444444444444-app.drv";
        let app_out = "/nix/store/55555555555555555555555555555555-app";

        let fod_aterm_a = format!(
            r#"Derive([("out","{fod_out}","r:sha256","{fod_hash}")],[],[],"x86_64-linux","/bin/sh",["mirrorA"],[("out","{fod_out}")])"#
        );
        let fod_aterm_b = format!(
            r#"Derive([("out","{fod_out}","r:sha256","{fod_hash}")],[],[],"x86_64-linux","/bin/sh",["mirrorB"],[("out","{fod_out}")])"#
        );
        let app_aterm_a = format!(
            r#"Derive([("out","{app_out}","","")],[("{fod_drv_a}",["out"])],[],"x86_64-linux","/bin/sh",[],[("out","{app_out}"),("src","{fod_out}")])"#
        );
        let app_aterm_b = format!(
            r#"Derive([("out","{app_out}","","")],[("{fod_drv_b}",["out"])],[],"x86_64-linux","/bin/sh",[],[("out","{app_out}"),("src","{fod_out}")])"#
        );

        let aterms = HashMap::from([
            (fod_drv_a, fod_aterm_a),
            (fod_drv_b, fod_aterm_b),
            (app_drv_a, app_aterm_a),
            (app_drv_b, app_aterm_b),
        ]);

        let h_a = compute_ia_drv_modulo_hash(app_drv_a, |p| {
            aterms.get(p).cloned().ok_or("missing")
        })
        .unwrap();
        let h_b = compute_ia_drv_modulo_hash(app_drv_b, |p| {
            aterms.get(p).cloned().ok_or("missing")
        })
        .unwrap();

        assert_eq!(h_a.len(), 64);
        assert_eq!(h_a, h_b, "FOD mirror change must preserve hashDerivationModulo");

        // Top-level FOD is rejected.
        assert!(matches!(
            compute_ia_drv_modulo_hash(fod_drv_a, |p| aterms.get(p).cloned().ok_or("missing")),
            Err(Error::NotRegularIa { .. })
        ));
    }
}
