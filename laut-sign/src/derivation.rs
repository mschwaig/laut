//! Thin wrappers around snix's derivation-path primitives.

use nix_compat::derivation::Derivation;
use nix_compat::derivation::calculate_derivation_path_from_aterm;
use nix_compat::store_path;
use std::collections::HashMap;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("failed to compute upstream placeholder: {0}")]
    Placeholder(String),
    #[error("failed to compute derivation path from ATerm: {0}")]
    Path(String),
    #[error("cannot compute IA address of {0}: {1}")]
    Address(String, String),
}

/// Only the root's own outputs are masked. Ancestors substitute input-masked
/// hashes (with output paths intact), stopping at fixed outputs.
#[derive(Default)]
pub struct IaHashes {
    inputs: HashMap<String, [u8; 32]>,
}

impl IaHashes {
    pub fn fully_masked<E: std::fmt::Display>(
        &mut self,
        root: &str,
        mut read: impl FnMut(&str) -> Result<String, E>,
    ) -> Result<String, Error> {
        let hash = self.visit(root, true, &mut read)?;
        Ok(data_encoding::HEXLOWER.encode(&hash))
    }

    fn visit<E: std::fmt::Display>(
        &mut self,
        path: &str,
        root: bool,
        read: &mut impl FnMut(&str) -> Result<String, E>,
    ) -> Result<[u8; 32], Error> {
        if !root && let Some(digest) = self.inputs.get(path) {
            return Ok(*digest);
        }
        let invalid = |reason| Error::Address(path.to_owned(), reason);
        let raw = read(path).map_err(|e| invalid(e.to_string()))?;
        let mut drv = Derivation::from_aterm_bytes_unchecked(raw.as_bytes())
            .map_err(|e| invalid(format!("{e:?}")))?;
        if !root && let Some(hash) = drv.fod_digest() {
            self.inputs.insert(path.into(), hash);
            return Ok(hash);
        }
        if drv.outputs.is_empty()
            || drv
                .outputs
                .values()
                .any(|o| o.path.is_none() || o.ca_hash.is_some() || o.ca_floating.is_some())
        {
            return Err(invalid("expected regular IA derivation".into()));
        }
        for dep in drv.input_derivations.keys() {
            self.visit(&dep.to_absolute_path(), false, read)?;
        }
        let hash = |drv: &Derivation| {
            drv.hash_derivation_modulo(|dep| self.inputs[&dep.to_absolute_path()])
        };
        let input = hash(&drv);
        let result = if root {
            for (slot, output) in &mut drv.outputs {
                output.path = None;
                drv.environment.insert(slot.clone(), Default::default());
            }
            hash(&drv)
        } else {
            input
        };
        self.inputs.insert(path.into(), input);
        Ok(result)
    }
}

pub fn hash_upstream_placeholder(drv_path: &str, output_name: &str) -> Result<String, Error> {
    store_path::hash_upstream_placeholder("/nix/store/", drv_path, output_name)
        .map_err(Error::Placeholder)
}

pub fn calculate_drv_path_from_aterm(drv_name: &str, drv_aterm: &[u8]) -> Result<String, Error> {
    calculate_derivation_path_from_aterm(drv_name, drv_aterm)
        .map_err(|e| Error::Path(format!("{:?}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store_path::StoreIdentity;

    #[test]
    fn fully_masked_hash_reconstructs_both_native_ia_paths() {
        // Nix 2.35.6, one dependency, two outputs. The dependency's own
        // output path must remain in its input-masked ATerm.
        let drv = include_str!("../tests/data/sample.drv");
        let dep = include_str!("../tests/data/sample-lib.drv");
        let hash = IaHashes::default()
            .fully_masked("root", |p| match p {
                "root" => Ok(drv.to_owned()),
                "/nix/store/3fq241nhjicxxr938nwfs96lr8gfdxf8-sample-lib.drv" => Ok(dep.to_owned()),
                _ => Err("unexpected derivation"),
            })
            .unwrap();
        assert_eq!(
            hash,
            "ce9cc689bae233880582633e9b4be7ef9b39765e5333ca1737fd28da098f86d8"
        );
        for (slot, expected) in [
            ("out", "0cfapln2854rmgckw3i4rjjmyjhqs437-sample"),
            ("dev", "pn698ln904px9ml2wccyqnxvsrfaiaii-sample-dev"),
        ] {
            assert_eq!(
                StoreIdentity::ia_output("sample", slot, &hash)
                    .unwrap()
                    .path()
                    .to_string(),
                expected
            );
        }
    }
}
