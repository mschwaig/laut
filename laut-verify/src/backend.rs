//! How the orchestrator obtains derivation data.
//!
//! Real runs shell out via `laut_sign::nix_cmd`. Tests inject an in-memory
//! backend backed by pre-loaded fixtures so the orchestrator never touches
//! the system `nix` binary. Nix signatures come from the local store;
//! DSSE traces come from the trace DBs and remote caches.

use crate::string_interner::KeyId;
use nix_compat::narinfo::VerifyingKey;
use std::collections::HashMap;

mod legacy;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    NixCmd(#[from] laut_sign::nix_cmd::Error),
    #[error("no aterm fixture for {0:?}")]
    MissingAtermFixture(String),
    #[error("reading Nix store signatures: {0}")]
    StoreIo(#[from] std::io::Error),
    #[error("invalid nix path-info response: {0}")]
    PathInfo(#[from] serde_json::Error),
}

pub trait Backend {
    /// Return the raw JSON from `nix derivation show --recursive <drv_path>`.
    fn derivation_show_recursive(&self, drv_path: &str) -> Result<String, Error>;

    /// Return the ATerm representation of one derivation (`nix store cat <drv>`).
    fn derivation_aterm(&self, drv_path: &str) -> Result<String, Error>;

    /// Configured cache keys authenticating all requested store outputs.
    fn cache_signers(
        &self,
        _paths: &[&str],
        _keys: &[(KeyId, VerifyingKey)],
    ) -> Result<Vec<KeyId>, Error> {
        Ok(Vec::new())
    }
}

pub struct RealBackend;

impl Backend for RealBackend {
    fn cache_signers(
        &self,
        paths: &[&str],
        keys: &[(KeyId, VerifyingKey)],
    ) -> Result<Vec<KeyId>, Error> {
        legacy::cache_signers(paths, keys)
    }

    fn derivation_show_recursive(&self, drv_path: &str) -> Result<String, Error> {
        Ok(laut_sign::nix_cmd::derivation_show_recursive(drv_path)?)
    }

    fn derivation_aterm(&self, drv_path: &str) -> Result<String, Error> {
        Ok(laut_sign::nix_cmd::derivation_aterm(drv_path)?)
    }
}

/// In-memory backend used by integration tests. Pre-populated from fixture files.
pub struct InMemoryBackend {
    pub recursive_json: String,
    pub aterms: HashMap<String, String>,
}

impl Backend for InMemoryBackend {
    fn derivation_show_recursive(&self, _drv_path: &str) -> Result<String, Error> {
        Ok(self.recursive_json.clone())
    }

    fn derivation_aterm(&self, drv_path: &str) -> Result<String, Error> {
        self.aterms
            .get(drv_path)
            .cloned()
            .ok_or_else(|| Error::MissingAtermFixture(drv_path.to_owned()))
    }
}
