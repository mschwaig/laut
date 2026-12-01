//! How the orchestrator obtains derivation data.
//!
//! Real runs shell out via `laut_sign::nix_cmd`. Tests inject an in-memory
//! backend backed by pre-loaded fixtures so the orchestrator never touches
//! the system `nix` binary. Signatures don't go through here. They come from
//! the trace DBs and remote caches (see `orchestrator::Config`).

use std::collections::HashMap;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    NixCmd(#[from] laut_sign::nix_cmd::Error),
    #[error("no aterm fixture for {0:?}")]
    MissingAtermFixture(String),
}

pub trait Backend {
    /// Return the raw JSON from `nix derivation show --recursive <drv_path>`.
    fn derivation_show_recursive(&self, drv_path: &str) -> Result<String, Error>;

    /// Return the ATerm representation of one derivation (`nix store cat <drv>`).
    fn derivation_aterm(&self, drv_path: &str) -> Result<String, Error>;
}

pub struct RealBackend;

impl Backend for RealBackend {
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
