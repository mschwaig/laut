//! Closure walker for the IA→synthetic-CA recursion.
//!
//! Walks the runtime closure of one or more requested root output paths,
//! computing each closure node's synthetic Nix CA store path (via pass-1) and
//! each root's BASE64URL_NOPAD castore Entry of the rewritten content (via
//! pass-2). Results are memoized by the IA store path; the verifier walks the
//! same shape independently.
//!
//! Scan for references among the output paths of the recursive derivation tree.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use laut_compat::content_hash::{HashError, Pass2Result, rewrite_to_ca_pass2, scan_for_references};
use nix_compat::nixbase32;
use nix_compat::nixhash::NixHash;
use nix_compat::store_path::StorePath;

use crate::nix_cmd;
use crate::store_path::{self, StoreIdentity, extract_store_hash, extract_store_name};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("nix cmd: {0}")]
    NixCmd(#[from] nix_cmd::Error),
    #[error("store path: {0}")]
    StorePath(#[from] store_path::Error),
    #[error("hash error: {0}")]
    Hash(String),
}

impl From<HashError> for Error {
    fn from(e: HashError) -> Self {
        Error::Hash(e.to_string())
    }
}

/// Output of [`Walker::root_result`] for one of the requested root output
/// paths: the synthetic store identity and the castore entry, NAR hash
/// and size of the final rewritten content.
pub struct RootResult {
    pub identity: StoreIdentity,
    pub castore_entry_base64: String,
    pub nar_hash: NixHash,
    pub nar_size: u64,
}

enum MemoEntry {
    Fixed(StorePath<String>),
    Synthetic(StoreIdentity),
}
impl MemoEntry {
    fn path(&self) -> StorePath<String> {
        match self {
            Self::Fixed(path) => path.clone(),
            Self::Synthetic(id) => id.path(),
        }
    }
}

/// Recursive walker; one instance covers the closure of all roots passed
/// through it (the memo is shared).
pub struct Walker {
    memo: HashMap<String, MemoEntry>,
    fod_outputs: HashSet<String>,
    global_hashes: BTreeSet<String>,
    hash_to_path: HashMap<String, String>,
}

impl Walker {
    pub fn new() -> Self {
        Walker {
            memo: HashMap::new(),
            fod_outputs: HashSet::new(),
            global_hashes: BTreeSet::new(),
            hash_to_path: HashMap::new(),
        }
    }

    pub fn set_global_candidates(
        &mut self,
        hashes: BTreeSet<String>,
        map: HashMap<String, String>,
    ) {
        self.global_hashes = hashes;
        self.hash_to_path = map;
    }

    /// Register a FOD output path. FOD outputs are already content-addressed
    /// — their IA path is their synthetic CA path. The walker skips scanning
    /// them entirely.
    pub fn register_fod(&mut self, path: String) {
        self.fod_outputs.insert(path);
    }

    /// Synthetic CA hash (32-char nixbase32) of `path`'s rewritten-content
    /// equivalent. Recursively processes the path's runtime references first
    /// and memoizes by IA store path.
    pub fn synthetic_ca_hash(&mut self, path: &str) -> Result<String, Error> {
        Ok(nixbase32::encode(self.synthetic_ca_path(path)?.digest()))
    }

    pub fn synthetic_ca_path(&mut self, path: &str) -> Result<StorePath<String>, Error> {
        if let Some(entry) = self.memo.get(path) {
            return Ok(entry.path());
        }
        let entry = if self.fod_outputs.contains(path) {
            MemoEntry::Fixed(
                StorePath::from_absolute_path(path.as_bytes())
                    .map_err(|e| Error::Hash(e.to_string()))?,
            )
        } else {
            MemoEntry::Synthetic(self.compute_pass1(path)?)
        };
        let sp = entry.path();
        self.memo.insert(path.into(), entry);
        Ok(sp)
    }

    fn compute_pass1(&mut self, path: &str) -> Result<StoreIdentity, Error> {
        let self_ia_hash = extract_store_hash(path)?;

        let scanned = scan_for_references(Path::new(path), &self.global_hashes)?;

        let mut deps_rewrites: HashMap<String, String> = HashMap::new();
        let mut refs_as_ca: Vec<String> = Vec::new();
        for ref_hash in &scanned {
            if ref_hash == &self_ia_hash {
                continue;
            }
            let full_path = self
                .hash_to_path
                .get(ref_hash)
                .cloned()
                .unwrap_or_else(|| format!("/nix/store/{}-dummy", ref_hash));
            let ref_ca_hash = self.synthetic_ca_hash(&full_path)?;
            deps_rewrites.insert(ref_hash.clone(), ref_ca_hash);
            refs_as_ca.push(self.memo[&full_path].path().to_absolute_path());
        }

        let name = extract_store_name(path)?;
        let (hash, self_ref) = nar_modulo(Path::new(path), deps_rewrites, self_ia_hash)?;
        Ok(StoreIdentity::fingerprint(
            &name,
            "source",
            hash,
            refs_as_ca.into_iter().collect(),
            self_ref,
        )?)
    }

    /// Compute pass-2 for a requested root output: the BASE64URL_NOPAD castore
    /// Entry of the rewritten content. Self-reference rewrite is included so
    /// the entry reflects the fully CA-equivalent form.
    pub fn root_result(&mut self, out_path: &str) -> Result<RootResult, Error> {
        let synthetic_ca_path = self.synthetic_ca_path(out_path)?;
        let self_ia_hash = extract_store_hash(out_path)?;
        let self_ca_hash = nixbase32::encode(synthetic_ca_path.digest());

        let mut rewrites: HashMap<String, String> = HashMap::new();
        rewrites.insert(self_ia_hash.clone(), self_ca_hash);

        let scanned = scan_for_references(Path::new(out_path), &self.global_hashes)?;
        for ref_hash in &scanned {
            if ref_hash == &self_ia_hash {
                continue;
            }
            let full_path = self
                .hash_to_path
                .get(ref_hash)
                .cloned()
                .unwrap_or_else(|| format!("/nix/store/{}-dummy", ref_hash));
            let ref_ca_hash = self.synthetic_ca_hash(&full_path)?;
            rewrites.insert(ref_hash.clone(), ref_ca_hash);
        }

        let Pass2Result {
            castore_entry_base64,
            nar_hash,
            nar_size,
        } = rewrite_to_ca_pass2(Path::new(out_path), &rewrites)?;
        Ok(RootResult {
            identity: self.lookup(out_path).expect("synthetic root").clone(),
            castore_entry_base64,
            nar_hash,
            nar_size,
        })
    }

    pub fn lookup(&self, path: &str) -> Option<&StoreIdentity> {
        match self.memo.get(path)? {
            MemoEntry::Synthetic(id) => Some(id),
            MemoEntry::Fixed(_) => None,
        }
    }
}

/// Snix's rewrite_to_ca_pass1 only returns a compressed path. Render the
/// same dependency-rewritten NAR here so we retain the full addressing hash.
fn nar_modulo(
    path: &Path,
    rewrites: HashMap<String, String>,
    own: String,
) -> Result<([u8; 32], bool), Error> {
    use sha2::{Digest, Sha256};
    use snix_castore::{
        blobservice::memory::MemoryBlobService,
        directoryservice::memory::MemoryDirectoryService,
        import::fs::ingest_path_with_rewrites,
        refscan::{RewriteEntry, RewritePattern, rewrite_in_place},
    };
    let pattern = RewritePattern::new(
        rewrites
            .into_iter()
            .map(|(needle, replacement)| RewriteEntry {
                needle,
                replacement: replacement.into_bytes(),
                record_positions: false,
            })
            .collect(),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::Hash(e.to_string()))?;
    let mut nar = Vec::new();
    runtime.block_on(async {
        let blobs = MemoryBlobService::default();
        let dirs = MemoryDirectoryService::default();
        let node = ingest_path_with_rewrites(blobs.clone(), dirs.clone(), path, &pattern)
            .await
            .map_err(|e| Error::Hash(e.to_string()))?;
        snix_store::nar::write_nar(&mut nar, &node, blobs, dirs)
            .await
            .map_err(|e| Error::Hash(e.to_string()))
    })?;
    let mask = RewritePattern::new(vec![RewriteEntry {
        replacement: vec![0; own.len()],
        needle: own,
        record_positions: true,
    }]);
    let positions = rewrite_in_place(&mask, &mut nar, 0);
    let mut hash = Sha256::new_with_prefix(&nar);
    for position in &positions {
        hash.update(format!("|{position}"));
    }
    Ok((hash.finalize().into(), !positions.is_empty()))
}

impl Default for Walker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_identity_projects_to_snix_pass_one_with_self_and_dependency() {
        let dir = tempfile::tempdir().unwrap();
        let own = "1".repeat(32);
        let dep = "2".repeat(32);
        let ca = "3".repeat(32);
        std::fs::write(dir.path().join("file"), format!("{own}:{dep}:{own}")).unwrap();
        let rewrites = HashMap::from([(dep, ca.clone())]);
        let refs = [format!("/nix/store/{ca}-dep")];
        let expected = laut_compat::content_hash::rewrite_to_ca_pass1(
            dir.path(),
            "test",
            &rewrites,
            &own,
            &refs,
        )
        .unwrap();
        let (digest, self_ref) = nar_modulo(dir.path(), rewrites, own).unwrap();
        assert!(self_ref);
        let id =
            StoreIdentity::fingerprint("test", "source", digest, refs.into(), self_ref).unwrap();
        assert_eq!(id.path(), expected);
    }
}
