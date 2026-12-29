//! Helpers for inspecting Nix store paths.

use data_encoding::HEXLOWER;
use nix_compat::nixbase32;
use nix_compat::store_path::{STORE_DIR, StorePath, compress_hash};
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid store identity: {0}")]
    Identity(String),
    #[error("invalid Nix store path {path:?}: {source:?}")]
    Parse {
        path: String,
        source: nix_compat::store_path::Error,
    },
}

/// Nix's SHA-256 of the store-path fingerprint, before compressHash, plus
/// the store name needed to reconstruct the path. The name is not the slot
/// (e.g. `out`) in the derivation's output map.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StoreIdentity {
    digest: [u8; 32],
    name: String,
}

impl StoreIdentity {
    /// Use the registered address, not the final NAR hash: Nix masks self
    /// references when assigning a path and then fills them in for storage.
    pub fn content_addressed(path: &str, ca: &str, references: &[String]) -> Result<Self, Error> {
        use nix_compat::nixhash::{self, NixHash};
        let invalid = || Error::Identity(path.to_owned());
        let name = extract_store_name(path)?;
        let mut refs = references
            .iter()
            .map(|s| format!("{STORE_DIR}/{s}"))
            .collect::<std::collections::BTreeSet<_>>();
        let self_ref = refs.remove(path);
        let (method, raw) = if let Some(raw) = ca.strip_prefix("fixed:r:") {
            ("fixed:out:r", raw)
        } else if let Some(raw) = ca.strip_prefix("fixed:") {
            ("fixed:out", raw)
        } else if let Some(raw) = ca.strip_prefix("text:") {
            ("text", raw)
        } else {
            return Err(invalid());
        };
        let hash = nixhash::from_str(raw, None).map_err(|_| invalid())?;
        let (kind, digest) = match (method, &hash) {
            ("text", NixHash::Sha256(bytes)) if !self_ref => ("text", *bytes),
            ("fixed:out:r", NixHash::Sha256(bytes)) => ("source", *bytes),
            ("fixed:out" | "fixed:out:r", _) if refs.is_empty() && !self_ref => (
                "output:out",
                Sha256::digest(format!("{method}:{}:", hash.to_nix_hex_string())).into(),
            ),
            _ => return Err(invalid()),
        };
        let id = Self::fingerprint(&name, kind, digest, refs, self_ref)?;
        if id.path().to_absolute_path() != path {
            return Err(invalid());
        }
        Ok(id)
    }

    pub fn ia_output(name: &str, slot: &str, masked: &str) -> Result<Self, Error> {
        let hash = HEXLOWER
            .decode(masked.as_bytes())
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Identity(masked.into()))?;
        Self::fingerprint(
            &output_store_name(name, slot),
            &format!("output:{slot}"),
            hash,
            Default::default(),
            false,
        )
    }
    pub fn fingerprint_hex(&self) -> String {
        HEXLOWER.encode(&self.digest)
    }

    pub fn from_hex(name: &str, hex: &str) -> Option<Self> {
        if hex.len() != 64 {
            return None;
        }
        let digest: [u8; 32] = HEXLOWER.decode(hex.as_bytes()).ok()?.try_into().ok()?;
        StorePath::<&str>::from_name_and_digest_fixed(name, compress_hash(&digest)).ok()?;
        Some(Self {
            digest,
            name: name.into(),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn path(&self) -> StorePath<String> {
        StorePath::from_name_and_digest_fixed(&self.name, compress_hash(&self.digest))
            .expect("validated store name")
    }

    pub fn lookup_hash(&self) -> String {
        nixbase32::encode(&compress_hash::<20>(&self.digest))
    }

    pub fn derivation(name: &str, aterm: &[u8]) -> Result<Self, Error> {
        let drv = nix_compat::derivation::Derivation::from_aterm_bytes_unchecked(aterm)
            .map_err(|e| Error::Identity(format!("invalid ATerm: {e:?}")))?;
        let refs = drv
            .input_sources
            .iter()
            .chain(drv.input_derivations.keys())
            .map(|p| p.to_absolute_path())
            .collect();
        Self::fingerprint(
            &format!("{name}.drv"),
            "text",
            Sha256::digest(aterm).into(),
            refs,
            false,
        )
    }

    pub(crate) fn fingerprint(
        name: &str,
        kind: &str,
        hash: [u8; 32],
        refs: std::collections::BTreeSet<String>,
        self_ref: bool,
    ) -> Result<Self, Error> {
        let mut ty = kind.to_owned();
        for reference in refs {
            ty.push(':');
            ty.push_str(&reference);
        }
        if self_ref {
            ty.push_str(":self");
        }
        let fingerprint = format!("{ty}:sha256:{}:{STORE_DIR}:{name}", HEXLOWER.encode(&hash));
        let digest: [u8; 32] = Sha256::digest(fingerprint).into();
        StorePath::<&str>::from_name_and_digest_fixed(name, compress_hash(&digest)).map_err(
            |source| Error::Parse {
                path: name.into(),
                source,
            },
        )?;
        Ok(Self {
            digest,
            name: name.into(),
        })
    }
}

impl std::fmt::Display for StoreIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", HEXLOWER.encode(&self.digest), self.name)
    }
}

pub fn output_store_name(drv_name: &str, slot: &str) -> String {
    if slot == "out" {
        drv_name.to_owned()
    } else {
        format!("{drv_name}-{slot}")
    }
}

/// Return the 32-character nixbase32-encoded digest portion of a Nix store path.
///
/// Accepts any absolute Nix store path (derivations, outputs, sources). The
/// input is parsed by nix-compat so malformed paths and invalid digest
/// characters are rejected up front.
pub fn extract_store_hash(store_path: &str) -> Result<String, Error> {
    let parsed: StorePath<String> =
        StorePath::from_absolute_path(store_path.as_bytes()).map_err(|source| Error::Parse {
            path: store_path.to_owned(),
            source,
        })?;
    Ok(nixbase32::encode(parsed.digest()))
}

/// Return the name suffix (everything after the `<hash>-`) of a Nix store path.
pub fn extract_store_name(store_path: &str) -> Result<String, Error> {
    let parsed: StorePath<String> =
        StorePath::from_absolute_path(store_path.as_bytes()).map_err(|source| Error::Parse {
            path: store_path.to_owned(),
            source,
        })?;
    Ok(parsed.name().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_hash_from_drv_path() {
        let hash = extract_store_hash(
            "/nix/store/fxz942i5pzia8cgha06swhq216l01p8d-bootstrap-stage1-stdenv-linux.drv",
        )
        .expect("valid drv path");
        assert_eq!(hash, "fxz942i5pzia8cgha06swhq216l01p8d");
    }

    #[test]
    fn extracts_hash_from_output_path() {
        let hash =
            extract_store_hash("/nix/store/g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo").expect("valid");
        assert_eq!(hash, "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q");
    }

    #[test]
    fn rejects_non_store_path() {
        assert!(extract_store_hash("/tmp/foo").is_err());
    }

    #[test]
    fn rejects_invalid_digest_characters() {
        // 'e' is not in the nixbase32 alphabet.
        assert!(extract_store_hash("/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-foo").is_err());
    }
}
