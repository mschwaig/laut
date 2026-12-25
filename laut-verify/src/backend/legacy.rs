//! Authenticate local IA paths using the signatures Nix retained on substitution.
use std::collections::HashMap;
use std::process::Command;

use nix_compat::narinfo::{SignatureRef, VerifyingKey, fingerprint};
use nix_compat::store_path::StorePathRef;
use serde::Deserialize;

use super::{Error, KeyId};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PathInfo {
    nar_hash: String,
    nar_size: u64,
    references: Vec<String>,
    #[serde(default)]
    signatures: Vec<String>,
}

impl PathInfo {
    fn fingerprint(&self, path: &str) -> Option<String> {
        let path = StorePathRef::from_absolute_path(path.as_bytes()).ok()?;
        let hash = self.nar_hash.strip_prefix("sha256-")?;
        let digest = data_encoding::BASE64
            .decode(hash.as_bytes())
            .ok()?
            .try_into()
            .ok()?;
        let refs = self
            .references
            .iter()
            .map(|r| StorePathRef::from_absolute_path(r.as_bytes()))
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        Some(fingerprint(&path, &digest, self.nar_size, refs.iter()))
    }
}

fn authenticated_signers(
    paths: &[&str],
    closure: &HashMap<String, PathInfo>,
    keys: &[(KeyId, VerifyingKey)],
) -> Vec<KeyId> {
    // A signed reference names another IA path, not its content. Authenticate
    // the entire runtime closure before rewriting any references to CA hashes.
    if paths.iter().any(|p| !closure.contains_key(*p)) {
        return Vec::new();
    }
    let mut common: Vec<_> = keys.iter().map(|(id, _)| *id).collect();
    for (path, info) in closure {
        if info.references.iter().any(|r| !closure.contains_key(r)) {
            return Vec::new();
        }
        let Some(fp) = info.fingerprint(path) else {
            return Vec::new();
        };
        let mut signers = Vec::new();
        for sig in info
            .signatures
            .iter()
            .filter_map(|s| SignatureRef::parse(s).ok())
        {
            for (id, key) in keys {
                if key.verify(&fp, &sig) {
                    signers.push(*id);
                }
            }
        }
        if signers.is_empty() {
            return Vec::new();
        }
        if paths.contains(&path.as_str()) {
            common.retain(|id| signers.contains(id));
        }
    }
    common
}

pub(super) fn cache_signers(
    paths: &[&str],
    keys: &[(KeyId, VerifyingKey)],
) -> Result<Vec<KeyId>, Error> {
    if paths.iter().any(|p| std::fs::symlink_metadata(p).is_err()) {
        return Ok(Vec::new());
    }
    let nix = |args: &[&str]| {
        Command::new("nix")
            .args(["--extra-experimental-features", "nix-command"])
            .args(args)
            .arg("--recursive")
            .args(paths)
            .output()
    };
    let info = nix(&["path-info", "--json", "--sigs"])?;
    if !info.status.success() {
        return Ok(Vec::new());
    }
    let signers = authenticated_signers(paths, &serde_json::from_slice(&info.stdout)?, keys);
    // path-info reports registered hashes. Ask Nix to compare the actual NARs
    // against them, independently of the daemon's own trusted keys.
    if !signers.is_empty() && !nix(&["store", "verify", "--no-trust"])?.status.success() {
        return Ok(Vec::new());
    }
    Ok(signers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_signature_binds_the_requested_path_and_nar_metadata() {
        let path = "/nix/store/zv16l3v2x7vmifs6biqav2m86b1njmj5-iana-etc-20250108";
        let key =
            VerifyingKey::parse("cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=")
                .unwrap();
        let keys = [(KeyId(7), key)];
        let info = PathInfo {
            nar_hash: "sha256-+6zo5K0JkBTeaStaqeFIX02uK4wP36foVtID5xF670M=".into(),
            nar_size: 570872,
            references: vec![path.into()],
            signatures: vec!["cache.nixos.org-1:hxjYw5fvZWXSmpx9nnsTkNBKnv1smMmIPy7ICGD6bZeS3lc6TagN/RLXorNJJQ1UgHMZ4+3kNsTJkr9SXg8kCQ==".into()],
        };
        let mut closure = HashMap::from([(path.to_owned(), info)]);
        assert_eq!(authenticated_signers(&[path], &closure, &keys), [KeyId(7)]);
        assert!(authenticated_signers(&[path, "missing"], &closure, &keys).is_empty());
        closure.get_mut(path).unwrap().nar_size += 1;
        assert!(authenticated_signers(&[path], &closure, &keys).is_empty());
    }
}
