//! Diagnostic identity of a single output modulo registered store hashes.
//! Reference order carries the bindings, outside the local digest. Never use
//! this projection for substitution, reference discovery or trust agreement.

use aho_corasick::AhoCorasick;
use nix_compat::nar::writer::r#async::{Field, Layout};
use sha2::{Digest, Sha256};

pub const SCHEME: &str = "nix-nar-local-sha256";

#[derive(Debug, PartialEq, Eq)]
pub struct LocalContent {
    pub digest: [u8; 32],
    /// Indices in the original Nix reference set. Only used while signing;
    /// the wire representation is the ordered list itself.
    pub order: Vec<usize>,
    pub unmatched: usize,
}

const DOMAIN: &[u8] = b"nix-nar-local-sha256\0";

impl LocalContent {
    /// Without registered edges the masked NAR is the original NAR.
    pub fn unreferenced(nar_hash: [u8; 32]) -> Self {
        Self {
            digest: Sha256::new_with_prefix(DOMAIN)
                .chain_update(nar_hash)
                .finalize()
                .into(),
            order: Vec::new(),
            unmatched: 0,
        }
    }

    /// Inspect the original NAR, before synthetic substitution. All patterns
    /// are 32 bytes so leftmost, non-overlapping matches are unambiguous
    /// unless two registered paths have the same hash part.
    pub(crate) fn compute(
        path: &std::path::Path,
        references: &[String],
        nar: &[u8],
        layout: &Layout,
    ) -> Option<Self> {
        let own = path.file_name()?.to_str()?;
        let (own_hash, _) = own.split_once('-')?;
        let hashes = references
            .iter()
            .map(|r| r.split_once('-').map(|(h, _)| h).filter(|h| h.len() == 32))
            .collect::<Option<Vec<_>>>()?;
        if hashes
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != hashes.len()
            || hashes
                .iter()
                .zip(references)
                .any(|(&h, r)| h == own_hash && r != own)
        {
            return None;
        }
        let matcher = AhoCorasick::new(&hashes).ok()?;
        let mut numbers = vec![None; hashes.len()];
        let mut order = Vec::with_capacity(hashes.len());
        let mut events = Sha256::new_with_prefix(DOMAIN);
        let mut masked = Sha256::new();
        let mut cursor = 0;
        for field in &layout.fields {
            let range = match field {
                Field::Contents(r) | Field::Name(r) | Field::Symlink(r) => r,
            };
            let start = range.start as usize;
            for hit in matcher.find_iter(&nar[start..range.end as usize]) {
                let index = hit.pattern().as_usize();
                let code = *numbers[index].get_or_insert_with(|| {
                    if references[index] == own {
                        return 0;
                    }
                    order.push(index);
                    order.len() as u64
                });
                let offset = start + hit.start();
                events.update((offset as u64).to_le_bytes());
                events.update(code.to_le_bytes());
                masked.update(&nar[cursor..offset]);
                masked.update([0; 32]);
                cursor = start + hit.end();
            }
        }
        masked.update(&nar[cursor..]);
        events.update(masked.finalize());
        let matched = order.len();
        order.extend(
            (0..references.len()).filter(|&i| numbers[i].is_none() && references[i] != own),
        );
        order[matched..].sort_unstable_by_key(|&i| &references[i]);
        let unmatched = order.len() - matched;
        order.extend(references.iter().position(|r| r == own));
        Some(Self {
            digest: events.finalize().into(),
            order,
            unmatched,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content_hash::render_nar;
    use std::{fs, os::unix::fs::symlink, path::Path};

    fn regular(own: &str, refs: &[String], bytes: &[u8]) -> Option<LocalContent> {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), bytes).unwrap();
        let (_, nar, layout) = render_nar(file.path()).unwrap();
        LocalContent::compute(Path::new(own), refs, &nar, &layout)
    }

    #[test]
    fn matches_independent_nar_vector_for_both_documented_builds() {
        for dep in [
            "rpspg5b5igp32ria3ri761ks9bqych9f-sample-lib",
            "bbiq7lqxxxf4jx65605ynjibxx4kxz09-sample-lib",
        ] {
            let local = regular(
                "00000000000000000000000000000000-sample",
                &[dep.into()],
                format!("library=/nix/store/{dep}\n").as_bytes(),
            )
            .unwrap();
            // One event at NAR offset 115, code 1. See the worked example.
            assert_eq!(
                data_encoding::HEXLOWER.encode(&local.digest),
                "3a9539b8f228259b6974532a2ec9499b0c8520a077cb5c27d6b539c9d1591df1"
            );
            assert_eq!(local.order, [0]);
        }
    }

    #[test]
    fn slot_numbers_follow_first_use_not_store_order_and_preserve_aliasing() {
        let own = "00000000000000000000000000000000-p";
        let a = "1".repeat(32);
        let b = "2".repeat(32);
        let refs = [format!("{a}-lib"), format!("{b}-lib")];
        let hash = |text: String| regular(own, &refs, text.as_bytes()).unwrap();
        let left = hash(format!("{b}{a}{b}"));
        let right = hash(format!("{a}{b}{a}"));
        assert_eq!(left.digest, right.digest);
        assert_eq!(left.order, [1, 0]);
        assert_eq!(right.order, [0, 1]);
        assert_ne!(left.digest, hash(format!("{a}{b}{b}")).digest);
        assert_ne!(left.digest, hash(format!("{a}{b}{a}!")).digest);
        assert!(regular(own, &[format!("{a}-x"), format!("{a}-y")], a.as_bytes()).is_none());
    }

    #[test]
    fn self_is_distinct_from_an_external_slot_or_literal_zeroes() {
        let a = "1".repeat(32);
        let b = "2".repeat(32);
        let hash = |own: &str, dep: &str, bytes: &[u8]| {
            regular(&format!("{own}-p"), &[format!("{dep}-p")], bytes).unwrap()
        };
        let own = hash(&a, &a, a.as_bytes());
        assert_eq!(own.order, [0]);
        assert_eq!(own, hash(&b, &b, b.as_bytes()));
        assert_ne!(own.digest, hash(&a, &b, b.as_bytes()).digest);
        assert_ne!(own.digest, hash(&a, &a, &[0; 32]).digest);
        assert_ne!(own.digest, hash(&a, &b, a.as_bytes()).digest);
    }

    #[test]
    fn names_symlinks_and_file_bytes_share_one_slot_namespace() {
        let tree = |h: &str| {
            let dir = tempfile::tempdir().unwrap();
            let name = format!("{h}-lib");
            fs::write(dir.path().join(&name), h).unwrap();
            symlink(format!("/nix/store/{name}"), dir.path().join("link")).unwrap();
            let (_, nar, layout) = render_nar(dir.path()).unwrap();
            let own = Path::new("00000000000000000000000000000000-p");
            assert_eq!(
                LocalContent::compute(own, &[], &nar, &layout).unwrap(),
                LocalContent::unreferenced(Sha256::digest(&nar).into())
            );
            LocalContent::compute(own, &[name], &nar, &layout).unwrap()
        };
        let left = tree(&"1".repeat(32));
        assert_eq!(left.order, [0]);
        assert_eq!(left, tree(&"2".repeat(32)));
    }

    #[test]
    fn unmatched_references_sort_after_matches_and_before_self() {
        let refs = [0, 4, 3, 2, 1].map(|n| format!("{}-lib", n.to_string().repeat(32)));
        let data = format!("{} {} {} {}", refs[0], refs[2], refs[2], refs[4]);
        let local = regular(&refs[0], &refs, data.as_bytes()).unwrap();
        assert_eq!(local.order, [2, 4, 3, 1, 0]);
        assert_eq!(local.unmatched, 2);
    }
}
