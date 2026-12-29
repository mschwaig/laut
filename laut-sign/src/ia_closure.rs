//! Closure walker for the IA→synthetic-CA recursion.
//!
//! Walks the runtime closure of one or more requested root output paths,
//! computing each closure node's synthetic Nix CA store path (via pass-1) and
//! each root's BASE64URL_NOPAD castore Entry of the rewritten content (via
//! pass-2). Results are memoized by the IA store path; the verifier walks the
//! same shape independently.
//!
//! References are discovered by scanning against the candidates supplied by
//! the caller, not by querying Nix's registered reference set. Completeness of
//! that candidate set matters independently of the rewritten NAR identity.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use laut_compat::content_hash::{HashError, Pass2Result, rewrite_to_ca_pass2, scan_for_references};
use nix_compat::nixbase32;
use nix_compat::nixhash::NixHash;
use nix_compat::store_path::StorePath;

use crate::drv_json::{self, DrvJson};
use crate::local_content::LocalContent;
use crate::nix_cmd;
use crate::store_path::{self, StoreIdentity, extract_store_hash, extract_store_name};
use nix_compat::nar::writer::r#async::{Field, Layout};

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
    // Only requested signer outputs, never the whole closure. A sibling
    // may be visited before its own turn in the output map.
    registered: HashMap<String, Vec<String>>,
    local: HashMap<String, LocalContent>,
    visiting: HashSet<String>,
    memo: HashMap<String, MemoEntry>,
    global_hashes: BTreeSet<String>,
    hash_to_path: HashMap<String, String>,
}

impl Walker {
    /// Build the reference universe once for both signing and verification.
    /// Sources without a known output producer and FODs are boundaries: keep
    /// their declared identities rather than readdressing them as floating CA.
    pub fn from_derivations<'a>(
        derivations: impl IntoIterator<Item = &'a DrvJson>,
    ) -> Result<Self, Error> {
        let mut walker = Self {
            registered: HashMap::new(),
            local: HashMap::new(),
            visiting: HashSet::new(),
            memo: HashMap::new(),
            global_hashes: BTreeSet::new(),
            hash_to_path: HashMap::new(),
        };
        let mut ordinary_outputs = HashSet::new();
        for drv in derivations {
            let (is_fod, _) = drv_json::classify(&drv.outputs);
            let sources = drv.input_srcs.iter().map(|path| (path, true));
            let outputs = drv
                .outputs
                .values()
                .filter_map(|output| output.path.as_ref().map(|path| (path, is_fod)));
            for (path, boundary) in sources.chain(outputs) {
                let sp =
                    StorePath::<String>::from_absolute_path(path.as_bytes()).map_err(|source| {
                        store_path::Error::Parse {
                            path: path.clone(),
                            source,
                        }
                    })?;
                let hash = nixbase32::encode(sp.digest());
                walker.global_hashes.insert(hash.clone());
                walker.hash_to_path.insert(hash, path.clone());
                if boundary {
                    walker.memo.insert(path.clone(), MemoEntry::Fixed(sp));
                } else {
                    ordinary_outputs.insert(path.clone());
                }
            }
        }
        // An ancestor may also mention a dependency's output as an inputSrc.
        // Do not mistake that source declaration for computed output evidence.
        for path in ordinary_outputs {
            walker.memo.remove(&path);
        }
        Ok(walker)
    }

    pub(crate) fn track_output(&mut self, path: &str, info: &crate::statement::NarInfo) {
        if info.references.is_empty() {
            self.local
                .insert(path.to_owned(), LocalContent::unreferenced(info.hash));
        } else {
            self.registered
                .insert(path.to_owned(), info.references.clone());
        }
    }

    pub(crate) fn take_local_content(&mut self, path: &str) -> Option<LocalContent> {
        self.local.remove(path)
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
        if !self.visiting.insert(path.into()) {
            return Err(Error::Hash(format!(
                "unsupported cycle between IA outputs at {path}"
            )));
        }
        let result = self.compute_pass1(path, Path::new(path));
        self.visiting.remove(path);
        let entry = MemoEntry::Synthetic(result?);
        let sp = entry.path();
        self.memo.insert(path.into(), entry);
        Ok(sp)
    }

    fn compute_pass1(&mut self, path: &str, contents: &Path) -> Result<StoreIdentity, Error> {
        let self_ia_hash = extract_store_hash(path)?;

        let scanned = scan_for_references(contents, &self.global_hashes)?;

        let mut deps_rewrites: HashMap<String, String> = HashMap::new();
        let mut refs_as_ca: Vec<String> = Vec::new();
        for ref_hash in &scanned {
            if ref_hash == &self_ia_hash {
                continue;
            }
            let full_path = self.hash_to_path[ref_hash].clone();
            let ref_ca_hash = self.synthetic_ca_hash(&full_path)?;
            deps_rewrites.insert(ref_hash.clone(), ref_ca_hash);
            refs_as_ca.push(self.memo[&full_path].path().to_absolute_path());
        }
        // Substitution can change ordering; Nix hashes a set of final paths.
        refs_as_ca.sort();
        refs_as_ca.dedup();

        let name = extract_store_name(path)?;
        let (_, nar, layout) =
            crate::content_hash::render_nar(contents).map_err(|e| Error::Hash(e.to_string()))?;
        if let Some(refs) = self.registered.remove(path)
            && let Some(mut local) = LocalContent::compute(Path::new(path), &refs, &nar, &layout)
        {
            // Only link identities actually used in this pass. A registered
            // edge need not be a synthetic rewrite (e.g. a source or FOD).
            for slot in &mut local.slots {
                let reference = &refs[slot.reference];
                let target = format!("{}/{reference}", nix_compat::store_path::STORE_DIR);
                if deps_rewrites.contains_key(&reference[..32]) {
                    slot.resolved_fingerprint =
                        self.lookup(&target).map(StoreIdentity::fingerprint_hex);
                }
            }
            self.local.insert(path.to_owned(), local);
        }
        let (hash, self_ref) = nar_modulo(nar, layout, deps_rewrites, self_ia_hash);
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
            let full_path = self.hash_to_path[ref_hash].clone();
            let ref_ca_hash = self.synthetic_ca_hash(&full_path)?;
            rewrites.insert(ref_hash.clone(), ref_ca_hash);
        }

        let Pass2Result {
            castore_entry_base64,
            nar_hash,
            nar_size,
        } = rewrite_to_ca_pass2(Path::new(out_path), &rewrites, &self_ia_hash)?;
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
    mut nar: Vec<u8>,
    layout: Layout,
    rewrites: HashMap<String, String>,
    own: String,
) -> ([u8; 32], bool) {
    use sha2::{Digest, Sha256};
    use snix_castore::refscan::{RewriteEntry, RewritePattern, rewrite_in_place};
    let mask = || RewriteEntry {
        replacement: vec![0; own.len()],
        needle: own.clone(),
        record_positions: true,
    };
    let names = RewritePattern::new(vec![mask()]);
    let pattern = RewritePattern::new(
        rewrites
            .into_iter()
            .map(|(needle, replacement)| RewriteEntry {
                needle,
                replacement: replacement.into_bytes(),
                record_positions: false,
            })
            .chain([mask()])
            .collect(),
    );
    // Match the pinned Snix pass 1: rewrite each field once, preserving
    // dependency hashes in filenames and recording absolute self positions.
    let mut positions = Vec::new();
    for field in layout.fields {
        let (range, rules) = match field {
            Field::Name(r) => (r, &names),
            Field::Contents(r) | Field::Symlink(r) => (r, &pattern),
        };
        positions.extend(rewrite_in_place(
            rules,
            &mut nar[range.start as usize..range.end as usize],
            range.start,
        ));
    }
    let mut hash = Sha256::new_with_prefix(&nar);
    for position in &positions {
        hash.update(format!("|{position}"));
    }
    (hash.finalize().into(), !positions.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use laut_compat::content_hash::{calculate_nar_hash, rewrite_to_ca_pass1};
    use nix_compat::{nixhash::CAHash, store_path::build_ca_path};
    use serde_json::json;

    const ROOT: &str = "/nix/store/22222222222222222222222222222222-result";
    const SOURCE: &str = "/nix/store/11111111111111111111111111111111-script";
    const UNUSED: &str = "/nix/store/44444444444444444444444444444444-unused";
    const FOD: &str = "/nix/store/33333333333333333333333333333333-flat-input";

    #[test]
    fn discovered_sources_and_fods_keep_their_declared_identities() {
        let drvs: Vec<DrvJson> = serde_json::from_value(json!([
            {"name": "result", "inputDrvs": {
                "/nix/store/55555555555555555555555555555555-transitive.drv": {"outputs": ["out"]}
             }, "inputSrcs": [],
             "outputs": {"out": {"path": ROOT}}},
            {"name": "transitive", "inputDrvs": {}, "inputSrcs": [SOURCE, UNUSED, FOD],
             "outputs": {"out": {"path": "/nix/store/55555555555555555555555555555555-transitive"}}},
            {"name": "fixed", "inputDrvs": {}, "inputSrcs": [SOURCE],
             "outputs": {"out": {"path": FOD, "method": "flat", "hash": "declared"}}}
        ])).unwrap();
        let mut walker = Walker::from_derivations(&drvs).unwrap();
        assert_eq!(walker.global_hashes.len(), 5);
        for boundary in [SOURCE, UNUSED, FOD] {
            // These paths need not exist: sources/FODs must not be readdressed.
            assert_eq!(
                walker
                    .synthetic_ca_path(boundary)
                    .unwrap()
                    .to_absolute_path(),
                boundary
            );
        }
        assert!(walker.lookup(ROOT).is_none());
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), format!("{SOURCE} {FOD}")).unwrap();
        let actual = walker.compute_pass1(ROOT, file.path()).unwrap().path();
        let (hash, _) = calculate_nar_hash(file.path(), None).unwrap();
        let expected: StorePath<String> = build_ca_path(
            "result",
            &CAHash::Nar(hash.clone()),
            vec![SOURCE, FOD],
            false,
        )
        .unwrap();
        let missing: StorePath<String> = build_ca_path(
            "result",
            &CAHash::Nar(hash.clone()),
            Vec::<&str>::new(),
            false,
        )
        .unwrap();
        let extra: StorePath<String> = build_ca_path(
            "result",
            &CAHash::Nar(hash),
            vec![SOURCE, FOD, UNUSED],
            false,
        )
        .unwrap();
        assert_eq!(actual, expected);
        assert_ne!(actual, missing);
        assert_ne!(actual, extra);
    }

    #[test]
    fn ordinary_outputs_are_not_precomputed_from_source_declarations() {
        let drvs: Vec<DrvJson> = serde_json::from_value(json!([
            {"name": "ancestor", "inputDrvs": {}, "inputSrcs": [ROOT],
             "outputs": {}},
            {"name": "result", "inputDrvs": {}, "inputSrcs": [SOURCE],
             "outputs": {"out": {"path": ROOT}}}
        ]))
        .unwrap();
        for drvs in [drvs.iter().collect::<Vec<_>>(), drvs.iter().rev().collect()] {
            let mut walker = Walker::from_derivations(drvs).unwrap();
            assert!(walker.lookup(ROOT).is_none());
            assert_eq!(
                walker.synthetic_ca_path(SOURCE).unwrap().to_absolute_path(),
                SOURCE
            );
        }
    }

    #[test]
    fn independent_regular_file_vectors() {
        // Hand-framed NARs, not answers generated by the code under test.
        // See docs/synthetic-output-hashing.md for the preimages and offsets.
        let dep = "/nix/store/00000000000000000000000000000000-dep";
        let drvs: Vec<DrvJson> = serde_json::from_value(json!([
            {"name":"result", "inputDrvs":{}, "inputSrcs":[SOURCE], "outputs":{"out":{"path":ROOT}}},
            {"name":"dep", "inputDrvs":{}, "inputSrcs":[], "outputs":{"out":{"path":dep}}}
        ])).unwrap();
        let mut walker = Walker::from_derivations(&drvs).unwrap();
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"leaf").unwrap();
        let leaf = walker.compute_pass1(dep, file.path()).unwrap();
        let leaf_hash = nixbase32::encode(leaf.path().digest());
        assert_eq!(leaf_hash, "gaj0y7w1fjq8ijd41f0n0j9zcxhvar50");
        walker.memo.insert(dep.into(), MemoEntry::Synthetic(leaf));

        let self_hash = "2".repeat(32);
        for (bytes, expected, size, digest) in [
            (
                [[b'2'; 32], [0; 32], [b'2'; 32]].concat(),
                "gvsy5mhxwj6g7qacnf8b37npz7ycwa6p",
                208,
                "02c51f6e7d3b4f8a3e235936f9b8d88ff6d1d7027786d188c41e116ba2bed8ea",
            ),
            (
                [[b'2'; 32], [b'2'; 32], [0; 32]].concat(),
                "dz9g5mkpl04w07chwyh6222n04lkbapi",
                208,
                "5ad0ea7aa3b24b75717c3e90fbe7114f32d8200265a1a50154b273c0c25e92b2",
            ),
            (
                vec![0; 96],
                "jmn5r544k1mhbhg88qzb7dq67ngmc75g",
                208,
                "26606cbcf5725c3a25b4dc186a646ee54922f01f50f398588422cc02d6b6cc60",
            ),
            (
                format!("{dep} {SOURCE} {self_hash}").into_bytes(),
                "3fc5v3w2bnlsg72v42jj90s6scxggsj7",
                248,
                "6fc3f0b1b7a42afdd5e5260214acee54d76037cc6d14e6a7a20d002446715fbc",
            ),
        ] {
            std::fs::write(file.path(), bytes).unwrap();
            let actual = walker.compute_pass1(ROOT, file.path()).unwrap().path();
            assert_eq!(nixbase32::encode(actual.digest()), expected);
            let rewrites = HashMap::from([
                (self_hash.clone(), expected.to_string()),
                ("0".repeat(32), leaf_hash.clone()),
            ]);
            let result = rewrite_to_ca_pass2(file.path(), &rewrites, &self_hash).unwrap();
            assert_eq!(result.nar_size, size);
            assert_eq!(
                data_encoding::HEXLOWER.encode(result.nar_hash.digest_as_bytes()),
                digest
            );
        }
    }

    #[test]
    fn only_original_self_matches_are_masked() {
        // Deliberately inject dependency assignments: these are substitution
        // vectors, not claims that a build produced a 160-bit collision.
        let own = "a".repeat(32);
        let dep = "b".repeat(32);
        let crossing = format!("c{}", "a".repeat(31));
        let file = tempfile::NamedTempFile::new().unwrap();
        // Literal, non-executable NARs; the first payload byte is at 96.
        // Expected suffixes are empty, |128, empty and |130 respectively.
        for (replacement, tail, expected_path, expected_nar) in [
            (
                &own,
                String::new(),
                "rshm5di9q90wmrq5rm4x30pym3cs7917",
                "916c93807c9607e561fa2db4c76c99e80b09588175334cde3803959c756184fb",
            ),
            (
                &own,
                own.clone(),
                "1sbcjxfryrprq1aasdd7f47lkmzzphdb",
                "5d1b1ae91dc018321dccc0527e366577b568f70aeccd6954f161878a66f902de",
            ),
            (
                &crossing,
                "a".into(),
                "wr9rcv7mxng21dx7s63fngk93spniz39",
                "c62bc1ca181064f45251e2cf27a3020214e415175ac1471fe0b909e817cf1d6c",
            ),
            (
                &crossing,
                format!("a:{own}"),
                "7mv59chhi0sx8sgp6936rbqnn1in1r9r",
                "fa570ae32a68556b4ab1271c70e828e9dba527da80e9fc5071732e3bb8b9b4e3",
            ),
        ] {
            std::fs::write(file.path(), format!("{dep}{tail}")).unwrap();
            let mut rewrites = HashMap::from([(dep.clone(), replacement.clone())]);
            let path = rewrite_to_ca_pass1(
                file.path(),
                "result",
                &rewrites,
                &own,
                &[format!("/nix/store/{replacement}-dep")],
            )
            .unwrap();
            let assigned = nixbase32::encode(path.digest());
            assert_eq!(assigned, expected_path);
            rewrites.insert(own.clone(), assigned);
            let result = rewrite_to_ca_pass2(file.path(), &rewrites, &own).unwrap();
            assert_eq!(
                data_encoding::HEXLOWER.encode(result.nar_hash.digest_as_bytes()),
                expected_nar
            );
        }
    }

    #[test]
    fn references_are_sorted_after_substitution_not_by_original_ia_hash() {
        let dep = "/nix/store/00000000000000000000000000000000-dep";
        let synthetic = "/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-dep";
        let drvs: Vec<DrvJson> = serde_json::from_value(json!([
            {"name": "result", "inputDrvs": {}, "inputSrcs": [SOURCE],
             "outputs": {"out": {"path": ROOT}}},
            {"name": "dep", "inputDrvs": {}, "inputSrcs": [],
             "outputs": {"out": {"path": dep}}}
        ]))
        .unwrap();
        let mut walker = Walker::from_derivations(&drvs).unwrap();
        walker.memo.insert(
            dep.into(),
            MemoEntry::Fixed(StorePath::from_absolute_path(synthetic.as_bytes()).unwrap()),
        );
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), format!("{dep} {SOURCE} {ROOT}")).unwrap();
        let actual = walker.compute_pass1(ROOT, file.path()).unwrap().path();
        let rewrites = HashMap::from([("0".repeat(32), "z".repeat(32))]);
        let expected = rewrite_to_ca_pass1(
            file.path(),
            "result",
            &rewrites,
            &"2".repeat(32),
            &[SOURCE.into(), synthetic.into()],
        )
        .unwrap();
        let original_order = rewrite_to_ca_pass1(
            file.path(),
            "result",
            &rewrites,
            &"2".repeat(32),
            &[synthetic.into(), SOURCE.into()],
        )
        .unwrap();
        assert_eq!(actual, expected);
        assert_ne!(actual, original_order);
    }

    #[test]
    fn bootstrap_stdenv_path_difference_is_explained_by_source_references() {
        // Original regression: final NAR and castore agreed, but omitting source
        // references produced the wrong path. Keep the native bootstrap oracle.
        let hash =
            nixbase32::decode("1i0sksjsmwjiikfjy1bb14w6fbgchjgvykzmn6gwzc6khjhyac8w").unwrap();
        let content = CAHash::Nar(NixHash::Sha256(hash.try_into().unwrap()));
        let name = "bootstrap-stage0-stdenv-linux";
        let bootstrap = "/nix/store/akqphqb3rn9zvv8dbnsw9rmi2899w7f0-bootstrap-tools";
        let output_only: StorePath<String> =
            build_ca_path(name, &content, vec![bootstrap], false).unwrap();
        assert_eq!(
            output_only.to_absolute_path(),
            "/nix/store/ckbi3dpd7gr7fcs48wq2fvdwy7rnqv0k-bootstrap-stage0-stdenv-linux"
        );
        let mut references: Vec<String> = [
            "5yzw0vhkyszf2d179m0qfkgxmp5wjjx4-move-docs.sh",
            "cickvswrvann041nqxb0rxilc46svw1n-prune-libtool-files.sh",
            "cmzya9irvxzlkh7lfy6i82gbp0saxqj3-multiple-outputs.sh",
            "fyaryjvghbkpfnsyw97hb3lyb37s1pd6-move-lib64.sh",
            "h9lc1dpi14z7is86ffhl3ld569138595-audit-tmpdir.sh",
            "hxv896faph0rqxjq2ycxpcrbnngc95sz-patch-shebangs.sh",
            "jjhw2phnaip4kg0qjas3x3fsaifi8y0w-no-broken-symlinks.sh",
            "kd4xwxjpjxi71jkm6ka0np72if9rm3y0-move-sbin.sh",
            "m54bmrhj6fqz8nds5zcj97w9s9bckc9v-compress-man-pages.sh",
            "pag6l61paj1dc9sv15l7bm5c17xn5kyk-move-systemd-user-units.sh",
            "pilsssjjdxvdphlg2h19p0bfx5q0jzkn-strip.sh",
            "wgrbkkaldkrlrni33ccvm3b6vbxzb656-make-symlinks-relative.sh",
            "xyff06pkhki3qy1ls77w10s0v79c9il0-reproducible-builds.sh",
            "z7k98578dfzi6l3hsvbivzm7hfqlk0zc-set-source-date-epoch-to-latest.sh",
        ]
        .iter()
        .map(|p| format!("/nix/store/{p}"))
        .collect();
        references.push(bootstrap.into());
        references.sort();
        let native: StorePath<String> = build_ca_path(
            name,
            &content,
            references.iter().map(String::as_str).collect::<Vec<_>>(),
            false,
        )
        .unwrap();
        assert_eq!(
            native.to_absolute_path(),
            "/nix/store/yfkmixcmvq3lnijhjn3sfdbyiwz6dsp1-bootstrap-stage0-stdenv-linux"
        );
    }
}

#[cfg(test)]
mod identity_tests {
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
        let (_, nar, layout) = crate::content_hash::render_nar(dir.path()).unwrap();
        let (digest, self_ref) = nar_modulo(nar, layout, rewrites, own);
        assert!(self_ref);
        let id =
            StoreIdentity::fingerprint("test", "source", digest, refs.into(), self_ref).unwrap();
        assert_eq!(id.path(), expected);
    }
}
