//! Inspect two roots using the available statements, without fetching NARs
//! or interpreting the result as a verification decision.
use laut_sign::{
    cache::{self, CacheTransport},
    dsse,
    local_content::SCHEME,
    statement,
    store_path::StoreIdentity,
    trace_db::{self, TraceDb},
};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Envelope(#[from] dsse::Error),
    #[error(transparent)]
    Statement(#[from] statement::Error),
    #[error(transparent)]
    Store(#[from] laut_sign::store_path::Error),
    #[error("invalid or unsupported output metadata for {0}")]
    Invalid(String),
    #[error(transparent)]
    Cache(#[from] crate::debug::CorpusError),
    #[error(transparent)]
    Db(#[from] trace_db::Error),
    #[error("trace database not found: {0}")]
    MissingDb(PathBuf),
    #[error("first statement has no output {0:?}")]
    MissingRoot(String),
}

#[derive(Debug, PartialEq, Eq, Hash)]
struct Target {
    path: String,
    resolved_hash: Option<String>,
}

#[derive(PartialEq, Eq)]
struct Object {
    input: StoreIdentity,
    resolved: (StoreIdentity, String),
    nar: [u8; 32],
    local: Option<[u8; 32]>,
    bindings: Vec<Target>,
    unbound: Vec<String>,
}

impl Object {
    fn read(input: &StoreIdentity, s: &Value, subject: &Value) -> Result<(String, Self), Error> {
        let params = &s["predicate"]["buildDefinition"]["externalParameters"];
        let name = params["name"].as_str().expect("validated name");
        let slot = subject["name"].as_str().expect("validated slot");
        let ia = statement::from_ia(s);
        let resolved = statement::resolved_output(name, subject, ia)
            .ok_or_else(|| Error::Invalid(slot.into()))?;
        let path = if ia {
            StoreIdentity::ia_output(
                name,
                slot,
                statement::masked_input(s).expect("validated IA input"),
            )?
            .path()
        } else {
            resolved.0.path()
        }
        .to_string();
        let invalid = || Error::Invalid(path.clone());
        let info = statement::nar_info(subject).ok_or_else(invalid)?;
        let matched =
            statement::matched_references(subject, &path, &info.references).ok_or_else(invalid)?;
        let local = match subject["annotations"]["localContent"]["digest"].get(SCHEME) {
            Some(v) => Some(
                data_encoding::HEXLOWER
                    .decode(v.as_str().ok_or_else(invalid)?.as_bytes())
                    .map_err(|_| invalid())?
                    .try_into()
                    .map_err(|_| invalid())?,
            ),
            None => None,
        };
        let hashes = &subject["annotations"]["resolvedOutput"]["referenceHashes"];
        let mut bindings = Vec::new();
        let mut unbound = Vec::new();
        for (i, reference) in info.references.into_iter().enumerate() {
            if reference == path {
                continue;
            }
            if i >= matched {
                unbound.push(reference);
                continue;
            }
            bindings.push(Target {
                path: reference,
                resolved_hash: hashes[i].as_str().map(str::to_owned),
            });
        }
        Ok((
            path,
            Self {
                input: input.clone(),
                resolved,
                nar: info.hash,
                local,
                bindings,
                unbound,
            },
        ))
    }
}

#[derive(Default)]
struct Index {
    objects: BTreeMap<String, Vec<Object>>,
    skipped: usize,
}

impl Index {
    fn add(&mut self, line: &str, output: Option<&str>) -> Result<Option<(String, usize)>, Error> {
        let envelope = dsse::DsseEnvelope::parse(line.as_bytes())?;
        let s = dsse::parse_json(&dsse::decode(&envelope.payload)?)?;
        statement::validate_statement_structure(&s)?;
        let input = statement::check_resolution(&s)
            .ok_or_else(|| Error::Invalid("resolved identity".into()))?;
        let subjects = s["subject"].as_array().expect("validated subjects");
        let entries = subjects
            .iter()
            .map(|subject| Object::read(&input, &s, subject))
            .collect::<Result<Vec<_>, _>>()?;
        let mut root = None;
        for (subject, (path, object)) in subjects.iter().zip(entries) {
            let candidates = self.objects.entry(path.clone()).or_default();
            let idx = candidates
                .iter()
                .position(|o| o == &object)
                .unwrap_or_else(|| {
                    candidates.push(object);
                    candidates.len() - 1
                });
            if subject["name"].as_str() == output {
                root = Some((path, idx));
            }
        }
        Ok(root)
    }

    fn load(&mut self, file: &Path, output: &str) -> Result<(String, usize), Error> {
        let bytes = std::fs::read(file)?;
        let doc = dsse::parse_json(&bytes)?;
        let envelopes = if doc.get("version").is_some() {
            cache::Collection::from_value(doc)?.provenance
        } else {
            vec![doc]
        };
        let mut root = None;
        for envelope in envelopes {
            let found = self.add(&envelope.to_string(), Some(output))?;
            if root.is_none() {
                root = Some(found.ok_or_else(|| Error::MissingRoot(output.into()))?);
            }
        }
        root.ok_or_else(|| Error::MissingRoot(output.into()))
    }

    fn candidate(&self, target: &Target) -> Result<usize, &'static str> {
        let mut matches = self
            .objects
            .get(&target.path)
            .into_iter()
            .flatten()
            .enumerate()
            .filter(|(_, o)| {
                target
                    .resolved_hash
                    .as_ref()
                    .is_none_or(|fp| o.resolved.0.lookup_hash() == *fp)
            });
        let (i, _) = matches.next().ok_or("missing")?;
        if matches.next().is_some() {
            return Err("ambiguous");
        }
        Ok(i)
    }

    fn supplement(&mut self, line: &str) {
        if self.add(line, None).is_err() {
            self.skipped += 1;
        }
    }
}

fn change<T: PartialEq>(a: &T, b: &T) -> &'static str {
    if a == b { "same" } else { "different" }
}

/// Pair slots only where the two local structures agree. A changed output
/// can insert a new slot anywhere, shifting every subsequent binding.
pub fn compare(
    left: &Path,
    right: &Path,
    output: &str,
    dbs: &[PathBuf],
    caches: &[CacheTransport],
) -> Result<String, Error> {
    let mut index = Index::default();
    let a = index.load(left, output)?;
    let b = index.load(right, output)?;
    for db in dbs {
        TraceDb::open_read_only(db)?
            .ok_or_else(|| Error::MissingDb(db.clone()))?
            .visit_resolved(|line| index.supplement(line))?;
    }
    for source in caches {
        crate::debug::visit_cache(source, |body| {
            for line in cache::parse_signatures(body) {
                index.supplement(&line);
            }
        })?;
    }
    let mut queue = VecDeque::from([((a.0.as_str(), a.1), (b.0.as_str(), b.1))]);
    let mut seen = HashSet::new();
    let mut report = String::new();
    if index.skipped > 0 {
        writeln!(
            report,
            "Skipped {} invalid or unsupported supplemental statements",
            index.skipped
        )
        .unwrap();
    }
    while let Some(((p, i), (q, j))) = queue.pop_front() {
        if !seen.insert(((p, i), (q, j))) {
            continue;
        }
        writeln!(report, "{p} vs {q}").unwrap();
        let (x, y) = (&index.objects[p][i], &index.objects[q][j]);
        let local = match (x.local, y.local) {
            (Some(l), Some(r)) => change(&l, &r),
            _ => "unknown",
        };
        writeln!(
            report,
            "  local={local}  resolved={}  nar={}  input={}",
            change(&x.resolved, &y.resolved),
            change(&x.nar, &y.nar),
            change(&x.input, &y.input)
        )
        .unwrap();
        if local == "same" && x.bindings.len() == y.bindings.len() {
            for (l, r) in x.bindings.iter().zip(&y.bindings) {
                match (index.candidate(l), index.candidate(r)) {
                    (Ok(li), Ok(ri)) => queue.push_back(((&l.path, li), (&r.path, ri))),
                    (a, b) => writeln!(
                        report,
                        "  incomplete: {} ({}) vs {} ({})",
                        l.path,
                        a.err().unwrap_or("found"),
                        r.path,
                        b.err().unwrap_or("found")
                    )
                    .unwrap(),
                }
            }
        } else if !x.bindings.is_empty() || !y.bindings.is_empty() {
            let paths = |o: &Object| {
                o.bindings
                    .iter()
                    .map(|b| b.path.clone())
                    .collect::<Vec<_>>()
            };
            writeln!(
                report,
                "  references not aligned: {:?} vs {:?}",
                paths(x),
                paths(y)
            )
            .unwrap();
        }
        if !x.unbound.is_empty() || !y.unbound.is_empty() {
            writeln!(
                report,
                "  references not found in the NAR: {:?} vs {:?}",
                x.unbound, y.unbound
            )
            .unwrap();
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use laut_sign::{
        keyfiles,
        local_content::LocalContent,
        statement::{Build, BuildOutput, IaEvidence, NarInfo, ResolvedOutput},
    };
    use ml_dsa::Keypair;

    // Two builds of a leaf have the same IA path, but different contents.
    // Only the parent knows which of the two it saw. Its own bytes agree.
    fn envelope(name: &str, variant: u8, linked: bool) -> String {
        let key = keyfiles::SigningKey::from_seed(&[4; 32].into());
        let parent = name == "app";
        let masked = "1".repeat(64);
        let raw = if parent { [0; 32] } else { [variant; 32] };
        let fingerprint = format!("{variant:02x}").repeat(32);
        let identity = StoreIdentity::from_hex(name, &fingerprint).unwrap();
        let mut info = NarInfo {
            hash: raw,
            size: 176,
            ca: None,
            references: vec![],
        };
        let mut local = LocalContent::unreferenced(raw);
        let mut reference_hashes = BTreeMap::new();
        if parent {
            info.references.push(
                StoreIdentity::ia_output("lib", "out", &masked)
                    .unwrap()
                    .path()
                    .to_string(),
            );
            local.order.push(0);
            if linked {
                reference_hashes.insert(info.references[0].clone(), identity.lookup_hash());
            }
        }
        let build = Build {
            input: StoreIdentity::from_hex(&format!("{name}.drv"), &"0".repeat(64)).unwrap(),
            ia: Some(IaEvidence {
                masked,
                reference_hashes,
                drv_path: format!("{}-{name}.drv", "2".repeat(32)),
            }),
            outputs: BTreeMap::from([(
                "out".into(),
                BuildOutput {
                    resolved: ResolvedOutput {
                        identity,
                        nar_sha256: [variant; 32],
                        castore: "CgA".into(),
                    },
                    registered: info,
                    local,
                },
            )]),
        };
        let id = keyfiles::builder_id(&key.verifying_key()).unwrap();
        let s = statement::build_trace_statement(&build, None, variant as u128, None, None, &id)
            .unwrap();
        serde_json::to_string(&dsse::DsseEnvelope::sign(&s, &key).unwrap()).unwrap()
    }

    #[test]
    fn ia_history_is_selected_by_binding_and_never_by_collection_order() {
        let tmp = tempfile::tempdir().unwrap();
        let left = tmp.path().join("left");
        let right = tmp.path().join("right");
        std::fs::write(&left, envelope("app", 1, true)).unwrap();
        std::fs::write(&right, envelope("app", 2, true)).unwrap();
        let dir = cache::traces_dir(tmp.path());
        std::fs::create_dir_all(&dir).unwrap();
        let bucket = dir.join("0".repeat(32));
        let run = || {
            compare(
                &left,
                &right,
                "out",
                &[],
                &[CacheTransport::File(tmp.path().into())],
            )
            .unwrap()
        };
        let a = envelope("lib", 1, false);
        let b = envelope("lib", 2, false);
        let collection =
            |records: &str| format!(r#"{{"version":1,"nars":{{}},"provenance":[{records}]}}"#);
        std::fs::write(&bucket, collection(&b)).unwrap();
        assert!(run().contains("(missing)"));
        for records in [format!("{b},{a}"), format!("{a},{b},{a}")] {
            std::fs::write(&bucket, collection(&records)).unwrap();
            let report = run();
            assert!(report.contains("local=same  resolved=different  nar=same"));
            assert!(report.contains("local=different  resolved=different  nar=different"));
        }
        std::fs::write(&left, collection(&envelope("app", 1, false))).unwrap();
        assert!(run().contains("(ambiguous)"));
    }
}
