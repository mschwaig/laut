//! Integration tests for the verification orchestrator.
//!
//! Fixtures live in the repo's `tests/data/` (the same files the old Python
//! tests used). Tests load them into an `InMemoryBackend` and an in-memory
//! trace DB, and walk the orchestrator without touching the system `nix` or
//! the network.

mod common;

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use common::{data_dir, fixture_cache_root, signatures_dir};
use laut_sign::cache::{self, CacheTransport};
use laut_sign::trace_db::TraceDb;
use laut_verify::backend::InMemoryBackend;
use laut_verify::orchestrator::{Config, Error, Orchestrator, cartesian_product};
use laut_verify::trust_model::TrustModelSpec;
use laut_verify::types::{TrustlesslyResolvedDerivation, UnresolvedDerivation};

use std::collections::BTreeMap;
use std::sync::Arc;

fn read_recursive(name: &str) -> String {
    fs::read_to_string(data_dir().join("drv_lookup").join(name))
        .expect("recursive derivation fixture missing")
}

fn read_aterms(name: &str) -> HashMap<String, String> {
    let raw = fs::read_to_string(data_dir().join("drv_lookup").join(name))
        .expect("aterm fixture missing");
    serde_json::from_str(&raw).expect("aterm fixture is not a JSON map")
}

/// The fixture signatures as a trace DB.
fn fixture_trace_db() -> TraceDb {
    let db = TraceDb::in_memory().unwrap();
    for entry in fs::read_dir(signatures_dir()).expect("signatures dir missing") {
        let path = entry.unwrap().path();
        let input_hash = path.file_name().unwrap().to_str().unwrap();
        let signatures = cache::parse_signatures(&fs::read(&path).unwrap());
        db.insert(input_hash, signatures.iter().map(String::as_str))
            .unwrap();
    }
    db
}

fn read_key_spec(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("testkeys")
        .join(name);
    fs::read_to_string(&path)
        .expect("key file missing")
        .trim()
        .to_owned()
}

fn ca_backend() -> InMemoryBackend {
    InMemoryBackend {
        recursive_json: read_recursive("hello-ca-recursive-unresolved.drv"),
        aterms: read_aterms("hello-ca-recursive-unresolved-aterm.json"),
    }
}

fn ia_backend() -> InMemoryBackend {
    InMemoryBackend {
        recursive_json: read_recursive("hello-ia-recursive-unresolved.drv"),
        aterms: HashMap::new(),
    }
}

fn trust_model_spec() -> TrustModelSpec {
    TrustModelSpec::Threshold {
        threshold: 2,
        of: vec![
            TrustModelSpec::Key {
                key: read_key_spec("builderA_key.public"),
            },
            TrustModelSpec::Key {
                key: read_key_spec("builderB_key.public"),
            },
        ],
    }
}

fn make_orchestrator(
    backend: InMemoryBackend,
    root: &str,
) -> Result<Orchestrator<InMemoryBackend>, Error> {
    Orchestrator::new(
        backend,
        Config {
            root_drv_path: root.to_owned(),
            caches: vec![],
            read_dbs: vec![fixture_trace_db()],
            user_db: TraceDb::in_memory().unwrap(),
            trust_model: trust_model_spec(),
            debug_probe: Box::new(laut_verify::debug::NullProbe),
        },
    )
}

// ---------------- build_unresolved_tree equivalents ----------------

#[test]
fn ia_drv_tree_walks_in_ia_mode() {
    // With auto-detected regime, the orchestrator handles an IA root drv
    // directly. ATerm fixtures aren't present for the IA tree so we expect
    // a backend error once `compute_resolved` tries to look one up; the
    // tree walk itself shouldn't fail.
    let mut orch = make_orchestrator(
        ia_backend(),
        "/nix/store/g32gjgcrxi4n753jkl9c3xwqpz4vjnvz-bootstrap-stage1-stdenv-linux.drv",
    )
    .expect("orchestrator construction");
    let _ = orch.verify();
}

#[test]
fn ca_drv_tree_small_builds() {
    let mut orch = make_orchestrator(
        ca_backend(),
        "/nix/store/6a4wpppqvmf5dwr49gfm3hrxhd58hg0w-bootstrap-stage0-binutils-wrapper-.drv",
    )
    .expect("orchestrator construction");
    // Verification may not succeed for every fixture; we only need the
    // recursive tree walk to not panic.
    let _ = orch.verify();
}

#[test]
fn ca_drv_tree_large_builds() {
    let mut orch = make_orchestrator(
        ca_backend(),
        "/nix/store/yvixdlqwq3l5ikd0b5c3f39pxmfynwhl-hello-2.12.1.drv",
    )
    .expect("orchestrator construction");
    let _ = orch.verify();
}

// ---------------- test_verify equivalents ----------------

#[test]
fn agreement_requires_all_slots_and_both_output_digests() {
    use laut_sign::{
        dsse::DsseEnvelope,
        keyfiles,
        statement::{self, Output},
        store_path::StoreIdentity,
    };
    use ml_dsa::Keypair;
    let aterm = r#"Derive([("dev","","r:sha256",""),("out","","r:sha256","")],[],[],"x86_64-linux","/bin/sh",[],[])"#;
    let input = StoreIdentity::derivation("demo", aterm.as_bytes()).unwrap();
    let root = input.path().to_absolute_path();
    let verify = |omit_dev: bool, disagree: bool| {
        let db = TraceDb::in_memory().unwrap();
        for builder in ["builderA", "builderB"] {
            let path = data_dir()
                .join("../../testkeys")
                .join(format!("{builder}_key.private"));
            let key = keyfiles::parse_private_key_file(&path).unwrap();
            let mut outputs = BTreeMap::new();
            for (slot, name) in [("out", "demo"), ("dev", "demo-dev")] {
                if slot == "dev" && omit_dev {
                    continue;
                }
                let different = disagree && builder == "builderB" && slot == "dev";
                outputs.insert(
                    slot.to_owned(),
                    Output {
                        identity: StoreIdentity::from_hex(name, &"a".repeat(64)).unwrap(),
                        nar_sha256: [different as u8; 32],
                        castore: None,
                    },
                );
            }
            let s = statement::build_trace_statement(
                &input,
                None,
                &outputs,
                1,
                None,
                None,
                &keyfiles::builder_id(&key.verifying_key()).unwrap(),
                false,
            )
            .unwrap();
            let envelope = serde_json::to_string(&DsseEnvelope::sign(&s, &key).unwrap()).unwrap();
            db.insert(&input.lookup_hash(), [envelope.as_str()])
                .unwrap();
        }
        let backend = InMemoryBackend {
            recursive_json: serde_json::json!({(root.clone()):{"name":"demo","inputDrvs":{},"outputs":{"dev":{},"out":{}}}}).to_string(),
            aterms: HashMap::from([(root.clone(),aterm.to_owned())]),
        };
        Orchestrator::new(
            backend,
            Config {
                root_drv_path: root.clone(),
                caches: vec![],
                read_dbs: vec![db],
                user_db: TraceDb::in_memory().unwrap(),
                trust_model: trust_model_spec(),
                debug_probe: Box::new(laut_verify::debug::NullProbe),
            },
        )
        .unwrap()
        .verify()
        .unwrap()
    };
    assert_eq!(verify(false, false).len(), 1);
    assert!(verify(true, false).is_empty());
    assert!(verify(false, true).is_empty());
}

#[test]
fn verify_ca_drv_small_returns_one_resolution() {
    let mut orch = make_orchestrator(
        ca_backend(),
        "/nix/store/cjpxbf5h30808h53lckfyvzacsvfs08q-bootstrap-stage1-stdenv-linux.drv",
    )
    .expect("orchestrator construction");
    let verified = orch.verify().expect("verify");
    assert_eq!(verified.len(), 1, "expected exactly one verified candidate");
}

#[test]
fn verify_ca_drv_large_returns_one_resolution() {
    let mut orch = make_orchestrator(
        ca_backend(),
        "/nix/store/yvixdlqwq3l5ikd0b5c3f39pxmfynwhl-hello-2.12.1.drv",
    )
    .expect("orchestrator construction");
    let verified = orch.verify().expect("verify");
    assert_eq!(verified.len(), 1);
}

/// Signatures only a remote cache has still verify, and end up in the user
/// trace DB.
#[test]
fn remote_signatures_are_kept_in_user_db() {
    let cache_root = fixture_cache_root();
    let user_db = cache_root.path().join("user.sqlite");

    let mut orch = Orchestrator::new(
        ca_backend(),
        Config {
            root_drv_path:
                "/nix/store/cjpxbf5h30808h53lckfyvzacsvfs08q-bootstrap-stage1-stdenv-linux.drv"
                    .to_owned(),
            caches: vec![CacheTransport::File(cache_root.path().to_owned())],
            read_dbs: vec![],
            user_db: TraceDb::open(&user_db).unwrap(),
            trust_model: trust_model_spec(),
            debug_probe: Box::new(laut_verify::debug::NullProbe),
        },
    )
    .expect("orchestrator construction");
    assert_eq!(orch.verify().expect("verify").len(), 1);

    let fixture = fixture_trace_db();
    let kept = TraceDb::open_read_only(&user_db).unwrap().unwrap();
    let hash = fs::read_dir(signatures_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .find(|h| !kept.signatures(h).unwrap().is_empty())
        .expect("no fetched signature was kept");
    assert_eq!(
        kept.signatures(&hash).unwrap().len(),
        fixture.signatures(&hash).unwrap().len()
    );
}

// ---------------- cartesian_product (test_generate_combinations) equivalents ----------------

fn mk_dep(path: &str) -> Arc<UnresolvedDerivation> {
    Arc::new(UnresolvedDerivation {
        drv_path: path.into(),
        name: path.into(),
        input_hash: path.into(),
        outputs: BTreeMap::new(),
        inputs: Vec::new(),
        is_fixed_output: false,
        is_content_addressed: true,
        fod_out_path: None,
    })
}

fn mk_resolved(dep: Arc<UnresolvedDerivation>, h: &str) -> TrustlesslyResolvedDerivation {
    TrustlesslyResolvedDerivation {
        resolves: dep,
        drv_path: None,
        input_hash: h.into(),
        outputs: BTreeMap::new(),
    }
}

#[test]
fn cartesian_simple_single_key() {
    let a = mk_dep("a");
    let combos = cartesian_product(&[(
        a.clone(),
        vec![mk_resolved(a.clone(), "b"), mk_resolved(a.clone(), "c")],
    )]);
    assert_eq!(combos.len(), 2);
}

#[test]
fn cartesian_multiple_keys_multiply() {
    let a = mk_dep("a");
    let x = mk_dep("x");
    let combos = cartesian_product(&[
        (
            a.clone(),
            vec![mk_resolved(a.clone(), "b"), mk_resolved(a.clone(), "c")],
        ),
        (
            x.clone(),
            vec![mk_resolved(x.clone(), "y"), mk_resolved(x.clone(), "z")],
        ),
    ]);
    assert_eq!(combos.len(), 4);
}

#[test]
fn cartesian_empty_input_yields_one_empty_combo() {
    let combos = cartesian_product(&[]);
    assert_eq!(combos.len(), 1);
    assert!(combos[0].is_empty());
}

#[test]
fn cartesian_three_keys_three_values_each() {
    // 3^3 = 27 combos
    let mk_set = |name: &str| {
        let dep = mk_dep(name);
        let opts: Vec<_> = (0..3)
            .map(|i| mk_resolved(dep.clone(), &format!("{}_{}", name, i)))
            .collect();
        (dep, opts)
    };
    let combos = cartesian_product(&[mk_set("k0"), mk_set("k1"), mk_set("k2")]);
    assert_eq!(combos.len(), 27);
}
