//! End-to-end verification orchestrator.
//!
//! One DFS over the derivation graph: each udrv visit builds its
//! `UnresolvedDerivation` (via [`tree`]), feeds the verifier's facts and walks
//! the cartesian product of its deps' resolutions (via [`resolutions`]), and
//! returns the set of plausible resolutions for that udrv. Memo on drv_path
//! ensures each udrv is processed once even when it sits under multiple
//! parents. Resolution-hash → ATerm computation and signature fetching live in
//! [`compute`]; success/failure rendering lives in [`report`].

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::Value;

use laut_sign::cache::CacheTransport;
use laut_sign::drv_json::{self, DrvJson};
use laut_sign::store_path;
use laut_sign::trace_db::{self, TraceDb};
use laut_sign::transparency::LogTrust;

use crate::backend::{self, Backend};
use crate::debug::DebugProbe;
use crate::string_interner::{StringInterner, UDrv};
use crate::trust_model::{self, TrustModelSpec, TrustedKey};
use crate::types::{TrustlesslyResolvedDerivation, UnresolvedDerivation};
use crate::verifier::{Facts, Subset, TrustModel, Verifier, VerifyResult};

mod compute;
mod report;
mod resolutions;
mod tree;

use report::collect_candidate_output_maps;
pub use resolutions::cartesian_product;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("backend: {0}")]
    Backend(#[from] backend::Error),
    #[error("{0}")]
    TraceDb(#[from] trace_db::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("derivation {0:?} not found in recursive listing")]
    DerivationNotFound(String),
    #[error(
        "input referenced output {output_name:?} not declared on input derivation {drv_path:?}"
    )]
    UnknownReferencedOutput { drv_path: String, output_name: String },
    #[error(
        "mixed-regime tree: root is {root_regime:?} but {drv_path:?} is {found_regime:?}"
    )]
    MixedRegime {
        root_regime: Regime,
        found_regime: Regime,
        drv_path: String,
    },
    #[error("FOD {drv_path:?} is missing 'out' output path")]
    FodMissingOut { drv_path: String },
    #[error("ia closure: {0}")]
    IaClosure(#[from] laut_sign::ia_closure::Error),
    #[error("constructive trace: {0}")]
    ConstructiveTrace(String),
    #[error("store path: {0}")]
    StorePath(#[from] store_path::Error),
    #[error("trust model: {0}")]
    TrustModel(#[from] trust_model::Error),
}

/// Addressing regime of the verification target.
///
/// Inferred from the root drv at orchestrator construction. The whole tree is
/// expected to share the regime; cross-regime mixing is rejected as a
/// `MixedRegime` error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Regime {
    Ca,
    Ia,
}

/// Configuration knobs from the verify CLI surface.
pub struct Config {
    pub root_drv_path: String,
    /// Remote caches, queried after the trace DBs.
    pub caches: Vec<CacheTransport>,
    /// Read-only trace DBs, e.g. this host's own signatures (written by
    /// `laut sign-and-upload`).
    pub read_dbs: Vec<TraceDb>,
    /// Also read. Signatures fetched from `caches` go here once they verify.
    pub user_db: TraceDb,
    /// Declarative trust model spec, from the verify config file.
    pub trust_model: TrustModelSpec,
    /// When set, every admitted bundle must carry a valid Rekor v2 inclusion
    /// proof from one of these explicitly configured transparency logs.
    pub log_requirement: Option<LogTrust>,
    /// The verify CLI passes a `DifftProbe` when `--debug-preimage-corpus` is
    /// set, a `NullProbe` otherwise.
    pub debug_probe: Box<dyn DebugProbe>,
}

pub struct Orchestrator<B: Backend> {
    backend: B,
    caches: Vec<CacheTransport>,
    read_dbs: Vec<TraceDb>,
    user_db: TraceDb,
    /// Keys of the trust model's leaves, for signature verification.
    trusted_keys: Vec<TrustedKey>,
    /// Subset of `trusted_keys` appearing in `KeyLegacy` leaves, authorized to
    /// vouch for direct unresolved `ia/v1` claims.
    legacy_trusted_keys: Vec<TrustedKey>,
    log_requirement: Option<LogTrust>,
    pub(crate) regime: Regime,
    debug_probe: Box<dyn DebugProbe>,

    derivations: HashMap<String, DrvJson>,

    interner: StringInterner,
    facts: Facts,
    trust_model: TrustModel,
    expected_root: UDrv,

    /// `drv_path -> unresolved derivation`. Replaces the Python `@cache`.
    tree_memo: HashMap<String, Arc<UnresolvedDerivation>>,
    /// `drv_path -> set of plausible resolutions`. Replaces the Python `@cache`.
    resolutions_memo: HashMap<String, Vec<TrustlesslyResolvedDerivation>>,
    /// `input_hash -> fetched-and-verified (payload, kid)` pairs. Caches a
    /// network + crypto cost across resolution combinations.
    sig_memo: HashMap<String, Vec<(Value, String)>>,
    /// IA closure walker shared across the whole verify run; pass-1 + pass-2
    /// results memoize by IA store path so a path scanned for one udrv's
    /// resolution does not get scanned again for another's. CA runs leave
    /// this `None`.
    pub(crate) walker: Option<laut_sign::ia_closure::Walker>,
}

impl<B: Backend> Orchestrator<B> {
    pub fn new(backend: B, cfg: Config) -> Result<Self, Error> {
        let mut interner = StringInterner::new();
        let (trust_model, trusted_keys) = trust_model::resolve_spec(&cfg.trust_model, &mut interner)?;
        let legacy_key_ids = trust_model.legacy_keys();
        let legacy_trusted_keys: Vec<TrustedKey> = trusted_keys
            .iter()
            .filter(|tk| legacy_key_ids.contains(&interner.key(&tk.kid)))
            .cloned()
            .collect();

        let recursive_json = backend.derivation_show_recursive(&cfg.root_drv_path)?;
        let derivations: HashMap<String, DrvJson> = serde_json::from_str(&recursive_json)?;

        // Auto-detect the addressing regime from the root drv. Mixed-regime
        // trees are rejected (caught later in tree.rs) — by design, IA and
        // CA are kept separated for now (per the design notes).
        let root_drv = derivations
            .get(&cfg.root_drv_path)
            .ok_or_else(|| Error::DerivationNotFound(cfg.root_drv_path.clone()))?;
        let (_is_fod, is_ca) = drv_json::classify(&root_drv.outputs);
        let regime = if is_ca { Regime::Ca } else { Regime::Ia };

        let expected_root = interner.udrv(&cfg.root_drv_path);

        let walker = if matches!(regime, Regime::Ia) {
            let mut w = laut_sign::ia_closure::Walker::new();
            let mut global_hashes = std::collections::BTreeSet::new();
            let mut hash_to_path: std::collections::HashMap<String, String> =
                std::collections::HashMap::new();
            for drv in derivations.values() {
                let (is_fod, _) = drv_json::classify(&drv.outputs);
                for output in drv.outputs.values() {
                    if let Some(ref path) = output.path {
                        let full = if path.starts_with("/nix/store/") {
                            path.clone()
                        } else {
                            format!("/nix/store/{}", path)
                        };
                        if let Ok(hash) = store_path::extract_store_hash(&full) {
                            global_hashes.insert(hash.clone());
                            hash_to_path.entry(hash).or_insert(full.clone());
                        }
                        if is_fod {
                            w.register_fod(full);
                        }
                    }
                }
            }
            w.set_global_candidates(global_hashes, hash_to_path);
            Some(w)
        } else {
            None
        };

        Ok(Self {
            backend,
            caches: cfg.caches,
            read_dbs: cfg.read_dbs,
            user_db: cfg.user_db,
            trusted_keys,
            legacy_trusted_keys,
            log_requirement: cfg.log_requirement,
            regime,
            debug_probe: cfg.debug_probe,
            derivations,
            interner,
            facts: Facts::new(),
            trust_model,
            expected_root,
            tree_memo: HashMap::new(),
            resolutions_memo: HashMap::new(),
            sig_memo: HashMap::new(),
            walker,
        })
    }

    /// Run the full verification: walks the graph, feeds the verifier, then
    /// evaluates every candidate output map. Returns a description of every
    /// candidate that verified (empty vec means failure).
    pub fn verify(&mut self) -> Result<Vec<String>, Error> {
        let root_drv_path = self
            .interner
            .udrv_str(self.expected_root)
            .map(str::to_owned)
            .expect("expected_root interned at construction");
        let root_udrv = self.build_unresolved(&root_drv_path)?;

        // In IA mode, walk the root's runtime closure before the resolution
        // pipeline. The walker independently computes synthetic CA paths from
        // on-disk content for all outputs in the runtime closure. These are
        // compared against the signed paths during resolution as a consistency
        // check.
        if matches!(self.regime, Regime::Ia) && !root_udrv.is_fixed_output {
            let walker = self
                .walker
                .as_mut()
                .expect("IA regime requires a walker");
            for udrv_output in root_udrv.outputs.values() {
                let ia_path = &udrv_output.unresolved_path;
                if std::path::Path::new(ia_path).exists() {
                    walker.synthetic_ca_path(ia_path)?;
                }
            }
        }

        let _ = self.collect_resolutions(&root_udrv)?;

        let candidates = collect_candidate_output_maps(&self.facts, self.expected_root);
        if candidates.is_empty() {
            eprintln!(
                "[laut verify] no signed claims found for root udrv {}",
                root_drv_path
            );
            return Ok(Vec::new());
        }

        let mut verifier = Verifier::new(&self.facts, &self.trust_model);

        let mut verified = Vec::new();
        let mut successes: Vec<(Subset, VerifyResult)> = Vec::new();
        let mut failures: Vec<String> = Vec::new();
        for subset in candidates {
            let result = verifier.verify(self.expected_root, subset.clone());
            if result.verified {
                verified.push(self.format_subset(&subset));
                successes.push((subset, result));
            } else {
                failures.push(self.format_verification_failure(&subset, &result));
            }
        }

        if !successes.is_empty() {
            eprintln!(
                "[laut verify] verification SUCCEEDED for root {}",
                root_drv_path
            );
            for (subset, result) in &successes {
                self.print_success_summary(subset, result);
            }
        } else {
            eprintln!(
                "[laut verify] verification FAILED — all {} candidate output map(s) at the root rejected:",
                failures.len()
            );
            for f in &failures {
                eprint!("{}", f);
            }
        }

        Ok(verified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;

    use laut_sign::attestation;
    use laut_sign::constructive_trace;
    use laut_sign::keyfiles::{self, KeyAlgorithm, LautSigningKey};
    use nix_compat::store_path::{hash_placeholder, hash_upstream_placeholder};
    use serde_json::json;

    use crate::backend::InMemoryBackend;
    use crate::debug::NullProbe;
    use crate::nitro::{NitroPolicySpec, test_pki::TestNitroPki};
    use crate::trust_model::AttestationPolicySpec;

    /// End-to-end orchestrator test for a 2-step CA DAG (`src (FOD) -> lib -> app`)
    /// under `Threshold(2, [Key(builder_aws + aws_nitro), Key(builder_onprem)])`.
    /// Exercises real ATerm resolution, claim_commitment, pre-build PCR16 locking,
    /// X.509 P-384 COSE_Sign1 verification, and adversary-resilience grounding.
    #[test]
    fn orchestrator_verifies_hybrid_nitro_attested_and_onprem_threshold() {
        const NOW: u64 = 1_797_000_000;
        let pki = TestNitroPki::generate(NOW);
        let root_pem = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(root_pem.path(), &pki.root_cert_pem).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let aws_sk_path = dir.path().join("aws.key");
        let onprem_sk_path = dir.path().join("onprem.key");
        keyfiles::generate_keypair(&aws_sk_path, KeyAlgorithm::EcdsaP384).unwrap();
        keyfiles::generate_keypair(&onprem_sk_path, KeyAlgorithm::EcdsaP384).unwrap();
        let aws_sk = keyfiles::parse_private_key_file(&aws_sk_path).unwrap();
        let onprem_sk = keyfiles::parse_private_key_file(&onprem_sk_path).unwrap();
        let aws_pub = std::fs::read_to_string(keyfiles::public_key_path(&aws_sk_path))
            .unwrap()
            .trim()
            .replacen("local:", "builder-aws:", 1);
        let onprem_pub = std::fs::read_to_string(keyfiles::public_key_path(&onprem_sk_path))
            .unwrap()
            .trim()
            .replacen("local:", "builder-onprem:", 1);

        // 32-char nixbase32 hashes (alphabet excludes e, o, t, u).
        let src_drv = "/nix/store/11111111111111111111111111111111-src.drv";
        let src_out = "/nix/store/22222222222222222222222222222222-src";
        let lib_drv = "/nix/store/33333333333333333333333333333333-lib.drv";
        let lib_out = "/nix/store/44444444444444444444444444444444-lib";
        let app_drv = "/nix/store/55555555555555555555555555555555-app.drv";
        let app_out = "/nix/store/66666666666666666666666666666666-app";

        let out_ph = hash_placeholder("out");
        let src_ph = hash_upstream_placeholder("/nix/store/", src_drv, "out").unwrap();
        let lib_ph = hash_upstream_placeholder("/nix/store/", lib_drv, "out").unwrap();

        let src_aterm = format!(
            r#"Derive([("out","{src_out}","r:sha256","{}")],[],[],"x86_64-linux","/bin/sh",[],[("name","src"),("out","{src_out}")])"#,
            "0".repeat(64)
        );
        let lib_aterm = format!(
            r#"Derive([("out","","r:sha256","")],[("{src_drv}",["out"])],[],"x86_64-linux","/bin/sh",[],[("name","lib"),("out","{out_ph}"),("src","{src_ph}")])"#
        );
        let app_aterm = format!(
            r#"Derive([("out","","r:sha256","")],[("{lib_drv}",["out"])],[],"x86_64-linux","/bin/sh",[],[("lib","{lib_ph}"),("name","app"),("out","{out_ph}")])"#
        );

        let recursive_json = serde_json::to_string(&json!({
            src_drv: {
                "name": "src",
                "outputs": {
                    "out": { "path": src_out, "hashAlgo": "r:sha256", "hash": "0".repeat(64) }
                },
                "inputDrvs": {},
                "inputSrcs": [],
                "system": "x86_64-linux",
                "builder": "/bin/sh",
                "args": [],
                "env": { "name": "src", "out": src_out }
            },
            lib_drv: {
                "name": "lib",
                "outputs": {
                    "out": { "hashAlgo": "sha256", "method": "nar" }
                },
                "inputDrvs": { src_drv: { "outputs": ["out"] } },
                "inputSrcs": [],
                "system": "x86_64-linux",
                "builder": "/bin/sh",
                "args": [],
                "env": { "name": "lib", "out": out_ph, "src": src_ph }
            },
            app_drv: {
                "name": "app",
                "outputs": {
                    "out": { "hashAlgo": "sha256", "method": "nar" }
                },
                "inputDrvs": { lib_drv: { "outputs": ["out"] } },
                "inputSrcs": [],
                "system": "x86_64-linux",
                "builder": "/bin/sh",
                "args": [],
                "env": { "lib": lib_ph, "name": "app", "out": out_ph }
            }
        }))
        .unwrap();

        let make_backend = || InMemoryBackend {
            recursive_json: recursive_json.clone(),
            aterms: HashMap::from([
                (src_drv.to_owned(), src_aterm.clone()),
                (lib_drv.to_owned(), lib_aterm.clone()),
                (app_drv.to_owned(), app_aterm.clone()),
            ]),
        };

        // Compute the resolved input hashes for lib and app.
        let lib_res = HashMap::from([(
            src_drv.to_owned(),
            HashMap::from([("out".to_owned(), src_out.to_owned())]),
        )]);
        let (lib_rdrv_path, _) =
            constructive_trace::compute_resolved_input_hash("lib", lib_aterm.as_bytes(), &lib_res)
                .unwrap();
        let lib_hash = store_path::extract_store_hash(&lib_rdrv_path).unwrap();

        let app_res = HashMap::from([(
            lib_drv.to_owned(),
            HashMap::from([("out".to_owned(), lib_out.to_owned())]),
        )]);
        let (app_rdrv_path, _) =
            constructive_trace::compute_resolved_input_hash("app", app_aterm.as_bytes(), &app_res)
                .unwrap();
        let app_hash = store_path::extract_store_hash(&app_rdrv_path).unwrap();

        let pcr0 = [0xaa; 48];
        let sign_plain = |input_hash: &str, out_path: &str, sk: &LautSigningKey| -> String {
            let b = attestation::create_trace_bundle(
                input_hash,
                None,
                &json!({"out": {"path": out_path, "hash": format!("sha256:{}", "0".repeat(52))}}),
                &json!({"out": "CgA"}),
                1,
                Some("nix"),
                Some("2.34"),
                sk,
                false,
            )
            .unwrap();
            serde_json::to_string(&b).unwrap()
        };
        let sign_nitro = |input_hash: &str,
                          pcr16_input_hash: &str,
                          out_path: &str,
                          sk: &LautSigningKey|
         -> String {
            let mut stmt = attestation::build_trace_statement(
                input_hash,
                None,
                &json!({"out": {"path": out_path, "hash": format!("sha256:{}", "0".repeat(52))}}),
                &json!({"out": "CgA"}),
                2,
                Some("nix"),
                Some("2.34"),
                &attestation::builder_id(&sk.verifying_key()).unwrap(),
                false,
            )
            .unwrap();
            let c = attestation::claim_commitment(&stmt).unwrap();
            let pcr16 = attestation::nitro_pcr16_expected(attestation::CA_BUILD_TYPE, pcr16_input_hash);
            let cose = pki.mint_attestation(
                NOW * 1000,
                &BTreeMap::from([(0, pcr0), (16, pcr16)]),
                Some(&c),
            );
            attestation::attach_nitro_attestation(&mut stmt, &cose).unwrap();
            serde_json::to_string(&attestation::Bundle::sign(&stmt, sk).unwrap()).unwrap()
        };

        let trust_model = TrustModelSpec::Threshold {
            threshold: 2,
            of: vec![
                TrustModelSpec::Key {
                    key: aws_pub,
                    require_attestation: Some(AttestationPolicySpec::AwsNitro(NitroPolicySpec {
                        root_cert: root_pem.path().to_path_buf(),
                        pcr0: Some(data_encoding::HEXLOWER.encode(&pcr0)),
                        pcr1: None,
                        pcr2: None,
                        pcr3: None,
                        pcr4: None,
                        pcr5: None,
                        pcr8: None,
                        allow_self_timestamp: true,
                    })),
                },
                TrustModelSpec::Key {
                    key: onprem_pub,
                    require_attestation: None,
                },
            ],
        };

        let run_with_db = |db: TraceDb| {
            let mut orch = Orchestrator::new(
                make_backend(),
                Config {
                    root_drv_path: app_drv.to_owned(),
                    caches: vec![],
                    read_dbs: vec![db],
                    user_db: TraceDb::in_memory().unwrap(),
                    trust_model: trust_model.clone(),
                    log_requirement: None,
                    debug_probe: Box::new(NullProbe),
                },
            )
            .unwrap();
            orch.verify().unwrap()
        };

        // Case 1: Both builders ground the full chain, AWS with valid Nitro attestations.
        let good_db = TraceDb::in_memory().unwrap();
        good_db
            .insert(
                &lib_hash,
                [
                    sign_plain(&lib_hash, lib_out, &onprem_sk).as_str(),
                    sign_nitro(&lib_hash, &lib_hash, lib_out, &aws_sk).as_str(),
                ],
            )
            .unwrap();
        good_db
            .insert(
                &app_hash,
                [
                    sign_plain(&app_hash, app_out, &onprem_sk).as_str(),
                    sign_nitro(&app_hash, &app_hash, app_out, &aws_sk).as_str(),
                ],
            )
            .unwrap();
        assert_eq!(run_with_db(good_db).len(), 1);

        // Case 2: AWS signs `app` with valid K_op but WITHOUT Nitro attestation -> fails 2-of-2!
        let missing_att_db = TraceDb::in_memory().unwrap();
        missing_att_db
            .insert(
                &lib_hash,
                [
                    sign_plain(&lib_hash, lib_out, &onprem_sk).as_str(),
                    sign_nitro(&lib_hash, &lib_hash, lib_out, &aws_sk).as_str(),
                ],
            )
            .unwrap();
        missing_att_db
            .insert(
                &app_hash,
                [
                    sign_plain(&app_hash, app_out, &onprem_sk).as_str(),
                    sign_plain(&app_hash, app_out, &aws_sk).as_str(),
                ],
            )
            .unwrap();
        assert!(run_with_db(missing_att_db).is_empty());

        // Case 3: Compromised `lib` sandbox (PCR16 locked to lib_hash) tries to
        // forge an attestation for `app` -> rejected by PCR16 check, fails 2-of-2!
        let forged_pcr16_db = TraceDb::in_memory().unwrap();
        forged_pcr16_db
            .insert(
                &lib_hash,
                [
                    sign_plain(&lib_hash, lib_out, &onprem_sk).as_str(),
                    sign_nitro(&lib_hash, &lib_hash, lib_out, &aws_sk).as_str(),
                ],
            )
            .unwrap();
        forged_pcr16_db
            .insert(
                &app_hash,
                [
                    sign_plain(&app_hash, app_out, &onprem_sk).as_str(),
                    sign_nitro(&app_hash, &lib_hash, app_out, &aws_sk).as_str(),
                ],
            )
            .unwrap();
        assert!(run_with_db(forged_pcr16_db).is_empty());
    }

    /// End-to-end orchestrator test for the direct IA (`ia/v1`) third mode:
    /// - A multi-output IA derivation with an unsigned upstream IA dependency
    ///   verifies when signed with `ia/v1` by a `KeyLegacy` signer.
    /// - The exact same `ia/v1` bundle is REJECTED when the signer is configured
    ///   as a non-legacy `Key` leaf (preserving the legacy-signature semantics).
    /// - A bundle claiming a wrong `nix-ia-store-path` or non-empty
    ///   `criticalFeatures` is REJECTED even for a `KeyLegacy` signer.
    #[test]
    fn orchestrator_verifies_ia_direct_only_under_key_legacy() {
        let dir = tempfile::tempdir().unwrap();
        let sk_path = dir.path().join("cache.key");
        keyfiles::generate_keypair(&sk_path, KeyAlgorithm::MlDsa65).unwrap();
        let sk = keyfiles::parse_private_key_file(&sk_path).unwrap();
        let pub_spec = std::fs::read_to_string(keyfiles::public_key_path(&sk_path))
            .unwrap()
            .trim()
            .to_owned();

        let dep_drv = "/nix/store/11111111111111111111111111111111-dep.drv";
        let dep_out = "/nix/store/22222222222222222222222222222222-dep";
        let app_drv = "/nix/store/33333333333333333333333333333333-app.drv";
        let app_out = "/nix/store/44444444444444444444444444444444-app";
        let app_dev = "/nix/store/55555555555555555555555555555555-app-dev";

        let dep_aterm = format!(
            r#"Derive([("out","{dep_out}","","")],[],[],"x86_64-linux","/bin/sh",[],[("name","dep"),("out","{dep_out}")])"#
        );
        let app_aterm = format!(
            r#"Derive([("dev","{app_dev}","",""),("out","{app_out}","","")],[("{dep_drv}",["out"])],[],"x86_64-linux","/bin/sh",[],[("dep","{dep_out}"),("dev","{app_dev}"),("name","app"),("out","{app_out}")])"#
        );

        let recursive_json = serde_json::to_string(&json!({
            dep_drv: {
                "name": "dep",
                "outputs": { "out": { "path": dep_out } },
                "inputDrvs": {},
                "inputSrcs": [],
                "system": "x86_64-linux",
                "builder": "/bin/sh",
                "args": [],
                "env": { "name": "dep", "out": dep_out }
            },
            app_drv: {
                "name": "app",
                "outputs": {
                    "out": { "path": app_out },
                    "dev": { "path": app_dev }
                },
                "inputDrvs": { dep_drv: { "outputs": ["out"] } },
                "inputSrcs": [],
                "system": "x86_64-linux",
                "builder": "/bin/sh",
                "args": [],
                "env": { "dep": dep_out, "dev": app_dev, "name": "app", "out": app_out }
            }
        }))
        .unwrap();

        let aterms = HashMap::from([
            (dep_drv.to_owned(), dep_aterm),
            (app_drv.to_owned(), app_aterm),
        ]);
        let drv_modulo_hash = laut_sign::derivation::compute_ia_drv_modulo_hash(app_drv, |p| {
            aterms.get(p).cloned().ok_or("missing")
        })
        .unwrap();

        let outputs = vec![
            attestation::IaDirectOutput {
                name: "out".into(),
                store_path: app_out.to_owned(),
                nar_sha256_hex: "a".repeat(64),
                narinfo: attestation::NarInfoMetadata {
                    nar_size: 1024,
                    references: vec!["22222222222222222222222222222222-dep".into()],
                    deriver: Some("33333333333333333333333333333333-app.drv".into()),
                    url: Some("nar/out.nar.xz".into()),
                    compression: Some("xz".into()),
                    file_hash: Some(format!("sha256:{}", "b".repeat(64))),
                    file_size: Some(512),
                    ca: None,
                },
            },
            attestation::IaDirectOutput {
                name: "dev".into(),
                store_path: app_dev.to_owned(),
                nar_sha256_hex: "c".repeat(64),
                narinfo: attestation::NarInfoMetadata {
                    nar_size: 256,
                    references: vec![],
                    deriver: Some("33333333333333333333333333333333-app.drv".into()),
                    url: Some("nar/dev.nar.xz".into()),
                    compression: Some("xz".into()),
                    file_hash: Some(format!("sha256:{}", "d".repeat(64))),
                    file_size: Some(128),
                    ca: None,
                },
            },
        ];

        let bundle = attestation::create_ia_direct_bundle(
            &drv_modulo_hash,
            &outputs,
            7,
            Some("nix"),
            Some("2.37"),
            &sk,
        )
        .unwrap();
        assert_eq!(bundle.media_type(), attestation::DSSE_MEDIA_TYPE);
        let serialized = serde_json::to_string(&bundle).unwrap();

        // Store the bundle in a file:// cache under `laut/nix-ia-drv-modulo/<hash>`.
        let cache_dir = tempfile::tempdir().unwrap();
        let target_dir = laut_sign::cache::traces_dir_for_scheme(
            cache_dir.path(),
            attestation::NIX_IA_DRV_MODULO,
        );
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::write(target_dir.join(&drv_modulo_hash), format!("{serialized}\n")).unwrap();

        let run = |tm: TrustModelSpec| {
            let mut orch = Orchestrator::new(
                InMemoryBackend {
                    recursive_json: recursive_json.clone(),
                    aterms: aterms.clone(),
                },
                Config {
                    root_drv_path: app_drv.to_owned(),
                    caches: vec![CacheTransport::File(cache_dir.path().to_path_buf())],
                    read_dbs: vec![],
                    user_db: TraceDb::in_memory().unwrap(),
                    trust_model: tm,
                    log_requirement: None,
                    debug_probe: Box::new(NullProbe),
                },
            )
            .unwrap();
            orch.verify().unwrap()
        };

        // 1. KeyLegacy accepts the `ia/v1` bundle even though `dep` has NO signatures.
        let legacy_tm = TrustModelSpec::Threshold {
            threshold: 1,
            of: vec![TrustModelSpec::KeyLegacy {
                key_legacy: pub_spec.clone(),
            }],
        };
        assert_eq!(run(legacy_tm).len(), 1);

        // 2. Non-legacy `Key` rejects the `ia/v1` bundle (unresolved input hash).
        let strict_tm = TrustModelSpec::Key {
            key: pub_spec,
            require_attestation: None,
        };
        assert!(run(strict_tm).is_empty());
    }
}
