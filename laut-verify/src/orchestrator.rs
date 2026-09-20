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
            Some(laut_sign::ia_closure::Walker::from_derivations(
                derivations.values(),
            )?)
        } else {
            None
        };

        Ok(Self {
            backend,
            caches: cfg.caches,
            read_dbs: cfg.read_dbs,
            user_db: cfg.user_db,
            trusted_keys,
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
    use crate::backend::InMemoryBackend;
    use serde_json::json;

    const ROOT: &str = "/nix/store/00000000000000000000000000000000-root.drv";
    const DEP: &str = "/nix/store/11111111111111111111111111111111-dep.drv";
    const ROOT_OUT: &str = "/nix/store/22222222222222222222222222222222-root";
    const DEP_OUT: &str = "/nix/store/33333333333333333333333333333333-dep";
    const ROOT_SRC: &str = "/nix/store/44444444444444444444444444444444-root-source";
    const DEP_SRC: &str = "/nix/store/55555555555555555555555555555555-dep-source";

    fn orchestrator(root_output: Value, dep_output: Value) -> Orchestrator<InMemoryBackend> {
        Orchestrator::new(
            InMemoryBackend {
                recursive_json: json!({
                    ROOT: {
                        "name": "root",
                        "inputDrvs": { DEP: { "outputs": ["out"] } },
                        "inputSrcs": [ROOT_SRC, DEP_OUT],
                        "outputs": { "out": root_output }
                    },
                    DEP: {
                        "name": "dep",
                        "inputDrvs": {},
                        "inputSrcs": [DEP_SRC],
                        "outputs": { "out": dep_output }
                    }
                })
                .to_string(),
                aterms: HashMap::new(),
            },
            Config {
                root_drv_path: ROOT.into(),
                caches: vec![],
                read_dbs: vec![],
                user_db: laut_sign::trace_db::TraceDb::in_memory().unwrap(),
                trust_model: crate::trust_model::TrustModelSpec::Key {
                    key: include_str!("../../testkeys/builderA_key.public").trim().into(),
                },
                log_requirement: None,
                debug_probe: Box::new(crate::debug::NullProbe),
            },
        )
        .unwrap()
    }

    #[test]
    fn ia_constructor_preserves_sources_from_every_derivation() {
        let mut orch = orchestrator(json!({ "path": ROOT_OUT }), json!({ "path": DEP_OUT }));
        let walker = orch.walker.as_mut().unwrap();
        for source in [ROOT_SRC, DEP_SRC] {
            assert_eq!(walker.lookup(source).unwrap().to_absolute_path(), source);
            // Identity boundaries must not require these paths to exist on disk.
            assert_eq!(
                walker.synthetic_ca_path(source).unwrap().to_absolute_path(),
                source
            );
        }
        for output in [ROOT_OUT, DEP_OUT] {
            assert!(walker.lookup(output).is_none());
        }
    }

    #[test]
    fn mixed_regimes_are_rejected_but_fods_are_allowed_in_both() {
        for (root_output, dep_output, root_regime, found_regime) in [
            (
                json!({ "path": ROOT_OUT }),
                json!({}),
                Regime::Ia,
                Regime::Ca,
            ),
            (
                json!({}),
                json!({ "path": DEP_OUT }),
                Regime::Ca,
                Regime::Ia,
            ),
        ] {
            let mut orch = orchestrator(root_output.clone(), dep_output);
            assert!(matches!(
                orch.verify(),
                Err(Error::MixedRegime { root_regime: root, found_regime: found, drv_path })
                    if root == root_regime && found == found_regime && drv_path == DEP
            ));

            let mut orch = orchestrator(
                root_output,
                json!({ "path": DEP_OUT, "method": "nar", "hash": "00".repeat(32) }),
            );
            let root = orch.build_unresolved(ROOT).unwrap();
            assert!(root.inputs[0].derivation.is_fixed_output);
            assert_eq!(
                root.inputs[0].derivation.fod_out_path.as_deref(),
                Some(DEP_OUT)
            );
            if root_regime == Regime::Ia {
                let walker = orch.walker.as_mut().unwrap();
                assert_eq!(walker.lookup(DEP_OUT).unwrap().to_absolute_path(), DEP_OUT);
                assert_eq!(
                    walker
                        .synthetic_ca_path(DEP_OUT)
                        .unwrap()
                        .to_absolute_path(),
                    DEP_OUT
                );
            } else {
                assert!(orch.walker.is_none());
            }
        }
    }
}
