//! Resolution collection: for each udrv, enumerate the cartesian product over
//! its deps' plausible resolutions, fetch signatures for each candidate, and
//! feed the resulting facts into the verifier.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use crate::backend::Backend;
use crate::debug::LocalWitness;
use crate::string_interner::{ContentHash, KeyId, OutputName, UDrv};
use crate::types::ResolvedOutput;
use crate::types::{TrustlesslyResolvedDerivation, UnresolvedDerivation, UnresolvedOutput};
use laut_sign::statement;

use super::{Error, Orchestrator, Regime};

impl<B: Backend> Orchestrator<B> {
    pub(super) fn collect_resolutions(
        &mut self,
        udrv: &Arc<UnresolvedDerivation>,
        required: &BTreeMap<String, UnresolvedOutput>,
    ) -> Result<Vec<TrustlesslyResolvedDerivation>, Error> {
        // Nix signs individual IA paths, not a resolved derivation. Different
        // parents may require different subsets of a multi-output package.
        if self.regime == Regime::Ia
            && !udrv.is_fixed_output
            && !self.trusted_keys.legacy.is_empty()
        {
            // Keep terminal claims disjoint from DSSE resolved-input hashes.
            let names = required.keys().map(String::as_str).collect::<Vec<_>>();
            let id = format!("legacy:{}:{}", udrv.drv_path, names.join(","));
            if !self.resolutions_memo.contains_key(&id) {
                let result = self.legacy_resolution(udrv, required, &id)?;
                self.resolutions_memo
                    .insert(id.clone(), result.into_iter().collect());
            }
            let cached = &self.resolutions_memo[&id];
            if !cached.is_empty() {
                return Ok(cached.clone());
            }
        }
        if let Some(existing) = self.resolutions_memo.get(&udrv.drv_path) {
            return Ok(existing.clone());
        }

        if udrv.is_fixed_output {
            let fod_out_path =
                udrv.fod_out_path
                    .as_deref()
                    .ok_or_else(|| Error::FodMissingOut {
                        drv_path: udrv.drv_path.clone(),
                    })?;
            let (ct_input_hash, _aterm_bytes) = self.compute_resolved(udrv, &BTreeMap::new())?;
            self.add_fod_to_facts(udrv, fod_out_path);
            let out_output =
                udrv.outputs
                    .get("out")
                    .cloned()
                    .ok_or_else(|| Error::UnknownReferencedOutput {
                        drv_path: udrv.drv_path.clone(),
                        output_name: "out".to_owned(),
                    })?;
            let mut outs = BTreeMap::new();
            outs.insert(out_output, ResolvedOutput::Path(fod_out_path.to_owned()));
            let resolved = TrustlesslyResolvedDerivation {
                resolves: udrv.clone(),
                drv_path: None,
                input_hash: ct_input_hash.lookup_hash(),
                outputs: outs,
            };
            let result = vec![resolved];
            self.resolutions_memo
                .insert(udrv.drv_path.clone(), result.clone());
            return Ok(result);
        }

        // Recurse first; if any dep can't be resolved, this udrv is unresolvable.
        let mut dep_resolutions: Vec<(
            Arc<UnresolvedDerivation>,
            Vec<TrustlesslyResolvedDerivation>,
        )> = Vec::with_capacity(udrv.inputs.len());
        for input in &udrv.inputs {
            let child = self.collect_resolutions(&input.derivation, &input.inputs)?;
            if child.is_empty() {
                self.resolutions_memo
                    .insert(udrv.drv_path.clone(), Vec::new());
                return Ok(Vec::new());
            }
            dep_resolutions.push((input.derivation.clone(), child));
        }

        self.add_unresolved_to_facts(udrv);

        let mut plausible: Vec<TrustlesslyResolvedDerivation> = Vec::new();
        let mut masked = None;
        let mut seen = HashSet::new();
        for (index, combo) in cartesian_product(&dep_resolutions).into_iter().enumerate() {
            let (input, aterm_bytes) = self.compute_resolved(udrv, &combo)?;
            let ct_input_hash = input.lookup_hash();
            let identity = input.to_string();
            // Different dependency assignments can project to the same ATerm.
            // Give each its own fact so that no assignment overwrites another.
            let resolution = format!("{}:{index}:{identity}", udrv.drv_path);
            self.add_resolved_to_facts(udrv, &resolution, &combo);
            let signatures = self.fetch_and_verify_signatures(&ct_input_hash, &input)?;
            if signatures.is_empty() {
                self.debug_probe.on_signature_miss(&LocalWitness {
                    udrv_drv_path: &udrv.drv_path,
                    udrv_name: &udrv.name,
                    udrv_input_hash: &udrv.input_hash,
                    ct_input_hash: &ct_input_hash,
                    aterm_bytes: &aterm_bytes,
                });
                continue;
            }
            for (payload, kid) in signatures {
                // Regime filter: CA and synthetic IA build types are distinct.
                // Cross-regime mixing is deliberately not supported yet.
                let signed_from_ia = laut_sign::statement::from_ia(&payload);
                let regime_match = match self.regime {
                    Regime::Ca => !signed_from_ia,
                    Regime::Ia => signed_from_ia,
                };
                if !regime_match {
                    continue;
                }
                if signed_from_ia {
                    if masked.is_none() {
                        masked =
                            Some(self.ia_hashes.fully_masked(&udrv.drv_path, |p| {
                                self.backend.derivation_aterm(p)
                            })?);
                    }
                    if statement::masked_input(&payload) != masked.as_deref() {
                        continue;
                    }
                }

                let subjects = payload["subject"].as_array().expect("validated subjects");
                // Names are unique by structural validation. Require a bijection
                // with the local slots, including outputs no depender selected.
                if subjects.len() != udrv.outputs.len() {
                    continue;
                }
                let outputs: Option<BTreeMap<_, _>> = subjects
                    .iter()
                    .map(|subject| {
                        let slot = subject["name"].as_str()?;
                        let output = udrv.outputs.get(slot)?;
                        if !signed_from_ia {
                            return Some((
                                output.clone(),
                                ResolvedOutput::Path(statement::nix_output_path(subject)?.into()),
                            ));
                        }
                        let digest = &subject["annotations"]["resolvedOutput"]["digest"];
                        let identity = statement::output_identity(&udrv.name, subject)?;
                        if let Some(local) = self
                            .walker
                            .as_ref()
                            .and_then(|w| w.lookup(&output.unresolved_path))
                        {
                            if local != &identity {
                                return None;
                            }
                        }
                        let nar_sha256 = digest[statement::NIX_NAR_SHA256].as_str()?.to_owned();
                        Some((
                            output.clone(),
                            ResolvedOutput::Signed {
                                identity,
                                nar_sha256,
                            },
                        ))
                    })
                    .collect();
                let Some(outputs) = outputs else {
                    continue;
                };
                let signer = self.interner.key(&kid);
                self.add_claim_to_facts(&resolution, signer, &outputs);
                if !seen.insert((input.clone(), outputs.clone())) {
                    continue;
                }
                plausible.push(TrustlesslyResolvedDerivation {
                    resolves: udrv.clone(),
                    drv_path: Some(input.path().to_absolute_path()),
                    input_hash: identity.clone(),
                    outputs,
                });
            }
        }

        self.resolutions_memo
            .insert(udrv.drv_path.clone(), plausible.clone());
        Ok(plausible)
    }

    fn legacy_resolution(
        &mut self,
        udrv: &Arc<UnresolvedDerivation>,
        required: &BTreeMap<String, UnresolvedOutput>,
        id: &str,
    ) -> Result<Option<TrustlesslyResolvedDerivation>, Error> {
        let paths: Vec<_> = required
            .values()
            .map(|o| o.unresolved_path.as_str())
            .collect();
        if paths.is_empty() {
            return Ok(None);
        }
        let signers = self
            .backend
            .cache_signers(&paths, &self.trusted_keys.legacy)?;
        if signers.is_empty() {
            return Ok(None);
        }

        // A local build consumes synthetic CA identities, even for build-only
        // inputs outside the root's runtime closure. Derive them from the
        // verified store contents, never from the IA path or raw NAR hash.
        let walker = self.walker.as_mut().expect("IA walker");
        let mut outputs = BTreeMap::new();
        for output in required.values() {
            let result = walker.root_result(&output.unresolved_path)?;
            outputs.insert(
                output.clone(),
                ResolvedOutput::Signed {
                    identity: result.identity,
                    nar_sha256: data_encoding::HEXLOWER.encode(result.nar_hash.digest_as_bytes()),
                },
            );
        }
        self.add_resolved_to_facts(udrv, id, &BTreeMap::new());
        for signer in signers {
            self.add_claim_to_facts(id, signer, &outputs);
        }
        Ok(Some(TrustlesslyResolvedDerivation {
            resolves: udrv.clone(),
            drv_path: None,
            input_hash: id.to_owned(),
            outputs,
        }))
    }

    fn add_fod_to_facts(&mut self, udrv: &UnresolvedDerivation, out_path: &str) {
        let id = self.interner.udrv(&udrv.drv_path);
        let out = self.interner.output_name("out");
        let ch = self.interner.content_hash(out_path);
        let mut outputs = HashMap::new();
        outputs.insert(out, ch);
        self.facts.add_fod(id, outputs);
    }

    fn add_unresolved_to_facts(&mut self, udrv: &UnresolvedDerivation) {
        let _ = self.interner.udrv(&udrv.drv_path);
    }

    fn add_resolved_to_facts(
        &mut self,
        udrv: &UnresolvedDerivation,
        resolution: &str,
        combo: &BTreeMap<String, TrustlesslyResolvedDerivation>,
    ) {
        let udrv_id = self.interner.udrv(&udrv.drv_path);
        let rdrv_id = self.interner.rdrv(resolution);

        let mut dep_resolutions: HashMap<(UDrv, OutputName), ContentHash> = HashMap::new();
        for resolved in combo.values() {
            let dep_udrv_id = self.interner.udrv(&resolved.resolves.drv_path);
            for (unresolved_output, content_hash) in &resolved.outputs {
                let output_id = self.interner.output_name(&unresolved_output.output_name);
                let hash_id = self.interner.content_hash(&content_hash.agreement_key());
                dep_resolutions.insert((dep_udrv_id, output_id), hash_id);
            }
        }
        self.facts.add_rdrv(rdrv_id, udrv_id, dep_resolutions);
    }

    fn add_claim_to_facts(
        &mut self,
        resolution: &str,
        signer: KeyId,
        outputs: &BTreeMap<UnresolvedOutput, ResolvedOutput>,
    ) {
        let rdrv = self.interner.rdrv(resolution);
        let mut interned_outputs: HashMap<OutputName, ContentHash> = HashMap::new();
        for (udrv_output, content_hash) in outputs {
            let out = self.interner.output_name(&udrv_output.output_name);
            let ch = self.interner.content_hash(&content_hash.agreement_key());
            self.output_paths
                .entry(ch)
                .or_insert_with(|| content_hash.path());
            interned_outputs.insert(out, ch);
        }
        self.facts.add_claim(rdrv, signer, interned_outputs);
    }
}

/// Iterate every assignment of one resolution per dep, in stable order.
/// Returns assignments keyed by the dep's drv_path so the caller can look up
/// the chosen resolution without holding on to dep `UnresolvedDerivation`s.
pub fn cartesian_product(
    dep_resolutions: &[(
        Arc<UnresolvedDerivation>,
        Vec<TrustlesslyResolvedDerivation>,
    )],
) -> Vec<BTreeMap<String, TrustlesslyResolvedDerivation>> {
    if dep_resolutions.is_empty() {
        return vec![BTreeMap::new()];
    }
    let mut acc: Vec<BTreeMap<String, TrustlesslyResolvedDerivation>> = vec![BTreeMap::new()];
    for (dep, options) in dep_resolutions {
        let mut next: Vec<BTreeMap<String, TrustlesslyResolvedDerivation>> =
            Vec::with_capacity(acc.len() * options.len());
        for prefix in &acc {
            for choice in options {
                let mut extended = prefix.clone();
                extended.insert(dep.drv_path.clone(), choice.clone());
                next.push(extended);
            }
        }
        acc = next;
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cartesian_empty_yields_singleton_empty_map() {
        let result = cartesian_product(&[]);
        assert_eq!(result.len(), 1);
        assert!(result[0].is_empty());
    }

    #[test]
    fn cartesian_single_dep_one_option() {
        let dep = Arc::new(UnresolvedDerivation {
            drv_path: "/nix/store/a.drv".into(),
            name: "a".into(),
            input_hash: "a".into(),
            outputs: BTreeMap::new(),
            inputs: Vec::new(),
            is_fixed_output: false,
            is_content_addressed: true,
            fod_out_path: None,
        });
        let resolved = TrustlesslyResolvedDerivation {
            resolves: dep.clone(),
            drv_path: None,
            input_hash: "h".into(),
            outputs: BTreeMap::new(),
        };
        let result = cartesian_product(&[(dep.clone(), vec![resolved])]);
        assert_eq!(result.len(), 1);
        assert!(result[0].contains_key("/nix/store/a.drv"));
    }

    #[test]
    fn cartesian_multi_dep_multiplies() {
        let mk = |p: &str| {
            Arc::new(UnresolvedDerivation {
                drv_path: p.into(),
                name: p.into(),
                input_hash: p.into(),
                outputs: BTreeMap::new(),
                inputs: Vec::new(),
                is_fixed_output: false,
                is_content_addressed: true,
                fod_out_path: None,
            })
        };
        let mk_resolved = |dep: Arc<UnresolvedDerivation>, h: &str| TrustlesslyResolvedDerivation {
            resolves: dep,
            drv_path: None,
            input_hash: h.into(),
            outputs: BTreeMap::new(),
        };
        let a = mk("a");
        let b = mk("b");
        let result = cartesian_product(&[
            (
                a.clone(),
                vec![mk_resolved(a.clone(), "a1"), mk_resolved(a.clone(), "a2")],
            ),
            (
                b.clone(),
                vec![mk_resolved(b.clone(), "b1"), mk_resolved(b.clone(), "b2")],
            ),
        ]);
        assert_eq!(result.len(), 4);
    }
}
