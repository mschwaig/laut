//! Resolved-input-hash computation and the signature-fetch/verify plumbing
//! that feeds [`super::resolutions::collect_resolutions`].

use std::collections::{BTreeMap, BTreeSet, HashMap};

use nix_compat::store_path::StorePath;
use serde_json::Value;

use laut_sign::{constructive_trace, store_path};

use crate::backend::Backend;
use crate::signature_verify;
use crate::types::{TrustlesslyResolvedDerivation, UnresolvedDerivation};

use super::{Error, Orchestrator, Regime};

impl<B: Backend> Orchestrator<B> {
    /// Returns `(ct_input_hash, aterm_bytes_string)` for `udrv` under the given
    /// resolution. `combo` is empty for FODs / leaves.
    pub(super) fn compute_resolved(
        &mut self,
        udrv: &UnresolvedDerivation,
        combo: &BTreeMap<String, TrustlesslyResolvedDerivation>,
    ) -> Result<(String, String), Error> {
        match self.regime {
            Regime::Ca => self.compute_resolved_ca(udrv, combo),
            Regime::Ia => self.compute_resolved_ia(udrv, combo),
        }
    }

    fn compute_resolved_ca(
        &self,
        udrv: &UnresolvedDerivation,
        combo: &BTreeMap<String, TrustlesslyResolvedDerivation>,
    ) -> Result<(String, String), Error> {
        let str_resolutions = build_string_resolutions(combo);
        let aterm = self.backend.derivation_aterm(&udrv.drv_path)?;
        let (resolved_drv_path, aterm_bytes) = constructive_trace::compute_resolved_input_hash(
            &udrv.name,
            aterm.as_bytes(),
            &str_resolutions,
        )
        .map_err(|e| Error::ConstructiveTrace(format!("{}", e)))?;
        let ct_input_hash = store_path::extract_store_hash(&resolved_drv_path)?;
        Ok((ct_input_hash, aterm_bytes))
    }

    /// IA branch: substitute IA paths (input drv outputs from combo, this drv's
    /// own outputs from a local closure walk) with their synthetic CA
    /// equivalents, clear inputDrvs, fold the synthetic CA paths into
    /// inputSrcs, and hash the result via the IA constructive-trace routine.
    fn compute_resolved_ia(
        &mut self,
        udrv: &UnresolvedDerivation,
        combo: &BTreeMap<String, TrustlesslyResolvedDerivation>,
    ) -> Result<(String, String), Error> {
        let (substitutions, input_sources) = self.build_ia_substitution(udrv, combo)?;

        let aterm = self.backend.derivation_aterm(&udrv.drv_path)?;
        let (resolved_drv_path, aterm_bytes) =
            constructive_trace::compute_resolved_input_hash_ia(
                &udrv.name,
                aterm.as_bytes(),
                input_sources,
                &substitutions,
            )
            .map_err(|e| Error::ConstructiveTrace(format!("{}", e)))?;
        let ct_input_hash = store_path::extract_store_hash(&resolved_drv_path)?;

        Ok((ct_input_hash, aterm_bytes))
    }

    /// Same as `compute_resolved` but returns just the resolved drv path
    /// (used to populate `TrustlesslyResolvedDerivation.drv_path`).
    pub(super) fn compute_resolved_drv_path(
        &mut self,
        udrv: &UnresolvedDerivation,
        combo: &BTreeMap<String, TrustlesslyResolvedDerivation>,
    ) -> Result<String, Error> {
        match self.regime {
            Regime::Ca => {
                let str_resolutions = build_string_resolutions(combo);
                let aterm = self.backend.derivation_aterm(&udrv.drv_path)?;
                let (resolved_drv_path, _aterm_bytes) =
                    constructive_trace::compute_resolved_input_hash(
                        &udrv.name,
                        aterm.as_bytes(),
                        &str_resolutions,
                    )
                    .map_err(|e| Error::ConstructiveTrace(format!("{}", e)))?;
                Ok(resolved_drv_path)
            }
            Regime::Ia => {
                let (substitutions, input_sources) = self.build_ia_substitution(udrv, combo)?;
                let aterm = self.backend.derivation_aterm(&udrv.drv_path)?;
                let (resolved_drv_path, _aterm_bytes) =
                    constructive_trace::compute_resolved_input_hash_ia(
                        &udrv.name,
                        aterm.as_bytes(),
                        input_sources,
                        &substitutions,
                    )
                    .map_err(|e| Error::ConstructiveTrace(format!("{}", e)))?;
                Ok(resolved_drv_path)
            }
        }
    }

    /// Build the IA constructive-trace inputs: a flat IA→replacement path
    /// substitution map (covering input drv outputs from the combo + this drv's
    /// own outputs via downstream placeholders), and the list of synthetic CA
    /// paths to fold into inputSrcs.
    ///
    /// The combo carries dep resolutions as `(udrv_output, content_hash)` where
    /// the content_hash is the dep's synthetic CA path. We look up the dep's
    /// original IA path via the recursive DrvJson so the substitution is keyed
    /// correctly on bytes that appear in the ATerm.
    pub(super) fn build_ia_substitution(
        &mut self,
        udrv: &UnresolvedDerivation,
        combo: &BTreeMap<String, TrustlesslyResolvedDerivation>,
    ) -> Result<(HashMap<String, String>, Vec<StorePath<String>>), Error> {
        let mut substitutions: HashMap<String, String> = HashMap::new();
        let mut input_sources: Vec<StorePath<String>> = Vec::new();

        for (dep_drv_path, resolved_dep) in combo {
            let dep_drv = self.derivations.get(dep_drv_path).ok_or_else(|| {
                Error::DerivationNotFound(dep_drv_path.clone())
            })?;
            // Only substitute dep outputs that are actually referenced by
            // this drv (listed in its inputDrvs). Substituting unreferenced
            // outputs would change the ATerm bytes and produce a different
            // ct_input_hash than the signer, who only iterates referenced
            // outputs.
            let referenced_output_names: std::collections::HashSet<&str> = udrv
                .inputs
                .iter()
                .filter(|ri| ri.derivation.drv_path == *dep_drv_path)
                .flat_map(|ri| ri.inputs.keys())
                .map(String::as_str)
                .collect();
            for (unresolved_output, synthetic_ca_path) in &resolved_dep.outputs {
                if !referenced_output_names.contains(unresolved_output.output_name.as_str()) {
                    continue;
                }
                let ia_path = dep_drv
                    .outputs
                    .get(&unresolved_output.output_name)
                    .and_then(|o| o.path.clone())
                    .ok_or_else(|| Error::UnknownReferencedOutput {
                        drv_path: dep_drv_path.clone(),
                        output_name: unresolved_output.output_name.clone(),
                    })?;
                substitutions.insert(ia_path.clone(), synthetic_ca_path.clone());
                let sp = StorePath::<String>::from_absolute_path(synthetic_ca_path.as_bytes())
                    .map_err(|e| Error::ConstructiveTrace(format!(
                        "synthetic CA path {} parse: {:?}",
                        synthetic_ca_path, e
                    )))?;
                input_sources.push(sp);
            }
        }

        // FOD udrvs are already content-addressed by declared hash — they
        // don't have IA-flavored output paths to rewrite. Their ATerm has no
        // input-drv references to substitute either, so passing through is
        // correct.
        if udrv.is_fixed_output {
            return Ok((substitutions, input_sources));
        }

        // Own outputs: substitute IA paths with downstream placeholders,
        // matching how CA nix represents unresolved own outputs in the ATerm.
        for output_name in udrv.outputs.keys() {
            let placeholder = nix_compat::store_path::hash_placeholder(output_name);
            let ia_outputs: Vec<_> = udrv.outputs.values()
                .filter(|o| &o.output_name == output_name)
                .map(|o| o.unresolved_path.clone())
                .collect();
            for ia_path in ia_outputs {
                substitutions.insert(ia_path, placeholder.clone());
            }
        }

        Ok((substitutions, input_sources))
    }

    /// The accepted `(payload, kid)` of every signature for `input_hash` in
    /// the trace DBs and remote caches. Verified remote ones go into the user
    /// DB.
    pub(super) fn fetch_and_verify_signatures(
        &mut self,
        input_hash: &str,
    ) -> Result<Vec<(Value, String)>, Error> {
        if let Some(cached) = self.sig_memo.get(input_hash) {
            return Ok(cached.clone());
        }

        let mut local = BTreeSet::new();
        for db in self.read_dbs.iter().chain([&self.user_db]) {
            local.extend(db.signatures(input_hash)?);
        }
        let remote: BTreeSet<String> = self
            .caches
            .iter()
            .flat_map(|cache| signature_verify::fetch_remote_signatures(cache, input_hash))
            .filter(|s| !local.contains(s))
            .collect();

        let trusted = &self.trusted_keys;
        let log_requirement = self.log_requirement.as_ref();
        let accept = |s: &str| {
            signature_verify::verify_resolved_trace_signature(
                input_hash,
                s,
                trusted,
                log_requirement,
            )
        };
        let mut valid: Vec<_> = local.iter().filter_map(|s| accept(s)).collect();
        let mut kept = Vec::new();
        for signature in &remote {
            if let Some(accepted) = accept(signature) {
                valid.push(accepted);
                kept.push(signature.as_str());
            }
        }
        // The user DB only caches, so a failed write doesn't fail verification.
        if let Err(e) = self.user_db.insert(input_hash, kept) {
            eprintln!("warning: not caching signatures for {input_hash}: {e}");
        }
        self.sig_memo.insert(input_hash.to_owned(), valid.clone());
        Ok(valid)
    }

    /// Compute `hashDerivationModulo` (64-char lowercase hex) for an IA
    /// derivation using the backend's ATerm store.
    pub(super) fn compute_ia_drv_modulo(&self, drv_path: &str) -> Result<String, Error> {
        laut_sign::derivation::compute_ia_drv_modulo_hash(drv_path, |p| {
            self.backend.derivation_aterm(p)
        })
        .map_err(|e| Error::ConstructiveTrace(e.to_string()))
    }

    /// Fetch and verify direct IA (`ia/v1`) bundles keyed by `drv_modulo_hash`
    /// under `laut/nix-ia-drv-modulo/<drv_modulo_hash>`, admitting ONLY signers
    /// configured as `KeyLegacy` in the trust model.
    pub(super) fn fetch_and_verify_ia_direct_signatures(
        &mut self,
        drv_modulo_hash: &str,
    ) -> Result<Vec<(Value, String)>, Error> {
        if self.legacy_trusted_keys.is_empty() {
            return Ok(Vec::new());
        }
        let memo_key = format!("ia-direct:{drv_modulo_hash}");
        if let Some(cached) = self.sig_memo.get(&memo_key) {
            return Ok(cached.clone());
        }

        let mut local = BTreeSet::new();
        for db in self.read_dbs.iter().chain([&self.user_db]) {
            local.extend(db.signatures(drv_modulo_hash)?);
        }
        let remote: BTreeSet<String> = self
            .caches
            .iter()
            .flat_map(|cache| {
                signature_verify::fetch_remote_signatures_for_scheme(
                    cache,
                    laut_sign::attestation::NIX_IA_DRV_MODULO,
                    drv_modulo_hash,
                )
            })
            .filter(|s| !local.contains(s))
            .collect();

        let legacy_trusted = &self.legacy_trusted_keys;
        let log_requirement = self.log_requirement.as_ref();
        let accept = |s: &str| {
            signature_verify::verify_ia_direct_trace_signature(
                drv_modulo_hash,
                s,
                legacy_trusted,
                log_requirement,
            )
        };
        let mut valid: Vec<_> = local.iter().filter_map(|s| accept(s)).collect();
        let mut kept = Vec::new();
        for signature in &remote {
            if let Some(accepted) = accept(signature) {
                valid.push(accepted);
                kept.push(signature.as_str());
            }
        }
        if let Err(e) = self.user_db.insert(drv_modulo_hash, kept) {
            eprintln!("warning: not caching ia/v1 signatures for {drv_modulo_hash}: {e}");
        }
        self.sig_memo.insert(memo_key, valid.clone());
        Ok(valid)
    }
}

/// Flatten a resolution map into the `dep_drv_path -> {output_name -> content_hash}`
/// shape that `constructive_trace::compute_resolved_input_hash` expects.
fn build_string_resolutions(
    combo: &BTreeMap<String, TrustlesslyResolvedDerivation>,
) -> HashMap<String, HashMap<String, String>> {
    let mut out: HashMap<String, HashMap<String, String>> = HashMap::new();
    for (dep_drv_path, resolved) in combo {
        let mut outputs: HashMap<String, String> = HashMap::new();
        for (unresolved_output, content_hash) in &resolved.outputs {
            outputs.insert(unresolved_output.output_name.clone(), content_hash.clone());
        }
        out.insert(dep_drv_path.clone(), outputs);
    }
    out
}
