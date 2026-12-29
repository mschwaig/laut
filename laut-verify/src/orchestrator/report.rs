//! Formatting helpers for success/failure summaries and the function that
//! gathers candidate root output maps from the [`Facts`] table.

use std::collections::HashSet;

use crate::backend::Backend;
use crate::string_interner::{KeyId, UDrv};
use crate::verifier::{Evidence, Facts, Failure, Subset};

use super::Orchestrator;

impl<B: Backend> Orchestrator<B> {
    /// Render a subset of the root as `root: out=hash, ...`.
    pub(super) fn format_subset(&self, subset: &Subset) -> String {
        format!(
            "{}: {}",
            self.interner.udrv_str(self.expected_root).unwrap_or("?"),
            self.format_entries(subset)
        )
    }

    /// Render a subset's entries as `out=hash, ...`.
    fn format_entries(&self, subset: &Subset) -> String {
        subset
            .entries()
            .iter()
            .map(|(out, ch)| {
                format!(
                    "{}={}",
                    self.interner.output_name_str(*out).unwrap_or("?"),
                    self.output_paths
                        .get(ch)
                        .map(String::as_str)
                        .or_else(|| self.interner.content_hash_str(*ch))
                        .unwrap_or("?")
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub(super) fn print_success_summary(&self, subset: &Subset, evidence: &Evidence) {
        eprintln!("  verified outputs:");
        for (out, ch) in subset.entries() {
            eprintln!(
                "    {} = {}",
                self.interner.output_name_str(*out).unwrap_or("?"),
                self.interner.content_hash_str(*ch).unwrap_or("?")
            );
        }

        let position_count = evidence.len();
        let mut all_signers: HashSet<KeyId> = HashSet::new();
        for keys in evidence.values() {
            all_signers.extend(keys.iter().copied());
        }
        let mut signer_names: Vec<&str> = all_signers
            .iter()
            .map(|k| self.interner.key_str(*k).unwrap_or("?"))
            .collect();
        signer_names.sort();
        eprintln!(
            "  trust model satisfied across {} build-step position(s)",
            position_count
        );
        eprintln!(
            "  signers in grounded builds: {{{}}}",
            signer_names.join(", ")
        );
    }

    pub(super) fn format_verification_failure(&self, subset: &Subset, failure: &Failure) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        let _ = writeln!(out, "  candidate: {}", self.format_subset(subset));

        if failure.removed_keys.is_empty() {
            let _ = writeln!(out, "    no grounded build found even with all model keys");
        } else {
            let mut removed: Vec<&str> = failure
                .removed_keys
                .iter()
                .map(|k| self.interner.key_str(*k).unwrap_or("?"))
                .collect();
            removed.sort();
            let _ = writeln!(
                out,
                "    counterexample: no grounded build found with {{{}}} excluded",
                removed.join(", ")
            );
        }

        let _ = writeln!(out, "    gaps encountered (including alternative builds):");
        for (udrv, missing_subset) in &failure.missing {
            let _ = writeln!(
                out,
                "      {}: {}",
                self.interner.udrv_str(*udrv).unwrap_or("?"),
                self.format_entries(missing_subset)
            );
        }
        out
    }
}

/// Collect every output map that some signed rdrv-claim claims for the root
/// udrv. These become the candidate verification targets.
pub(super) fn collect_candidate_output_maps(facts: &Facts, root_udrv: UDrv) -> Vec<Subset> {
    if let Some(outputs) = facts.fods.get(&root_udrv) {
        return vec![Subset::from_pairs(outputs.iter().map(|(o, c)| (*o, *c)))];
    }
    let Some(rdrvs) = facts.udrv_to_rdrvs.get(&root_udrv) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for rdrv in rdrvs {
        let Some(claims) = facts.rdrv_claims.get(rdrv) else {
            continue;
        };
        for claim in claims {
            let subset = Subset::from_pairs(claim.output_map.iter().map(|(o, c)| (*o, *c)));
            if seen.insert(subset.clone()) {
                out.push(subset);
            }
        }
    }
    out
}
