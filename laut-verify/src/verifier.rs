//! Trust-model verification for laut.
//!
//! Implements the adversary-resilience semantics from `docs/semantics.md`:
//! verification of a target `(udrv, output_subset)` succeeds iff, no matter
//! which untrusted set of signers is removed (any subset of model keys that
//! does not satisfy the trust model), the remaining signers still form a
//! complete grounded build from FODs (or legacy signatures) to the target.
//!
//! Because removing more signers only makes grounding harder, it suffices to
//! check the inclusion-minimal surviving ("honest") key sets — the complements
//! of the maximal untrusted sets. Each check is a single memoised reachability
//! pass over the linkage graph (`supports_under`).

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::string_interner::{ContentHash, KeyId, OutputName, RDrv, UDrv};

/// Signer sets are `u64` bitmasks over the model's leaves/keys.
pub const MAX_LEAVES: usize = u64::BITS as usize;

/// Cap on the number of minimal honest key sets a trust model may induce.
/// Practical models have a handful (e.g. 2 for 2-of-2, 3 for 2-of-3, 10 for
/// 3-of-5); this guards against combinatorial blowup from large mid-range
/// thresholds such as 10-of-20.
pub const MAX_HONEST_SETS: usize = 4096;

/// A recursive threshold-based trust model. `KeyLegacy` marks a key that
/// short-circuits the linking-up check at the point where it signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustModel {
    Key(KeyId),
    KeyLegacy(KeyId),
    Threshold(usize, Vec<TrustModel>),
}

impl TrustModel {
    /// Leaves in tree order as `(key, is_legacy)`.
    fn collect_leaves(&self, out: &mut Vec<(KeyId, bool)>) {
        match self {
            TrustModel::Key(k) => out.push((*k, false)),
            TrustModel::KeyLegacy(k) => out.push((*k, true)),
            TrustModel::Threshold(_, children) => {
                for c in children {
                    c.collect_leaves(out);
                }
            }
        }
    }

    /// Assign one bit per distinct key in tree order and compute the bitmask of
    /// keys that have a `KeyLegacy` leaf.
    fn index_keys(&self) -> (Vec<KeyId>, HashMap<KeyId, usize>, u64) {
        let mut tagged = Vec::new();
        self.collect_leaves(&mut tagged);
        let mut keys = Vec::new();
        let mut key_bit: HashMap<KeyId, usize> = HashMap::new();
        let mut legacy_mask = 0u64;
        for (key, is_legacy) in tagged {
            let bit = *key_bit.entry(key).or_insert_with(|| {
                let idx = keys.len();
                keys.push(key);
                idx
            });
            if is_legacy {
                legacy_mask |= 1u64 << bit;
            }
        }
        (keys, key_bit, legacy_mask)
    }

    /// Structural well-formedness:
    ///
    /// - At most [`MAX_LEAVES`] leaves.
    /// - Each key appears in at most one `Key` and at most one `KeyLegacy`
    ///   leaf. Otherwise a threshold could count the same key more than once.
    ///   A key may appear in both kinds of leaf so a signer can migrate from
    ///   legacy to laut trust without changing keys.
    /// - Every `Threshold(t, children)` has `1 <= t <= children.len()`.
    /// - `KeyLegacy` may only appear as a direct child of a top-level
    ///   `Threshold(1, ...)`. This keeps the legacy short-circuit unambiguous:
    ///   the user opts in to "trust this signer as-is" via an OR at the root.
    /// - Induces at most [`MAX_HONEST_SETS`] minimal honest key sets.
    pub fn validate(&self) -> Result<(), String> {
        let mut leaves = Vec::new();
        self.collect_leaves(&mut leaves);
        if leaves.len() > MAX_LEAVES {
            return Err(format!(
                "trust model has {} leaves; at most {MAX_LEAVES} are supported",
                leaves.len()
            ));
        }
        let mut seen = HashSet::new();
        for leaf in &leaves {
            if !seen.insert(*leaf) {
                return Err(
                    "a key may appear in at most one key and one key_legacy leaf of the trust model"
                        .into(),
                );
            }
        }
        self.validate_thresholds()?;

        match self {
            TrustModel::Key(_) => {}
            TrustModel::KeyLegacy(_) => {
                return Err(
                    "KeyLegacy is only allowed as a child of a top-level Threshold(1, [...])"
                        .into(),
                );
            }
            TrustModel::Threshold(t, children) => {
                let has_legacy = children
                    .iter()
                    .any(|c| matches!(c, TrustModel::KeyLegacy(_)));
                if has_legacy && *t != 1 {
                    return Err(format!(
                        "Trust model contains KeyLegacy children but top threshold is {} (must be 1)",
                        t
                    ));
                }
                for child in children {
                    if !matches!(child, TrustModel::KeyLegacy(_)) {
                        ensure_no_legacy(child)?;
                    }
                }
            }
        }

        let (_, key_bit, _) = self.index_keys();
        honest_sets_capped(self, &key_bit, MAX_HONEST_SETS)?;
        Ok(())
    }

    fn validate_thresholds(&self) -> Result<(), String> {
        if let TrustModel::Threshold(t, children) = self {
            if *t < 1 || *t > children.len() {
                return Err(format!(
                    "threshold {} out of range 1..={}",
                    t,
                    children.len()
                ));
            }
            for c in children {
                c.validate_thresholds()?;
            }
        }
        Ok(())
    }
}

fn ensure_no_legacy(tm: &TrustModel) -> Result<(), String> {
    match tm {
        TrustModel::Key(_) => Ok(()),
        TrustModel::KeyLegacy(_) => {
            Err("KeyLegacy is only allowed at the top level of the trust model".into())
        }
        TrustModel::Threshold(_, children) => {
            for c in children {
                ensure_no_legacy(c)?;
            }
            Ok(())
        }
    }
}

/// Compute the inclusion-minimal honest key bitmasks `H` such that `K \ H`
/// does not satisfy `tm`.
///
/// For `Key(k)` / `KeyLegacy(k)`, `k` itself must stay honest (`[1 << k]`).
/// For `Threshold(t, children)` with `n` children, an untrusted coalition can
/// satisfy at most `t - 1` children, so at least `n - t + 1` children must
/// remain unsatisfied — each contributing an honest set.
fn honest_sets_capped(
    tm: &TrustModel,
    key_bit: &HashMap<KeyId, usize>,
    cap: usize,
) -> Result<Vec<u64>, String> {
    match tm {
        TrustModel::Key(k) | TrustModel::KeyLegacy(k) => Ok(vec![1u64 << key_bit[k]]),
        TrustModel::Threshold(t, children) => {
            let n = children.len();
            let need = n - t + 1;
            let mut child_sets = Vec::with_capacity(n);
            for c in children {
                child_sets.push(honest_sets_capped(c, key_bit, cap)?);
            }

            // dp[j] holds the inclusion-minimal masks covering `j` of the
            // children seen so far.
            let mut dp: Vec<Vec<u64>> = vec![Vec::new(); need + 1];
            dp[0].push(0);

            for (i, sets) in child_sets.iter().enumerate() {
                let remaining = n - 1 - i;
                let min_j = need.saturating_sub(remaining).max(1);
                let max_j = (i + 1).min(need);
                for j in (min_j..=max_j).rev() {
                    if dp[j - 1].is_empty() {
                        continue;
                    }
                    let mut combined = std::mem::take(&mut dp[j]);
                    for &prev in &dp[j - 1] {
                        for &s in sets {
                            combined.push(prev | s);
                            if combined.len() >= cap.saturating_mul(4) {
                                reduce_antichain(&mut combined);
                                if combined.len() > cap {
                                    return Err(format!(
                                        "trust model induces more than {cap} minimal honest key sets"
                                    ));
                                }
                            }
                        }
                    }
                    reduce_antichain(&mut combined);
                    if combined.len() > cap {
                        return Err(format!(
                            "trust model induces more than {cap} minimal honest key sets"
                        ));
                    }
                    dp[j] = combined;
                }
            }

            Ok(dp.pop().unwrap_or_default())
        }
    }
}

/// Keep only inclusion-minimal bitmasks (drop any mask that is a superset of
/// another).
fn reduce_antichain(masks: &mut Vec<u64>) {
    masks.sort_unstable_by_key(|m| (m.count_ones(), *m));
    masks.dedup();
    let mut minimal: Vec<u64> = Vec::with_capacity(masks.len());
    for &m in masks.iter() {
        if !minimal.iter().any(|&sub| sub & m == sub) {
            minimal.push(m);
        }
    }
    *masks = minimal;
}

/// A required output map for a udrv at a particular position in the DAG.
/// Stored as a sorted vector so it can be used as a HashMap key.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Subset {
    entries: Vec<(OutputName, ContentHash)>,
}

impl Subset {
    pub fn from_pairs<I: IntoIterator<Item = (OutputName, ContentHash)>>(it: I) -> Self {
        let mut entries: Vec<_> = it.into_iter().collect();
        entries.sort();
        entries.dedup();
        Subset { entries }
    }

    pub fn entries(&self) -> &[(OutputName, ContentHash)] {
        &self.entries
    }

    /// `output_map` is "compatible" with this subset iff it produces every output
    /// the subset requires with the exact content hash the subset requires. The
    /// output_map may produce additional outputs; we don't care about those here.
    pub fn matches_output_map(&self, output_map: &HashMap<OutputName, ContentHash>) -> bool {
        self.entries
            .iter()
            .all(|(o, c)| output_map.get(o) == Some(c))
    }
}

/// A single signing of an rdrv. Multiple `RdrvClaim`s may exist for the same rdrv
/// (different signers; or the same signer who disagrees with themselves across
/// distinct signings — divergence at this build step).
#[derive(Clone, Debug)]
pub struct RdrvClaim {
    pub signer: KeyId,
    pub output_map: HashMap<OutputName, ContentHash>,
}

/// All input data the verifier reasons about, pre-indexed for the search.
#[derive(Debug, Default)]
pub struct Facts {
    /// FOD outputs, keyed by udrv. FODs are the leaves of the DAG.
    pub fods: HashMap<UDrv, HashMap<OutputName, ContentHash>>,

    /// Which udrv each rdrv resolves.
    pub rdrv_resolves: HashMap<RDrv, UDrv>,

    /// Inverted index: which rdrvs resolve each udrv.
    pub udrv_to_rdrvs: HashMap<UDrv, Vec<RDrv>>,

    /// Each rdrv's dep resolutions, grouped by dep udrv so the verifier can ask
    /// "what subset of dep udrv does this rdrv require?" in one lookup.
    pub rdrv_dep_subsets: HashMap<RDrv, Vec<(UDrv, Subset)>>,

    /// Signed claims per rdrv. Each entry is one signing.
    pub rdrv_claims: HashMap<RDrv, Vec<RdrvClaim>>,
}

impl Facts {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_fod(&mut self, udrv: UDrv, outputs: HashMap<OutputName, ContentHash>) {
        self.fods.insert(udrv, outputs);
    }

    /// Record that `rdrv` resolves `udrv` and how it resolved each of its deps.
    /// `dep_resolutions` is the flat (dep_udrv, output_name) -> content_hash map
    /// as it arrives from the orchestrator; this method groups it by dep_udrv.
    pub fn add_rdrv(
        &mut self,
        rdrv: RDrv,
        udrv: UDrv,
        dep_resolutions: HashMap<(UDrv, OutputName), ContentHash>,
    ) {
        self.rdrv_resolves.insert(rdrv, udrv);
        self.udrv_to_rdrvs.entry(udrv).or_default().push(rdrv);

        let mut grouped: HashMap<UDrv, Vec<(OutputName, ContentHash)>> = HashMap::new();
        for ((dep_udrv, output_name), content_hash) in dep_resolutions {
            grouped
                .entry(dep_udrv)
                .or_default()
                .push((output_name, content_hash));
        }
        let dep_subsets: Vec<(UDrv, Subset)> = grouped
            .into_iter()
            .map(|(dep_udrv, pairs)| (dep_udrv, Subset::from_pairs(pairs)))
            .collect();
        self.rdrv_dep_subsets.insert(rdrv, dep_subsets);
    }

    pub fn add_claim(
        &mut self,
        rdrv: RDrv,
        signer: KeyId,
        output_map: HashMap<OutputName, ContentHash>,
    ) {
        self.rdrv_claims
            .entry(rdrv)
            .or_default()
            .push(RdrvClaim { signer, output_map });
    }
}

/// Counterexample recorded when verification fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// One untrusted set whose exclusion leaves no grounded build. Empty
    /// when even all model keys together cannot ground the target.
    pub removed_keys: Vec<KeyId>,
    /// Gaps encountered in this search, including unsuccessful alternatives.
    /// Short-circuiting means this is not an exhaustive list.
    pub missing: Vec<(UDrv, Subset)>,
}

/// Signers participating in grounded builds at each position.
pub type Evidence = HashMap<UDrv, HashSet<KeyId>>;

/// The verifier holds borrowed references to the facts plus the precomputed
/// minimal honest key sets of the trust model.
pub struct Verifier<'a> {
    facts: &'a Facts,
    /// Distinct model keys in tree order; the index is the key's bit.
    keys: Vec<KeyId>,
    key_bit: HashMap<KeyId, usize>,
    /// Bitmask of keys that appear in a `KeyLegacy` leaf.
    legacy_mask: u64,
    /// Bitmask with all `keys.len()` bits set.
    all_keys_mask: u64,
    /// Inclusion-minimal honest key sets (complements of maximal untrusted sets).
    honest_sets: Vec<u64>,
}

impl<'a> Verifier<'a> {
    /// `trust_model` must have passed [`TrustModel::validate`].
    pub fn new(facts: &'a Facts, trust_model: &'a TrustModel) -> Self {
        debug_assert_eq!(trust_model.validate(), Ok(()));
        let (keys, key_bit, legacy_mask) = trust_model.index_keys();
        let all_keys_mask = if keys.len() == 64 {
            u64::MAX
        } else {
            (1u64 << keys.len()) - 1
        };
        let honest_sets = honest_sets_capped(trust_model, &key_bit, MAX_HONEST_SETS)
            .expect("validated trust model fits within MAX_HONEST_SETS");
        Verifier {
            facts,
            keys,
            key_bit,
            legacy_mask,
            all_keys_mask,
            honest_sets,
        }
    }

    /// Verify `(target_udrv, target_subset)`: succeeds iff every minimal honest
    /// key set can ground the target.
    pub fn verify(
        &mut self,
        target_udrv: UDrv,
        target_subset: Subset,
    ) -> Result<Evidence, Failure> {
        if let Some(fod_outputs) = self.facts.fods.get(&target_udrv) {
            return if target_subset.matches_output_map(fod_outputs) {
                Ok(Evidence::new())
            } else {
                Err(Failure {
                    removed_keys: Vec::new(),
                    missing: vec![(target_udrv, target_subset)],
                })
            };
        }

        // Prune honest sets to keys that actually appear in `facts`, keeping
        // only inclusion-minimal pruned masks (preserving the original mask for
        // counterexample reporting).
        let active_mask = self.active_key_mask();
        let effective = self.pruned_honest_sets(active_mask);

        let check = |mask| {
            let mut memo = HashMap::new();
            let mut missing = BTreeSet::new();
            if self.supports_under(target_udrv, &target_subset, mask, &mut memo, &mut missing) {
                Ok(memo)
            } else {
                Err(missing)
            }
        };

        let mut evidence = Evidence::new();
        for (pruned_honest, original_honest) in effective {
            let memo = check(pruned_honest).map_err(|mut missing| {
                // Prefer the empty cut if the available traces already fail
                // with every signer. Report only gaps from the selected pass.
                let mut removed_mask = self.all_keys_mask & !original_honest;
                if pruned_honest == active_mask {
                    removed_mask = 0;
                } else if let Err(all_missing) = check(active_mask) {
                    removed_mask = 0;
                    missing = all_missing;
                }
                if missing.is_empty() {
                    missing.insert((target_udrv, target_subset.clone()));
                }
                Failure {
                    removed_keys: self.keys_in_mask(removed_mask).collect(),
                    missing: missing.into_iter().collect(),
                }
            })?;
            self.collect_evidence(
                target_udrv,
                &target_subset,
                pruned_honest,
                &memo,
                &mut evidence,
            );
        }

        Ok(evidence)
    }

    fn active_key_mask(&self) -> u64 {
        let mut active = 0u64;
        for claims in self.facts.rdrv_claims.values() {
            for claim in claims {
                if let Some(&bit) = self.key_bit.get(&claim.signer) {
                    active |= 1u64 << bit;
                }
            }
        }
        active
    }

    /// Return `(pruned_honest, original_honest)` pairs where `pruned_honest =
    /// original_honest & active_mask`, keeping only inclusion-minimal
    /// `pruned_honest` masks.
    fn pruned_honest_sets(&self, active_mask: u64) -> Vec<(u64, u64)> {
        let mut pairs: Vec<(u64, u64)> = self
            .honest_sets
            .iter()
            .map(|&orig| (orig & active_mask, orig))
            .collect();
        pairs.sort_unstable_by_key(|&(pruned, orig)| (pruned.count_ones(), pruned, orig));
        let mut minimal: Vec<(u64, u64)> = Vec::with_capacity(pairs.len());
        for (pruned, orig) in pairs {
            if !minimal.iter().any(|&(sub, _)| sub & pruned == sub) {
                minimal.push((pruned, orig));
            }
        }
        minimal
    }

    /// True iff `(udrv, subset)` has a complete grounded build using only keys
    /// in `honest_mask`. Records leaf failures into `missing` when returning
    /// `false`.
    fn supports_under(
        &self,
        udrv: UDrv,
        subset: &Subset,
        honest_mask: u64,
        memo: &mut HashMap<(UDrv, Subset), bool>,
        missing: &mut BTreeSet<(UDrv, Subset)>,
    ) -> bool {
        let key = (udrv, subset.clone());
        if let Some(&cached) = memo.get(&key) {
            return cached;
        }
        // Guard against cycles in malformed inputs.
        memo.insert(key.clone(), false);

        let result = if let Some(fod_outputs) = self.facts.fods.get(&udrv) {
            let ok = subset.matches_output_map(fod_outputs);
            if !ok {
                missing.insert(key.clone());
            }
            ok
        } else {
            self.compute_supports_under(udrv, subset, honest_mask, memo, missing)
        };

        memo.insert(key, result);
        result
    }

    /// Resolutions with at least one eligible signer for the requested outputs.
    fn matching_resolutions(
        &self,
        udrv: UDrv,
        subset: &Subset,
        honest_mask: u64,
    ) -> impl Iterator<Item = (RDrv, u64)> {
        self.facts
            .udrv_to_rdrvs
            .get(&udrv)
            .into_iter()
            .flatten()
            .filter_map(move |&rdrv| {
                let claims = self.facts.rdrv_claims.get(&rdrv)?;
                let mut mask = 0;
                for claim in claims {
                    if subset.matches_output_map(&claim.output_map) {
                        if let Some(&bit) = self.key_bit.get(&claim.signer) {
                            mask |= 1u64 << bit;
                        }
                    }
                }
                let matching = mask & honest_mask;
                (matching != 0).then_some((rdrv, matching))
            })
    }

    fn compute_supports_under(
        &self,
        udrv: UDrv,
        subset: &Subset,
        honest_mask: u64,
        memo: &mut HashMap<(UDrv, Subset), bool>,
        missing: &mut BTreeSet<(UDrv, Subset)>,
    ) -> bool {
        let mut had_matching_claim = false;
        let empty_deps = Vec::new();
        for (rdrv, matching_mask) in self.matching_resolutions(udrv, subset, honest_mask) {
            had_matching_claim = true;

            // A legacy key terminates the build check at this position.
            if matching_mask & self.legacy_mask != 0 {
                return true;
            }

            let dep_subsets = self
                .facts
                .rdrv_dep_subsets
                .get(&rdrv)
                .unwrap_or(&empty_deps);
            if dep_subsets.iter().all(|(dep_udrv, dep_subset)| {
                self.supports_under(*dep_udrv, dep_subset, honest_mask, memo, missing)
            }) {
                return true;
            }
        }

        if !had_matching_claim {
            missing.insert((udrv, subset.clone()));
        }
        false
    }

    /// Walk grounded nodes proved in `memo` for `honest_mask` and add their
    /// participating signers to `evidence`.
    fn collect_evidence(
        &self,
        target_udrv: UDrv,
        target_subset: &Subset,
        honest_mask: u64,
        memo: &HashMap<(UDrv, Subset), bool>,
        evidence: &mut Evidence,
    ) {
        let mut visited: HashSet<(UDrv, Subset)> = HashSet::new();
        let mut worklist = vec![(target_udrv, target_subset.clone())];
        visited.insert((target_udrv, target_subset.clone()));
        let empty_deps = Vec::new();

        while let Some((udrv, subset)) = worklist.pop() {
            if self.facts.fods.contains_key(&udrv) {
                continue;
            }
            for (rdrv, matching_mask) in self.matching_resolutions(udrv, &subset, honest_mask) {
                // Legacy signers terminate here without propagating upstream.
                let legacy_hits = matching_mask & self.legacy_mask;
                if legacy_hits != 0 {
                    evidence
                        .entry(udrv)
                        .or_default()
                        .extend(self.keys_in_mask(legacy_hits));
                }

                let regular_hits = matching_mask & !self.legacy_mask;
                if regular_hits != 0 {
                    let dep_subsets = self
                        .facts
                        .rdrv_dep_subsets
                        .get(&rdrv)
                        .unwrap_or(&empty_deps);
                    let deps_ok = dep_subsets.iter().all(|(dep_udrv, dep_subset)| {
                        memo.get(&(*dep_udrv, dep_subset.clone())) == Some(&true)
                    });
                    if deps_ok {
                        evidence
                            .entry(udrv)
                            .or_default()
                            .extend(self.keys_in_mask(regular_hits));
                        for (dep_udrv, dep_subset) in dep_subsets {
                            let next = (*dep_udrv, dep_subset.clone());
                            if visited.insert(next.clone()) {
                                worklist.push(next);
                            }
                        }
                    }
                }
            }
        }
    }

    fn keys_in_mask(&self, mask: u64) -> impl Iterator<Item = KeyId> + '_ {
        (0..self.keys.len())
            .filter(move |bit| mask & (1u64 << bit) != 0)
            .map(|bit| self.keys[bit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_subset(pairs: &[(OutputName, ContentHash)]) -> Subset {
        Subset::from_pairs(pairs.iter().copied())
    }

    fn make_output_map(pairs: &[(OutputName, ContentHash)]) -> HashMap<OutputName, ContentHash> {
        pairs.iter().copied().collect()
    }

    fn threshold(t: usize, keys: &[KeyId]) -> TrustModel {
        TrustModel::Threshold(t, keys.iter().map(|k| TrustModel::Key(*k)).collect())
    }

    fn missing_at(result: &Result<Evidence, Failure>, udrv: UDrv) -> bool {
        result
            .as_ref()
            .err()
            .is_some_and(|f| f.missing.iter().any(|(u, _)| *u == udrv))
    }

    // Distinct IDs for tests. We don't go through the interner so we can keep tests focused
    // on verifier behaviour.
    const F1: UDrv = UDrv(1);
    const A: UDrv = UDrv(2);
    const B: UDrv = UDrv(3);
    const C: UDrv = UDrv(4);

    const R_A_1: RDrv = RDrv(101);
    const R_A_2: RDrv = RDrv(102);
    const R_A_3: RDrv = RDrv(103);
    const R_B_1: RDrv = RDrv(104);
    const R_B_2: RDrv = RDrv(105);
    const R_B_3: RDrv = RDrv(106);
    const R_C_1: RDrv = RDrv(107);
    const R_C_2: RDrv = RDrv(108);

    const OUT: OutputName = OutputName(200);
    const DEV: OutputName = OutputName(201);

    const HF: ContentHash = ContentHash(300);
    const HA: ContentHash = ContentHash(301);
    const HA2: ContentHash = ContentHash(302);
    const HA3: ContentHash = ContentHash(303);
    const HB: ContentHash = ContentHash(304);
    const HB2: ContentHash = ContentHash(305);
    const HC: ContentHash = ContentHash(306);
    const HDEV1: ContentHash = ContentHash(307);
    const HDEV2: ContentHash = ContentHash(308);

    const K1: KeyId = KeyId(400);
    const K2: KeyId = KeyId(401);
    const K3: KeyId = KeyId(402);
    const K_CACHE: KeyId = KeyId(403);

    #[test]
    fn all_keys_failure_reports_the_missing_input_instead_of_a_cut() {
        let mut facts = Facts::new();
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K3, make_output_map(&[(OUT, HB)]));

        // Excluding K3 would stop the search at B. With K3 we reach A.
        let tm = threshold(2, &[K1, K2, K3]);
        let failure = Verifier::new(&facts, &tm)
            .verify(B, make_subset(&[(OUT, HB)]))
            .unwrap_err();
        assert!(failure.removed_keys.is_empty());
        assert_eq!(failure.missing, vec![(A, make_subset(&[(OUT, HA)]))]);
    }

    #[test]
    fn gaps_include_failed_alternatives_encountered_before_success() {
        let mut facts = Facts::new();
        // B can be grounded via HA, but the first attempt needs HA2.
        facts.add_rdrv(R_A_1, A, HashMap::new());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA)]));
        for (rdrv, hash) in [(R_B_1, HA2), (R_B_2, HA)] {
            facts.add_rdrv(rdrv, B, [((A, OUT), hash)].into());
            facts.add_claim(rdrv, K1, make_output_map(&[(OUT, HB)]));
        }
        facts.add_rdrv(R_C_1, C, [((B, OUT), HB), ((F1, OUT), HF)].into());
        facts.add_claim(R_C_1, K1, make_output_map(&[(OUT, HC)]));
        // Visit B before the missing sibling, independent of hash map order.
        facts
            .rdrv_dep_subsets
            .get_mut(&R_C_1)
            .unwrap()
            .sort_by_key(|(dep, _)| *dep != B);

        let failure = Verifier::new(&facts, &TrustModel::Key(K1))
            .verify(C, make_subset(&[(OUT, HC)]))
            .unwrap_err();
        assert!(failure.missing.contains(&(A, make_subset(&[(OUT, HA2)]))));
        assert!(failure.missing.contains(&(F1, make_subset(&[(OUT, HF)]))));
    }

    /// Linear chain FOD -> A -> B with both keys signing every step, agreeing.
    /// Threshold(2) must verify.
    #[test]
    fn linear_chain_both_signers_agree() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA)]));
        facts.add_claim(R_A_1, K2, make_output_map(&[(OUT, HA)]));
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K1, make_output_map(&[(OUT, HB)]));
        facts.add_claim(R_B_1, K2, make_output_map(&[(OUT, HB)]));

        let tm = threshold(2, &[K1, K2]);
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(B, make_subset(&[(OUT, HB)]));
        let evidence = result.unwrap();
        assert_eq!(evidence[&A], [K1, K2].into());
        assert_eq!(evidence[&B], [K1, K2].into());
    }

    /// Intermediate disagreement that doesn't reconverge upstream: k2 builds A with HA2,
    /// but B's rdrv resolves A to HA. Removing k1 leaves k2 unable to ground (A, HA).
    #[test]
    fn intermediate_disagreement_no_convergence() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA)]));
        facts.add_rdrv(R_A_2, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_2, K2, make_output_map(&[(OUT, HA2)]));
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K1, make_output_map(&[(OUT, HB)]));
        facts.add_claim(R_B_1, K2, make_output_map(&[(OUT, HB)]));

        let tm = threshold(2, &[K1, K2]);
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(B, make_subset(&[(OUT, HB)]));
        assert!(result.is_err());
        assert!(missing_at(&result, A));
        assert_eq!(result.unwrap_err().removed_keys, vec![K1]);
    }

    /// The convergence case: k1 and k2 disagree on A but each signs a B-rdrv that uses
    /// their own A. Removing k1 leaves k2's complete chain; removing k2 leaves k1's.
    #[test]
    fn divergence_at_a_converges_at_b() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA)]));
        facts.add_rdrv(R_A_2, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_2, K2, make_output_map(&[(OUT, HA2)]));
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K1, make_output_map(&[(OUT, HB)]));
        facts.add_rdrv(R_B_2, B, [((A, OUT), HA2)].into());
        facts.add_claim(R_B_2, K2, make_output_map(&[(OUT, HB)]));

        let tm = threshold(2, &[K1, K2]);
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(B, make_subset(&[(OUT, HB)]));
        let evidence = result.unwrap();
        assert_eq!(evidence[&A], [K1, K2].into());
        assert_eq!(evidence[&B], [K1, K2].into());
    }

    /// Single-key criss-cross attack: k1 is compromised, k2 is honest but substituted
    /// k1's poisoned HA2 when building B. Removing k1 leaves k2 with A->HA and
    /// B(HA2)->HB, which do not link. Threshold(2, [k1, k2]) must reject.
    #[test]
    fn single_key_criss_cross_rejected() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K2, make_output_map(&[(OUT, HA)]));
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA2)]));
        // k1 lies that B(HA) -> HB_evil.
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K1, make_output_map(&[(OUT, HB)]));
        // Honest k2 ran B on substituted HA2 and truthfully signed B(HA2) -> HB_evil.
        facts.add_rdrv(R_B_2, B, [((A, OUT), HA2)].into());
        facts.add_claim(R_B_2, K2, make_output_map(&[(OUT, HB)]));

        let tm = threshold(2, &[K1, K2]);
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(B, make_subset(&[(OUT, HB)]));
        assert!(result.is_err());
        assert!(missing_at(&result, A));
    }

    /// Sibling-branch criss-cross on a branching DAG: C depends on both A and B.
    /// Honest k2 builds A->HA and B->HB, and builds C twice with one poisoned input
    /// from k1 each time: C(HA, HB2)->HC and C(HA2, HB)->HC. Removing k1 leaves
    /// neither rdrv of C grounded under k2 alone.
    #[test]
    fn sibling_branch_criss_cross_rejected() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K2, make_output_map(&[(OUT, HA)]));
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA2)]));
        facts.add_rdrv(R_B_1, B, [((F1, OUT), HF)].into());
        facts.add_claim(R_B_1, K2, make_output_map(&[(OUT, HB)]));
        facts.add_claim(R_B_1, K1, make_output_map(&[(OUT, HB2)]));

        facts.add_rdrv(R_C_1, C, [((A, OUT), HA), ((B, OUT), HB2)].into());
        facts.add_claim(R_C_1, K2, make_output_map(&[(OUT, HC)]));
        facts.add_claim(R_C_1, K1, make_output_map(&[(OUT, HC)]));
        facts.add_rdrv(R_C_2, C, [((A, OUT), HA2), ((B, OUT), HB)].into());
        facts.add_claim(R_C_2, K2, make_output_map(&[(OUT, HC)]));
        facts.add_claim(R_C_2, K1, make_output_map(&[(OUT, HC)]));

        let tm = threshold(2, &[K1, K2]);
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(C, make_subset(&[(OUT, HC)]));
        assert!(result.is_err());
    }

    /// Criss-cross with a legacy cache: K_CACHE signs A->HA (good), k1 lies A->HA2
    /// and B(HA)->HB, honest k2 substitutes HA2 and signs B(HA2)->HB. Removing
    /// untrusted k1 leaves {K_CACHE, k2} with no link between HA and HA2.
    #[test]
    fn legacy_cache_criss_cross_rejected() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K_CACHE, make_output_map(&[(OUT, HA)]));
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA2)]));
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K1, make_output_map(&[(OUT, HB)]));
        facts.add_rdrv(R_B_2, B, [((A, OUT), HA2)].into());
        facts.add_claim(R_B_2, K2, make_output_map(&[(OUT, HB)]));

        let tm = TrustModel::Threshold(
            1,
            vec![TrustModel::KeyLegacy(K_CACHE), threshold(2, &[K1, K2])],
        );
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(B, make_subset(&[(OUT, HB)]));
        assert!(result.is_err());
        assert!(missing_at(&result, A));
        assert_eq!(result.unwrap_err().removed_keys, vec![K1]);
    }

    /// Cross-linking on matching hashes: under 2-of-3, k1+k2 sign A->HA and k2+k3
    /// sign B(HA)->HB. Deleting any single key still leaves a complete linked chain
    /// (in particular, deleting k2 leaves k1 at A linked to k3 at B via HA).
    #[test]
    fn matching_hash_cross_linking_accepted() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA)]));
        facts.add_claim(R_A_1, K2, make_output_map(&[(OUT, HA)]));
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K2, make_output_map(&[(OUT, HB)]));
        facts.add_claim(R_B_1, K3, make_output_map(&[(OUT, HB)]));

        let tm = threshold(2, &[K1, K2, K3]);
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(B, make_subset(&[(OUT, HB)]));
        assert!(result.is_ok());
    }

    /// The alternating-reinforcement example from docs/semantics.md: k1 and k2
    /// build divergent chains converging at C; k3 co-signs a1, b2, and c-from-b1.
    /// Under Threshold(3), removing {k1, k2} leaves k3 with no linked chain.
    /// Under Threshold(2), removing any single key leaves a complete chain.
    #[test]
    fn alternating_reinforcement_rejected_at_three() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        // A: k1+k3 sign a1, k2 signs a2.
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA)]));
        facts.add_claim(R_A_1, K3, make_output_map(&[(OUT, HA)]));
        facts.add_rdrv(R_A_2, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_2, K2, make_output_map(&[(OUT, HA2)]));
        // B: k1 signs b1 (from a1); k2+k3 sign b2 (from a2).
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K1, make_output_map(&[(OUT, HB)]));
        facts.add_rdrv(R_B_2, B, [((A, OUT), HA2)].into());
        facts.add_claim(R_B_2, K2, make_output_map(&[(OUT, HB2)]));
        facts.add_claim(R_B_2, K3, make_output_map(&[(OUT, HB2)]));
        // C: k1+k3 sign c from b1; k2 signs c from b2 (converges).
        facts.add_rdrv(R_C_1, C, [((B, OUT), HB)].into());
        facts.add_claim(R_C_1, K1, make_output_map(&[(OUT, HC)]));
        facts.add_claim(R_C_1, K3, make_output_map(&[(OUT, HC)]));
        facts.add_rdrv(R_C_2, C, [((B, OUT), HB2)].into());
        facts.add_claim(R_C_2, K2, make_output_map(&[(OUT, HC)]));

        let tm3 = threshold(3, &[K1, K2, K3]);
        let mut v = Verifier::new(&facts, &tm3);
        let result = v.verify(C, make_subset(&[(OUT, HC)]));
        assert!(
            result.is_err(),
            "removing {{k1, k2}} leaves k3 with no linked chain; 3-of-3 must fail"
        );

        let tm2 = threshold(2, &[K1, K2, K3]);
        let mut v = Verifier::new(&facts, &tm2);
        let result = v.verify(C, make_subset(&[(OUT, HC)]));
        assert!(
            result.is_ok(),
            "removing any single key leaves a complete chain"
        );
    }

    /// Three divergent routes at A, demanded by three B-rdrvs: a1 and a2 are signed
    /// only by k1; a3 by k2 and k3. Under Threshold(3), removing {k1, k3} leaves k2
    /// with B(HA2)->HB and A->HA3, which do not link.
    #[test]
    fn hall_condition_failure_detected() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA)]));
        facts.add_rdrv(R_A_2, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_2, K1, make_output_map(&[(OUT, HA2)]));
        facts.add_rdrv(R_A_3, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_3, K2, make_output_map(&[(OUT, HA3)]));
        facts.add_claim(R_A_3, K3, make_output_map(&[(OUT, HA3)]));

        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K1, make_output_map(&[(OUT, HB)]));
        facts.add_rdrv(R_B_2, B, [((A, OUT), HA2)].into());
        facts.add_claim(R_B_2, K2, make_output_map(&[(OUT, HB)]));
        facts.add_rdrv(R_B_3, B, [((A, OUT), HA3)].into());
        facts.add_claim(R_B_3, K3, make_output_map(&[(OUT, HB)]));

        let tm = threshold(3, &[K1, K2, K3]);
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(B, make_subset(&[(OUT, HB)]));
        assert!(result.is_err());
        assert!(missing_at(&result, A));
    }

    /// "No double counting at a position": k1 signs both divergent A claims, k2 signs
    /// only at B. Removing k1 leaves k2 with nothing at A. Threshold(2) fails.
    #[test]
    fn no_double_counting_at_a_position() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA)]));
        facts.add_rdrv(R_A_2, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_2, K1, make_output_map(&[(OUT, HA2)]));
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K1, make_output_map(&[(OUT, HB)]));
        facts.add_claim(R_B_1, K2, make_output_map(&[(OUT, HB)]));
        facts.add_rdrv(R_B_2, B, [((A, OUT), HA2)].into());
        facts.add_claim(R_B_2, K1, make_output_map(&[(OUT, HB)]));

        let tm = threshold(2, &[K1, K2]);
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(B, make_subset(&[(OUT, HB)]));
        assert!(result.is_err());
        assert!(missing_at(&result, A));
    }

    /// Threshold(1) — any linked combination of trusted signers suffices.
    #[test]
    fn threshold_one_or_model() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA)]));
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K2, make_output_map(&[(OUT, HB)]));

        let tm = threshold(1, &[K1, K2]);
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(B, make_subset(&[(OUT, HB)]));
        assert!(result.is_ok());
    }

    /// Nested AND-of-(key, OR-of-keys): threshold(2, [k1, threshold(1, [k2, k3])]).
    #[test]
    fn nested_threshold() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA)]));
        facts.add_claim(R_A_1, K3, make_output_map(&[(OUT, HA)]));
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K1, make_output_map(&[(OUT, HB)]));
        facts.add_claim(R_B_1, K3, make_output_map(&[(OUT, HB)]));

        let tm = TrustModel::Threshold(
            2,
            vec![
                TrustModel::Key(K1),
                TrustModel::Threshold(1, vec![TrustModel::Key(K2), TrustModel::Key(K3)]),
            ],
        );
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(B, make_subset(&[(OUT, HB)]));
        assert!(result.is_ok());
    }

    /// Nested OR may switch branch across positions: k2 corroborates k1 at A, k3
    /// corroborates k1 at B. Removing {k1} leaves k2 linked to k3 at HA; removing
    /// {k2, k3} leaves k1's full chain.
    #[test]
    fn nested_or_switches_branch_across_positions() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA)]));
        facts.add_claim(R_A_1, K2, make_output_map(&[(OUT, HA)]));
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K1, make_output_map(&[(OUT, HB)]));
        facts.add_claim(R_B_1, K3, make_output_map(&[(OUT, HB)]));

        let tm = TrustModel::Threshold(
            2,
            vec![
                TrustModel::Key(K1),
                TrustModel::Threshold(1, vec![TrustModel::Key(K2), TrustModel::Key(K3)]),
            ],
        );
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(B, make_subset(&[(OUT, HB)]));
        assert!(result.is_ok());
    }

    /// Mixed-arity OR composes naturally: k1 alone is trusted by the model, and
    /// {k2, k3} together are trusted. With k1 at A and {k2, k3} at B, removing
    /// untrusted {k2} leaves k1 linked to k3 at HA, and removing {k3} leaves k1
    /// linked to k2 at HA.
    #[test]
    fn mixed_arity_or_composes_across_positions() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA)]));
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K2, make_output_map(&[(OUT, HB)]));
        facts.add_claim(R_B_1, K3, make_output_map(&[(OUT, HB)]));

        let tm = TrustModel::Threshold(
            1,
            vec![
                TrustModel::Key(K1),
                TrustModel::Threshold(2, vec![TrustModel::Key(K2), TrustModel::Key(K3)]),
            ],
        );
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(B, make_subset(&[(OUT, HB)]));
        assert!(result.is_ok());
    }

    /// Different dependency branches may be covered by different OR branches:
    /// A by k1, B by {k2, k3}, C by everyone.
    #[test]
    fn mixed_arity_or_across_dependency_branches() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA)]));
        facts.add_rdrv(R_B_1, B, [((F1, OUT), HF)].into());
        facts.add_claim(R_B_1, K2, make_output_map(&[(OUT, HB)]));
        facts.add_claim(R_B_1, K3, make_output_map(&[(OUT, HB)]));
        facts.add_rdrv(R_C_1, C, [((A, OUT), HA), ((B, OUT), HB)].into());
        facts.add_claim(R_C_1, K1, make_output_map(&[(OUT, HC)]));
        facts.add_claim(R_C_1, K2, make_output_map(&[(OUT, HC)]));
        facts.add_claim(R_C_1, K3, make_output_map(&[(OUT, HC)]));

        let tm = TrustModel::Threshold(
            1,
            vec![
                TrustModel::Key(K1),
                TrustModel::Threshold(2, vec![TrustModel::Key(K2), TrustModel::Key(K3)]),
            ],
        );
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(C, make_subset(&[(OUT, HC)]));
        assert!(result.is_ok());
    }

    /// Multi-output udrv. Builders disagree on $dev but agree on $out. The verification
    /// target asks for $out only, and both builders' claims serve it.
    #[test]
    fn multi_output_target_subset_ignores_dev_divergence() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA), (DEV, HDEV1)]));
        facts.add_claim(R_A_1, K2, make_output_map(&[(OUT, HA), (DEV, HDEV2)]));

        let tm = threshold(2, &[K1, K2]);
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(A, make_subset(&[(OUT, HA)]));
        assert!(
            result.is_ok(),
            "target ignores $dev, both keys agree on $out"
        );
    }

    /// Multi-output udrv where the downstream rdrv resolves both outputs. The pair must
    /// come from the SAME signing — you can't mix-and-match k1's $out with k2's $dev.
    #[test]
    fn multi_output_downstream_requires_consistent_signing() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA), (DEV, HDEV1)]));
        facts.add_claim(R_A_1, K2, make_output_map(&[(OUT, HA), (DEV, HDEV2)]));

        facts.add_rdrv(R_B_1, B, [((A, OUT), HA), ((A, DEV), HDEV1)].into());
        facts.add_claim(R_B_1, K1, make_output_map(&[(OUT, HB)]));
        facts.add_claim(R_B_1, K2, make_output_map(&[(OUT, HB)]));

        let tm = threshold(2, &[K1, K2]);
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(B, make_subset(&[(OUT, HB)]));
        assert!(result.is_err());
        assert!(missing_at(&result, A));
    }

    /// DAG with sharing: FOD feeds into both A and a sibling B that converge at C.
    #[test]
    fn dag_with_sharing() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA)]));
        facts.add_claim(R_A_1, K2, make_output_map(&[(OUT, HA)]));
        facts.add_rdrv(R_B_1, B, [((F1, OUT), HF)].into());
        facts.add_claim(R_B_1, K1, make_output_map(&[(OUT, HB)]));
        facts.add_claim(R_B_1, K2, make_output_map(&[(OUT, HB)]));
        facts.add_rdrv(R_C_1, C, [((A, OUT), HA), ((B, OUT), HB)].into());
        facts.add_claim(R_C_1, K1, make_output_map(&[(OUT, HC)]));
        facts.add_claim(R_C_1, K2, make_output_map(&[(OUT, HC)]));

        let tm = threshold(2, &[K1, K2]);
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(C, make_subset(&[(OUT, HC)]));
        assert!(result.is_ok());
    }

    /// Non-FOD leaf derivation (no derivation inputs): must still be signed by
    /// enough trusted keys.
    #[test]
    fn non_fod_leaf_requires_trusted_signers() {
        let mut facts = Facts::new();
        facts.add_rdrv(R_A_1, A, HashMap::new());
        facts.add_claim(R_A_1, K1, make_output_map(&[(OUT, HA)]));

        let tm = threshold(2, &[K1, K2]);
        let mut v = Verifier::new(&facts, &tm);
        assert!(v.verify(A, make_subset(&[(OUT, HA)])).is_err());

        facts.add_claim(R_A_1, K2, make_output_map(&[(OUT, HA)]));
        let mut v = Verifier::new(&facts, &tm);
        assert!(v.verify(A, make_subset(&[(OUT, HA)])).is_ok());
    }

    /// Legacy key at the top level: trust the cache fully, no upstream linking required.
    #[test]
    fn legacy_key_skips_upstream() {
        let mut facts = Facts::new();
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K_CACHE, make_output_map(&[(OUT, HB)]));

        let tm =
            TrustModel::Threshold(1, vec![TrustModel::KeyLegacy(K_CACHE), TrustModel::Key(K1)]);
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(B, make_subset(&[(OUT, HB)]));
        assert!(
            result.is_ok(),
            "legacy cache key bypasses upstream verification"
        );
        assert!(!result.unwrap().contains_key(&A));
    }

    /// Legitimate hybrid build: K_CACHE signs upstream A->HA (legacy), and both
    /// k1 and k2 build B(HA)->HB. Removing k1 leaves {K_CACHE, k2}; removing k2
    /// leaves {K_CACHE, k1}. Both link at HA and terminate at K_CACHE.
    #[test]
    fn legacy_cache_upstream_with_threshold_downstream() {
        let mut facts = Facts::new();
        facts.add_rdrv(R_A_1, A, HashMap::new());
        facts.add_claim(R_A_1, K_CACHE, make_output_map(&[(OUT, HA)]));
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K1, make_output_map(&[(OUT, HB)]));
        facts.add_claim(R_B_1, K2, make_output_map(&[(OUT, HB)]));

        let tm = TrustModel::Threshold(
            1,
            vec![TrustModel::KeyLegacy(K_CACHE), threshold(2, &[K1, K2])],
        );
        let mut v = Verifier::new(&facts, &tm);
        assert!(v.verify(B, make_subset(&[(OUT, HB)])).is_ok());
    }

    /// A migrating signer's key is both a legacy leaf and a `Key` leaf. Its
    /// claim still terminates via the legacy leaf, and once the legacy leaf is
    /// removed it cannot meet threshold 2 alone.
    #[test]
    fn key_both_legacy_and_regular() {
        let tm = TrustModel::Threshold(
            1,
            vec![TrustModel::KeyLegacy(K_CACHE), threshold(2, &[K_CACHE, K1])],
        );
        assert_eq!(tm.validate(), Ok(()));

        let mut facts = Facts::new();
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K_CACHE, make_output_map(&[(OUT, HB)]));
        let mut v = Verifier::new(&facts, &tm);
        assert!(v.verify(B, make_subset(&[(OUT, HB)])).is_ok());

        let strict = TrustModel::Threshold(1, vec![threshold(2, &[K_CACHE, K1])]);
        let mut v = Verifier::new(&facts, &strict);
        assert!(v.verify(B, make_subset(&[(OUT, HB)])).is_err());
    }

    /// Migrating signer at A (trusted via top-level KeyLegacy) with {k1, k2} at B:
    /// removing untrusted k1 leaves {K_CACHE, k2}, and removing k2 leaves
    /// {K_CACHE, k1}. Both ground B -> A.
    #[test]
    fn key_both_legacy_and_regular_upstream() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_A_1, A, [((F1, OUT), HF)].into());
        facts.add_claim(R_A_1, K_CACHE, make_output_map(&[(OUT, HA)]));
        facts.add_rdrv(R_B_1, B, [((A, OUT), HA)].into());
        facts.add_claim(R_B_1, K1, make_output_map(&[(OUT, HB)]));
        facts.add_claim(R_B_1, K2, make_output_map(&[(OUT, HB)]));

        let tm = TrustModel::Threshold(
            1,
            vec![
                TrustModel::KeyLegacy(K_CACHE),
                threshold(2, &[K_CACHE, K1, K2]),
            ],
        );
        let mut v = Verifier::new(&facts, &tm);
        assert!(v.verify(B, make_subset(&[(OUT, HB)])).is_ok());
    }

    /// `KeyLegacy` is rejected if it appears outside a top-level Threshold(1, ...).
    #[test]
    fn legacy_rejected_inside_nested_model() {
        let tm =
            TrustModel::Threshold(2, vec![TrustModel::KeyLegacy(K_CACHE), TrustModel::Key(K1)]);
        assert!(tm.validate().is_err());

        let tm = TrustModel::Threshold(
            1,
            vec![TrustModel::Threshold(
                1,
                vec![TrustModel::KeyLegacy(K_CACHE)],
            )],
        );
        assert!(tm.validate().is_err());
    }

    /// A key may appear in at most one leaf of each kind.
    #[test]
    fn duplicate_key_in_model_rejected() {
        let tm = TrustModel::Threshold(2, vec![TrustModel::Key(K1), TrustModel::Key(K1)]);
        assert!(tm.validate().is_err());

        let tm = TrustModel::Threshold(
            2,
            vec![
                TrustModel::Key(K1),
                TrustModel::Threshold(1, vec![TrustModel::Key(K1), TrustModel::Key(K2)]),
            ],
        );
        assert!(tm.validate().is_err());

        let tm = TrustModel::Threshold(
            1,
            vec![TrustModel::KeyLegacy(K1), TrustModel::KeyLegacy(K1)],
        );
        assert!(tm.validate().is_err());
    }

    /// Threshold arities are validated: t must satisfy 1 <= t <= n.
    #[test]
    fn threshold_bounds_validated() {
        let tm = TrustModel::Threshold(0, vec![TrustModel::Key(K1)]);
        assert!(tm.validate().is_err());

        let tm = TrustModel::Threshold(3, vec![TrustModel::Key(K1), TrustModel::Key(K2)]);
        assert!(tm.validate().is_err());
    }

    /// Pathological mid-range thresholds that blow past MAX_HONEST_SETS are
    /// rejected during validation rather than hanging at verify time.
    #[test]
    fn combinatorial_honest_set_explosion_rejected() {
        let keys: Vec<KeyId> = (0..20).map(KeyId).collect();
        let tm = threshold(10, &keys);
        assert!(tm.validate().is_err());
    }

    /// Target with no signed claims fails at the root.
    #[test]
    fn target_without_signed_claims_fails() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        facts.add_rdrv(R_B_1, B, [((F1, OUT), HF)].into());

        let tm = threshold(1, &[K1, K2]);
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(B, make_subset(&[(OUT, HB)]));
        assert!(result.is_err());
        assert!(missing_at(&result, B));
    }

    /// Target IS a FOD: trivially verified without any signed evidence.
    #[test]
    fn fod_target_is_trivially_verified() {
        let mut facts = Facts::new();
        facts.add_fod(F1, make_output_map(&[(OUT, HF)]));
        let tm = threshold(2, &[K1, K2]);
        let mut v = Verifier::new(&facts, &tm);
        let result = v.verify(F1, make_subset(&[(OUT, HF)]));
        assert!(result.is_ok());
    }
}
