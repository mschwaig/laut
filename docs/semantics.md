# Verification Semantics

This document defines what it means to verify a *derivation output* under a
*trust model*. Italicised terms are defined in the
[project glossary](../README.md#glossary); when in doubt, look there first.

The core idea is simple: a trust model says which sets of signers you trust to
vouch for a build together; any set of signers that does *not* satisfy the
trust model is a set whose compromise you want to survive. Verification
succeeds if, no matter which untrusted set of signers you throw away, the
remaining (honest) signers still give you a complete, linked build from
fixed-output inputs to the target.

## Setup

A *udrv* `D` describes one build step. *Dependency resolution* turns `D` into
a *rdrv* by replacing each dependency on another `D'`'s *derivation outputs*
with their specific *content hashes*. Executing the rdrv produces an *output
map*: a mapping from each of `D`'s *derivation output* names to that output's
*content hash*.

A *provenance log entry* is signed by one *builder* and records:
- the *resolved input hash* identifying a specific rdrv, and
- an output map the builder claims that rdrv produces.

The same rdrv may have multiple provenance log entries (one per signing
builder), and a builder may even sign multiple log entries for the same rdrv
with different output maps (i.e., disagree with themselves about what was
built).

An entry is a statement about a bitwise input/output relation and nothing
more. It does not matter how the builder came to possess the inputs — built
locally, substituted, or otherwise. This is what lets *verifiers* evaluate
trust models the builders never heard of, and it is what makes the *early
cutoff* optimization sound: artifacts are identified by content hash, so
entries from different builders compose wherever their bits agree. It also
means an honest builder may sometimes execute a step on an untrusted
substituted input; verification must stay sound even when that happens.

A *verification target* is a pair `(D, S)` where:
- `D` is a *udrv*,
- `S` is a partial output map listing the subset of `D`'s *derivation
  outputs* the *verifier* cares about, each labelled with the required
  *content hash*.

## Trust models

A *trust model* `M` is a threshold tree, matching the implementation in
`laut-verify/src/verifier.rs`:

- `Key(k)` — a leaf naming a single trusted signing key.
- `KeyLegacy(k)` — a leaf naming a legacy signing key. See
  [Legacy signers](#legacy-signers).
- `Threshold(t, [M₁, …, Mₙ])` — an internal node, `1 ≤ t ≤ n`, satisfied by a
  key set when at least `t` of its children are.

**Well-formedness.** Each key appears in at most one `Key` leaf and at most
one `KeyLegacy` leaf of the tree. Without this, one key could satisfy several
leaves of the same kind and a threshold would count the same key more than
once. `KeyLegacy` leaves are only allowed as direct children of an outermost
`Threshold(1, […])` (see [Legacy signers](#legacy-signers)).

Let `K` be the set of keys appearing in `M`. A set of keys is **trusted** if
it satisfies `M`, and **untrusted** if it does not. Adding more keys to a
trusted set keeps it trusted, so adding more evidence can never retract a
verification.

Some canonical shapes, along with the largest untrusted (compromised) sets
they tolerate:

- **Self-build only**: `Key(self)` — tolerates no compromised keys (`∅`);
  `{self}` must build everything.
- **Trusted cache (legacy)**: `Threshold(1, [KeyLegacy(cache)])` — tolerates
  no compromised keys (`∅`); `{cache}` suffices.
- **Reproducibility, m-of-n**: `Threshold(m, [Key(k₁), …, Key(kₙ)])` —
  tolerates any `m − 1` compromised keys. With `m = n`, every single key must
  be able to ground the build on its own; with `m = 1`, any single key (or
  linked combination) suffices.
- **Nested**: `Threshold(2, [Key(self), Threshold(1, [Key(cache_a), Key(cache_b)])])`
  ("I built it AND at least one trusted cache agrees") — tolerates `{self}`
  being compromised (leaving `{cache_a, cache_b}`) and tolerates
  `{cache_a, cache_b}` both being compromised (leaving `{self}`).

## Grounded builds

Fix a set of allowed keys `H ⊆ K`. We say `H` gives a **grounded build** for
`(D, S)` when:

- If `D` is an *FOD*: `S` matches `D`'s known output map. (FODs are trusted
  by hash and need no signatures.)
- Otherwise: there is some provenance log entry `e` for an rdrv of `D`, signed
  by a key `k ∈ H`, whose output map agrees with `S`, and either:
  - `k` is a `KeyLegacy` key in `M` (which ends the check here — see
    [Legacy signers](#legacy-signers)), or
  - `D` has no derivation dependencies (a non-FOD leaf, which has nothing left
    to resolve), or
  - for **every** dependency `u'` that `e`'s rdrv resolves, `H` also gives a
    grounded build for `(u', S')`, where `S'` lists all outputs of `u'` that
    `e`'s rdrv depends on.

Two details in that definition are load-bearing:

- **Output maps are atomic.** If a downstream rdrv depends on multiple outputs
  of the same upstream udrv `u'`, a single upstream entry must match all of
  them — you cannot mix `$out` from one builder with `$dev` from another.
- **All dependencies of an rdrv must be grounded together.** If `D` depends on
  both `A` and `B`, both dependencies of the *same* rdrv must be grounded
  using `H`. You cannot ground `A` through one rdrv of `D` and `B` through a
  different rdrv of `D`.

## Semantics

**Verification of `(D, S)` succeeds iff, for every untrusted set of keys `C`,
the remaining keys `K \ C` give a grounded build for `(D, S)`.**

Why this is sound: suppose the keys that are actually compromised in reality
form an untrusted set `C_adv`. Because verification checked every untrusted
set, it in particular checked `C_adv`, so there exists a grounded build using
*only* honest keys (`K \ C_adv`). Every entry in that build is a truthful
bitwise execution of its rdrv, and every input to every entry is either an
FOD, the output of another honest entry in the same build, or a claim vouched
for by an honest legacy signer. Even if those honest builders substituted
poisoned inputs during *other* builds, none of those builds can link up once
`C_adv` is removed.

Because removing more keys can only make it harder to ground `(D, S)`, we do
not need to test every untrusted set — only the **largest** untrusted sets, or
equivalently the **smallest surviving ("honest") sets** `H = K \ C`:

- For `Key(k)` or `KeyLegacy(k)`, `k` itself must survive: `[{k}]`.
- For `Threshold(t, [M₁, …, Mₙ])`, an untrusted set can satisfy at most
  `t − 1` of the `n` children, so at least `n − t + 1` children must remain
  unsatisfied — each contributing a surviving key set.

## Worked examples

### Example 1: Alternating reinforcement

Chain `F → A → B → C`, model `Threshold(3, [k₁, k₂, k₃])`. Builders `k₁` and
`k₂` each build the whole chain; the intermediate steps do not reproduce (`k₁`
obtains `a₁, b₁`; `k₂` obtains `a₂, b₂`) but both converge on the same final
output `c`. Builder `k₃` co-signs `a₁` (agreeing with `k₁`), `b₂` (agreeing
with `k₂`), and `c`-from-`b₁` (agreeing with `k₁`).

| step | entry        | signers  |
|------|--------------|----------|
| A    | a₁           | k₁, k₃   |
| A    | a₂           | k₂       |
| B    | b₁ (from a₁) | k₁       |
| B    | b₂ (from a₂) | k₂, k₃   |
| C    | c (from b₁)  | k₁, k₃   |
| C    | c (from b₂)  | k₂       |

Every step has all three signers, so checking each step in isolation would
wrongly accept. Under `Threshold(3, [k₁, k₂, k₃])`, `{k₁, k₂}` is an untrusted
set; removing it leaves only `{k₃}`, whose entries (`a₁`, `b₂` from `a₂`, and
`c` from `b₁`) do not link together. Verification fails under
`Threshold(3, …)`.

Under `Threshold(2, [k₁, k₂, k₃])`, the largest untrusted sets are `{k₁}`,
`{k₂}`, and `{k₃}`. Removing `{k₁}` leaves `k₂`'s complete chain; removing
`{k₂}` leaves `k₁`'s complete chain; removing `{k₃}` leaves both. Verification
succeeds.

### Example 2: Single-key criss-cross

Chain `F → A → B`, model `Threshold(2, [k₁, k₂])`. Key `k₁` is compromised;
`k₂` is honest, builds `A(F) → a_good`, and also happens to substitute `k₁`'s
poisoned `a_evil` when building `B`, faithfully producing and signing
`B(a_evil) → b_evil`. Compromised `k₁` tells two lies: `A(F) → a_evil` and
`B(a_good) → b_evil`.

| step | Path 1 (`a_good`)                    | Path 2 (`a_evil`)                     |
|------|--------------------------------------|---------------------------------------|
| A    | `k₂`: `A(F) → a_good` (honest)       | **`k₁`: `A(F) → a_evil` (lie)**       |
| B    | **`k₁`: `B(a_good) → b_evil` (lie)** | `k₂`: `B(a_evil) → b_evil` (honest)   |

Every step has both `{k₁, k₂}`, and the two paths even use different signers
at each step. Yet `{k₁}` is an untrusted set; removing `k₁` leaves `k₂` with
`A(F) → a_good` and `B(a_evil) → b_evil`, which do not link. Verification
fails.

The same holds for a sibling criss-cross on a branching DAG (`C` depending on
both `A` and `B`, where honest `k₂` builds `C(a_good, b_evil) → c_evil` and
`C(a_evil, b_good) → c_evil`): because both inputs of the *same* rdrv must be
grounded together, removing `k₁` leaves neither rdrv of `C` grounded under
`k₂` alone.

## Consequences

**A compromised key cannot multiply itself anywhere.** Removing an untrusted
key `k` removes all of `k`'s entries everywhere at once — across divergent
claims for one derivation, across sequential steps in a chain, and across
sibling dependencies of a DAG.

**Intermediate divergence is admitted when it converges downstream.** In
`Threshold(2, [k₁, k₂])`, if `k₁` builds `F → a₁ → b` and `k₂` builds
`F → a₂ → b`, removing `{k₁}` leaves `k₂`'s complete build and removing `{k₂}`
leaves `k₁`'s complete build. Both pass.

**Cross-linking is admitted when artifacts match.** In
`Threshold(2, [k₁, k₂, k₃])`, if `k₁, k₂` sign `A(F) → a` and `k₂, k₃` sign
`B(a) → b`, removing `{k₂}` still leaves `k₁`'s `A(F) → a` linked to `k₃`'s
`B(a) → b` through the shared content hash `a`. Builders do not need to build
upstream dependencies themselves as long as their artifacts agree bitwise.

**Mixed-arity ORs compose naturally.** In
`Threshold(1, [Key(k₁), Threshold(2, [Key(k₂), Key(k₃)])])`, `k₁` alone is
trusted, while `{k₂}` alone and `{k₃}` alone are untrusted. A build where `k₁`
signs `A(F) → a` and `{k₂, k₃}` sign `B(a) → b` verifies: removing `{k₂}`
leaves `k₁` linked to `k₃` at `a`, and removing `{k₃}` leaves `k₁` linked to
`k₂` at `a`.

**Build-step boundaries behave consistently.** Merging a chain of steps into
one opaque step never accepts something the split graph rejected (in both
worked examples above, merging the steps gives the exact same verdict).
Splitting a step never breaks a valid build, and can make verification succeed
when two honest builders split the work and meet at a bitwise-identical
intermediate artifact (early cutoff).

**FODs need no signatures; non-FOD leaves do.** An FOD's output is known by
hash and always grounds a build. A non-FOD leaf (a derivation with no
derivation inputs) still needs signatures from enough surviving signers, just
like any other derivation.

## Legacy signers

A *legacy signer* produces a *nix legacy signature*, which is conceptually a
provenance log entry keyed by an *unresolved input hash* rather than a
*resolved input hash*. The legacy signer takes responsibility for however the
underlying *trustfully-resolved derivation* was resolved, including its
dependencies.

In a grounded build, a legacy-signed entry terminates the check at that step:
its upstream dependencies do not need to be grounded.

Legacy signers are permitted only as direct children of an outermost
`Threshold(1, […])` in the trust model — a flat OR at the very top, read as
"trust this legacy signer's word for the whole chain, OR satisfy the stricter
sub-model below." Because `{k_legacy}` satisfies the trust model on its own, a
legacy key is never part of an untrusted set (it stays in every surviving set
`H`).

Under `Threshold(1, [KeyLegacy(k_cache), Threshold(2, [Key(k₁), Key(k₂)])])`:

- **Legitimate hybrid build:** `k_cache` signs `A → a_good`, and both `k₁` and
  `k₂` build `B(a_good) → b`. Removing `{k₁}` leaves `{k_cache, k₂}` (linked
  at `a_good`, ending at `k_cache`); removing `{k₂}` leaves `{k_cache, k₁}`.
  Verification succeeds.
- **Criss-cross with a legacy cache:** `k_cache` signs `A → a_good`,
  compromised `k₁` lies `A(F) → a_evil` and `B(a_good) → b_evil`, and honest
  `k₂` substitutes `a_evil` and signs `B(a_evil) → b_evil`. Removing untrusted
  `{k₁}` leaves `{k_cache, k₂}`, where `k_cache`'s `a_good` does not link to
  `k₂`'s `B(a_evil) → b_evil`. Verification fails.

The same key may appear in both a `KeyLegacy` leaf and a `Key` leaf in the
stricter sub-model so a signer can migrate without switching keys. While
`KeyLegacy(k)` is present at the top level, `{k}` is trusted on its own; once
`KeyLegacy(k)` is removed, only the stricter sub-model remains.

## Implementation

`laut-verify/src/verifier.rs` implements the rule directly:

1. **Compute minimal surviving key sets.** Starting from the validated trust
   model, recursively compute the inclusion-minimal key bitmasks `H` that must
   survive (replacing `Threshold(t, n)` with picking `n − t + 1` children and
   dropping supersets). Validation caps the number of minimal sets at
   `MAX_HONEST_SETS` (4096) so pathological mid-range thresholds like 10-of-20
   fail fast during config validation rather than at verify time. Before
   searching, each `H` is intersected with the keys that actually appear in
   `Facts` and subsumed supersets are dropped.
2. **Check groundedness per surviving set.** For each remaining `H`, run a
   single memoised reachability pass `supports_under(udrv, subset, H)` from
   `(D, S)` (with a false-on-entry memo guard so malformed cyclic inputs
   terminate). Each pass is linear in the reachable `(udrv, subset)` graph.
3. **Verdict and diagnostics.** Verification succeeds iff every `H` grounds
   `(D, S)`. If any `H` fails, verification stops and reports the concrete
   untrusted key set `K \ H` whose removal broke the build, along with the
   `(udrv, subset)` nodes where groundedness failed.
