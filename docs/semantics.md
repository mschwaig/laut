# Verification Semantics

This document defines what it means to verify a *derivation output* under a
*trust model*. Italicised terms are defined in the
[project glossary](../README.md#glossary); when in doubt, look there first.

The core idea is simple: a *trust model* says which sets of *signers* you
trust to vouch for a build together; any set of signers that does **not**
satisfy the trust model is a set whose compromise you want to survive.
Verification succeeds if and only if, no matter which untrusted set of signers
you throw away, the remaining (honest) signers still give you a complete,
linked build from *FOD* inputs to the target.

## Setup

An *unresolved derivation* (*udrv*) describes one build step and its
dependencies on other derivations. *Dependency resolution* turns a udrv into a
*resolved derivation* (*rdrv*) by replacing each dependency on another udrv's
*derivation outputs* with specific *content hashes*. Executing that rdrv
produces an *output map* — a map from each of the derivation's output names
(such as `out`, `dev`, or `man`) to the *content hash* that was produced.

A *provenance log entry* is signed by one *signer* (*builder*) and records:
- the *resolved input hash* identifying a specific rdrv (which fixes the exact
  *content hash* of every dependency it resolved), and
- the *output map* the signer claims that rdrv produced.

Concretely, for a package `app` that depends on both `out` and `dev` of `lib`
and produces `out` and `man`, a provenance log entry carries:

```yaml
udrv: app
resolved_inputs:
  lib: { out: "hash_lib_out", dev: "hash_lib_dev" }
output_map:
  out: "hash_app_out"
  man: "hash_app_man"
signer: alice
```

The same rdrv may have multiple provenance log entries (one per signer), and a
signer may even sign multiple entries for the same rdrv with different output
maps (disagreeing with itself across rebuilds).

An entry is a statement about a bitwise input/output relation and nothing
more. It does not matter how the builder obtained its inputs — built locally,
substituted from a cache, or otherwise. This lets *verifiers* evaluate trust
models the builders never heard of, and lets entries from different builders
compose wherever their content hashes agree (early cutoff). It also means an
honest builder may sometimes execute a build step on an untrusted substituted
input; verification must stay sound even when that happens.

A **verification target** asks whether a specific `target` udrv can produce
some `expected_outputs` — a partial output map listing only the derivation
outputs the verifier cares about:

```yaml
target: app
expected_outputs:
  out: "hash_app_out"   # `man` is omitted, so disagreements on `man` are ignored
```

## Trust models

Anybody can publish signatures. The verifier chooses which signing keys
to consider. This lets us avoid the [Sybil problem](https://www.microsoft.com/en-us/research/publication/the-sybil-attack/):
if I require agreement between three builders, I don't want you to be
able to satisfy that requirement by generating three keys.

When I choose the keys for my trust model, it's up to me to decide which
builders I consider sufficiently independent of one another.

A *trust model* is a threshold tree, matching `TrustModel` in
`laut-verify/src/verifier.rs`:

- `Key(key)` — satisfied when `key` is in the signer set.
- `KeyLegacy(key)` — a *legacy signer*; see [Legacy signers](#legacy-signers).
- `Threshold(needed, [child_1, …, child_n])` — with `1 <= needed <= n`,
  satisfied when at least `needed` of its children are satisfied.

**Well-formedness.** Each key appears in at most one `Key` leaf and at most
one `KeyLegacy` leaf of the tree, so a single key can never be counted twice
toward a threshold. `KeyLegacy` leaves are only allowed as direct children of
an outermost `Threshold(1, […])` (see [Legacy signers](#legacy-signers)).

Given the keys appearing in the trust model:
- A set of keys is **trusted** if it satisfies the trust model.
- A set of keys is **untrusted** if it does **not** satisfy the trust model.

Adding more keys to a trusted set keeps it trusted, so adding more provenance
log entries can never turn a passing verification into a failing one.

Some canonical shapes, along with the largest untrusted (compromised) key sets
they tolerate:

- **Self-build only**: `Key(self)` — tolerates no compromised keys (`{}`);
  `{self}` must ground the build.
- **Trusted cache (legacy)**: `Threshold(1, [KeyLegacy(cache)])` — tolerates
  no compromised keys (`{}`); `{cache}` suffices.
- **Reproducibility, `k` of `n`**: `Threshold(k, [Key(alice), Key(bob), …])` —
  tolerates any `k − 1` compromised keys. With `k = n` (unanimous), every
  single signer must be able to ground the build on its own; with `k = 1`, any
  single signer (or linked combination) suffices.
- **Nested**: `Threshold(2, [Key(self), Threshold(1, [Key(cache_a), Key(cache_b)])])`
  ("I built it AND at least one trusted cache agrees") — tolerates `{self}`
  being compromised (leaving `{cache_a, cache_b}`) and tolerates
  `{cache_a, cache_b}` both being compromised (leaving `{self}`).

## Grounded builds

Fix a set of `honest` keys (a subset of the keys in the trust model). We say
`honest` gives a **grounded build** for `drv` producing `expected_outputs`
when:

- If `drv` is an *FOD*: `expected_outputs` matches `drv`'s known output map.
  (FODs are *leaf nodes* whose outputs are known by hash and need no
  signatures.)
- Otherwise: there is some provenance log entry for an rdrv of `drv`, signed
  by a key in `honest`, whose `output_map` agrees with `expected_outputs` on
  every listed output name, and either:
  - the signer is a `KeyLegacy` key in the trust model (which ends the check
    here — see [Legacy signers](#legacy-signers)), or
  - `drv` has no derivation dependencies (a non-FOD leaf, which has nothing
    left to resolve), or
  - for **every** dependency `dep` in that rdrv's `resolved_inputs`, `honest`
    also gives a grounded build for `dep` matching the hashes of all outputs
    listed for `dep` in that rdrv. Additional outputs are allowed.

Two details in that definition are load-bearing:

- **Output maps are atomic.** If an rdrv of `app` resolves `lib` to
  `{ out: "hash_lib_out", dev: "hash_lib_dev" }`, a single provenance log
  entry for `lib` must claim **both** hashes — you cannot take `out` from
  `alice`'s entry and `dev` from `bob`'s entry.
- **All dependencies of an rdrv must be grounded together.** If `app` depends
  on both `lib_a` and `lib_b`, both dependencies of the **same** rdrv of `app`
  must be grounded using `honest`. You cannot ground `lib_a` through one rdrv
  of `app` and `lib_b` through a different rdrv of `app`.

## Semantics

**Verification of `target` producing `expected_outputs` succeeds if and only
if, for every untrusted set of keys `compromised`, removing `compromised`
leaves a set of `honest` keys that gives a grounded build for `target`
producing `expected_outputs`.**

Why this is sound: suppose the signers that are actually compromised in
reality form an untrusted set. Because verification checks every untrusted
set, it checks that set in particular, so there exists a grounded build using
**only** honest signers. Every entry in that build is a truthful bitwise
execution of its rdrv, and every input to every entry is either an FOD, the
output of another honest entry in the same build, or a claim vouched for by an
honest legacy signer. Even if those honest builders substituted poisoned
inputs during **other** builds, none of those builds can link up once the
compromised signers are removed.

Because removing more keys can only make it harder to ground the target, we
only need to check the **largest** untrusted sets — equivalently, the
**smallest surviving (`honest`) sets**:

- For `Key(key)` or `KeyLegacy(key)`, `key` itself must survive: `[{key}]`.
- For `Threshold(needed, [child_1, …, child_n])`, a compromised set can
  satisfy at most `needed − 1` of the `n` children, so at least
  `n − needed + 1` children must remain honest (for example, in a 2-of-3
  threshold, at most 1 child can be compromised, so at least 2 must stay
  honest).

## Worked examples

### Example 1: Alternating reinforcement

Dependency chain `src → compiler → lib → app` (`src` is an FOD), trust model
`Threshold(3, [Key(alice), Key(bob), Key(carol)])`.

`alice` and `bob` each build the whole chain, getting different intermediate
hashes (`compiler_a, lib_a` vs. `compiler_b, lib_b`), and both converge on the
same final `{ out: app_out }`. `carol` co-signs `compiler_a` (with `alice`),
`lib_b` (with `bob`), and `app` built from `lib_a` (with `alice`):

| udrv       | resolved inputs        | output map             | signers      |
|------------|------------------------|------------------------|--------------|
| `compiler` | `src: src_out`         | `{ out: compiler_a }`  | alice, carol |
| `compiler` | `src: src_out`         | `{ out: compiler_b }`  | bob          |
| `lib`      | `compiler: compiler_a` | `{ out: lib_a }`       | alice        |
| `lib`      | `compiler: compiler_b` | `{ out: lib_b }`       | bob, carol   |
| `app`      | `lib: lib_a`           | `{ out: app_out }`     | alice, carol |
| `app`      | `lib: lib_b`           | `{ out: app_out }`     | bob          |

Every udrv has all three signers, so checking each udrv in isolation would
wrongly accept. Under `Threshold(3, [alice, bob, carol])`, `{alice, bob}` is
an untrusted set; removing it leaves `honest = {carol}`, whose entries
(`compiler_a`, `lib_b` from `compiler_b`, and `app` from `lib_a`) do not link
together. Verification fails under 3-of-3.

Under `Threshold(2, [alice, bob, carol])`, the largest untrusted sets are
`{alice}`, `{bob}`, and `{carol}`. Removing `{alice}` leaves `bob`'s complete
chain; removing `{bob}` leaves `alice`'s complete chain; removing `{carol}`
leaves both. Verification succeeds under 2-of-3.

### Example 2: Single-key criss-cross

Dependency chain `src → lib → app` (`src` is an FOD), trust model
`Threshold(2, [Key(alice), Key(bob)])`.

Suppose `alice` is compromised and `bob` is honest. `bob` builds `lib` from
`src` and gets `{ out: lib_good }`. Later (for example on another worker or
from a shared cache), `bob` substitutes `alice`'s backdoored `lib_evil` when
building `app`, faithfully executing `app` on `lib_evil` and signing
`{ out: app_evil }`. Compromised `alice` tells two lies: `lib(src) → lib_evil`
and `app(lib_good) → app_evil`.

| udrv  | Path 1 (`lib_good`)                                       | Path 2 (`lib_evil`)                                       |
|-------|-----------------------------------------------------------|-----------------------------------------------------------|
| `lib` | `bob`: `src → { out: lib_good }` (honest)                 | **`alice`: `src → { out: lib_evil }` (lie)**              |
| `app` | **`alice`: `lib: lib_good → { out: app_evil }` (lie)**    | `bob`: `lib: lib_evil → { out: app_evil }` (honest)       |

Every udrv has both `{alice, bob}`, and the two paths even use different
signers at each udrv. Yet `{alice}` is an untrusted set; removing `alice`
leaves `honest = {bob}`, who only signed `lib → { out: lib_good }` and
`app(lib: lib_evil) → { out: app_evil }`. Those two entries do not link, so
verification fails.

The same holds for a sibling criss-cross on a branching build (`app` depending
on both `lib_a` and `lib_b`, where honest `bob` builds
`app(lib_a: good_a, lib_b: evil_b) → { out: app_evil }` and
`app(lib_a: evil_a, lib_b: good_b) → { out: app_evil }`): because both
dependencies of the **same** rdrv must be grounded together, removing `alice`
leaves neither rdrv of `app` grounded under `{bob}` alone.

## Consequences

**A compromised key cannot multiply itself anywhere.** Removing an untrusted
key removes all of its entries everywhere at once — across divergent entries
for one udrv, across sequential build steps, and across sibling dependencies
of a branching build.

**Intermediate divergence is admitted when it converges downstream.** In
`Threshold(2, [Key(alice), Key(bob)])`, if `alice` builds
`src → lib_a → app_out` and `bob` builds `src → lib_b → app_out`, removing
`{alice}` leaves `bob`'s complete build and removing `{bob}` leaves `alice`'s
complete build. Both pass.

**Cross-linking is admitted when content hashes match.** In
`Threshold(2, [Key(alice), Key(bob), Key(carol)])`, if `alice` and `bob` sign
`lib(src) → { out: lib_out }` and `bob` and `carol` sign
`app(lib: lib_out) → { out: app_out }`, removing `{bob}` still leaves `alice`
at `lib` linked to `carol` at `app` through the shared hash `lib_out`.
Builders do not need to build upstream dependencies themselves as long as
their artifacts agree bitwise.

**Mixed-arity ORs compose naturally.** In
`Threshold(1, [Key(alice), Threshold(2, [Key(bob), Key(carol)])])`, `{alice}`
alone is trusted, while `{bob}` alone and `{carol}` alone are untrusted. A
build where `alice` signs `lib(src) → { out: lib_out }` and `{bob, carol}`
sign `app(lib: lib_out) → { out: app_out }` verifies: removing `{bob}` leaves
`alice` linked to `carol` at `lib_out`, and removing `{carol}` leaves `alice`
linked to `bob` at `lib_out`.

**Redrawing build-step boundaries behaves consistently.** Merging a chain of
steps into one opaque step never accepts something the split graph rejected
(in both worked examples above, merging the steps gives the same verdict).
Splitting a step never breaks a valid build, and can make verification succeed
when two honest builders split the work and meet at a bitwise-identical
intermediate artifact.

**FODs need no signatures; non-FOD leaves do.** An FOD's output is known by
hash and always grounds a build. A non-FOD derivation with no derivation
dependencies still needs signatures from enough honest signers, just like any
other derivation.

## Legacy signers

A *legacy signer* produces a *nix legacy signature*, which is conceptually a
provenance log entry keyed by an *unresolved input hash* rather than a
*resolved input hash*. The legacy signer takes responsibility for how the
derivation's dependencies were resolved.

In a grounded build, an entry signed by a legacy signer ends the check at that
udrv: its upstream dependencies do not need to be grounded.

Legacy signers are permitted only as direct children of an outermost
`Threshold(1, […])` in the trust model — a flat OR at the very top, read as
"trust this legacy signer's word for the whole chain, OR satisfy the stricter
sub-model below." Because `{cache}` satisfies the trust model on its own, a
legacy key is never part of an untrusted set (it stays in every `honest` set).

Under `Threshold(1, [KeyLegacy(cache), Threshold(2, [Key(alice), Key(bob)])])`:

- **Legitimate hybrid build:** `cache` signs `lib → { out: lib_good }`, and
  both `alice` and `bob` build `app(lib: lib_good) → { out: app_out }`.
  Removing `{alice}` leaves `{cache, bob}` (linked at `lib_good`, ending at
  `cache`); removing `{bob}` leaves `{cache, alice}`. Verification succeeds.
- **Criss-cross with a legacy cache:** `cache` signs `lib → { out: lib_good }`,
  compromised `alice` lies `lib(src) → { out: lib_evil }` and
  `app(lib: lib_good) → { out: app_evil }`, and honest `bob` substitutes
  `lib_evil` and signs `app(lib: lib_evil) → { out: app_evil }`. Removing
  untrusted `{alice}` leaves `{cache, bob}`, where `cache`'s `lib_good` does
  not link to `bob`'s `app(lib: lib_evil)`. Verification fails.

The abstract trust model permits the same key to appear once as `KeyLegacy`
and once as `Key` in a stricter sub-model. Both leaves represent one signer.
This allows a cache operator to retain an existing key during a migration if
its signature algorithm remains trusted and both formats support it. Removing
the `KeyLegacy` leaf then removes the shortcut while keeping the key in the
stricter sub-model.

Today's configuration cannot express that overlap: `key_legacy` uses Ed25519,
while `key` and `generated` use ML-DSA-65.

Nix signs the IA store path, NAR hash, size and
references. For a cache claim, one configured cache key must authenticate
all outputs requested from that derivation. Each runtime reference must
also be signed by a configured cache key: an IA reference alone does not
identify its contents. The verifier checks the local NARs and computes the
synthetic CA paths that downstream laut statements use. A missing cache
claim leaves the ordinary laut trace check in effect.

## Implementation

`laut-verify/src/verifier.rs` implements the rule directly:

1. **Compute minimal `honest` key sets.** Starting from the validated trust
   model, recursively compute the smallest key bitmasks that must stay honest
   (for `Threshold(needed, [child_1, …, child_n])`, pick `n − needed + 1`
   children and drop supersets). Validation caps the number of minimal sets at
   `MAX_HONEST_SETS` (4096) so pathological mid-range thresholds like 10-of-20
   fail fast during config validation rather than at verify time. Before
   searching, each set is restricted to keys that actually appear in `Facts`,
   dropping redundant supersets.
2. **Check groundedness per `honest` set.** For each remaining `honest` set,
   run a single memoised reachability pass `supports_under(udrv, subset, honest)`
   from the target (with a false-on-entry memo guard so malformed cyclic
   inputs terminate). Each pass is linear in the reachable `(udrv, subset)`
   graph.
3. **Verdict.** Verification succeeds if and only if every `honest` set
   grounds the target. A single failing set suffices to establish failure.
