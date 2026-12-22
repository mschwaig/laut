# Checking synthetic output hashing against the same IA bytes

The [draft output specification](synthetic-output-hashing.md) defines the
candidate rules independently and lists their implementation obligations.

These checks exercise the same source-aware walker used for signing and
verification. Only the experimental `.#nix-seeded` package includes the
[Nix self-reference position patch](../nix/rewriting-sink-positions.patch).
The checks compare identities, not signatures. Evidence from synthetic IA
and native CA builds remains distinct.

The historical [experiment plan](https://github.com/mschwaig/laut/blob/f636b10/docs/ia-ca-equivalence-plan.md)
and [runbook](https://github.com/mschwaig/laut/blob/f636b10/docs/ia-ca-experiments.md)
describe a separate bootstrap experiment with different targets and trace
formats. Use the commands below for this branch.

## Handling discrepancies and deciding when to version

The discrepancies observed so far have specific, cheaply testable causes.
For each new one, keep a minimal counterexample, record affected releases and
claims, and make the regression part of release testing. Coordinate signer and
verifier upgrades and reissue affected traces; if verifiers cannot distinguish
affected claims, exclude the suspect evidence until it can be checked again.

A fix can retain [`synthetic-ia/v1`](slsa-provenance-v1.md#input-addressed-derivations) if it
restores a documented rule and verifiers can reject incorrect old claims.
If the rule changes, or old and corrected claims need distinct interpretations,
use a new signed build type and require verifiers to distinguish them. A binary
version bump alone does not change what a signed claim means.

Agreement with Nix's converter is differential evidence, not proof that either
implementation is correct. Specify the rules independently (which references
count, which bytes change, and how self-reference positions enter the hash),
then check each implementation against those rules. For example, whether a
filename contributes a reference is a separate question from whether its bytes
are rewritten.

## Fast check (Linux, from repository root)

```sh
nix develop -c cargo build --locked -p laut-sign --examples
nix shell nixpkgs#python3 nixpkgs#bubblewrap -c python3 vm-tests/hello-rewrite.py
```

The script obtains GNU hello from `nixpkgs-under-test` and builds two tiny
IA graphs. For each closure, the patched Nix CLI independently converts the
actual outputs with `nix store make-content-addressed` into a temporary store.
The Rust example reads the original stored ATerms using laut's parser,
constructs the production `Walker`, and requests `root_result` for each path.
Nix supplies the list of roots to test, **not** the walker's reference sets.
The check compares the path, NAR SHA-256 and size against Nix. For castore it
compares the predicted entry with a direct ingestion of the materialized
Nix result using the same snix library. The final executable runs with only
the converted store mounted. No VM or bootstrap compiler rebuild is needed.

Results on x86_64-linux:

* 5/5 paths match: hello 2.12.1, glibc, libgcc, libidn2, libunistring.
  `/nix/store/9bwryidal9q3g91cjm6xschfn4ikd82q-hello-2.12.1` becomes
  `/nix/store/01m3g4wj6zff2pf6n7bqq5zl8r69rbcw-hello-2.12.1`;
  234680 NAR bytes, SHA-256
  `df8a6ef13a2d335c94f89a735cec580c906802ce355aa169e78cbf1a2004d239`.
  The converted executable prints `Hello, world!`.
* 4/4 outputs match per seed, including an executable file, zeros around
  a 64 KiB boundary, adjacent references, shared dependencies, sibling outputs,
  and symlinks to self and another output. Three identities agree across
  seeds. The root intentionally embeds half of its IA hash: both implementations
  preserve the fragment and agree within each trial despite different roots.

This checks runtime output identities, not normalized input hashes, the entire
build-time closure, or authentication. A separate CA build can legitimately
produce different bytes. Also, Nix's whole-closure conversion can readdress
source and fixed-output paths that laut deliberately preserves. Do not treat
it as an unconditional oracle for graphs with such runtime boundaries.

## Conversion matrix

```sh
nix shell nixpkgs#python3 -c python3 vm-tests/hello-rewrite.py --conversion
```

These eight tiny IA builds compare the model with `nix store
make-content-addressed` at `40ab933` with the self-position patch. The three
bare cases check **predicted differences**, not equality. They verify the
converter's actual bytes and registered references, and compare laut's NAR
hash with `nix hash path` on a separately constructed file or symlink.

| Occurrence | Nix conversion | Synthetic model |
|---|---|---|
| External hash only in child basename | Keep name, commit to converted dependency | Same |
| Self hash in file name | Replace hash | Same |
| Self hash in directory name and nested file data | Replace both | Same |
| Absolute dependency path in file | Replace path | Same |
| Absolute dependency path in link target | Replace path | Same |
| Bare dependency hash in file | Keep bytes, change reference | Replace hash, change reference |
| Bare dependency hash in link target | Keep bytes, change reference | Replace hash, change reference |
| Bare dependency hash followed by 31 bytes of self | Keep bytes, change reference | Substitute once, no self edge |

This follows from three different operations in the pinned Nix sources:

1. [Registration](https://github.com/mschwaig/nix/blob/40ab933003b7f0bc9fd9270fd95aca2d2dc34c24/src/libstore/path-references.cc#L48)
   scans candidate hashes in the NAR. Its directory entries include names.
2. [Conversion](https://github.com/mschwaig/nix/blob/40ab933003b7f0bc9fd9270fd95aca2d2dc34c24/src/libstore/make-content-addressed.cc#L23)
   reads registered references and rewrites **absolute paths** for external
   dependencies. It remaps the reference set even if no path matched. An
   absolute path cannot occur inside one child name because `/` is forbidden.
3. Conversion masks and replaces the **bare self hash** throughout the NAR.
   [Native CA builds](https://github.com/mschwaig/nix/blob/40ab933003b7f0bc9fd9270fd95aca2d2dc34c24/src/libstore/unix/build/derivation-builder.cc#L1358)
   also hash modulo self positions and apply the final self rewrite to a dump.

The converter therefore cannot be a universal oracle for our hash-based
external substitution. The bare cases are informative even though the
dependency remains in both reference sets. Changing laut to full-path matching
would change the draft contract; these cases alone do not justify that.

For the bare fixtures the original hash is `n19bdr730l2p2dj0m31i3c6h5585q1gv`.
Both fingerprints include exactly the same reference,
`/nix/store/jvsvzcn0hn8c41k39p3qgwas6wbmmjfz-filename-leaf`. Framing the
original versus converted 32 ASCII bytes as the complete file contents or
symlink target using the [NAR rules](synthetic-output-hashing.md#canonical-bytes)
gives the following independently calculated hash parts, matching each tool:

| Output name | Original bytes (Nix conversion) | Converted bytes (laut) |
|---|---|---|
| `bare-file` | `f373yk15pamyw6a2cy51j6ja4lw0na0m` | `zcqvm9n7gdsj41wgjxdmv9xqip7047dy` |
| `bare-link` | `4bj0xkgbnd1xcm1slpnicnsv97s906ms` | `67fw9xqz49pnvrrii5w4gh2x3kc9xd57` |

### A self match created by substitution

The `crossing` case evaluates seed variants until the IA output hash starts
with `z`, the last digit of the converted leaf hash. It builds only the first
match. The entire non-executable regular file consists of the leaf's bare IA
hash followed by **all but the first digit** of the output's own IA hash:

```text
original:    n19bdr730l2p2dj0m31i3c6h5585q1gv25wxa5r1qn5rzzmqjjd9rd6n7vdh5ha
substituted: jvsvzcn0hn8c41k39p3qgwas6wbmmjfz25wxa5r1qn5rzzmqjjd9rd6n7vdh5ha
                                            ^ first digit of a newly formed self match
```

The IA root hash `z25wxa5r1qn5rzzmqjjd9rd6n7vdh5ha` is absent from the
original file. A match appears at payload offset 31 **only after** substitution.
This requires agreement of a single character, not a store hash collision.

The 63 bytes start at NAR offset 96. Independent regular-file framing gives
176 bytes including padding. All three computations below use the converted
leaf in the reference set and the same output name `crossing`.

| Calculation | Path hash | Final NAR SHA-256 prefix |
|---|---|---|
| Nix conversion, preserves bare hash | `33g8glcsx55jd1cgg1x2pvgf5jj69mgq` | `939b2db69d2a` |
| Old laut, rescan after substitution | `nkj70k4847477jvppq1qh5zk6l16hd29` | `d25d739c28e4` |
| Original-site model and corrected laut | `7k7xwxfh7jb010wxkil9lp78drmr257d` | `d25d739c28e4` |

The middle path is reproduced by masking `[127,159)`, appending `|127`,
and adding `:self` to the type. Its second pass never made that substitution:
it matched the original bytes. Comparing final NARs alone would miss the bug.
The regression checks both expected path hashes and hashes a separately
constructed model file. `only_original_self_matches_are_masked` also checks
directly introduced and boundary-spanning matches with and without genuine
self occurrences, using fixed answers independent of Nix.

## Filename-only regression

```sh
nix shell nixpkgs#python3 -c python3 vm-tests/hello-rewrite.py --filename
```

The only occurrence of the dependency hash is the basename of an empty
file. Nix registers the dependency and its conversion records the rewritten
leaf as a reference, even though the filename itself stays unchanged.
`diffoscope` found only host filesystem metadata differences. Both NARs have
320 bytes and SHA-256 `c59f6497f0976be783669085a4a58c00238518b10f8ef7f94f578844377b8c27`.
The old snix scan of blobs and symlink targets missed the directory entry name.
The resulting store hash is `cw5vh4jygay60kcg0hfkrm4cq0n9vn2g` instead of
`jry2l1qrjck9idf4m9ii98271z3rv7jf`. The control feeds the same bytes to
`ca_identity_probe` with and without the one rewritten reference; the former
reproduces Nix and the latter reproduces laut. Keep this check strict.

### Snix corrections

The [filename correction](https://github.com/mschwaig/snix/commit/ff15027680d49d827c336bf5a4036741bb51393f)
scans child basenames as raw bytes, excluding the external root name. Pass 1
already masked self in the entire NAR. Pass 2 now substitutes self in child
names when constructing the final tree. Renames that would reorder siblings
or duplicate a name are rejected. Tests include non-UTF-8 names and nested
directories. The [streaming fix](https://github.com/mschwaig/snix/commit/9146e01f7)
also prevents a replacement's suffix from forming a second match with the
next input chunk. All 99 medium records replayed unchanged; the five hello
and eight seeded identities remained byte-for-byte identical in the reports.

This research branch has not assigned a new build-type version. The corrections
can affect claims beyond those samples. Before deployment, review admission of
older claims per the versioning policy above, including dependencies for which
a verifier does not have the bytes to recompute an identity.

## Medium checkpoint replay

```sh
nix shell nixpkgs#python3 nixpkgs#bubblewrap nixpkgs#xz -c python3 vm-tests/replay-outputs.py \
  /nix/store/ij3fmlcxrfrmim11vaqskskqsxjxyn40-vm-test-run-laut-medium-equivalence-ia-sign \
  /nix/store/5basbr9hnp3mmh39aw0k3wfzk6zyh2mq-laut-medium-equivalence-outputs
```

Requires the historical local artifacts (the second directory was retained
from a failed gate, not a substitutable output). These reports predate the
[`snix-castore-entry-tvl-cl12216`](known-schemes/snix-castore-entry-tvl-cl12216.md)
identifier and use `snix-castore-entry`. The script compares both
builders' records, restores each needed IA NAR once, checks re-dumped hashes,
and runs the walker in a private mount namespace. All 99 synthetic path/NAR
hash/castore triples reproduce. As before, 94 agree with the historical native
CA claims. Five differ: glibc bin/dev/out, binutils-patchelfed-ld and its
wrapper. This is a replay, not a fresh signing run or signature validation.

The separate `small-ca-oracle` VM and `nix-seeded-store` checks also passed:

```sh
nix build --no-link .#checks.x86_64-linux.{small-ca-oracle,nix-seeded-store}
```
