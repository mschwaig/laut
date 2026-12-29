# Synthetic IA output identity

**Question.** Given an IA output tree and its declared reference universe,
what identity should a signer and a verifier compute from those same bytes?
These rules define the `resolvedOutput` in an [IA statement](slsa-provenance-v1.md#the-resolved-object)
independently of Nix and snix.

The result is a synthetic store path, its full fingerprint digest, the SHA-256 and size of a rewritten NAR,
and the castore entry for the same rewritten tree. It says nothing about what
another build would produce. In particular a compiler may have embedded part
of a temporary path in an instruction. Those bytes are ordinary data.

The [resolved derivation digest](synthetic-input-hashing.md) is a separate consumer
of these identities. This argument does not establish ATerm normalization,
the completeness of a particular derivation reader, or signature authenticity.

## Inputs and domain

* A store path is `/nix/store/` followed by a 32-byte ASCII hash, `-`, and a
  valid store name. Write `h(p)` for the 32 bytes, not the whole path.
* The candidate set consists of declared source paths and concrete output
  paths in the recursive IA derivation inventory, including the requested
  outputs. The same hash must not designate two different candidate paths.
* A fixed-output path or a source without an ordinary producer is a boundary:
  its assigned path is itself. A known ordinary output remains ordinary even
  if another derivation lists it as a source. An unused candidate contributes
  no reference. No build-time dependency is a runtime reference merely because
  it was used in a build.
* For each reachable ordinary path `p`, take one immutable tree `T(p)`.
  A regular file has bytes and one executable bit (owner execute); a symlink
  has raw target bytes and is never followed; a directory maps raw component
  names to children. No root basename, mtime, ownership, or inode numbers are
  part of the tree. Hard links are represented by their contents at each name.

The domain here is finite. After removing self edges, the discovered graph
must be acyclic. Mutual references, ambiguous hash-to-path mappings, missing
reachable trees, and unsupported filesystem nodes have no defined result.
Implementations should report them, not invent identities. This is a
precondition of the argument, not a claim that current code detects them all.

## Reference discovery and substitution are separate

Inspect **each** regular file's bytes, symlink target, and child basename
independently. Match candidate hashes at arbitrary byte offsets; neither a
`/nix/store/` prefix nor a delimiter is required. Consume matches left to
right, advancing 32 bytes on a match and one otherwise. Never join unrelated
fields. Splitting one field across I/O buffers must not change its matches.
The output's own location in its parent directory is not a child basename.

For `p`, let `D(p)` be the **set** of matched paths other than `p`. Multiplicity
and occurrence order are irrelevant to the set, but every occurrence still
matters to the bytes. A dependency found only in a child name contributes to
`D(p)`. Preserve external hashes in names. For self references, the modulo
hash commits to positions throughout the NAR, including child names. These
positions must therefore also receive the final self hash. See the
[conversion matrix](ia-rewrite.md#conversion-matrix).

Use **only file bytes and symlink targets** for external substitution. Compute
matches on the original fields, then replace all non-self matches `h(q)` by
`h(P(q))`, where `P` is the path assigned below. Do not rescan replacements.
Call the resulting tree `U`. Record self matches from that same selection
in original file and target fields. In child names, the only substitution
rule is self, so select its sites on the original name independently of the
discovery of external references. Require that final
self substitution preserves strict byte ordering among siblings. A collision
or order reversal has no valid result: sorting again would move the positions
to which the modulo hash committed.

## Canonical bytes

`F(b)` is the unsigned 64-bit little-endian byte length of `b`, then `b`, then
the minimum number of zero bytes to reach an 8-byte boundary. In the grammar
below **each quoted token and each variable byte string is framed** with `F`.
Spaces and line breaks between tokens are not serialized. Brackets mean an
optional group and `*` means repetition.

```text
NAR       = "nix-archive-1" node
regular   = "(" "type" "regular" ["executable" ""] "contents" bytes ")"
symlink   = "(" "type" "symlink" "target" targetBytes ")"
directory = "(" "type" "directory" ("entry" "(" "name" name "node" node ")")* ")"
node      = regular | symlink | directory
```

Include the optional group exactly when executable. Order children by unsigned
lexicographic comparison of raw names. No compression is involved.

## Pass 1: assign the path

Visit dependencies before consumers. For an ordinary `p`:

1. Form `R = sorted(unique(P(q) for q in D(p)))` using the **final absolute
   path bytes**. Sorting before substitution is not equivalent.
2. Let `B = NAR(U)`. Translate the recorded self matches to increasing,
   zero-based byte offsets `i` in `B`, including all framing. Replace each
   corresponding 32-byte span by 32 binary zeros, obtaining `M`.
3. `d = SHA256(M || concat("|" || decimal(i)))`. Each offset is unsigned
   ASCII decimal with no leading zeroes. There is no suffix for an empty list.
4. Form `type = "source" || concat(":" || r for r in R)` and append `":self"`
   iff the offset list is nonempty. Hash the following unframed bytes without
   a terminating newline or NUL:

   ```text
   type || ":sha256:" || lowercase_hex(d) || ":/nix/store:" || name(p)
   ```

5. Report this SHA-256 digest `H` as `nix-store-fingerprint-sha256`. Fold
   it into 20 initially zero bytes `c` by XORing
   `H[j]` into `c[j mod 20]` for `j = 0..31`. Interpret `c` as a little-endian
   unsigned integer. Print its 32 base-32 digits most significant first, with
   alphabet `0123456789abcdfghijklmnpqrsvwxyz`, including leading zeroes.
   `P(p)` is the original store path with these digits as its hash.

## Pass 2: describe the final tree

Replace the recorded self spans in `U` by `h(P(p))`, producing `V`. Return
`P(p)`, `SHA256(NAR(V))`, the byte length of `NAR(V)`, and the castore entry
obtained by ordinary ingestion of `V` with an empty root name. The
[castore encoding](known-schemes/snix-castore-entry-tvl-cl12216.md)
is an external primitive here; its correctness needs separate evidence.
Neither the masked digest nor its offset suffix is the reported NAR hash.

## What follows, and what still needs checking

**Uniqueness and termination.** Assign height zero to boundaries and ordinary
leaves, and one plus the maximum dependency height otherwise. Boundaries are
fixed; leaves need no other assigned paths. Inductively every external
replacement and every member of `R` is fixed at smaller height. All replacements
preserve length, so framing and offsets stay fixed. Masking removes the need to
know the final self hash before computing it. The ordering check is then a
deterministic predicate on the assigned hash. Thus successful passes have unique
results at this height, independent of traversal order or memoization. This is
determinism, not injectivity or collision resistance.

**What a masked hash commits to.** Given `M` and the offset list, inserting
the final hash at those offsets reconstructs the final NAR. A genuine run of
zero bytes is not an instruction to substitute. Compare vectors A–C below.
This reconstruction assumes the list is available separately; it does not
claim that SHA-256 can be inverted or that an arbitrary suffix is self-delimiting.

**Two-pass consistency.** Fix one immutable input tree and one resolution.
For a file or target, mark the original disjoint 32-byte matches. Restricting
the candidate set to discovered references plus self cannot change that
selection: the first winning match remains available, removing other candidates
cannot create an earlier one, and the same argument applies after each match.
For a name both passes use just the self rule. Replacements have equal width,
so the two transformations preserve every length and every padding field.
Provided the sibling order check succeeds, the final NAR and the masked NAR
therefore agree everywhere except at the marked self sites. At those sites
one contains the assigned hash and the other contains zeros. This is a statement
about **original sites**, not about finding the same byte strings in the result.

In [snix pass 1](https://github.com/mschwaig/snix/commit/0c2bbdcd6) the NAR
writer records the ranges of names, targets and whole file contents while
serializing the original tree. The matcher applies external replacements and
self masking together within each range, recording absolute offsets. Pass 2
matches the original filesystem fields during ingestion instead, inserting the
final self hash. This also avoids representing a masked symlink target with
NUL bytes in castore. Rescanning after external substitution was **not**
equivalent: see the [63-byte counterexample](ia-rewrite.md#a-self-match-created-by-substitution).

**Implementation obligations.** Show that candidate construction agrees at
both ends, scanning and rewriting implement the same field-local selection,
and serialization and fingerprinting equal the rules above. Neither the pinned
snix code nor Nix's converter is assumed correct by definition. Matching test
results are finite evidence for the obligations, not a proof of either program.

**Streaming invariant for equal-width substitutions.** After each fill with
`n` bytes, let `e` be the exclusive end of the last accepted match (zero if
none). Emit through `max(e, n - 31, 0)` for 32-byte needles, or all bytes at
EOF. No future match can start before `e` under left-to-right non-overlapping
semantics. Every start before `n - 31` already has 32 available bytes. The
retained suffix therefore contains every still-possible start and no rewritten
bytes. Induction on fills gives the same substitutions as a single scan,
provided the matcher itself implements those semantics. Partial consumers
must drain the emitted prefix before the suffix is scanned again. Holding
back exactly 31 bytes *after rewriting* violates the invariant: the final 31
replacement bytes plus the next input byte can form a new needle.
The same bound applies to discovery without rewriting. For example, with
needles `a` repeated 32 times and `a` repeated 31 times followed by `b`, the
input `a` repeated 32 times followed by `b` contains only the first selected
match. Restarting discovery inside it after a 32-byte read would add a second,
overlapping reference. The [scanner correction](https://github.com/mschwaig/snix/commit/f36659749)
retains only the unmatched suffix, regardless of how the input is chunked.

## Independently framed regular-file vectors

`[x]32` below means 32 copies of ASCII `x`; `Z` means 32 binary zero bytes.
Use non-executable files. The NAR starts with five framed tokens through
`"contents"` (88 bytes), then the 8-byte content length. The payload therefore
starts at offset 96. Append padding and `F(")")`. These vectors were computed
from that framing with SHA-256 and integer arithmetic, without Nix or snix.

Let the root be `/nix/store/[2]32-result`, the leaf `/nix/store/[0]32-dep`,
and the source `/nix/store/[1]32-script`. In D separate the three fields with
one ASCII space each. The leaf sorts before the source initially but after it
in `R`.

| Name | Original payload | Offset suffix | NAR bytes | Assigned hash |
|---|---|---|---:|---|
| dep | `leaf` | empty | 120 | `gaj0y7w1fjq8ijd41f0n0j9zcxhvar50` |
| result A | `[2]32 Z [2]32` (no spaces) | `\|96\|160` | 208 | `gvsy5mhxwj6g7qacnf8b37npz7ycwa6p` |
| result B | `[2]32 [2]32 Z` (no spaces) | `\|96\|128` | 208 | `dz9g5mkpl04w07chwyh6222n04lkbapi` |
| result C | `ZZZ` | empty | 208 | `jmn5r544k1mhbhg88qzb7dq67ngmc75g` |
| result D | `leafPath sourcePath [2]32` | `\|195` | 248 | `3fc5v3w2bnlsg72v42jj90s6scxggsj7` |

The [Rust regression](../laut-sign/src/ia_closure.rs) checks the path and
final NAR vectors with `cargo test -p laut-sign independent_regular_file_vectors`.
It uses temporary files and a precomputed leaf memo entry; the [closure
experiment](ia-rewrite.md) exercises the complete walker on real store paths.

### Directory vector: one empty file named after its output

For the `self-filename` case the only child is a non-executable empty file
named `<32-byte IA hash>-self-filename`. Frame the following sequence with
`F` above; `child` is the raw basename, not a whole path:

```text
"nix-archive-1" "(" "type" "directory" "entry" "(" "name" child "node"
"(" "type" "regular" "contents" "" ")" ")" ")"
```

The first seven frames occupy 128 bytes. The child's length field is 8
bytes, so mask bytes `[136,168)` of the 320-byte NAR and append `|136`.
The digest is `ec9801715913259cf15ef8e12ca9ea3ec0bc8a4ed2fc1c7f64f79e18578ddd37`.
With type `source:self` and name `self-filename` the hash part is
`q29wr3a1207pn83ch3ri260wxb7qcf33`. Put these digits into the masked span
and hash the NAR **without** the suffix. The answer is
`dac7b9d6ba5f4120bbaf3a6e984f00449593fbe3cf902fd90ed52fbc06455a39`.
`hello-rewrite.py --conversion` checks these independent constants as well
as Nix's materialized result. The old second pass instead hashed the old
child name despite computing the correct store path in the first pass.
