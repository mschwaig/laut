# `nix-nar-local-sha256`

Two scripts may differ only in the path of their interpreter. We want to
compare the scripts, then follow the two interpreter references and compare
those objects separately. `subject[i].annotations.localContent` records
one digest per output. The [order of registered references](../slsa-provenance-v1.md#reference-order)
supplies the bindings.

## What enters the digest?

Start with the **original** NAR in both IA and CA builds. Use only the
registered direct references in `annotations.narinfo.references`, not all
paths available to the builder. The object's own path is eligible only if
it is a registered reference. Each hash part must identify a unique path,
including the output itself.

1. Visit child names, regular file contents and symlink targets in NAR
   order. Within each field, scan the original bytes left to right for the
   32 ASCII bytes of a registered store hash. Consume a whole match or
   advance one byte. Never match across fields or scan framing or padding.
2. Give self-references code 0. Number distinct external references 1, 2,
   … in order of first appearance across the entire object. Reuse a code
   on every later occurrence, even in another file. For instance `A B A`
   and `B A B` both give `1 2 1`, but `A B B` gives `1 2 2`.
3. Replace each matched hash by 32 binary zeroes, obtaining `M`. For each
   occurrence append two unsigned 64-bit little-endian integers to a byte
   string `E`: its zero-based offset in the original NAR, including framing,
   and its code. The offsets distinguish masked references from literal
   zero bytes. No placeholder text is reserved in files.
4. Compute `SHA256("nix-nar-local-sha256" || NUL || E || SHA256(M))`.
   The inner digest is 32 binary bytes. Encode the result as 64 lowercase
   hexadecimal digits in `localContent.digest.nix-nar-local-sha256`. With
   no registered references, `E` is empty and the inner digest is the
   existing NAR hash.

In the [paired builds](../slsa-provenance-v1.md#example), the regular file
contains `library=/nix/store/` followed by a hash, `-sample-lib` and LF.
The NAR is 176 bytes. Its only event is `(115, 1)` and both digests are
`3a9539b8f228259b6974532a2ec9499b0c8520a077cb5c27d6b539c9d1591df1`.

## How do we follow a reference?

For external code `n`, use `narinfo.references[n - 1]`. Stop before the
unmatched tail and optional final self-reference. The bindings are signed
but left out of the digest.

For example, if both builders print the interpreter path before the library
path, both give the interpreter code 1 and list it first, even if the
two sets of paths sort in opposite orders.

For native CA, look up the referenced path. For IA, also check
`resolvedOutput.referenceHashes[n - 1]` against the hash part of the
candidate's resolved output path. A `null` entry leaves only the original
path for matching. A source or fixed-output boundary may have no producer
statement.

`laut compare-outputs` follows paired slots when local digests agree. It
reports missing or ambiguous evidence rather than picking a cache entry by
order. It stops aligning slots if the local structure differs: inserting a
new reference at the start could renumber every subsequent reference.
Registered references with no match in the NAR are reported separately.

## Limits

- Store names, the store directory, executable bits and all other bytes
  outside matched hashes are significant. We retain NAR directory order.
  Renaming a hash-bearing child can change that order and the local digest.
- A bare hash is indistinguishable from an intentional pointer. Conversely,
  a transformed or partial path may leave a difference the scan cannot mask.
- A changed dependency can change generated code. A local difference tells
  us the change goes beyond the recognized references, not what caused it.
  Equal local digests don't establish that the bindings are interchangeable.
  Neither verification policy uses this annotation.
