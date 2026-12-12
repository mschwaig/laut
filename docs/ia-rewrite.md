# Checking synthetic output hashing against the same IA bytes

The [draft output specification](synthetic-output-hashing.md) defines the
candidate rules independently and lists their implementation obligations.

PR #38 base: `af732f6`. The port includes the Nix self-reference position
patch (`0c66b21`) in `.#nix-seeded` only, and the shared source-aware laut
walker (`dc47dd5`). The PR's trust model, trace DB and normal Nix package
are retained. The original comparison harness predates this PR's bundle
format; use its retained artifacts for replay rather than interpreting new
bundles as old ones.

## Handling discrepancies and deciding when to version

The discrepancies observed so far have specific, cheaply testable causes.
For each new one, keep a minimal counterexample, record affected releases and
claims, and make the regression part of release testing. Coordinate signer and
verifier upgrades and reissue affected traces; if verifiers cannot distinguish
affected claims, exclude the suspect evidence until it can be checked again.

A fix can retain [`synthetic-ia/v1`](slsa-provenance-v1.md#synthetic-ia) if it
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

## Filename-only counterexample (currently fails)

```sh
nix shell nixpkgs#python3 -c python3 vm-tests/hello-rewrite.py --filename
```

The only occurrence of the dependency hash is the basename of an empty
file. Nix registers the dependency and its conversion records the rewritten
leaf as a reference, even though the filename itself stays unchanged.
`diffoscope` found only host filesystem metadata differences. Both NARs have
320 bytes and SHA-256 `c59f6497f0976be783669085a4a58c00238518b10f8ef7f94f578844377b8c27`.
Laut's scan of blobs and symlink targets misses the directory entry name.
The resulting store hash is `cw5vh4jygay60kcg0hfkrm4cq0n9vn2g` instead of
`jry2l1qrjck9idf4m9ii98271z3rv7jf`. The control feeds the same bytes to
`ca_identity_probe` with and without the one rewritten reference; the former
reproduces Nix and the latter reproduces laut. Keep this check strict.

### Isolated snix experiment

The [candidate patch](../nix/experiment-snix-child-names.patch) against
`mschwaig/snix` at `95cd1ba7515d409edaf0dfb249f6cdf327f4c209` scans raw
child basenames at positive traversal depth. It does not rename entries or
include the external name of the output root. It is not applied by the flake.
In a disposable checkout with `nix-compat` and `laut-compat` pointing at the
patched local crates, the filename check passed. The five hello and eight
seeded identities were byte-for-byte unchanged in the JSON reports. A focused
control exercised non-UTF-8 names for files, symlinks and directories, and
excluded the root. This does not settle self hashes in child names.

To repeat, apply the patch with `git apply` in a checkout of that revision.
In a disposable laut checkout, replace the two workspace Git dependencies
with paths to `snix/nix-compat` and `snix/laut-compat` inside that checkout.
Build both examples without `--locked` there. From the original laut tree run
the two Python commands above with `--probe /path/to/disposable-laut/target/debug/examples/ia_replay`.

## Medium checkpoint replay

```sh
nix shell nixpkgs#python3 nixpkgs#bubblewrap nixpkgs#xz -c python3 vm-tests/replay-outputs.py \
  /nix/store/ij3fmlcxrfrmim11vaqskskqsxjxyn40-vm-test-run-laut-medium-equivalence-ia-sign \
  /nix/store/5basbr9hnp3mmh39aw0k3wfzk6zyh2mq-laut-medium-equivalence-outputs
```

Requires the historical local artifacts (the second directory is retained
from a failed gate, not a substitutable output). The script compares both
builders' records, restores each needed IA NAR once, checks re-dumped hashes,
and runs the walker in a private mount namespace. All 99 synthetic path/NAR
hash/castore triples reproduce. As before, 94 agree with the historical native
CA claims. Five differ: glibc bin/dev/out, binutils-patchelfed-ld and its
wrapper. This is a replay, not a fresh signing run or signature validation.

The separate `small-ca-oracle` VM and `nix-seeded-store` checks also passed:

```sh
nix build --no-link .#checks.x86_64-linux.{small-ca-oracle,nix-seeded-store}
```
