# How the VM tests work

Start with `local-ca` for a signing or verification change. It boots one
NixOS machine, builds two tiny dependency chains and checks laut against
Nix itself. Use the `small` tests to exercise the HTTP cache, two independent
builders and a separate verifier.

```sh
nix build -L .#checks.x86_64-linux.local-ca
nix build -L .#checks.x86_64-linux.small-ca-verify
nix build -L .#checks.x86_64-linux.small-ia-verify
nix build -L .#checks.x86_64-linux.debug-probe
```

These are `x86_64-linux` checks. The machine running the tests needs KVM.
Requesting a `-verify` check also builds its `-sign` and `-prebuild`
dependencies if needed.

## Why a successful round trip isn't enough

Suppose both sides start computing the same wrong resolved input hash.
The signer stores a trace under the wrong key, the verifier looks it up
under that key, and verification succeeds. Even two independent builders
could agree on the wrong answer: they run the same signer.

[`local-ca`](../vm-tests/local.nix) checks the answers separately. The
machine uses the NixOS modules with a generated host key and a SQLite trace
database. It builds `a` (writes `a`) and `b` (reads `a` and writes `a b`)
first as content-addressed (CA) and then as input-addressed (IA) derivations.
The dependency matters: `b`'s resolved derivation refers to `a`'s actual
output, whereas its evaluation-time derivation refers to `a`'s derivation.

For each native CA output the test records three values **without calling
laut**:

| Expected value | Source |
| --- | --- |
| Resolved input identity | Hash part of the `.drv` returned by `nix-store -q --deriver` on the built output |
| Output path | Result of `nix-build` |
| NAR hash | `nix-store -q --hash` on that path |

The builders use shell builtins and write only literal text. Neither output
embeds store paths, and both variants have the same build instructions.
For this particular graph, converting IA identities to synthetic CA should
therefore give the native CA answers. This is **not** an assumption that
arbitrary IA and CA builds are byte-identical.

The test driver checks all four traces. Python's `cryptography` verifies
each Ed25519 signature over the original JWS signing input with the host's
public key. The driver checks the database key, signed input identity,
addressing mode, output path and NAR hash against the expected results.
It then runs `laut verify` as an unprivileged user for both roots and checks
the reported output against Nix's CA output path.

### What gets corrupted, and when?

The test always asks laut to verify **`b`**, the target. To justify `b`,
laut must also find valid evidence for **`a`**, its dependency. Both builds
finish and all four signatures are checked before the negative test starts.

| Step | Evidence for `a` | Evidence for `b` | Expected `laut verify` result for `b` |
| --- | --- | --- | --- |
| 1. Verify both roots | CA and IA valid | CA and IA valid | Both succeed with Nix's expected output |
| 2. Change one character in the CA signature for `a` in SQLite | CA invalid, IA valid | Both still valid | No verification or rebuild in this step |
| 3. Verify the IA root again | CA invalid, IA valid | Both still valid | Success |
| 4. Verify the CA root again | CA invalid, IA valid | Both still valid | Verification failure (exit 118) |

The test never changes `a`'s file contents or its derivation. The last
check would incorrectly succeed if laut trusted `b`'s signature alone, or
if it accepted the valid IA evidence for `a` under the same lookup key as
the broken CA evidence. This deliberate corruption is confined to the
disposable `local-ca` VM; it never touches the two-builder tests.

This test covers the identities above on a simple graph. It cannot establish
correctness for self-references, multi-output derivations or historical wire
formats. Keep the [frozen Rust tests](../laut-verify/tests/orchestrator_fixtures.rs)
independent of the live signer: the `hello` test checks a specific historical
output against previously signed traces. When fixing a shared algorithm,
add a case with a known answer from Nix or a reviewed fixture, rather than
regenerating the expected answer with the code under test.

## Cross-platform IA checks

```sh
nix build -L .#checks.x86_64-linux.interop-ia-nixos-lix
nix build -L .#checks.x86_64-linux.interop-ia-nixos-dix
nix build -L .#checks.x86_64-linux.interop-ia-ubuntu-nix
```

Each [interop test](../vm-tests/interop.nix) pairs a NixOS reference machine
running CppNix with one peer. Both run the current laut. They build the same
[two-step chain](../vm-tests/chain.nix) **locally in IA mode**, with separate
stores, daemons and generated keys. Only traces go to the HTTP cache on the
reference machine. No prebuild, store database or build output is shared.

1. Both machines instantiate `b` and must agree on its IA derivation path.
   The driver gives each verifier only the **other** machine's public key.
2. The reference builds `b`. Its own signatures alone must not satisfy its
   verifier (exit 118). Each verification uses an empty user cache and no
   local trace database.
3. The peer builds `b` independently. Its IA output path must match the
   reference's. Now both machines must verify using the other machine's traces.
4. Only after both verifications does CppNix build the native CA chain.
   Both reported synthetic output paths must match that native output.
   Lix is never asked to evaluate or build CA derivations.

The peers are concrete OS/implementation pairs:

- **NixOS + Lix** uses the NixOS signing module with `pkgs.lix`.
- **NixOS + Determinate Nix** uses the pinned upstream binary distribution
  with the distribution's `nix-daemon`. The regular NixOS daemon is disabled.
- **Ubuntu 24.04 + CppNix** uses the pinned cloud image from
  [nix-and-match](https://github.com/applicative-systems/nix-and-match),
  alongside the NixOS reference in the same test driver and network.

The latter two [install offline](../vm-tests/machines/offline.nix) from a
read-only shared directory into the guest's writable store. The test covers
the post-build hook and CLI, not a distribution's interactive installer.
These checks exercise different store implementations with the same laut
producer and consumer; they do not establish compatibility with a separate
implementation of the evidence protocol.

## Two builders and a separate verifier

[`vm-tests/default.nix`](../vm-tests/default.nix) chooses a target and
addressing mode. The flake's `nixpkgs` supplies test infrastructure;
`nixpkgs-under-test` pins the package graph evaluated inside the guests.
CA enables `contentAddressedByDefault` on that same graph.

| Size | Target | When to use it |
| --- | --- | --- |
| `small` | `binutils` after following `stdenv.__bootPackages` seven times | Fast bootstrap smoke test |
| `medium` | `binutils` after four steps | Intermediate compiler bootstrap |
| `large` | `hello` | Full bootstrap through an ordinary package |

Each `{size}-{ca,ia}` pair has three separate Nix derivations. Each stage
boots fresh machines; only the indicated artifacts cross stage boundaries.

```text
  -prebuild                     -sign                   -verify
  builder A ─► store A ─► signer A ─┐
                                   ├─► HTTP cache ─► $out/cache ─► fresh cache ◄─ verifier
  builder B ─► store B ─► signer B ─┘
```

1. [Prebuild](../vm-tests/prebuild-script.py): two VMs independently build
   the target with substitution disabled. Each seeds a separate local store
   rooted at `/prebuilt` with prefetched fixed-output sources. The logical
   store paths are still `/nix/store/...`. Once Nix exits, the driver saves
   the store files and database together as `builderA/store.tar.zst` and
   `builderB/store.tar.zst`. The database retains CA realisations; copying
   only the final output's runtime closure would also miss build-time inputs.
2. [Signing](../vm-tests/sign-script.py): each signer restores **its own**
   archive into `/prebuilt`. Its primary store has the test key and
   `laut-sign-only`, but not the prebuilt outputs. It requests the target
   through `ssh-ng://localhost?remote-store=/prebuilt`. Nix uses the remote
   store protocol locally, without an SSH server. The secondary store already
   has the results; the primary Nix instance copies them back and runs its
   normal [post-build hook](../nixos/sign.nix). Substituting directly into
   the primary store would skip that hook. The hook copies store objects and
   uploads traces to the HTTP cache. The driver exports the cache directory.
3. [Verification](../vm-tests/verify-script.py): a fresh cache VM serves
   that directory. The verifier instantiates the target locally and uses
   a 2-of-2 trust model with the two public keys. For IA it also substitutes
   the target's runtime closure from the cache so it can inspect output
   bytes. Local builds are disabled on the verifier.

The [test template](../vm-tests/test-template.nix) keeps laut, signing keys
and the HTTP server out of the prebuild. Signer changes can reuse both
snapshots. Changes confined to `laut-verify/` can also reuse the signed cache.
A cold medium or large prebuild still compiles the toolchain twice. Reusing
snapshots tests a new signer on those particular builds; it does not sample
fresh build nondeterminism. `local-ca` still exercises a live local build.

[`debug-probe`](../vm-tests/debug-probe-script.py) reuses `small-ca-sign`.
It edits a copy of the traces, verifies against `file://`, and checks that
verification fails and the structural diff exposes the inserted marker.

## Debugging a failure

Run the failing stage interactively, for example:

```sh
nix build .#checks.x86_64-linux.small-ca-verify.driverInteractive
./result/bin/nixos-test-driver
```

Call `test_script()` in the driver shell. Use the `-sign` driver instead
to inspect `builderA` and `builderB`. To inspect the exported traces directly,
build `.#checks.x86_64-linux.small-ca-sign` and look in `result/cache/traces/`.
