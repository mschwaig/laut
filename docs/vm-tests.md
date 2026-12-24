# How the VM tests work

We start with two derivations, one of which depends on the other. This
lets us check how `laut` resolves a dependency, first on one machine and
then across different implementations of Nix. Finally we verify builds
from nixpkgs, including the entire build-time closure of `hello`.

## Local signing and verification

[`local-cache-ia`](../vm-tests/local-cache-ia.nix) builds one local IA step
using the pinned `iana-etc` as a build-only input. It imports the original
cache.nixos.org signature from a checked-in narinfo using `nix store copy-sigs`
so the test runs offline. Run `nix build -L .#checks.x86_64-linux.local-cache-ia`.

For [`local-ca`](../vm-tests/local.nix) we wrote [two derivations](../vm-tests/chain.nix):

- `recipient` writes `world` to a file.
- `greeting` reads the name from that file and writes `Hello, world!` to
  another file.

We build `greeting` twice on the same machine, once using content-addressed
(CA) derivations and once using input-addressed (IA) derivations. Each
time, Nix runs `laut` as a post-build hook after building `recipient`
and again after building `greeting`. We end up with four signed build
traces in the local trace database.

### Comparing the two builds

We chose this example so we can predict where the two builds should
agree. The path from which `greeting` reads `world` differs between
builds. If `greeting` wrote that path to its output, the outputs would
differ as well. Since it only uses the contents of the file, both builds
produce `Hello, world!`.

For the CA build, Nix resolves `greeting` before building it. It replaces
the dependency on `recipient` with the CA output path of the file
containing `world`. For the IA build, `laut` constructs a synthetic CA
derivation afterwards. Given the same file at its IA output path, `laut`
should compute the same CA output path and hence the same resolved
derivation for `greeting`.

For each build step we therefore expect the two signed build traces to
agree on three values: the [resolved input hash](../README.md#glossary),
the CA output path and the NAR hash. If `laut` made the same mistake
twice, the traces could still agree. So we compare each trace with the
values Nix computed for the CA build. The test driver checks the
DSSE signing inputs and verifies the ML-DSA-65 signatures with OpenSSL.

### Distinguishing the two builds

This agreement gives us another useful test. The verifier looks up
signatures by resolved input hash, so when it looks up `recipient` it
finds both signatures. Each says whether the builder built an IA or a CA
derivation. The verifier must use the right one.

We configure `laut verify` to trust the machine's own key. As an
unprivileged user we verify both builds of `greeting` and check that
both give us the expected CA output path. Then we invalidate just the
signature for the CA build of `recipient` and verify `greeting` again.

The IA build must still verify. Verification of the CA build must fail
with exit code 118. If it succeeded, the verifier could have skipped the
dependency altogether or used the signature for the IA build in place of
the one we invalidated.

## Interoperability between Nix implementations

We now want to verify a build using signatures from a machine running
a different implementation of Nix or a different operating system.
To make sure neither machine can use its own signatures, each trusts
only the other's key.

Both machines run the same version of `laut` and have separate Nix
stores. The first runs CppNix on NixOS. The second depends on the
[test](../vm-tests/interop.nix):

| Check | Nix implementation | Operating system |
| --- | --- | --- |
| `interop-ia-nixos-lix` | Lix | NixOS |
| `interop-ia-nixos-dix` | Determinate Nix | NixOS |
| `interop-ia-ubuntu-nix` | CppNix | Ubuntu 24.04 |

Both machines build `greeting` independently using IA derivations.
We check that they agree on its derivation path and output path.

We'd like to see what happens when each machine has only its own
signatures to go on. So we have the two machines publish their
signatures to the same HTTP cache, but under different prefixes.

We first give each verifier just the prefix its own machine published
to. It can find signatures for both build steps, but none from a signer
it trusts. Verification must fail on both machines.

We now give both verifiers both prefixes. Each can find the other
machine's signatures and verification must succeed on both machines.

Only then do we build `greeting` as a CA derivation on the first machine and
compare its output path with the synthetic CA output paths both verifiers
reported. This keeps CA signatures out of the cache during verification.
The second machine needn't support CA derivations.

We use [nix-and-match](https://github.com/applicative-systems/nix-and-match)
to run Ubuntu alongside NixOS in the NixOS test driver. We [install Nix
on Ubuntu and Determinate Nix on NixOS](../vm-tests/offline-bundle.nix)
from a read-only shared directory into each machine's writable store.

## Bootstrap tests

To verify `greeting` we had to verify one dependency. To verify GNU Hello
we also have to verify the compiler we used to build it, the compiler we
used to build that compiler, and so on back to the bootstrap tools.
Here a separate verifier uses a [trust model](semantics.md) that requires
two builders to agree, so we build the toolchain twice.

The [bootstrap tests](../vm-tests/default.nix) differ in how far we take
the bootstrap. We build each target with both IA and CA derivations from
the same `nixpkgs-under-test` revision.

| Target | What we build |
| --- | --- |
| `small` | `binutils` after following `stdenv.__bootPackages` seven times |
| `medium` | `binutils` after following `stdenv.__bootPackages` four times |
| `large` | `hello` |

### Reusing build results

Originally we built, signed and verified in a single VM test. Even a
change to how we evaluated a trust model could cost us two builds of GCC.

We first split off verification. The test that built and signed exported
its binary cache, including the signatures, for the verification test.
We also split `laut` into crates so we could build `laut-sign-only`
without `laut-verify/`. A change confined to the verifier could now be
tested against the very same signatures.

Changing the signer still meant rebuilding GCC. But `laut` runs outside
the build sandbox and isn't an input to the derivation for GCC. So we
split building from signing as well.

Substituting the outputs from a binary cache would skip the hook. When
Nix delegates a build to a remote builder, however, it runs the hook on
the initiating machine even if the remote builder already has the outputs.
Each [bootstrap test](../vm-tests/test-template.nix) now consists of
three derivations:

1. [Prebuild](../vm-tests/prebuild-script.py). Two machines independently
   build the target without substitution, starting with prefetched fixed-output
   sources. We save a snapshot of each store including its database.
   We need the build-time dependencies as well as the runtime closure of
   the target, and for CA builds the realisations recorded in the database.
2. [Sign](../vm-tests/sign-script.py). Each signer restores its builder's
   store under `/prebuilt` and uses `ssh-ng://localhost?remote-store=/prebuilt`
   to delegate builds to it. The [post-build hook](../nixos/sign.nix) copies
   the store objects and uploads the signed build traces to an HTTP cache.
3. [Verify](../vm-tests/verify-script.py). A third machine instantiates the
   target and verifies it using the cache and both builders' public keys.
   For IA builds it also fetches the target's runtime closure to compute
   synthetic CA paths from the contents of the outputs.

We can now change any part of `laut` without repeating the bootstrap.
Updating the `nixpkgs` flake input still repeats it, because that input
provides QEMU, the test driver and the Nix inside the VMs.
We do give up some coverage. The hooks now run one at a time, so a bug
that only occurs when hooks overlap, or when the hook runs while other
derivations are still compiling, could go unnoticed. In the local and
interoperability tests we still build and sign in one VM test, but there
we only build `recipient` and `greeting`.

## Native CA output checks

[`small-ca-oracle`](../vm-tests/small-ca-oracle.nix) builds seven small CA
outputs and checks that applying the synthetic rewrite to them preserves
their native identities. It uses the experimental `nix-seeded` package,
whose self-reference position patch is also tested by `nix-seeded-store`.
Neither check changes the Nix used by the bootstrap or local signing tests.
See [IA rewrite comparisons](ia-rewrite.md) for the separate experiments
that convert existing IA outputs and compare the results with `laut`.

## Running the tests

The checks run on `x86_64-linux` with KVM. For example:

```sh
nix build -L .#checks.x86_64-linux.local-ca
nix build -L .#checks.x86_64-linux.interop-ia-nixos-lix
nix build -L .#checks.x86_64-linux.small-ca-verify
```

Bootstrap checks are named `<target>-<ca|ia>-<stage>`. Requesting `verify`
also builds `prebuild` and `sign` if needed.

To inspect the signatures, build `.#checks.x86_64-linux.small-ca-sign` and
look in `result/cache/laut/nix-ca-rdrv/`. [`debug-probe`](../vm-tests/debug-probe-script.py)
changes a signed preimage in a copy of that cache and checks that the diff
shown on verification failure identifies the change.

To run a stage interactively, build its driver and call `test_script()`
in the driver shell:

```sh
nix build .#checks.x86_64-linux.small-ca-verify.driverInteractive
./result/bin/nixos-test-driver
```
