# SLSA Build Provenance for Nix

This document defines two SLSA build types for Nix. Both describe one
build of one derivation in terms of its inputs, its outputs and its builder.

| | Where to find it in the statement |
| --- | --- |
| [Inputs](#inputs) | `predicate.buildDefinition` |
| [Outputs](#outputs) | `subject` |
| [Builder](#builder) | `predicate.runDetails.builder` |

The same builder can build the same derivation more than once. SLSA
records details of each [build attempt](#build-attempt) alongside the
builder in `predicate.runDetails`.

We think of a Nix implementation as a machine for executing derivations.
The machine itself isn't an input to the derivation. If the choice of
machine affects the result in a way the semantics of the derivation don't
permit, we consider that a bug in the machine.

## Who defines what?

| Specification | What it defines | What it leaves open |
| --- | --- | --- |
| [in-toto Statement v1][statement] | `subject` identifies the artifacts. `predicateType` tells you how to interpret `predicate`. | What the statement says about those artifacts. |
| [SLSA Build Provenance v1][slsa] | `buildDefinition` describes what to build. `runDetails` describes a particular execution. | How to perform the build and interpret its parameters, as identified by `buildType`. |
| [in-toto DigestSet][digests] | How to give several immutable identifiers for the same artifact. | Which schemes a build type requires. |
| [The two Nix build types below](#build-types) | What the inputs and outputs refer to, which [identifiers](#identifiers) v1 producers must include and which parameters a verifier must check. | Additional ways to identify the same inputs and outputs. |
| [in-toto Envelope v1][envelope] | How to identify the payload as an in-toto statement. | The choice of envelope. in-toto recommends DSSE. |
| [DSSE v1][dsse], used by `laut` | How to sign the payload type and the serialized statement together. | The signature algorithm and which keys to trust. |
| [Signing and distributing provenance with `laut`](signing.md) | Which envelopes, algorithms and identifiers `laut` supports, and how to find statements in a binary cache. | Which builders the user trusts. |

For both build types, set `_type` to `https://in-toto.io/Statement/v1` and
`predicateType` to `https://slsa.dev/provenance/v1`. The latter identifies
the predicate even when using a later minor revision of the SLSA specification.

Neither build type requires a particular envelope, signature algorithm or
cache layout. Changing any of these leaves all three type identifiers unchanged.

## Build types

Set `predicate.buildDefinition.buildType` to the URI for the build that
actually ran. Both types use `/nix/store` as the store root. A verifier
must check the build type even if the resolved input hash matches.

### Content-addressed derivations

`https://github.com/mschwaig/laut/slsa/build-types/ca/v1`

Resolve the dependencies of a floating content-addressed (CA) derivation
and build the resulting derivation. The statement identifies that resolved
derivation and the store objects the build produced.

### Input-addressed derivations

`https://github.com/mschwaig/laut/slsa/build-types/synthetic-ia/v1`

Build the input-addressed (IA) derivation as usual. To describe the build
afterwards, construct a synthetic CA derivation using the contents of the
dependencies that were present at build time.

Compute synthetic CA paths recursively for the referenced store objects.
In the derivation, replace dependency paths with those CA paths and the
derivation's own output paths with placeholders. In the outputs, rewrite
references to use the synthetic CA paths. The subjects identify the
rewritten outputs. In particular, their NAR hashes are **not** hashes of
the original IA NARs.

See the implementation of [derivation rewriting](../laut-sign/src/constructive_trace.rs)
and [store object rewriting](../laut-sign/src/ia_closure.rs) for the details.

## Inputs

Both build types define the same three fields in
`predicate.buildDefinition.externalParameters`. Reject any other field
directly in `externalParameters`.

### `name`

This required string is the Nix derivation name. Obtain it from the
resolved derivation's store name by removing **exactly one** final `.drv`.
Preserve the remaining bytes, even if the name itself ends in `.drv`.
The verifier checks it against the name of the derivation it resolved.

Use this one name throughout the statement, following Nix's
`BasicDerivation::nameFromPath` and `outputPathName`:

| Object | Store name | Example with `name: "demo"` |
| --- | --- | --- |
| Resolved derivation | `name` + `.drv` | `demo.drv` |
| Subject named `out` | `name` | `demo` |
| Any other subject | `name` + `-` + `subject.name` | `demo-dev` for `dev` |

The subject's own `name` is always the output slot. The store name is
still included when computing each fingerprint.

### `resolvedInput`

This required [ResourceDescriptor][resource] identifies the whole resolved
derivation. Its `digest` is a nonempty [DigestSet][digests]. Each entry
identifies the same derivation, not an individual dependency.

An input you specify directly in `inputSrcs` might be one I obtain by
resolving an entry in `inputDrvs`. We can end up with the same resolved
derivation, from which we can no longer tell the difference.

For this reason `laut` doesn't use `resolvedDependencies` to indicate
which inputs came from `inputDrvs`. The verifier resolves its own
derivation and checks that `resolvedInput` identifies the result.

#### Independence from the origin of a derivation

The same principle applies to the build recipe itself. You might evaluate
a Nix expression to obtain a derivation. I might obtain it by running a
build locally or by verifying another builder's claim that the build
produced it. If we arrive at the same resolved derivation under the same
build type, we can use the same statement about its execution.

That statement does not establish how we obtained the recipe. Each of us
must separately establish its provenance as required by our trust model.
For [dynamic derivations](#dynamic-derivations), the statement about the
producing build supplies evidence for that separate step.

### `criticalFeatures`

Suppose I use `extra-sandbox-paths` to make a directory on my build host
available to a build. You can arrive at the same resolved input hash as
I did without knowing anything about the contents of that directory.

If a builder uses a feature to let the environment influence a build in
ways the derivation's semantics don't permit, it must list that feature
in `criticalFeatures`. In this example I have to report granting access
to the directory even if the build never read a file from it.

The value is an unordered array of distinct strings. Compare them exactly.
An absent field, `null` and `[]` all mean the empty set. `[""]` names one
feature. Neither build type defines any feature names yet.

The resolved input hash does not cover this list. Even when the hash
matches, a verifier must understand and accept every listed feature to
use the statement.

An [optional annotation][extensions] wouldn't suffice. A verifier that
doesn't recognize it would assume the usual restrictions applied.

The `laut` signer currently emits `[]` without checking the sandbox
configuration. For now we rely on the operator to disable such exceptions
for builds they sign.

For each escape hatch, we'd like each Nix implementation to guarantee
that, starting with a specific version, its use always leaves a trace in
the signed statement. This is one reason `laut` records `nixFlavor` and
`nixVersion` in `builder.version` when available. If you trust or can
verify that the builder ran a version that gives this guarantee, you can
infer from the absence of the marker that the escape hatch wasn't used.

## Outputs

`subject` contains one [ResourceDescriptor][resource] for each output of
the build. There must be at least one. Where in-toto allows an unnamed
subject, these build types require the Nix output `name`, e.g. `out` or
`dev`. Names must be nonempty and unique within the statement.

Each subject requires a nonempty `digest`. Two entries in the `digest` of
`out` describe one output in two ways. Two subjects named `out` and `dev`
describe two outputs of the same build.

## Identifiers

For both v1 build types, producers must include the following identifiers.
Consumers must be able to use statements that contain only these schemes.

| For | Required in `digest` | What it identifies |
| --- | --- | --- |
| `resolvedInput` | `nix-store-fingerprint-sha256` | The resolved derivation |
| Each subject | `nix-store-fingerprint-sha256` | The store object produced for this output |
| Each subject | `nix-nar-sha256` | The finished output serialized as a NAR |

For synthetic IA builds all three refer to the synthetic CA representation.

### `nix-store-fingerprint-sha256`

Encode the SHA-256 of the Nix store path fingerprint **before compression**
as 64 lowercase hexadecimal digits. Derive the store name from the
[shared name](#name) and the object's role in this statement.

The fingerprint is the byte string Nix hashes when constructing a store path:

```text
<type>:sha256:<inner digest in lowercase hex>:/nix/store:<store name>
```

For resolved derivations use `text` and SHA-256 of the resolved ATerm.
For a text-addressed output use `text` and SHA-256 of the file bytes. For
recursive SHA-256 outputs use `source` and the registered content address
(or its synthetic equivalent). For `text` and `source` append each distinct non-self
reference to the type in lexicographic order, prefixed with `:` and spelled
as an absolute store path. Append `:self` last only for self-referencing `source` outputs.
For flat outputs and recursive outputs using algorithms other than SHA-256,
use `output:out` without references. The inner digest is SHA-256 of
`fixed:out:<algorithm>:<hex>:` for flat addresses or
`fixed:out:r:<algorithm>:<hex>:` for recursive ones, using the lowercase
hexadecimal content address.

To reconstruct the path, decode the 32 digest bytes, apply Nix's
`compressHash` to 20 bytes, Nix-base32 encode those bytes and append `-`
and the store name under `/nix/store`. The compressed hash is a lookup key.
Compare the **full** identifier when checking the resolved input or agreement
on an output. References embedded in the ATerm are still Nix store paths.

### `nix-nar-sha256`

Encode SHA-256 of the final NAR as 64 lowercase hexadecimal digits.
This is independent of the store fingerprint. In particular, a self-referencing
output's content address accounts for the positions of masked self-references;
the final NAR contains the actual path hash. A consumer checking a downloaded
NAR can use this digest directly.

### Dynamic derivations

A derivation can produce another derivation. For example, Nix's
[text-hashed output test](https://github.com/NixOS/nix/blob/master/tests/functional/dyn-drv/text-hashed-output.nix)
uses a producer named `hello.drv`. Its resolved store name is `hello.drv.drv`.
Its `out` is a text-addressed file named `hello.drv`. A statement for a
build of that generated derivation uses `name: "hello"`.

Producing a derivation and executing it are separate build steps. The
producer's subject identifies the generated file, which may still contain
unresolved dependencies. A verifier must establish which derivation the
producer generated and resolve its dependencies before comparing the
result with the next statement's `resolvedInput`. Matching names alone
is insufficient; the generated file and the resolved derivation need not
have the same fingerprint. The `.drv` suffix alone does not select the
addressing method.

This describes how to represent the individual objects. `laut` does not
yet support end-to-end dynamic derivations: the pinned parser lacks floating
`text:sha256` outputs and versioned `DrvWithVersion("xp-dyn-drv", …)` inputs,
and the verifier does not yet follow nested `builtins.outputOf` dependencies.

### Additional identifiers

You can start publishing an additional identifier for the resolved
derivation or any output without waiting for consumers to support it.
Consumers ignore schemes they don't recognize or accept. Once they add
support for a scheme, they can use it even in statements you signed years
earlier.

Document what the scheme identifies, how to compute it and how to encode
it. Use a nonempty, case-sensitive name and a nonempty string for the
value in `digest`. An incompatible change to the encoding requires a new
scheme name.

## Builder

Both types require `predicate.runDetails.builder.id`. Under [SLSA][builder],
it identifies the build platform, including the people and systems trusted
to execute the build and report its results. Modes with different security
properties must have different IDs. A verifier must check that it trusts
the signer to speak for that builder. These build types prescribe no
mapping from signing keys to builder IDs and imply no SLSA Build level.

Ideally the builder signs its own statements. A build farm signing on
behalf of several machines can also say which machine performed the
build and which NixOS system it booted into.

That system is itself the output of a build. We can identify it just
like any other output and verify how it was built.

Whether the machine actually booted into that system is a separate
question. I might take the build farm's word for it. You might require
evidence you can verify offline or consult a third party. We hope that
as consumers start requiring such evidence, builders will have an
incentive to make more of their claims verifiable.

SLSA provides `builder.builderDependencies` for dependencies of the
orchestrator that neither run in the workload nor affect the build.
Neither Nix build type specifies how to describe the entire host system yet.

## Build attempt

Both types require `runDetails.metadata.invocationId`, which SLSA makes
optional. Generate a random 128-bit value for each build attempt and
encode it as 32 lowercase hexadecimal digits. Publishing the same statement
again does not constitute another build attempt.

## Example

This example is based on a build of `bootstrap-tools` from the `laut`
test corpus. It omits the debugging data and shows only the required
identifiers. There is one output, `out`, and no critical features.

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {
      "name": "out",
      "digest": {
        "nix-store-fingerprint-sha256": "66f307c9be0bacd90515a02a2bfeffee6ed5d9b1a42219d510ca6f2b592d8a86",
        "nix-nar-sha256": "397dae7c565275036841c3e55e2193da0f59f64b8f131edd849850a3440810f0"
      }
    }
  ],
  "predicateType": "https://slsa.dev/provenance/v1",
  "predicate": {
    "buildDefinition": {
      "buildType": "https://github.com/mschwaig/laut/slsa/build-types/ca/v1",
      "externalParameters": {
        "name": "bootstrap-tools",
        "resolvedInput": {
          "digest": { "nix-store-fingerprint-sha256": "7f73a6bb1b6a9d4e6e197a4e86823012510d909785dab340cfda7ba647afc6d4" }
        }
      }
    },
    "runDetails": {
      "builder": {
        "id": "urn:laut:builder:sha256:f33d1bd8368ee73452cf2aa7d272c9da16beb1a196fe7a05d7abdddfdcbf072b",
        "version": { "nixFlavor": "lix", "nixVersion": "2.91.1" }
      },
      "metadata": { "invocationId": "b79f6e8dc026de19bf76c3c4a437b228" }
    }
  }
}
```

[statement]: https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md
[resource]: https://github.com/in-toto/attestation/blob/main/spec/v1/resource_descriptor.md
[digests]: https://github.com/in-toto/attestation/blob/main/spec/v1/digest_set.md
[slsa]: https://slsa.dev/spec/v1.2/build-provenance#builddefinition
[builder]: https://slsa.dev/spec/v1.2/build-provenance#builder
[extensions]: https://slsa.dev/spec/v1.2/build-provenance#extension-fields
[envelope]: https://github.com/in-toto/attestation/blob/main/spec/v1/envelope.md
[dsse]: https://github.com/secure-systems-lab/dsse/blob/v1.0.2/protocol.md
