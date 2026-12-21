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

Both build types define the same two fields in
`predicate.buildDefinition.externalParameters`. Reject any other field
directly in `externalParameters`.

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
| `resolvedInput` | `nix-ca-rdrv` | The resolved derivation |
| Each subject | `nix-ca-store-path` | The output's store path |
| Each subject | `nix-nar-sha256` | The contents of that output serialized as a NAR |

For synthetic IA builds, all three identifiers refer to the synthetic CA
representation. The original IA store path and NAR hash don't substitute
for the corresponding synthetic ones.

- `nix-ca-rdrv`: the 32-character Nix base32 hash part of the resolved
  derivation's store path. Compute the Nix text store path from the
  resolved ATerm, its references, the store root and the derivation name.
  Use the resulting 20-byte compressed hash, not SHA-256 of the ATerm alone.
- `nix-ca-store-path`: the absolute CA or synthetic CA store path.
- `nix-nar-sha256`: SHA-256 of the NAR serialization, as 64 lowercase
  hexadecimal digits.

Different consumers can use different parts of the same statement. For
example, `laut` uses the store path to resolve dependencies. A consumer
checking a NAR can use the NAR hash directly.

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

The `laut` signer currently adds one such scheme to each subject:

- `snix-castore-entry`: the snix castore `Entry` protobuf for the output,
  with an empty root name, in standard base64 with padding. For synthetic
  IA builds it describes the rewritten output.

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
evidence you can verify offline or consult a third party. We hope this
gives builders an incentive to make more of their claims verifiable.

Even if you can verify that three different machines performed the build,
a farm signing for all three with the same key still counts as one signer
in your [trust model](semantics.md#trust-models).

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
        "nix-ca-store-path": "/nix/store/n7cxavpfzzz2pb1a71fg5hy1mqf1xlf2-bootstrap-tools",
        "nix-nar-sha256": "397dae7c565275036841c3e55e2193da0f59f64b8f131edd849850a3440810f0"
      },
      "annotations": { "laut_output": { "hashAlgo": "r:sha256" } }
    }
  ],
  "predicateType": "https://slsa.dev/provenance/v1",
  "predicate": {
    "buildDefinition": {
      "buildType": "https://github.com/mschwaig/laut/slsa/build-types/ca/v1",
      "externalParameters": {
        "resolvedInput": {
          "digest": { "nix-ca-rdrv": "jy80sl8j6218d6mwnqlyirmhskxibags" }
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
