# SLSA Build Provenance for Nix

This document defines two SLSA build types for Nix. In both cases a builder
describes one build of one derivation: which inputs it used and what it
produced for each named output.

## Who defines what?

| Specification | What it defines | What it leaves open |
| --- | --- | --- |
| [in-toto Statement v1][statement] | `subject` identifies the artifacts. `predicateType` tells you how to interpret `predicate`. | What the statement says about those artifacts. |
| [SLSA Build Provenance v1][slsa] | `buildDefinition` describes what to build. `runDetails` describes a particular execution. | How to perform the build and interpret its parameters, as identified by `buildType`. |
| [The two Nix build types below](#build-types) | What the resolved input and the named outputs refer to, and which parameters a verifier must check. | Which identifiers to use for the resolved derivation and its outputs. |
| [in-toto DigestSet][digests] | How to give several immutable identifiers for the same artifact. | Which schemes [producers and consumers agree to use](#identifiers). |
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

## Build definition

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

If ignoring a feature would cause a verifier to misinterpret the build,
the builder must list it here. For example, if a build feature grants
access to a device that the build otherwise couldn't access, an optional
annotation would let an older verifier overlook that difference.

The value is an unordered array of distinct strings. Compare them exactly.
An absent field, `null` and `[]` all mean the empty set. `[""]` names one
feature. Neither build type defines any feature names yet.

The resolved input hash does not cover this list. Even when the hash
matches, a verifier must understand and accept every listed feature to
use the statement.

In contrast, [SLSA extension fields][extensions] must be safe to ignore.
For example, adding an annotation cannot change what an output hash means.

## Subjects

`subject` contains one [ResourceDescriptor][resource] for each output of
the build. There must be at least one. Where in-toto allows an unnamed
subject, these build types require the Nix output `name`, e.g. `out` or
`dev`. Names must be nonempty and unique within the statement.

Each subject requires a nonempty `digest`. Two entries in the `digest` of
`out` describe one output in two ways. Two subjects named `out` and `dev`
describe two outputs of the same build.

## Identifiers

The set of schemes is open for both inputs and outputs. Neither build type
requires any particular scheme. To introduce one, document what it
identifies, how to compute it and how to encode it. Use a nonempty,
case-sensitive name and a nonempty string for the value in `digest`.

If you want other implementations to interoperate with yours, specify
separately which identifiers you always produce and which you accept.
For example, if you publish both a NAR hash and a castore entry for `out`,
you assert that both identify the same output. A consumer can use the NAR
hash without knowing how to interpret a castore entry, and vice versa.

Consumers ignore schemes they don't recognize or accept. Producer and
consumer need to agree on at least one scheme for the resolved derivation
and at least one for each output.

### Interoperating with `laut`

| For | `laut` publishes | The `laut` verifier requires |
| --- | --- | --- |
| The resolved derivation | `nix-ca-rdrv` | `nix-ca-rdrv` |
| Each named output | `nix-ca-store-path`, `nix-nar-sha256`, `snix-castore-entry` | `nix-ca-store-path` |

In particular, you can produce statements for `laut` without computing
castore entries or including NAR hashes. These are the conventions for
the four names in the table:

- `nix-ca-rdrv`: the 32-character Nix base32 hash part of the resolved
  derivation's store path. Compute the Nix text store path from the
  resolved ATerm, its references, the store root and the derivation name.
  Use the resulting 20-byte compressed hash, not SHA-256 of the ATerm alone.
- `nix-ca-store-path`: the absolute CA or synthetic CA store path.
- `nix-nar-sha256`: SHA-256 of the NAR serialization, as 64 lowercase
  hexadecimal digits.
- `snix-castore-entry`: the Snix castore `Entry` protobuf with an empty
  root name, serialized and encoded in standard base64 with padding.

## Run details

Both types require `predicate.runDetails.builder.id`. Under [SLSA][builder],
it identifies the build platform, including the people and systems trusted to execute the
build and report its results. Modes with different security properties
must have different IDs. A verifier must check that it trusts the signer
to speak for that builder. These build types prescribe no mapping from
signing keys to builder IDs and imply no SLSA Build level.

Both types require `runDetails.metadata.invocationId`, which SLSA makes
optional. Generate a random 128-bit value for each build attempt and
encode it as 32 lowercase hexadecimal digits. Publishing the same statement
again does not constitute another build attempt.

## Example

Here is a statement for `bootstrap-tools` from the `laut` test corpus,
with the optional debugging data in `runDetails.byproducts` omitted.
There is one output, `out`, and no critical features.

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {
      "name": "out",
      "digest": {
        "nix-ca-store-path": "/nix/store/n7cxavpfzzz2pb1a71fg5hy1mqf1xlf2-bootstrap-tools",
        "nix-nar-sha256": "397dae7c565275036841c3e55e2193da0f59f64b8f131edd849850a3440810f0",
        "snix-castore-entry": "CiUSIG6UlALm2r5oTpcdtB4Rf/8qdh9lsg8eLyfT/ih1SzwFGPgl"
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
