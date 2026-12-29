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
| [in-toto DigestSet][digests] | How to give several immutable identifiers for the same artifact. | Which schemes to use. |
| [The two Nix build types below](#build-types) | What the inputs and outputs refer to and which parameters a verifier must check. | Which additional [identifiers](#additional-identifiers) to publish. |
| [in-toto Envelope v1][envelope] | How to identify the payload as an in-toto statement. | The choice of envelope. in-toto recommends DSSE. |
| [DSSE v1][dsse], used by `laut` | How to sign the payload type and the serialized statement together. | The signature algorithm and which keys to trust. |

For both build types, set `_type` to `https://in-toto.io/Statement/v1` and
`predicateType` to `https://slsa.dev/provenance/v1`. The latter identifies
the predicate even when using a later minor revision of the SLSA specification.

Neither build type requires a particular envelope, signature algorithm or
cache layout. Changing any of these leaves all three type identifiers unchanged.

## Build types

Set `predicate.buildDefinition.buildType` to the URI for the build that
actually ran. In both cases the subjects are the store objects Nix produced.
For a CA build Nix executes the resolved recipe. For an IA build we construct
a resolved description of the execution afterwards.

| | Content-addressed (CA) | Input-addressed (IA) |
| --- | --- | --- |
| Which derivation ran? | The resolved derivation | The original IA derivation |
| When do we know the output paths? | After building | Before building |
| Where do we find the resolved output? | The subject itself | `subject[i].annotations.resolvedOutput` |

A verifier must check the build type even when the resolved inputs match.
See the [example](#example) for two builds where they do.

### Content-addressed derivations

`https://github.com/mschwaig/laut/slsa/build-types/ca/v1`

Resolve the dependencies of a floating content-addressed (CA) derivation
and build the resulting derivation. The statement identifies that resolved
derivation and the store objects the build produced.

### Input-addressed derivations

`https://github.com/mschwaig/laut/slsa/build-types/ia/v1`

Suppose a compiler built twice gives different results at the same IA
path. Knowing that I used that path to build your package doesn't tell you
which compiler I used.

Build the IA derivation as usual. Then describe the execution using the
contents of the dependencies that were present during the build. Assign
[synthetic CA paths](synthetic-output-hashing.md) to the referenced objects
recursively. In the [resolved recipe](synthetic-input-hashing.md), substitute
those paths for the IA dependency paths and placeholders for the recipe's
own output paths. Describe each output again with its references rewritten
to the synthetic paths. This doesn't require installing the rewritten objects
or running the build a second time.

## Inputs

Both build types use `storeDir`, `name`, `resolvedInput` and `criticalFeatures`
in `predicate.buildDefinition.externalParameters`. IA also requires `iaInput`.
Reject other fields directly in `externalParameters`. Only `criticalFeatures`
may be omitted.

### `storeDir` and `name`

`storeDir` is the logical store directory. Check it against the local store
(`/nix/store` for `laut`). Write `storePath`, `drvPath` and each reference as
a store basename, for example `6s51mhakgarnskf52jsg7kyq7lpi9vd3-sample`.
The ATerm, NAR and Nix fingerprint computations still use their usual paths.

`name` is the derivation name. Remove exactly one final `.drv` from the
derivation's store name: `demo.drv.drv` gives `demo.drv`. Check this name
against your recipe. An output named `out` has the same store name as the
derivation name; append `-` and the output name for other outputs, e.g.
`demo.drv-dev`. The subject's `name` is the output name (`dev`).

### `resolvedInput`

This [ResourceDescriptor][resource] identifies the whole resolved
derivation by `storePath` and a nonempty [DigestSet][digests] in `digest`.
Each entry identifies the same derivation, not an individual dependency.

An input you specify directly in `inputSrcs` might be one I obtain by
resolving an entry in `inputDrvs`. We can end up with the same resolved
derivation, from which we can no longer tell the difference.

For this reason `laut` doesn't use `resolvedDependencies` to indicate
which inputs came from `inputDrvs`. The verifier resolves its own
derivation and checks that `resolvedInput` identifies the result.

### `iaInput` (IA only)

This descriptor identifies the original IA request using a nonempty `digest`.
Its [fully masked hash](#nix-ia-drv-fully-masked) determines the original
output paths together with `storeDir`, `name` and the output names. It does
not tell us which contents occupied the input paths. That's why we record
both `iaInput` and `resolvedInput`.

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

### The object Nix registered

`subject[i].digest.nix-nar-sha256` always describes the original NAR.
Each subject carries the following signed metadata in `annotations.narinfo`:

- `narSize`: the size in bytes of the uncompressed NAR, a positive integer.
- `references`: Nix's registered **direct** references, each basename once,
  in [first-appearance order](#reference-order). Use `[]` for an empty set.
  Registration determines membership. Scanning the NAR determines order.
- `unmatchedCount`: the number of external references not found in the NAR.
  Omit this field when the count is zero.
- `ca` (CA only): Nix's registered content address, e.g. `fixed:r:sha256:…`.
  Use it with the references and output name to check the store fingerprint.
  In particular, the address of a self-referencing output accounts for masked
  self-references, while the final NAR contains the actual path.

The cache chooses a URL and compression method. A mirror can change either
without asking the builder to sign again.

### Reference order

Both build types **must** order `narinfo.references` as follows, even when
the signer omits the optional `localContent` digest:

1. Scan the **original** NAR in serialization order. Visit child names, file
   contents and symlink targets separately. Within each field, scan left to
   right for the 32 ASCII bytes of a registered store hash, consuming a whole
   match or advancing one byte. Ignore framing and padding. Append each
   external reference the first time its hash occurs anywhere in the object.
2. Append the remaining registered external references in lexicographic
   basename order. These are the `unmatchedCount` entries.
3. If the object references itself, append its own basename last, regardless
   of where its hash occurred. Self never contributes to `unmatchedCount`.

For instance, a script may mention `bash`, `coreutils`, then `bash` again.
List `bash` first and `coreutils` second, even if the hash of `coreutils`
sorts first. Two distinct paths with the same hash part, including the
output path itself, cannot be distinguished by this scan. Reject such a
statement rather than choosing a binding.

This order is part of the signed representation. A reader without the NAR
can check uniqueness, self placement and the sorted tail, but cannot check
the order of first occurrences independently. When comparing with Nix's
registered set or computing a Nix fingerprint, use Nix's own ordering.

### The resolved object

For CA, read `storePath` and `digest` directly from the subject. For IA,
read the same two fields from `annotations.resolvedOutput`. The latter
describes a different representation, so we don't put its hashes alongside
the original NAR hash in the subject's `digest`.

For IA, `annotations.resolvedOutput.referenceHashes` has exactly one entry
per `narinfo.references` entry, in the **same order**. Write just the 32
Nix base32 characters of the resolved path hash. The store name stays the
same. A source or fixed output that retains its path keeps its original
hash. Use `null` if no resolved path is known. For self, use the hash part
of `resolvedOutput.storePath`. Use `[]` when there are no references.
Don't reorder this array when the resolved hashes sort differently.

For CA the registered paths already identify the resolved dependencies.
There is no second array. In either case, the hash part locates candidate
objects; it does not replace a full fingerprint for resolved verification.

If `out` contains a path to a library, replacing that path can change the
NAR hash without changing the NAR size. If `dev` contains no references,
its two NAR hashes can agree even though the two store paths differ. The
fields have the same meaning in both cases.

### Comparing an output independently of its references

Suppose the path of a library changes in a script. Does that explain the
entire difference, or did a line of the script change too? Both build types
can include `annotations.localContent` on the original subject. Its
[local digest](known-schemes/nix-nar-local-sha256.md) describes the script
with the hash parts of registered references replaced by numbered slots.
The first distinct reference gets the first slot, wherever its path sorts.

The first slot denotes `narinfo.references[0]`, the second denotes
`narinfo.references[1]`, and so on. No separate table is needed. Neither
the bindings nor the dependency contents enter the local digest. This is
signed diagnostic information. It does not authorize a substitution or
contribute to agreement between builders.

## Identifiers

These are the schemes `laut` checks. A consumer must recognize the identifiers
needed for the [check it performs](#using-a-statement).

| For | Scheme in `digest` | What it identifies |
| --- | --- | --- |
| `iaInput` | `nix-ia-drv-fully-masked` | The IA recipe before assigning its own output paths |
| `resolvedInput` and each resolved object | `nix-store-fingerprint-sha256` | The full Nix store fingerprint digest |
| Each subject and each IA `resolvedOutput` | `nix-nar-sha256` | SHA-256 of the NAR of the object described here |

Encode these three digests as 64 lowercase hexadecimal digits. `laut` also
emits a [castore entry](known-schemes/snix-castore-entry-tvl-cl12216.md) for
each resolved object.

### `nix-ia-drv-fully-masked`

Use Nix's fully masked derivation hash. Replace each input derivation path
with its input-masked hash, stopping at fixed outputs according to Nix's
`hashDerivationModulo` rules. Keep the input derivations' own output paths.
Only for the derivation being identified, clear the output paths in the
output tuples and corresponding environment variables. Hash the resulting
ATerm with SHA-256.

For each output, use Nix's `makeOutputPath(outputName, maskedHash, name)`
under `storeDir`. Check the result against the declared IA path. There is
no need to repeat those paths in the subjects.

### `nix-store-fingerprint-sha256`

Use SHA-256 of the fingerprint Nix uses to construct the store path, **before**
compressing it to 20 bytes. The fingerprint is the byte string
`<type>:sha256:<inner digest in lowercase hex>:<storeDir>:<store name>`.

For a resolved derivation use `text`, the SHA-256 of its ATerm and the store
name `name` plus `.drv`. For recursive SHA-256 outputs use `source` and the
registered content digest or its synthetic equivalent. For `text` and
`source`, append the sorted distinct non-self references to the type, each
prefixed with `:` and written as an absolute path. For a self-referencing
`source`, append `:self` last. See the [input](synthetic-input-hashing.md)
and [output](synthetic-output-hashing.md) rules for worked examples.

For text-addressed outputs use `text` and the SHA-256 of the file. For flat
outputs and recursive outputs using another hash algorithm, use `output:out`
without references. The inner digest is SHA-256 of `fixed:out:<algo>:<hex>:`
for flat addresses or `fixed:out:r:<algo>:<hex>:` for recursive ones, with
the content address written in lowercase hexadecimal.

Reconstruct `storePath` by applying Nix's `compressHash` to the 32 bytes,
encoding the 20 bytes in Nix base32 and appending `-` and the expected store
name. Require agreement with the signed basename. Compare the **full**
fingerprints for verification. The compressed hash part is a lookup key.

### Additional identifiers

You can start publishing an additional identifier for the resolved
derivation or any output without waiting for consumers to support it.
Consumers ignore schemes they don't recognize or accept. Once they add
support for a scheme, they can use it even in statements you signed years
earlier.

Document what the scheme identifies, how to compute it and how to encode
it. Use a nonempty, case-sensitive name and a nonempty string for the
value in `digest`. An incompatible change to the encoding requires a new
scheme name. For example, changing the castore directory size rule changes
the meaning of a castore digest. It doesn't change the meaning of a NAR hash.

The statement identifies the resolved recipe and objects, not the tool
that converted them. If two implementations produce the same resolved
objects, they can use the same identifiers. If they produce different
objects, compare the resulting identities. A matching path or implementation
version alone doesn't establish agreement.

See also [known identifier schemes](known-schemes/).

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

Both types also require `runDetails.metadata.drvPath`, the basename of the
derivation the builder executed. For CA this is `resolvedInput.storePath`.
For IA it is the original `.drv`, not the synthetic one.

Suppose I change the download URL in a fixed-output derivation without
changing the contents it promises. My package's `.drv` path can change
while its IA output paths stay the same. I record which recipe I ran so
you can inspect it. You needn't have that same `.drv` to use my statement.
Take this field from the execution, not from a later `deriver` query on an
output that several recipes could have produced.

## Using a statement

First check the signature, builder, build type, logical store, derivation
name and critical features. Require exactly the recipe's output names in
one statement. There are then two questions you can ask:

- **May I use these IA objects?** `laut verify-ia-direct` checks `iaInput`
  and compares the complete output map with the locally registered NAR
  hashes, sizes and direct references. You trust the specified key for the
  choice of inputs. This check neither authenticates the referenced objects
  nor rehashes the store. It can use the concrete subjects even if it doesn't
  recognize the identifiers for the synthetic objects.
- **Can I establish how this result was built?** `laut verify` resolves
  the recipe independently and checks `resolvedInput`. For IA it also
  checks `iaInput`. It requires a full fingerprint and NAR hash for each
  resolved object, and applies the [trust model](semantics.md) recursively.
  Even when the two build types give the same resolved identities, a claim
  about one build type doesn't count as a claim about the other.

If you don't recognize any usable identifier for a required object, skip
that candidate. A missing proof is not a reason to switch to direct trust.
For example, Nix may have substituted a library with a different runtime
dependency than the one its builder used. A truthful record of the resulting
build need not link to any available record of the library.

`laut sign-and-upload` publishes the same IA envelope under two keys:
`laut/nix-ia-drv-fully-masked/<masked hash>` and
`laut/nix-ca-rdrv/<hash part of the resolved derivation path>`. CA uses
only the latter. The local trace DB records the keys in one transaction;
remote uploads are separate requests. Finding a statement under either key
doesn't establish that it answers your question.

### Cache collections

Each key holds one `application/json` document, in the order shown here
so streaming clients can read the download index first:

```json
{
  "version": 1,
  "nars": {
    "<uncompressed NAR SHA-256 in lowercase hex>": [
      {"url":"nar/example.nar.zst", "compression":"zstd", "fileHash":"sha256:...", "fileSize":12345}
    ]
  },
  "provenance": [
    {"payloadType":"application/vnd.in-toto+json", "payload":"...", "signatures":[{"keyid":"...", "sig":"..."}]}
  ]
}
```

`provenance` contains the same DSSE envelopes as `laut sign` and the local
trace DB. Only these envelopes supply evidence. The unsigned `nars` index
lists cache-specific representations in preference order. `fileHash` and
`fileSize` describe the downloaded file and are optional. After `nix copy`,
`laut sign-and-upload` reads matching `.narinfo` entries from the destination
cache. It uses the registered NAR hash even for IA, never the synthetic hash.
The index can be empty when only statements are available.

Uploads preserve other envelopes and representations, updating existing URLs
in place and appending new ones. An unattested collection can have an `outputs`
map only while `provenance` is empty. Verification ignores that map.
Old line-delimited objects must be replaced before publishing to the same keys.

## Example

Here are two executions of `sample` with Nix 2.35.6. Each writes
`library=` followed by the path of `sample-lib` and a newline to its only
output. Both files are 176 bytes as NARs. Their hashes differ because the
paths in the files differ.

Compare `resolvedInput` in the two statements. Then compare the CA subject's
`storePath` and `digest` with the IA subject's `annotations.resolvedOutput`.
For this pair they agree exactly. The IA file you download still has the
NAR hash starting with `22a5`, not `02c8`. The local digest starting with
`3a95` agrees: only the spelling of the library's path changed.

### Native CA build

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "predicate": {
    "buildDefinition": {
      "buildType": "https://github.com/mschwaig/laut/slsa/build-types/ca/v1",
      "externalParameters": {
        "criticalFeatures": [],
        "name": "sample",
        "resolvedInput": {
          "digest": {
            "nix-store-fingerprint-sha256": "7e29bb21dd7de43de0003a2cd52939d839f8fc9c9eae91f6b5b796355d17fe2d"
          },
          "storePath": "kkyghffq74lxa0f42yyhhwnad3bjm1z0-sample.drv"
        },
        "storeDir": "/nix/store"
      }
    },
    "runDetails": {
      "builder": {
        "id": "urn:laut:builder:sha256:f72a49c0ea0944c91c2686d510e7e7b9b9c1674407cda170bb42246264d92331",
        "version": {}
      },
      "metadata": {
        "drvPath": "kkyghffq74lxa0f42yyhhwnad3bjm1z0-sample.drv",
        "invocationId": "afc583a8aca10a419e3b2c3bc2a4b634"
      }
    }
  },
  "predicateType": "https://slsa.dev/provenance/v1",
  "subject": [
    {
      "annotations": {
        "localContent": {
          "digest": {
            "nix-nar-local-sha256": "3a9539b8f228259b6974532a2ec9499b0c8520a077cb5c27d6b539c9d1591df1"
          }
        },
        "narinfo": {
          "ca": "fixed:r:sha256:1xxknkr9cy3cphpzillqs9cmi0rvm2n1nf86smb0ps5ahr1dzj02",
          "narSize": 176,
          "references": [
            "rpspg5b5igp32ria3ri761ks9bqych9f-sample-lib"
          ]
        }
      },
      "digest": {
        "nix-nar-sha256": "02c8df4286aae80b56d506391baca83b835859d298d2f82fbc6c7896f2b4b3f7",
        "nix-store-fingerprint-sha256": "4138683ff2caa81e64dd56d46db37a53c11a8a36e2d57c10cf1267edd0c99399",
        "snix-castore-entry-tvl-cl12216": "EiQSIMxTAkRXISeNX9WE5ljUZWDpweO4bwq8dTTieL6pnb5ZGD8="
      },
      "name": "out",
      "storePath": "6s51mhakgarnskf52jsg7kyq7lpi9vd3-sample"
    }
  ]
}
```

### IA build

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "predicate": {
    "buildDefinition": {
      "buildType": "https://github.com/mschwaig/laut/slsa/build-types/ia/v1",
      "externalParameters": {
        "criticalFeatures": [],
        "iaInput": {
          "digest": {
            "nix-ia-drv-fully-masked": "b2991b5479ed5971f67dd17eabf57b070adab5e6faef14e5075792935a2d190b"
          }
        },
        "name": "sample",
        "resolvedInput": {
          "digest": {
            "nix-store-fingerprint-sha256": "7e29bb21dd7de43de0003a2cd52939d839f8fc9c9eae91f6b5b796355d17fe2d"
          },
          "storePath": "kkyghffq74lxa0f42yyhhwnad3bjm1z0-sample.drv"
        },
        "storeDir": "/nix/store"
      }
    },
    "runDetails": {
      "builder": {
        "id": "urn:laut:builder:sha256:f72a49c0ea0944c91c2686d510e7e7b9b9c1674407cda170bb42246264d92331",
        "version": {}
      },
      "metadata": {
        "drvPath": "321yi6x81mq9rm4miajg9jz80m0qs4nr-sample.drv",
        "invocationId": "b9bcb2c012aa0072614c79477b0887da"
      }
    }
  },
  "predicateType": "https://slsa.dev/provenance/v1",
  "subject": [
    {
      "annotations": {
        "localContent": {
          "digest": {
            "nix-nar-local-sha256": "3a9539b8f228259b6974532a2ec9499b0c8520a077cb5c27d6b539c9d1591df1"
          }
        },
        "narinfo": {
          "narSize": 176,
          "references": [
            "bbiq7lqxxxf4jx65605ynjibxx4kxz09-sample-lib"
          ]
        },
        "resolvedOutput": {
          "digest": {
            "nix-nar-sha256": "02c8df4286aae80b56d506391baca83b835859d298d2f82fbc6c7896f2b4b3f7",
            "nix-store-fingerprint-sha256": "4138683ff2caa81e64dd56d46db37a53c11a8a36e2d57c10cf1267edd0c99399",
            "snix-castore-entry-tvl-cl12216": "EiQSIMxTAkRXISeNX9WE5ljUZWDpweO4bwq8dTTieL6pnb5ZGD8="
          },
          "referenceHashes": [
            "rpspg5b5igp32ria3ri761ks9bqych9f"
          ],
          "storePath": "6s51mhakgarnskf52jsg7kyq7lpi9vd3-sample"
        }
      },
      "digest": {
        "nix-nar-sha256": "22a5d8887864c59f930f44b106e61810bf2e17b4b2fb3fad429821ed7479a088"
      },
      "name": "out"
    }
  ]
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
