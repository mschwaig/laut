# Combined IA statement (draft)

The build type `https://github.com/mschwaig/laut/slsa/build-types/ia/draft`
describes a regular input-addressed execution. It uses the [v1 statement
and builder conventions](slsa-provenance-v1.md) but changes which artifact
the subject describes. Previous `synthetic-ia/v1` claims are not accepted as
this draft. A miss requires new evidence, not a weaker verification policy.

## Inputs

`externalParameters` contains `storeDir`, `name`, `criticalFeatures`,
`iaInput`, `conversion` and `resolvedInput`. All store paths elsewhere in
this draft are basenames under the signed logical `storeDir` (`/nix/store`).

`iaInput.digest.nix-ia-drv-fully-masked` is the SHA-256 of the fully masked
ATerm in lowercase hex. Replace input derivations with their input-masked
hashes, stopping at fixed outputs. Only for the root, clear its own output
paths and corresponding environment variables. Derive each original IA path
with Nix's `makeOutputPath(slot, maskedHash, name)`. The signer checks this
against the declared outputs and requires the complete `OUT_PATHS` set.

`conversion` selects the interpretation of the resolved input and outputs
together. `synthetic-ia/experiment-1` uses the [synthetic recipe](synthetic-input-hashing.md)
and [output](synthetic-output-hashing.md) rules. `resolvedInput` carries the
resolved derivation's `storePath` and `digest.nix-store-fingerprint-sha256`:
SHA-256 of the Nix store path fingerprint **before** compression, in lowercase
hex. Compress to 20 bytes and encode in Nix base32 to recover the path hash.
Check the basename using `name` plus one `.drv` suffix. Resolved admission
checks the full fingerprint, not merely the lookup key.

## Outputs

One subject per output slot. `digest.nix-nar-sha256` identifies the original
NAR. `annotations.narinfo` contains its registered `narSize` and sorted,
unique direct `references`. These are the edges Nix registered, independently
of the reference scan used for synthetic conversion.

`annotations.resolvedOutput` carries the synthetic `storePath` and `digest`.
Check the full fingerprint against the basename using Nix output naming.
The NAR hash and [castore entry](known-schemes/snix-castore-entry-tvl-cl12216.md)
here refer to the rewritten object. For resolved IA verification, agreement
uses the synthetic fingerprint and rewritten NAR hash. Self-references are
handled by the conversion; cycles between distinct outputs are unsupported.

## Execution and lookup

`runDetails.metadata.drvPath` records the actual derivation used for this
execution. It is required, public and signed. It need not equal the consumer's
path: changing a fetch URL behind a fixed-output boundary can change the
`.drv` without changing the IA output paths.

`sign-and-upload` publishes the same DSSE envelope under two JSON Lines keys:

- `laut/nix-ia-drv-fully-masked/<64 hex digits>` for `verify-ia-direct`;
- `laut/nix-ca-rdrv/<32 Nix base32 characters>` for `verify`.

The host DB records both keys in one transaction. Remote uploads are separate
requests. A direct consumer checks the expected IA recipe and concrete output
map, even for an unfamiliar conversion. A resolved consumer also requires the
supported conversion and recursively grounded inputs, allowing explicit
legacy cache boundaries as described in [the semantics](semantics.md).
Both reject unsupported critical features. Signing today does not guarantee
that all historical inputs can be grounded later.
