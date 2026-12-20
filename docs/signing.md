# Signing and distributing build provenance with `laut`

These are the conventions `laut` uses to authenticate a [Nix build
statement](slsa-provenance-v1.md). For example, another implementation
could sign the same kind of statement with a different algorithm, but
`laut` would need to support that algorithm to verify the signature.

## DSSE envelope

`laut` uses the [DSSE JSON envelope][envelope] with the [in-toto payload
type][type] `application/vnd.in-toto+json`:

```json
{
  "payloadType": "application/vnd.in-toto+json",
  "payload": "<base64 of the JSON statement>",
  "signatures": [{ "keyid": "sha256:<fingerprint>", "sig": "<base64 of the signature>" }]
}
```

DSSE allows several signatures per envelope. `laut` requires exactly one.
It rejects unknown envelope and signature fields, other payload types and
duplicate JSON keys. It writes standard base64 and accepts both standard
and URL-safe base64, with or without padding.

## Signature algorithm

`laut` currently supports pure ML-DSA-65 ([FIPS 204][fips]) with an empty
context string. Sign the [DSSE pre-authentication encoding][dsse] of the
payload type and the JSON bytes. For the payload type above this is the
ASCII prefix `DSSEv1 28 application/vnd.in-toto+json N ` followed by the
exact statement bytes. Substitute their decimal byte count for `N`, without
leading zeros. Verify those same bytes before parsing the statement.

## Signing keys and builder IDs

The fingerprint is the SHA-256 hash of the public key's DER-encoded
SubjectPublicKeyInfo, as lowercase hexadecimal. `laut` reads public keys
in PEM format. For local signing it uses [RFC 9881][keys] seed-only PKCS#8
private keys in PEM format.

The fingerprint occurs in two places with different meanings:

- `signatures[0].keyid` is `sha256:<fingerprint>`. DSSE leaves this hint
  unsigned. It can narrow down which configured keys to try. If absent or
  empty, all configured keys are candidates.
- `predicate.runDetails.builder.id` is `urn:laut:builder:sha256:<fingerprint>`.
  It is part of the signed statement. `laut` checks that the fingerprint
  belongs to the key that verified the signature.

The key can belong to one build machine or to a build farm. If the farm
signs on behalf of several machines, the signature alone doesn't tell you
which machine performed the build.

Rotating the key changes the builder ID. Where [SLSA requires different
builder IDs][builder] for modes with different security properties, `laut`
requires separate keys.

## Binary caches

`laut` looks up statements by the 32-character Nix base32 hash part of
the resolved derivation path, derived from the signed full fingerprint.
`nix-ca-rdrv` names this cache layout, not a signed digest scheme. Neither SLSA nor DSSE
defines this cache layout. Relative to the cache root, `laut` uses
`laut/<scheme>/<hash>`. For the [example statement](slsa-provenance-v1.md#example)
the path is:

```text
laut/nix-ca-rdrv/jy80sl8j6218d6mwnqlyirmhskxibags
```

The file contains one complete DSSE envelope per line (JSON Lines).
Several builders can publish statements for the same resolved input hash,
including builds that produced different outputs. HTTP publishers use
conditional writes to avoid overwriting concurrent additions.

## Verification

`laut` checks each envelope separately. In addition to authenticating the
statement and checking its structure, `laut` requires:

- The expected build type (CA or synthetic IA).
- A `storeDir` of `/nix/store`, the logical store directory `laut` supports.
- The `name` and complete `nix-store-fingerprint-sha256` of the locally resolved derivation.
- Exactly the declared output slots, each with the expected store name,
  a full `nix-store-fingerprint-sha256` and a `nix-nar-sha256`.
- An empty set of `criticalFeatures`. `laut` doesn't support any yet.

Builders agree on an output only when both required identifiers match.
`laut` derives paths for dependency substitution. It also checks locally
computed synthetic IA store identities when available. Comparing signed
NAR hashes does not itself check the bytes of a downloaded NAR.

If any check fails, `laut` skips the statement, including all its outputs.
Other statements in the same file can still contribute to [verification
under the user's trust model](semantics.md).

## Optional metadata

`laut` records Nix component versions in `builder.version` when available
and may include an experimental castore identifier. Verification does not
require or compare it.

With `--include-preimage`, `runDetails.byproducts` includes a descriptor
named `laut-debug-preimage`. Its `content` is base64-encoded JSON with the
derivation path and resolved ATerm. The name comes from `externalParameters.name`. The debug probe reads these
records without authenticating them. It needs a directory listing of
`laut/nix-ca-rdrv/` to scan an HTTP cache. Normal verification doesn't.

[envelope]: https://github.com/secure-systems-lab/dsse/blob/v1.0.2/envelope.md
[type]: https://github.com/in-toto/attestation/blob/main/spec/v1/envelope.md
[dsse]: https://github.com/secure-systems-lab/dsse/blob/v1.0.2/protocol.md
[fips]: https://doi.org/10.6028/NIST.FIPS.204
[keys]: https://www.rfc-editor.org/rfc/rfc9881.html
[builder]: https://slsa.dev/spec/v1.2/build-provenance#builder
