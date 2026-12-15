# Signing build provenance with `laut`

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

[envelope]: https://github.com/secure-systems-lab/dsse/blob/v1.0.2/envelope.md
[type]: https://github.com/in-toto/attestation/blob/main/spec/v1/envelope.md
[dsse]: https://github.com/secure-systems-lab/dsse/blob/v1.0.2/protocol.md
[fips]: https://doi.org/10.6028/NIST.FIPS.204
[keys]: https://www.rfc-editor.org/rfc/rfc9881.html
[builder]: https://slsa.dev/spec/v1.2/build-provenance#builder
