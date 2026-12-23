# Evaluating Sigstore Bundle v2 for laut

**Neither format has a compatibility guarantee.** The CLI uses
[plain DSSE](../README.md#trace-format-and-migration) for builds and caches.
We would like to move to Sigstore Bundle v2 if the draft stabilizes.
It gives us a common way to carry a locally signed statement, certificate
evidence or a transparency proof without requiring every builder to use an
online service. We want one published format. This experiment lets us compare
the candidates without making format selection part of the interface.

## What to try

```sh
nix develop -c cargo test --locked -p laut-sign --features experimental-bundle-v2
```

The feature exposes `laut_sign::bundle_v2::{sign, verify}`. The
[integration test](../laut-sign/tests/managed_v2.rs) shows both key types.
The [test vectors](../laut-sign/tests/managed_v2) keep the statements readable
beside detached signatures. Regenerate them with OpenSSL 3.6 on `PATH` using
`python3 laut-sign/tests/managed_v2/generate.py`. The test checks both directions
against OpenSSL, including deterministic ML-DSA signatures. This tests the
message construction and crypto, not interoperability with a Sigstore client.

The feature is off by default. Even when enabled, the CLI, hooks, trust model,
database and cache readers and writers still use the same DSSE path. Expect
experimental bundles to become unreadable as the draft changes. Don't publish
them as cache traces.

## Candidate profile: offline managed keys

We target [this revision of the v2 schema](https://github.com/sigstore/protobuf-specs/blob/7b8eb99c5babfd8630d3330c8d5c9fde0bff0b9b/protos/sigstore_bundle_v2.proto).
The `v2.0` media type alone does not identify a draft revision. Review changes
to the schema, signing input and vectors together before updating this pin.

* Use the lower-camel-case ProtoJSON fields, an embedded
  `application/vnd.in-toto+json` payload and only
  `verificationMaterial.publicKey.signature.signature`. Reject unknown and
  duplicate fields. Emit padded standard Base64. Binary protobuf storage is
  a separate question, not a second representation implemented here.
* Use the [Nix statement profile](slsa-provenance-v1.md) with explicit
  `criticalFeatures` (`[]` for none). Supply distinct features and unique
  subjects sorted by feature string and output name respectively, in UTF-8
  byte order. Serialize with [JCS](https://www.rfc-editor.org/rfc/rfc8785).
  Authenticate the received bytes first, then check canonical encoding.
  A verifier must not repair a statement before checking its signature.
* Sign `sigstore.dev/v1` followed by a zero byte and
  `SHA256(SHA256(DSSE_PAE(payloadType, payload)))`. Plain DSSE signs the PAE
  directly. Even identical statement bytes require a new signature. The draft
  also uses a different message for logging; uploading an unlogged signature
  later is not a conversion to logged authentication.
* Select the suite from the caller's trusted key. Check `builder.id` against
  `urn:laut:builder:sha256:` plus the lowercase SHA-256 hex digest of the
  DER SubjectPublicKeyInfo. The bundle supplies neither a key nor a suite.
  Use pure ML-DSA-65 (empty context) or **ordinary Ed25519**, not Ed25519ph.
  Ed25519 is a laut experiment in algorithm choice, not a claim of Sigstore
  client or public log support. The earlier [prototype](https://github.com/mschwaig/laut/commit/8a83a5f6a4c45ac72da4002b4593188408dfdec5)
  instead used v0.3 for classical signatures and v2 for ML-DSA.

Verification here establishes who endorsed the statement. It does not decide
whether its critical features are acceptable or whether the build ran in
isolation. See [What does a builder vouch for?](build-evidence.md) for how
additional evidence could qualify one builder's claim.

## Decision before stabilizing the cache format

Revisit this when upstream settles the signing contract, or before we commit
to a stable cache format, whichever comes first. To replace DSSE we want:

1. An upstream specification we can target long term, with an independent
   Sigstore implementation verifying our shared suite and vice versa.
2. Agreement on whether local signature suites can share the format, and how
   clients identify supported suites and keys offline.
3. A measured comparison of size and verification cost on real cache objects,
   including compression.
4. A way to bind certificate and logged identities to builders without counting
   several credentials for one build as independent reproductions.

If those conditions hold, replace DSSE and regenerate the fixtures. Otherwise
retain DSSE and retire the experiment rather than maintain two cache formats.
