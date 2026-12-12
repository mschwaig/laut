# Laut SLSA Provenance v1

This profile describes one completed Nix build attempt, not an aggregation of
attempts or an unresolved dependency graph. The signed statement maps one
complete resolved request to named output resources, each with sibling identity
representations. SLSA schema compliance does not claim a SLSA security level.

This profile applies laut's original [format design principles](design.md):
independent producer/consumer evolution, incremental verification of evidence,
cryptographic agility, and coexisting representations. `criticalFeatures` is
part of the contract of both build types below.

## Envelope

The in-toto Statement v1 / SLSA Provenance v1 payload defined below is
independent of the outer authentication envelope. Trace collections are JSON
Lines streams dispatched by each line's `mediaType`; verifiers ignore lines
with unknown `mediaType` values without failing the collection. Serialize the
statement once; verification uses those exact bytes, not canonicalized JSON.
Reject duplicate JSON object keys.

Post-quantum and classical algorithms are strictly separated by bundle version
and never commingled:

### Sigstore Bundle v2.0 (Post-Quantum, Default)

Media type: `application/vnd.dev.sigstore.bundle.v2.0+json`
(`dev.sigstore.bundle.v2`, unstable draft). Carries `payload` (`payloadType:
"application/vnd.in-toto+json"`, base64 statement bytes) and
`verificationMaterial` (proto3 `oneof` of `publicKey` or
`transparencyLogProof`, with no public-key hints).

- **ML-DSA-65** (FIPS 204, pure variant, empty context, NIST Level 3) —
  **default** for `laut generate-key` and `services.laut.sign.keyAlgorithm`.
  Private keys are RFC 9881 PKCS#8 PEM (seed-only or OpenSSL seed+expanded);
  public keys are RFC 9881 SPKI PEM or `[name:]ml-dsa-65:<base64-spki-der>`.
  Emits direct `verificationMaterial.publicKey` bundles signing
  `"sigstore.dev/v1" || 0x00 || SHA256(SHA256(PAE))`. Logging ML-DSA-65 to
  Rekor is currently rejected explicitly until C2SP (`idleaf-tlog`) and Rekor
  assign an ML-DSA-65 receipt type.
- **ML-DSA-44** (FIPS 204, pure variant, empty context, NIST Level 2) —
  shorter post-quantum key for both direct (`verificationMaterial.publicKey`)
  and logged (`verificationMaterial.transparencyLogProof`) Bundle v2.0 traces.
  Logged bundles sign the C2SP `idleaf-tlog` leaf prefix
  `"c2sp.org/idleaf-tlog" || 0x00 || 0x01 || SHA256(0x06 || raw_pubkey) || SHA256(SHA256(PAE))`
  and embed the `c2sp.org/tlog-proof@v1` returned by Rekor `serve-identity`.
  Because direct and logged v2.0 signatures use distinct domain separators, a
  logged signature cannot be downgraded to a direct bundle by stripping the log
  proof.

Optional `verificationMaterial.publicKey.timestamps` (RFC 3161 timestamps) is
preserved untouched on round-trip.

### Sigstore Bundle v0.3 (Classical Compatibility)

Media type: `application/vnd.dev.sigstore.bundle.v0.3+json` with `dsseEnvelope`,
payload type `application/vnd.in-toto+json`, and one DSSE signature over DSSE
PAE:

- **ECDSA P-384 with SHA-384** (`PKIX_ECDSA_P384_SHA_384`, ASN.1 DER signature).
  Private keys are PKCS#8 or SEC1 PEM; public keys are SPKI PEM or
  `[name:]ecdsa-p384:<base64-spki-der>`.
- **Ed25519ph** (`PKIX_ED25519_PH`, RFC 8032, SHA-512 prehash, empty context) —
  reuses existing Nix Ed25519 keyfiles (`name:<base64>`) as well as PKCS#8/SPKI
  PEM. Pure Ed25519 signatures are rejected.

For v0.3 bundles, public-key hints use the SSH
`SHA256:<base64-without-padding>` fingerprint convention used by
`go-securesystemslib`'s DSSE adapter (`ssh-ed25519` or `ecdsa-sha2-nistp384`).
Producers emit the same hint in `verificationMaterial.publicKey.hint` and
`dsseEnvelope.signatures[0].keyid`. Verifiers reject conflicting non-empty
hints, allow an omitted/empty DSSE `keyid`, and never treat hints as
authorities: verification always dispatches on and derives identity from the
configured trusted key that verifies the claim.

`verificationMaterial.timestampVerificationData` (optional RFC 3161 timestamps
defined by Sigstore Bundle v0.3) is accepted and preserved untouched on
round-trip so timestamped v0.3 bundles are not rejected.

## Build Definition

The statement `_type` is `https://in-toto.io/Statement/v1` and `predicateType`
is `https://slsa.dev/provenance/v1`. Under `predicate`,
`buildDefinition.externalParameters` defines only:

- `resolvedInput`: a required ResourceDescriptor for the complete resolved
  request, with a nonempty `digest` map and optional ResourceDescriptor metadata.
  Every entry identifies the same complete request, not one of its dependencies.
- `criticalFeatures`: a set represented as an array of unique strings, declaring
  departures from baseline assumptions that are unsafe to ignore. The initial
  signer emits `[]`.

Reject unknown external parameter fields. `buildType` defines this parameter
interface, following [SLSA v1.2 externalParameters](https://slsa.dev/spec/v1.2/build-provenance#builddefinition).

The `digest` map is a DigestSet: nonempty scheme keys with nonempty string values.
Unknown-only maps are structurally valid; no known scheme is universally
required. Scheme keys are compared exactly.

The current producer emits `resolvedInput.digest["nix-ca-rdrv"]`:
the existing 32-character Nix-base32 digest of the resolved derivation store
path. This scheme uses the existing Nix text-store-path construction, including
the resolved ATerm, references, store root, and derivation name, followed by
Nix's 20-byte digest compression. It is not SHA-256 of the ATerm alone.
Dependencies are already resolved to content identities before hashing; the
hash neither specifies nor commits to the original unresolved derivation graph.
Verifiers reconstruct the request from their own graph and candidate resolutions.

Nix store paths in this profile use `/nix/store`. Changing the store-root semantics
requires another build type. The following versioned, distinct build types make
the CA/IA distinction mandatory rather than an ignorable annotation. (If adopted
upstream in the Nix ecosystem, future revisions may move to a `laut.nixos.org`
namespace.)

### CA

Build type: `https://github.com/mschwaig/laut/slsa/build-types/ca/v1`

Execute the resolved, floating content-addressed Nix derivation. Its output
identities are the realized Nix store paths and the contents serialized as NARs.
Use the existing resolved-ATerm hashing algorithm in
`laut-sign/src/constructive_trace.rs`.

### Synthetic IA

Build type: `https://github.com/mschwaig/laut/slsa/build-types/synthetic-ia/v1`

Execute an input-addressed derivation, then describe its synthetic CA-equivalent
request and outputs using the existing IA closure rewriting algorithm. Replace
dependency paths with synthetic CA paths and own output paths with placeholders
when computing the input hash. Output subjects describe the rewritten contents,
not the original IA NAR bytes. CA and synthetic IA evidence are not interchangeable.

### Direct IA (Legacy-Flavor Replacement)

Build type: `https://github.com/mschwaig/laut/slsa/build-types/ia/v1`

Replace legacy Nix per-output Ed25519 `.narinfo` signatures for input-addressed
derivations with a single per-derivation plain DSSE v1.0 envelope (post-quantum
ML-DSA-65 by default, with `signatures[0].keyid = "sha256:<spki-fp>"` for O(1)
verify-before-parse key routing; `laut` also supports logged Sigstore Bundle
v2.0 ML-DSA-44 and classical v0.3 envelopes in the same JSONL collection)
fitting into a single substitution round-trip without fetching `.narinfo`:

- **Input identity (`resolvedInput.digest["nix-ia-drv-modulo"]`)**: lowercase
  64-character hexadecimal SHA-256 of Nix's `hashDerivationModulo(drv,
  maskOutputs=false)` (`derivation::masked::hashInput` in Nix >= 2.34,
  `Derivation::hash_derivation_modulo` in `nix-compat`). Although this is an
  *unresolved* input hash rather than a resolved derivation hash, it matches
  IA store-path cache invalidation across all outputs of a derivation
  (invariant to mirror/FOD-deriver changes).
- **Output subjects (`subject[]`)**: one entry per output of the derivation,
  carrying:
  - `digest["nix-ia-store-path"]`: the absolute `/nix/store/<hash>-<name>` IA
    output store path.
  - `digest["nix-nar-sha256"]`: lowercase 64-character hex SHA-256 of the
    uncompressed NAR bytes.
  - `annotations.nix_narinfo`: signed `.narinfo`-equivalent fields so Nix can
    substitute the output directly without a second `.narinfo` round-trip:
    `narSize` (integer), `references` (sorted array of `<hash>-<name>` store
    path basenames), `url` (cache-relative NAR path, e.g. `nar/<nix32>.nar.xz`),
    `compression` (Nix compression name, e.g. `xz`, `zstd`, `none`), optional
    `fileHash` (`sha256:<64-hex>`), optional `fileSize` (integer), optional
    `deriver` (`<hash>-<name>.drv`), and optional `ca`.
- **Verification semantics**: because `nix-ia-drv-modulo` does not commit to
  resolved dependency content hashes, `ia/v1` claims are treated as another
  flavor of legacy signature in `laut verify`: they are admitted **only** for
  signers configured as `KeyLegacy` leaves in the trust model (terminating
  dependency grounding at that derivation) and are never accepted as resolved
  evidence for regular `Key` leaves.

### Critical Features and Admission

The full signed field is
`predicate.buildDefinition.externalParameters.criticalFeatures`. Each marker is
an opaque string compared exactly. Even `""` is a structurally valid marker,
not an empty set or a supported feature.

Absent, `null`, and `[]` all mean the empty set, following
[SLSA parsing rules](https://slsa.dev/spec/v1.2/build-provenance#parsing-rules).
Otherwise the field must be an array of strings without duplicates; wrong types,
non-string elements, and duplicate strings are malformed. Array order has no
semantic significance.

Producers MUST truthfully mark departures that would be unsafe to interpret as
baseline claims. Optional evidence that leaves the baseline claim intact does
not need a marker merely because some consumers do not understand it.

Shared format validation, signing, and cryptographic verification accept any
well-formed marker set structurally. This does not authorize it for reasoning.
Before inserting any facts, the actual verifier separately checks the signed
set: an unknown or unaccepted marker makes that entire atomic output claim
ineligible. Other claims, including claims in the same cache object, remain
eligible for their own checks. The current laut verifier rejects all nonempty
sets.

The Nix resolved input hash and hence its trace lookup do not commit to
the marker list. The signature covers the list separately, and admission must
check it even when the input hash matches.

## Subjects

Each subject is one logical named output ResourceDescriptor, with a unique
nonempty `name` and a nonempty `digest` map following the same DigestSet rules
as `resolvedInput`.

The current producer emits these sibling schemes in each subject's `digest`:

- `nix-ca-store-path`: the output's absolute CA or synthetic CA `/nix/store` path.
- `nix-nar-sha256`: lowercase 64-character hexadecimal SHA-256 of the NAR bytes
  (after rewriting for synthetic IA). Producers convert the existing Nix-base32
  NAR hash to hex.
- `snix-castore-entry`: base64 of the existing empty-root-name castore Entry
  protobuf for that output.

Other schemes are allowed as equal siblings. `annotations.laut_output` retains
other Nix derivation output metadata, excluding `path` and `hash`, which have
identity representations above. `mediaType` is optional; the current producer
omits it.

These custom schemes use the standard
[in-toto DigestSet](https://github.com/in-toto/attestation/blob/main/spec/v1/digest_set.md)
extension mechanism, including immutable references. Every scheme must define
what it identifies and how it is encoded.

### Sibling Example

```json
{
  "predicate": {
    "buildDefinition": {
      "externalParameters": {
        "resolvedInput": {
          "digest": {
            "nix-ca-rdrv": "00000000000000000000000000000000",
            "example-request": "immutable-request-reference"
          }
        },
        "criticalFeatures": []
      }
    }
  },
  "subject": [
    {
      "name": "out",
      "digest": {
        "nix-ca-store-path": "/nix/store/00000000000000000000000000000000-example",
        "nix-nar-sha256": "0000000000000000000000000000000000000000000000000000000000000000"
      }
    }
  ]
}
```

### Current Admission

Before inserting facts, the current verifier requires:

- Authentication, required log checks, and critical-feature admission.
- A well-formed `nix-ca-rdrv` identity matching the locally reconstructed
  request hash and the cache lookup hash.
- The matching CA/IA build type.
- A usable `nix-ca-store-path` for every subject.

Failure excludes the whole claim, not just an unusable output or other claims
in the cache collection.

## Supplementary Evidence

Unknown signed metadata, annotations, and digest keys are retained,
not stripped when admitting a claim. Subject to the structural requirements
above, consumers may ignore what they do not use. This follows the
[in-toto parsing rules](https://github.com/in-toto/attestation/blob/main/spec/v1/README.md#parsing-rules)
and [SLSA extension rules](https://slsa.dev/spec/v1.2/build-provenance#extension-fields):
ignorable extensions must not change the meaning of another field. The closed
`externalParameters` interface and its checked `criticalFeatures` set are not
ignorable extensions.

## Run Details

`builder.id` is `urn:laut:builder:sha256:<fingerprint>`, where the fingerprint
is SHA-256 of the signing key's DER SubjectPublicKeyInfo. It identifies the
execution trust boundary. This managed-key profile requires the ID to match the
verifying key, establishing the signer-builder pair explicitly.
Use separate keys for independently trusted execution boundaries. Under
[SLSA's builder rules](https://slsa.dev/spec/v1.2/build-provenance#builder), modes
with different security attributes MUST have different builder IDs. Since this
profile derives IDs from keys, those modes require separate keys. Neither an
annotation nor a critical marker substitutes for that separation.

`builder.version` may contain `nixFlavor`, `nixVersion`, and other string-valued
component versions.

`metadata.invocationId` is a random 128-bit value encoded as 32 lowercase hex
characters. It identifies a claimed attempt, not an independently verified
execution or a guarantee of complete disclosure. Publication retries preserve
the original statement and ID.

When explicitly requested for diagnostics, `byproducts` contains a descriptor
named `laut-debug-preimage`, media type `application/json`, with base64 `content`
holding the debugging JSON (derivation name/path and resolved ATerm preimage).
It is not emitted by default. Debug corpus inspection is deliberately
unauthenticated and does not admit claims into verification.

## Hardware Attestation Byproducts

Hardware-attested builders (see [hardware-attested builds](hardware-attestation.md))
keep the standard Sigstore Bundle (v2.0 or v0.3) outer envelope signed by a
dedicated long-lived operator key `K_op`, and attach hardware attestation
evidence under `predicate.runDetails.byproducts`. Attestation monotonically
strengthens a claim and does **not** set a `criticalFeatures` marker; consumers
that do not require attestation may ignore the byproduct while consumers that
configure `require_attestation` on a trust-model key leaf enforce both `K_op`
and the hardware evidence.

### Claim Commitment

To bind a hardware attestation document to a statement without circularly
hashing `byproducts`, laut defines a deterministic 48-byte SHA-384 **claim
commitment** `C` over the exact authenticated build claim:

```text
preimage =
    "laut:claim:v1\0"
 || u64_be(len(buildType))    || buildType
 || u64_be(len(builder.id))   || builder.id
 || u64_be(len(resolvedInput.digest))
    for each (scheme, value) in resolvedInput.digest sorted by scheme bytes:
        || u64_be(len(scheme)) || scheme
        || u64_be(len(value))  || value
 || u64_be(len(criticalFeatures))
    for each feature in criticalFeatures sorted by bytes:
        || u64_be(len(feature)) || feature
 || u64_be(len(subject))
    for each subject sorted by subject.name bytes:
        || u64_be(len(name)) || name
        || u64_be(len(subject.digest))
           for each (scheme, value) in subject.digest sorted by scheme bytes:
               || u64_be(len(scheme)) || scheme
               || u64_be(len(value))  || value

C = SHA-384(preimage)
```

All lengths and counts are 8-byte unsigned big-endian integers; strings are
UTF-8 bytes. `C` commits to `builder.id` (preventing cross-operator replay of a
hardware attestation), `buildType`, all sibling input and output digests, and
`criticalFeatures`, while fitting in 48 bytes (`<= 64 B` for SEV-SNP/TDX and
`<= 512 B` for AWS Nitro `user_data`).

### AWS Nitro Sandboxes (`aws-nitro-nsm-attestation`)

An AWS Nitro Sandbox attaches a `byproducts` entry (at most one per statement):

- `name`: `"aws-nitro-nsm-attestation"`
- `mediaType`: `"application/cose; cose-type=\"cose-sign1\""`
- `content`: standard base64 of the raw CBOR `COSE_Sign1` (tag 18, `ES384`)
  attestation document returned by `/dev/nsm`.

Verification checks:

1. Valid CBOR `COSE_Sign1` (ES384) and valid Nitro `AttestationDocument`
   structure (`digest == "SHA384"`, non-empty `module_id`, `timestamp > 0`,
   valid PCR map and CA bundle).
2. X.509 certificate chain (`certificate` → `cabundle` → configured root CA,
   e.g. `AWS_NitroEnclaves_Root-G1`) including ECDSA P-384 signatures, basic
   constraints (`CA`/`pathLenConstraint`), key usage (`keyCertSign` on CAs,
   `digitalSignature` on leaf), and validity at the verification timestamp
   (trusted log/TSA timestamp in production).
3. Configured PCR policy matches, requiring at least one non-zero image
   measurement (`PCR0` or `PCR8`) to block `debug_mode: true`.
4. Pre-build input commitment in `PCR16`:
   ```text
   PCR16 == SHA-384(0^48 || "laut:v1\0" || buildType || "\0" || nix_ca_rdrv)
   ```
   extended and locked via `LockPCR(16)` before running untrusted build code.
5. `AttestationDocument.user_data == C` (48-byte claim commitment).

## Storage and Logging

Signature collections are indexed inside caches at `laut/<scheme>/<hash>`.
- CA and synthetic-IA resolved traces use `laut/nix-ca-rdrv/<32-char-nixbase32>`.
- Direct IA (`ia/v1`) bundles use `laut/nix-ia-drv-modulo/<64-char-hex>`.

Each collection is one JSON Lines object, one complete bundle per line.
Conditional create/replacement preserves concurrent contributions.

Cache URLs name the cache root. The debug corpus uses that same root and scans
`laut/nix-ca-rdrv/`, requiring a directory listing for HTTP caches.

Direct v2.0 bundles carry `verificationMaterial.publicKey` (no log proof);
logged v2.0 bundles carry `verificationMaterial.transparencyLogProof` with a
`c2sp.org/tlog-proof@v1` inclusion proof and C2SP `subtree/v1` timestamped
ML-DSA-44 checkpoint binding the `c2sp.org/idleaf-tlog` leaf
(`0x01 || SHA256(0x06 || raw_pubkey) || SHA256(SHA256(PAE)) || SHA256(sig)`).
Direct v0.3 bundles have no `tlogEntries`; logged v0.3 bundles attach verified
Rekor v2 `hashedrekord` v0.0.2 evidence binding the DSSE PAE digest (`SHA2_384`
for ECDSA P-384, `SHA2_512` for Ed25519ph), signature, and public key SPKI to a
signed checkpoint via an inclusion proof. Both log modes use RFC 6962 SHA-256
Merkle trees.

Log keys and identities are configured independently of trusted build signers.
A log does not grant build authority. A verification-wide logged requirement
cannot be downgraded by removing proof material. Ordinary verification is offline
with respect to the log.

The cache/archive must retain the full bundles: Rekor records commitments, not
statement payloads. Inclusion proves membership in a signed tree, not complete
cache results or global non-equivocation. No trusted signing time is asserted
in this managed-key profile yet.

### Future Work: C2SP Witness Cosignatures (TODO)

TODO: Support verifier-configured C2SP `cosignature/v1` witness-quorum policies
over `inclusionProof.checkpoint.envelope`:

- Verify a verifier-chosen threshold of C2SP `cosignature/v1` witness lines
  inside `checkpoint.envelope` (which requires no wire-format changes to Bundle
  v0.3 or Rekor v2 checkpoints), providing both global non-equivocation
  (split-view defense) and offline decentralized upper-bound timestamps.
- Support optional post-hoc / private witness bridging via RFC 6962 consistency
  proofs from `tlog-tiles` (`(bundle_size, bundle_root) -> (witnessed_size,
  witnessed_root)`) when a bundle's embedded checkpoint does not satisfy the
  verifier's witness policy, without modifying the DSSE signature.
- Track Sigstore's post-quantum `c2sp.org/tlog-proof@v1` / Bundle v2.0 +
  ML-DSA log stack once stabilized, keeping the inner DSSE + in-toto + SLSA
  claim unchanged.

## Log Configuration

`--trusted-root` (or `trusted_root` in `verify.json`) reads a local Sigstore
TrustedRoot v0.1 JSON file. The `tlogs` entries provide `baseUrl`,
`hashAlgorithm: "SHA2_256"`, and `publicKey` with base64 DER `rawBytes` and
`keyDetails`. Supported checkpoint key details are:

- `ML_DSA_44` (C2SP `subtree/v1` timestamped ML-DSA-44 checkpoints for Bundle
  v2.0 / Rekor `serve-identity`; extension lines are forbidden)
- `PKIX_ECDSA_P384_SHA_384` (ASN.1 DER ECDSA over P-384, Bundle v0.3 only)
- `PKIX_ECDSA_P256_SHA_256` (ASN.1 DER ECDSA over P-256, Bundle v0.3 only)
- `PKIX_ED25519` (pure Ed25519 checkpoints, Bundle v0.3 only)

Configure the log's checkpoint origin as its scheme-less `baseUrl`, without a
trailing slash. For `ML_DSA_44` logs, the full checkpoint key ID is SHA-256 of
`origin || LF || 0x06 || raw_1312B_public_key`. For Ed25519 logs, it is SHA-256
of `origin || LF || 0x01 || raw_32B_public_key`. For ECDSA (P-256 and P-384) it
is SHA-256 of DER SPKI, following Rekor's convention. Any supplied `logId` or
`checkpointKeyId` must match. Checkpoint signatures use the first four bytes of
that ID as their hint. The log's signing keys must be trusted out of band,
never learned from the returned bundle or fetched from the submission endpoint.

This implementation uses the configured log keys as accepted authorities; it
does not enforce time-based key validity windows without a trusted timestamp.
Only the `tlogs` part of TrustedRoot is used. Certificate authorities, identity
providers, timestamp authorities, and automatic updates are not enabled.

Submission retries transient errors with the same signature and statement.
For v0.3 `serve`, an HTTP 409 duplicate-submission conflict is surfaced as an
error rather than silently re-signing or attempting online proof recovery; for
v2.0 `serve-identity`, Rekor returns HTTP 200 OK with a fresh `tlog-proof` for
duplicate submissions, which is authenticated identically to a 201 response.
The returned proof must be validated before a logged bundle is published. Cache
publication retries preserve the same complete bundle and use conditional writes.

The private interoperability tests pin Rekor v2.4.10 (`serve-identity` for
ML-DSA-44 Bundle v2.0 with ML-DSA-44 checkpoints, and `serve` for classical
v0.3) and `sigstore-go` v1.3.0 (for v0.3 classical interop; v2.0 `sigstore-go`
interop is deferred until upstream `sigstore-go` catches up to `rekor-tiles`
PR #1076's `c2sp.org/idleaf-tlog` leaf format and implements `KeyVerifier`).
