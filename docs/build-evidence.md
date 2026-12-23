# What does a builder vouch for?

Design note. This describes a proposed admission policy for build evidence,
not options available in `laut verify` today.

Suppose Alice publishes a cache from a GitHub Actions or GitLab CI workflow.
We might trust Alice to endorse an output. We might instead require evidence
that a particular Nix builder ran the resolved derivation in isolation and
observed that output. **Authenticating the workflow can satisfy the first
policy without satisfying the second.**

## Where the build boundary matters

A workflow can build a whole dependency closure. If a derivation can influence
the later step that collects provenance, the workflow can sign an inaccurate
claim about a different derivation. The signature and workflow identity can
both be genuine. Putting signing in a separate job protects the key, but if
that job signs whatever the build job reports, it still trusts the report.

For per-derivation evidence, ask which component identifies the resolved
inputs, enforces the build restrictions, and measures the final outputs.
Those observations must come from a supervisor protected from the workload.
A platform could provide this as a supervised build service. A measured VM
per derivation is another way to draw that boundary. Remote attestation lets
the verifier identify the supervisor image; the verifier must still trust
that image to perform those checks correctly.

## One operator, two required pieces of evidence

The [Nitro prototype](https://github.com/mschwaig/laut/blob/215a4977c022911bc5c8534e5e88353bebf1de63/docs/hardware-attestation.md)
proposes a useful pattern when the supervisor observes only part of what the
operator publishes:

1. The guest computes a commitment to the build type, builder ID, resolved
   input digests, critical features, and output names and digests. It asks
   Nitro to attest to that commitment alongside the guest measurements.
2. The operator embeds the resulting `COSE_Sign1` document in the in-toto
   statement's `predicate.runDetails.byproducts` and authenticates the whole
   statement. The operator's long-lived signing key stays outside the guest.
3. A verifier requiring both checks the operator identity, the Nitro chain,
   measurements and time evidence against policy, and recomputes the
   commitment from the **same statement** before admitting the build claim.

The operator endorses this particular attestation. The guest binds its
observations to the intended builder ID, so another operator cannot simply
relabel them. Including that ID does not prove who launched the guest; the
outer authentication establishes the endorsement. Neither piece alone meets
this policy.

The [prototype commitment](https://github.com/mschwaig/laut/blob/8a83a5f6a4c45ac72da4002b4593188408dfdec5/laut-sign/src/attestation.rs)
uses a versioned, deterministic encoding of selected fields. It excludes
byproducts to avoid committing to itself. It also excludes the operator's
invocation ID and host-side version metadata. A verifier cannot infer that
the guest observed those fields, or distinguish two executions of the same
claim by invocation ID. If the distinction matters, bind an execution
identifier inside the attested claim. Canonicalizing the entire JSON document
doesn't decide which fields the guest can vouch for.

## When to nest evidence

Nest evidence when the outer signer should endorse **that evidence** and it
is available at signing time. Keep independent or later observations separate:

| Evidence | What to bind it to |
| --- | --- |
| Guest report the operator endorses | The scoped build claim, including the intended builder ID; embed the report as above. |
| A second builder reproducing the result | Its own statement about the same resolved input and outputs, under its own identity. |
| An observer recording a cache publication later | A digest of the exact published evidence, with the representation specified. This records observation, not another build. |

For separate evidence, specify whether it identifies the claim, the signed
statement, or a particular publication. A digest of the S3 object's bytes
identifies that object representation; it won't survive recompression or a
JSON-to-protobuf conversion. A claim commitment survives such changes but
doesn't identify a particular signature.

The [Sigstore experiment](https://github.com/mschwaig/laut/commit/8a83a5f6a4c45ac72da4002b4593188408dfdec5)
kept the guest evidence inside the statement across bundle versions. This
fits the [v2 draft](https://github.com/sigstore/protobuf-specs/blob/main/protos/sigstore_bundle_v2.proto):
the bundle selects one outer verification method, while the guest can use
its own attestation format and algorithm. A log-backed workflow identity
could play the outer role if policy binds it to the builder ID. An independent
publication receipt is different: the draft's logged and unlogged signatures
cover different messages, so adding a receipt does not convert one to the other.

## How this feeds the trust model

Apply the evidence requirements **before** passing a signer's resolved input
and output map to the [verification semantics](semantics.md). For a leaf that
requires Nitro, missing, unsupported, invalid or mismatched evidence means no
claim for that leaf. The requirement comes from the verifier's policy, not
from whether the publisher happened to include a byproduct.

The operator and guest together supply **one** builder's claim, not two
independent votes. Likewise, a certificate, workflow identity and log proof
for the same build don't establish independent reproduction. When choosing
which failures a trust model should tolerate, consider shared dependencies:
two operators may rely on the same CI control plane, guest image or hardware
attestation authority.
