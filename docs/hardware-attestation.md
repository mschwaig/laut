# Hardware-Attested Builds (AWS Nitro Sandboxes)

This document records the architecture and security design for running Nix
builds inside hardware-attested **AWS Nitro Sandboxes** (Firecracker v1.18+,
confidential mode) and incorporating their cryptographic attestations into
laut's [SLSA Provenance v1 profile](slsa-provenance-v1.md) and
[verification semantics](semantics.md), realizing the remote-attestation goals
of *Extending Cloud Build Systems to Eliminate Transitive Trust*
(SCORED '24, doi:10.1145/3689944.3696169).

## Why AWS Nitro Sandboxes (Firecracker v1.18+)

- **Classic KVM Firecracker** provides no hardware attestation: the parent host
  can read and modify guest RAM.
- **Classic AWS Nitro Enclaves** provide hardware attestation via the Nitro
  Secure Module (`/dev/nsm`), but have no block devices or networking (vsock
  only), which makes large Nix closures and scratch disks awkward.
- **Firecracker Nitro Sandboxes in confidential mode** run on ordinary EC2
  instances (x86_64 and Graviton, no `.metal` required), remove guest RAM from
  the parent instance via the AWS Nitro System (routing virtio DMA through
  per-device Device Memory Buffers), expose `virtio-blk` / `virtio-vsock`, and
  provide `/dev/nsm` producing CBOR `COSE_Sign1` (ECDSA P-384 / ES384)
  attestation documents chaining to `AWS_NitroEnclaves_Root-G1`.

## Core Format Design: Long-Lived Operator Key + Hardware Byproduct

Rather than putting a signing key inside the guest VM (or inventing a throwaway
ephemeral key solely to produce a DSSE signature, or splitting the cache into
non-Sigstore outer envelopes per TEE), laut uses a **necessary-but-not-sufficient
dual-binding model**:

1. **No signing key lives inside the Nitro Sandbox.** The guest never holds a
   persistent key, never needs AWS KMS key release, and never generates a noop
   ephemeral key.
2. **The guest commits to the build claim via a 48-byte SHA-384 digest `C`**
   (defined in [SLSA Provenance v1](slsa-provenance-v1.md#claim-commitment))
   passed as `user_data` to `/dev/nsm`. Because `C` covers `buildType`,
   `builder.id`, `resolvedInput.digest`, `criticalFeatures`, and `subject`
   digests — and explicitly *excludes* `byproducts` — there is **no circular
   hashing**.
3. **Outside the sandbox**, the operator's long-lived key `K_op` wraps the
   statement (with the raw CBOR `COSE_Sign1` document in
   `predicate.runDetails.byproducts`) into a standard **Sigstore Bundle**
   (v2.0 for ML-DSA-65 / ML-DSA-44, or v0.3 for classical keys) and optionally
   submits it to **Rekor v2** (`serve-identity` / `c2sp.org/idleaf-tlog` for
   ML-DSA-44 v2.0, or `serve` / `hashedrekord` v0.0.2 for classical v0.3).

Why this design avoids compromising the format:

- **Both `K_op` and Nitro attestation are necessary; neither alone suffices.**
  - A compromised parent host holding `K_op` cannot forge outputs without a
    valid NSM `COSE_Sign1` document matching `PCR0`, `PCR16`, and `C`.
  - A third party running the same public EIF on AWS cannot impersonate the
    operator's builder or spam its trust leaf because they lack `K_op`.
  - Another compromised operator cannot replay `op1`'s NSM document under
    `K_op2` because `builder.id` (`K_op1`) is committed inside `C`.
  - If `K_op` is held off-AWS (e.g., an on-prem hub signing bundles returned by
    AWS Nitro workers), neither AWS nor the hub alone can forge a trace.
- **Explicit boundary between hardware-attested claims and operator-signed
  metadata.** Because `C` commits strictly to what the attested sandbox
  directly observes and enforces (`buildType`, `builder.id`, `resolvedInput`
  digests, `criticalFeatures`, and `subject` digests), the long-lived operator
  key `K_op` naturally authenticates outer metadata assembled outside the
  enclave (such as `metadata.invocationId`, host-side `builder.version`,
  `laut-debug-preimage`, or future supplementary annotations) without pulling
  orchestration metadata into the guest TCB.
- **Zero wire-format changes to Sigstore Bundle v2.0 or v0.3 / Rekor v2.**
  Non-TEE laut verifiers (and `sigstore-go` for v0.3) continue to verify the
  bundle and ignore the byproduct (**gradual verification**). Attestation is
  monotonic strengthening, so it does **not** set a `criticalFeatures` marker.
  With Sigstore Bundle v2.0 + post-quantum `K_op` (ML-DSA-65 / ML-DSA-44), the
  inner in-toto/SLSA statement, SHA-384 claim commitment `C`, and `byproducts`
  attestation slot carry over unchanged — pairing classical Nitro P-384
  attestation with a post-quantum `K_op` (or hybrid `TrustModel`) naturally
  bridges the transition.
- **TEE-agnostic.** The 48-byte `C` fits Nitro `user_data` (512 B), AMD SEV-SNP
  `report_data` (64 B), Intel TDX `reportdata` (64 B), and TPM 2.0
  `qualifyingData` in the same `byproducts` slot without per-TEE outer
  envelopes.
- **Why anonymous/permissionless TEE builders are intentionally secondary.**
  laut's threshold semantics ([verification semantics](semantics.md)) reason over
  a **closed set of distinct trust boundaries**; an open set of anonymous
  builders would render `k`-of-`n` threshold guarantees meaningless (Sybil
  runs would multiply votes without adding independent roots of trust).
  Completely anonymous hardware-attested contributions only make sense for a
  single trust leaf (for example, threshold 1, or collapsed into a single leaf
  representing the whole `AWS Nitro + PCR0` boundary inside a larger
  threshold). If that mode is ever needed, it can be introduced later as a
  separate outer `mediaType` envelope wrapping the exact same envelope-agnostic
  in-toto/SLSA statement (which is why statement structure validation is
  decoupled from managed-key `builder.id` validation in `attestation.rs`).

## Nix-Side Integration: `build-hook`, Not `external-builders`

Nix provides two external build interfaces:

- **`external-builders` (Nix 2.32+, experimental)** passes a post-expansion
  `build.json` (`builder`, `args`, `env`, flattened `inputPaths`, scratch
  `outputs`, pre-populated `tmpDir`) and **deliberately omits `drvPath` and the
  `.drv` ATerm** (NixOS/nix#14145). It assumes the parent `nix-daemon` is
  trusted to desugar the derivation and later scan/rewrite/register CA outputs.
  An untrusted-parent Nitro Sandbox cannot reconstruct `nix-ca-rdrv` from
  `build.json` alone or trust parent-expanded `env`/`tmpDir`.
- **`build-hook` (classic remote-build protocol)** receives the **resolved
  `drvPath`** (along with `inputPaths` and `missingOutputs`) and lets the hook
  own closure transfer, execution, output import, and CA realisation
  registration (`Op::RegisterDrvOutput`).

Therefore the Nix integration uses **`build-hook`**:
- The hook replies `decline` for fixed-output derivations (FODs are already
  hash-verified leaf nodes in `docs/semantics.md`), allowing the host to fetch
  FODs with network access while **Nitro Sandboxes run with zero `virtio-net`**.
- The hook replies `postpone` when `/sys/class/misc/nitro_enclaves/` reports
  insufficient `mem_pool/free` or `pcie_slots`.
- Host-side `post-build-hook` signing is disabled for builds handled by the
  Nitro hook, which publishes the attested bundle directly.

## One-Shot Disposable Sandbox Lifecycle

Each non-FOD derivation build runs in its **own disposable Nitro Sandbox**:

1. **Parent launches Firecracker** with a pre-built `.eif` (`debug_mode: false`,
   `virtio-vsock`, optional scratch `virtio-blk`, **no `virtio-net`**,
   **no hotplug**). Because `PCR0` does not depend on `mem_size_mib` or
   `vcpu_count` (unlike `PCR6`), one measured EIF serves multiple resource tiers
   (e.g., `big-parallel`), with `cpu_overcommit: true` allowing up to
   `5 × parent_vCPUs` concurrent sandboxes.
2. **Parent streams `resolved.drv` and input closure NARs + references** over
   `virtio-vsock` to guest PID 1.
3. **Guest parses `resolved.drv`, computes `nix-ca-rdrv`, and locks `PCR16`
   before running untrusted code**:
   ```text
   ExtendPCR(16, "laut:v1\0" || buildType || "\0" || nix_ca_rdrv)
   LockPCR(16)
   ```
   (For CA derivations this happens immediately after parsing the small ATerm;
   for synthetic IA derivations it happens right after hashing the staged input
   closure, still before `exec`ing the builder.)
4. **Guest verifies and stages all inputs** into guest-owned `tmpfs` or an
   ephemeral authenticated-encrypted scratch disk (`dm-crypt` + `dm-integrity`
   using a fresh boot-time random key):
   - Nitro does **not** measure `virtio-blk` drives. Staging verified NARs into
     guest RAM or AEAD storage prevents the untrusted parent from tampering with
     inputs between hashing and compiler reads (block TOCTOU).
   - For CA derivations, recomputing `/nix/store/<hash>-<name>` from
     `(NAR bytes, ca_method, references)` cryptographically verifies every byte
     against `resolved.drv`.
   - For synthetic IA derivations, the guest hashes the actual staged bytes
     bottom-up to compute the synthetic CA `nix-ca-rdrv` it attests to; any
     parent tampering produces a different input hash that fails to link in the
     verifier's DAG.
   - *(Future bandwidth optimization: read-only `virtio-blk` carrying per-path
     `erofs` + `dm-verity` images whose root hash is checked once against the
     CA path.)*
5. **Guest runs the single build** inside a Linux namespace chroot (RO inputs,
   writable scratch outputs, `/build`, static `/bin/sh`, minimal `/dev`
   **without `/dev/nsm`**, unprivileged UID).
6. **Guest finalizes outputs and attests**:
   - Scans references, computes final CA store paths, rewrites self-references,
     enforces `allowedReferences`/`disallowedReferences`, computes NAR SHA-256
     (and `snix-castore-entry`).
   - Computes `C` (`claim_commitment`) and makes a single `/dev/nsm` call:
     `Request::Attestation { user_data: Some(C), public_key: None, nonce: None }`.
   - Streams outputs, CA realisations, and `cose_doc` back over `virtio-vsock`,
     then calls `poweroff` (Firecracker exits and Nitro zeroes donated RAM).
7. **Parent signs with `K_op`, logs to Rekor v2, publishes, and imports** the
   outputs and realisations into the local Nix store.

## Minimal Guest TCB (No C++ `nix` in `PCR0`)

Embedding full C++ `nix` + SQLite inside the EIF bloats `PCR0` without adding
security now that no signing key lives in the guest. The intended guest TCB is:

- EFI-stub Linux kernel with Nitro DMB virtio patches and `CONFIG_NSM=y`,
- One **static `musl` Rust `/init`** reusing `nix-compat` and `laut-sign`
  (ATerm parsing, NAR hashing, CA store-path math, reference scanning, NSM
  ioctl, and minimal Nix env desugaring: CA placeholders, `passAsFile`,
  `__structuredAttrs`, `exportReferencesGraph`),
- One static `busybox` bind-mounted at `/bin/sh` inside the build chroot.

## Pre-Build `PCR16` Locking & Threat-Model Honesty

### What pre-build `PCR16` locking prevents

Without locking `PCR16` before `exec`, a malicious derivation `D_evil` that
exploits a guest Linux kernel bug could invoke `/dev/nsm` directly and forge a
valid attestation document for an unrelated high-value derivation such as
`glibc` or `openssl` (`H_victim != H_evil`).

Because `ExtendPCR(16, ...)` + `LockPCR(16)` is enforced inside the **Nitro
Hypervisor** (outside the guest kernel's reach) before any untrusted build code
executes:
- Even a full ring-0 guest-kernel compromise during `D_evil` **cannot** produce
  an NSM document matching any other `H_victim`.
- A derivation's own build script already controls its own outputs; locking
  `PCR16` contains a guest-kernel exploit back down to `D_evil` itself, and any
  divergent trace points directly at `H_evil`.
- Because `PCR16` remains permanently locked to `H_in` for the life of the VM,
  long builds (>3 hours, such as LLVM or Chromium) can request the NSM document
  at build completion with a fresh 3-hour leaf certificate.

### What it does *not* prevent

- **Host-to-guest virtio driver exploits during an honest build**: if the
  untrusted parent exploits a guest-kernel vulnerability in `virtio-vsock` or
  `virtio-blk` *while* honest `D_victim` is building, `PCR16` is already locked
  to `H_victim`, so the parent could corrupt `D_victim`'s outputs in that VM
  (still without forging any other derivation). Removing `virtio-net` and
  hotplug (and pinning `PCR5`) minimizes this surface; `laut`'s multi-builder
  `TrustModel` detects output divergence across independent builders.
- **Debug-mode PCR trap**: in Nitro Sandboxes, `debug_mode: true` zeroes
  `PCR0`, `PCR1`, `PCR2`, `PCR5`, and `PCR6`, while **`PCR3` (IAM role) and
  `PCR4` (instance ID) keep the parent's values**. Therefore `laut` policies
  MUST require at least one non-zero image measurement (`pcr0` or `pcr8`) and
  reject all-zero PCR values at config-validation time.
- **Correlated cloud trust**: two Nitro-attested builders share AWS Nitro
  hardware and `AWS_NitroEnclaves_Root-G1` as a common root of trust. In a
  `Threshold(2, [...])` model, pair a Nitro-attested builder with an
  independent non-AWS or local builder for true root-of-trust diversity.

## Offline Verification of ~3-Hour NSM Leaf Certificates

The AWS Nitro Attestation PKI leaf certificate inside
`AttestationDocument.certificate` is valid for only **~3 hours**, while `laut`
verifies cached build traces offline days or months later.

- **Production mode (default, fail-closed)**: verify the entire X.509 chain
  (`certificate` → `cabundle` → `AWS_NitroEnclaves_Root-G1`) against a
  **trusted signing-time upper bound `T_log`** supplied by a witnessed Rekor v2
  checkpoint (C2SP `cosignature/v1` quorum) or an RFC 3161 TSA timestamp in
  `verificationMaterial.timestampVerificationData`, enforcing:
  - `not_before <= T_log <= not_after` for every certificate in the chain,
  - `not_before <= doc.timestamp <= not_after` for the leaf certificate, and
  - `doc.timestamp <= T_log` (with bounded clock skew).
- **Development/unlogged fallback (`allow_self_timestamp: true`, opt-in only)**:
  validates the certificate chain at `doc.timestamp` (signed by the Nitro leaf
  key). This is explicitly weaker — a compromised *expired* Nitro leaf key
  could backdate `doc.timestamp` — and is rejected by default until trusted
  timestamps are wired into `laut-verify`.
