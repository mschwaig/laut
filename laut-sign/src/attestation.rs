//! Managed-key Sigstore bundles (v2.0 for ML-DSA post-quantum keys and v0.3
//! for classical ECDSA P-384 / Ed25519ph keys) and laut's SLSA provenance
//! profile. See docs/slsa-provenance-v1.md for the wire contract.
//!
//! Trace collections are JSON Lines streams dispatched by each line's
//! `mediaType`:
//! - `application/vnd.dev.sigstore.bundle.v2.0+json` — Sigstore Bundle v2.0
//!   carrying an embedded in-toto payload and either a direct `publicKey`
//!   signature (`ML-DSA-65` or `ML-DSA-44`, over `sigstore.dev/v1 || 0x00 ||
//!   SHA256(SHA256(PAE))`) or a logged `transparencyLogProof` (`ML-DSA-44`,
//!   `c2sp.org/tlog-proof@v1` + signature over `c2sp.org/idleaf-tlog || 0x00 ||
//!   leaf_prefix`).
//! - `application/vnd.dev.sigstore.bundle.v0.3+json` — Sigstore Bundle v0.3
//!   carrying a DSSE envelope signed by a classical key (`ECDSA P-384` or
//!   `Ed25519ph`).
//!
//! Post-quantum and classical algorithms are strictly separated by bundle
//! version and never commingled.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use base64::{
    Engine as _, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha384};

use crate::keyfiles::{LautSigningKey, LautVerifyingKey};

pub const BUNDLE_V2_TYPE: &str = "application/vnd.dev.sigstore.bundle.v2.0+json";
pub const BUNDLE_V03_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
pub const DSSE_MEDIA_TYPE: &str = "application/vnd.in-toto.dsse+json";
pub const BUNDLE_TYPE: &str = BUNDLE_V2_TYPE;
pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";
// Versioned GitHub-namespaced build types for now; if adopted upstream these
// can move to `https://laut.nixos.org/slsa/build-types/{ca,synthetic-ia,ia}/v1`.
pub const CA_BUILD_TYPE: &str = "https://github.com/mschwaig/laut/slsa/build-types/ca/v1";
pub const IA_BUILD_TYPE: &str = "https://github.com/mschwaig/laut/slsa/build-types/synthetic-ia/v1";
pub const IA_DIRECT_BUILD_TYPE: &str = "https://github.com/mschwaig/laut/slsa/build-types/ia/v1";
pub const NIX_RESOLVED_INPUT: &str = "nix-ca-rdrv";
pub const NIX_IA_DRV_MODULO: &str = "nix-ia-drv-modulo";
pub const NIX_CA_STORE_PATH: &str = "nix-ca-store-path";
pub const NIX_IA_STORE_PATH: &str = "nix-ia-store-path";
pub const NIX_NAR_SHA256: &str = "nix-nar-sha256";
pub const SNIX_CASTORE_ENTRY: &str = "snix-castore-entry";
pub const NITRO_ATTESTATION_BYPRODUCT: &str = "aws-nitro-nsm-attestation";
pub const COSE_SIGN1_MEDIA_TYPE: &str = "application/cose; cose-type=\"cose-sign1\"";
pub const MAX_OBJECT_BYTES: u64 = 64 * 1024 * 1024;

/// Sigstore Bundle v2.0 direct (unlogged) signature domain separator.
pub const SIGSTORE_V1_DOMAIN: &[u8] = b"sigstore.dev/v1\x00";
/// C2SP identity-based transparency log (`c2sp.org/idleaf-tlog`) domain separator.
pub const IDLEAF_TLOG_DOMAIN: &[u8] = b"c2sp.org/idleaf-tlog\x00";
/// C2SP `idleaf-tlog` leaf format version byte.
pub const IDLEAF_VERSION: u8 = 0x01;
/// C2SP `idleaf-tlog` / `signed-note` signature & receipt type for ML-DSA-44.
pub const RECEIPT_TYPE_MLDSA44: u8 = 0x06;
/// Header line for C2SP `tlog-proof@v1`.
pub const TLOG_PROOF_V1_HEADER: &str = "c2sp.org/tlog-proof@v1";

/// Signed `.narinfo`-equivalent per-output metadata embedded under
/// `subject[i].annotations.nix_narinfo` in `ia/v1` statements so Nix can
/// substitute outputs in one round-trip without fetching `.narinfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NarInfoMetadata {
    pub nar_size: u64,
    pub references: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deriver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
}

/// One output of a direct input-addressed derivation (`ia/v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IaDirectOutput {
    pub name: String,
    pub store_path: String,
    /// Lowercase 64-char hex SHA-256 of the uncompressed NAR bytes.
    pub nar_sha256_hex: String,
    pub narinfo: NarInfoMetadata,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid attestation: {0}")]
    Invalid(&'static str),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("base64: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("key/signature: {0}")]
    Key(#[from] crate::keyfiles::Error),
}

// ---------------------------------------------------------------------------
// Sigstore Bundle v2.0 (dev.sigstore.bundle.v2)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BundleV2 {
    pub media_type: String,
    pub verification_material: VerificationMaterialV2,
    pub payload: PayloadV2,
}

/// Proto3 `oneof content` on `dev.sigstore.bundle.v2.VerificationMaterial`.
/// Externally tagged enum guarantees exactly one branch is present on the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum VerificationMaterialV2 {
    PublicKey(PublicKeyV2),
    TransparencyLogProof(TransparencyLogProofV2),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicKeyV2 {
    /// Optional RFC 3161 signed timestamps defined by Bundle v2.0. Preserved
    /// untouched on round-trip.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamps: Option<Value>,
    pub signature: SignatureV2,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransparencyLogProofV2 {
    /// Standard base64 of the UTF-8 `c2sp.org/tlog-proof@v1` text.
    pub proof: String,
    /// Raw ML-DSA-44 signature over the `c2sp.org/idleaf-tlog` leaf prefix.
    pub signature: SignatureV2,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignatureV2 {
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PayloadV2 {
    pub payload_type: String,
    pub payload: String,
}

// ---------------------------------------------------------------------------
// Sigstore Bundle v0.3 (dev.sigstore.bundle.v1, classical compatibility)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BundleV03 {
    pub media_type: String,
    pub verification_material: VerificationMaterialV03,
    pub dsse_envelope: Envelope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerificationMaterialV03 {
    pub public_key: PublicKeyHint,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tlog_entries: Vec<Value>,
    /// Optional RFC 3161 signed timestamp material defined by Sigstore Bundle
    /// v0.3. Preserved untouched on round-trip so timestamped v0.3 bundles are
    /// not rejected; not yet enforced by this managed-key verifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_verification_data: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyHint {
    pub hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Envelope {
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<EnvelopeSignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopeSignature {
    #[serde(default)]
    pub keyid: String,
    pub sig: String,
}

// ---------------------------------------------------------------------------
// Plain DSSE v1.0 (direct post-quantum ML-DSA signatures without a log proof)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DsseEnvelope {
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<EnvelopeSignature>,
}

// ---------------------------------------------------------------------------
// Unified container dispatched by `mediaType` (or bare DSSE v1 shape)
// ---------------------------------------------------------------------------

/// Non-authoritative key-routing hint extracted from an outer envelope before
/// decoding the inner statement payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRoutingHint {
    /// No structured SPKI SHA-256 hint was present (or legacy v0.3 free-form
    /// hint); caller should try all configured keys.
    Absent,
    /// Matched to keys whose `SHA-256(spkiDer)` equals this digest.
    SpkiSha256([u8; 32]),
    /// A non-empty hint was present but did not parse as a valid SPKI SHA-256.
    Unmatched,
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum Bundle {
    Dsse(DsseEnvelope),
    V2(BundleV2),
    V03(BundleV03),
}

pub fn encode(bytes: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn decode(text: &str) -> Result<Vec<u8>, Error> {
    // DSSE accepts either alphabet, with or without padding.
    let normalized = text.replace('-', "+").replace('_', "/");
    Ok(GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
    )
    .decode(normalized)?)
}

/// Strict RFC 4648 standard base64 decoding with padding (required by C2SP).
pub fn decode_strict_base64(text: &str) -> Result<Vec<u8>, Error> {
    Ok(base64::engine::general_purpose::STANDARD.decode(text)?)
}

pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    bytes.extend_from_slice(payload);
    bytes
}

/// Direct (unlogged) Sigstore Bundle v2.0 signing input:
/// `"sigstore.dev/v1" || 0x00 || SHA256(SHA256(pae))`
pub fn v2_direct_signing_bytes(pae_bytes: &[u8]) -> Vec<u8> {
    let msg_digest = Sha256::digest(pae_bytes);
    let double_hash = Sha256::digest(msg_digest);
    let mut out = Vec::with_capacity(SIGSTORE_V1_DOMAIN.len() + 32);
    out.extend_from_slice(SIGSTORE_V1_DOMAIN);
    out.extend_from_slice(&double_hash);
    out
}

/// C2SP `idleaf-tlog` v1 leaf prefix preceding `Hash(receipt)` for ML-DSA-44:
/// `0x01 || SHA256(0x06 || raw_mldsa44_pubkey) || SHA256(message) [|| SHA256(SHA256("context")) || SHA256(context)]`
pub fn idleaf_prefix_mldsa44(
    raw_pubkey: &[u8; 1312],
    message_digest: &[u8; 32],
    context_digest: Option<&[u8; 32]>,
) -> Vec<u8> {
    let mut owner_hasher = Sha256::new();
    owner_hasher.update([RECEIPT_TYPE_MLDSA44]);
    owner_hasher.update(raw_pubkey);
    let leaf_owner_hash = owner_hasher.finalize();

    let msg_hash = Sha256::digest(message_digest);

    let extra_len = if context_digest.is_some() { 64 } else { 0 };
    let mut prefix = Vec::with_capacity(1 + 32 + 32 + extra_len);
    prefix.push(IDLEAF_VERSION);
    prefix.extend_from_slice(&leaf_owner_hash);
    prefix.extend_from_slice(&msg_hash);
    if let Some(ctx) = context_digest {
        let name_hash = Sha256::digest(b"context");
        let name_double = Sha256::digest(name_hash);
        let val_double = Sha256::digest(ctx);
        prefix.extend_from_slice(&name_double);
        prefix.extend_from_slice(&val_double);
    }
    prefix
}

/// Signed payload for C2SP `idleaf-tlog`:
/// `"c2sp.org/idleaf-tlog" || 0x00 || leaf_prefix`
pub fn idleaf_signing_bytes(leaf_prefix: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(IDLEAF_TLOG_DOMAIN.len() + leaf_prefix.len());
    out.extend_from_slice(IDLEAF_TLOG_DOMAIN);
    out.extend_from_slice(leaf_prefix);
    out
}

/// Complete C2SP `idleaf-tlog` leaf entry hashed into the Merkle tree as
/// `SHA256(0x00 || leaf_entry)`:
/// `leaf_prefix || SHA256(receipt_signature)`
pub fn idleaf_entry(leaf_prefix: &[u8], signature: &[u8]) -> Vec<u8> {
    let receipt_hash = Sha256::digest(signature);
    let mut leaf = Vec::with_capacity(leaf_prefix.len() + 32);
    leaf.extend_from_slice(leaf_prefix);
    leaf.extend_from_slice(&receipt_hash);
    leaf
}

/// Parse the optional `extra` line from a `c2sp.org/tlog-proof@v1` document for
/// public-key credentials. Accepts either no `extra` line or a single
/// `context:<64-lowercase-hex>` line; rejects malformed headers or unknown claims.
pub fn parse_tlog_proof_context(proof_bytes: &[u8]) -> Result<Option<[u8; 32]>, Error> {
    let text = std::str::from_utf8(proof_bytes)
        .map_err(|_| Error::Invalid("tlog proof is not valid UTF-8"))?;
    let (header_block, _checkpoint) = text
        .split_once("\n\n")
        .ok_or(Error::Invalid("malformed tlog proof (missing checkpoint separator)"))?;
    let mut lines = header_block.split('\n');
    if lines.next() != Some(TLOG_PROOF_V1_HEADER) {
        return Err(Error::Invalid("unexpected tlog proof header"));
    }
    let Some(next) = lines.next() else {
        return Err(Error::Invalid("truncated tlog proof"));
    };
    let Some(extra_b64) = next.strip_prefix("extra ") else {
        return Ok(None);
    };
    let extra_bytes = decode_strict_base64(extra_b64)?;
    let extra_text = std::str::from_utf8(&extra_bytes)
        .map_err(|_| Error::Invalid("tlog proof extra data is not valid UTF-8"))?;
    let mut context: Option<[u8; 32]> = None;
    for line in extra_text.split('\n') {
        if line.is_empty() {
            continue;
        }
        let Some(hex_val) = line.strip_prefix("context:") else {
            return Err(Error::Invalid("unexpected claim in public-key tlog proof extra data"));
        };
        if context.is_some() || hex_val.len() != 64 {
            return Err(Error::Invalid("invalid context claim in tlog proof extra data"));
        }
        let raw = data_encoding::HEXLOWER
            .decode(hex_val.as_bytes())
            .map_err(|_| Error::Invalid("invalid hex context in tlog proof extra data"))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| Error::Invalid("context digest must be 32 bytes"))?;
        context = Some(arr);
    }
    Ok(context)
}

pub fn builder_id(key: &LautVerifyingKey) -> Result<String, Error> {
    Ok(key.builder_id()?)
}

/// Match `go-securesystemslib`'s default DSSE key hint (Sigstore Bundle v0.3 only).
pub fn key_hint(key: &LautVerifyingKey) -> Result<String, Error> {
    Ok(key.ssh_key_hint()?)
}

/// Format a DSSE `keyid` hint (`sha256:<64-lowercase-hex-spki-sha256>`).
pub fn dsse_key_id(key: &LautVerifyingKey) -> Result<String, Error> {
    Ok(format!("sha256:{}", key.spki_fingerprint()?))
}

impl Bundle {
    /// Sign `statement` into a direct (unlogged) envelope matching `key`'s
    /// algorithm family:
    /// - `MlDsa65` / `MlDsa44` -> plain DSSE v1.0 (`payloadType`, `payload`, `signatures`)
    /// - `EcdsaP384` / `Ed25519Ph` -> Sigstore Bundle v0.3 (`dsseEnvelope`)
    ///
    /// Logged post-quantum bundles (`--rekor`) are produced by
    /// `transparency::sign_and_submit` as Sigstore Bundle v2.0.
    pub fn sign(statement: &Value, key: &LautSigningKey) -> Result<Self, Error> {
        let verifying = key.verifying_key();
        validate_statement(statement, &verifying)?;
        let payload = serde_json::to_vec(statement)?;
        let pae_bytes = pae(PAYLOAD_TYPE, &payload);
        if key.is_post_quantum() {
            let sig_bytes = key.sign_mldsa(&pae_bytes)?;
            let keyid = dsse_key_id(&verifying)?;
            Ok(Self::Dsse(DsseEnvelope {
                payload_type: PAYLOAD_TYPE.into(),
                payload: encode(payload),
                signatures: vec![EnvelopeSignature {
                    keyid,
                    sig: encode(sig_bytes),
                }],
            }))
        } else {
            let sig_bytes = key.sign_pae(&pae_bytes)?;
            let hint = key_hint(&verifying)?;
            Ok(Self::V03(BundleV03 {
                media_type: BUNDLE_V03_TYPE.into(),
                verification_material: VerificationMaterialV03 {
                    public_key: PublicKeyHint { hint: hint.clone() },
                    tlog_entries: Vec::new(),
                    timestamp_verification_data: None,
                },
                dsse_envelope: Envelope {
                    payload_type: PAYLOAD_TYPE.into(),
                    payload: encode(payload),
                    signatures: vec![EnvelopeSignature {
                        keyid: hint,
                        sig: encode(sig_bytes),
                    }],
                },
            }))
        }
    }

    pub fn media_type(&self) -> &str {
        match self {
            Self::Dsse(_) => DSSE_MEDIA_TYPE,
            Self::V2(b) => &b.media_type,
            Self::V03(b) => &b.media_type,
        }
    }

    /// Non-authoritative key-routing hint extracted from the outer envelope.
    pub fn key_routing_hint(&self) -> KeyRoutingHint {
        match self {
            Self::Dsse(env) => {
                let Some(first) = env.signatures.first() else {
                    return KeyRoutingHint::Unmatched;
                };
                if first.keyid.is_empty() {
                    return KeyRoutingHint::Absent;
                }
                let Some(hex_fp) = first.keyid.strip_prefix("sha256:") else {
                    return KeyRoutingHint::Unmatched;
                };
                if !is_lowercase_sha256_hex(hex_fp) {
                    return KeyRoutingHint::Unmatched;
                }
                match data_encoding::HEXLOWER.decode(hex_fp.as_bytes()) {
                    Ok(raw) if raw.len() == 32 => {
                        let arr: [u8; 32] = raw.try_into().expect("checked length");
                        KeyRoutingHint::SpkiSha256(arr)
                    }
                    _ => KeyRoutingHint::Unmatched,
                }
            }
            Self::V2(_) | Self::V03(_) => KeyRoutingHint::Absent,
        }
    }

    /// Raw serialized statement payload bytes (unauthenticated until [`Self::verify`]).
    pub fn payload_bytes(&self) -> Result<Vec<u8>, Error> {
        match self {
            Self::Dsse(env) => decode(&env.payload),
            Self::V2(b) => decode(&b.payload.payload),
            Self::V03(b) => decode(&b.dsse_envelope.payload),
        }
    }

    /// DSSE Pre-Authentication Encoding bytes for any envelope format.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        match self {
            Self::Dsse(env) => Ok(pae(&env.payload_type, &decode(&env.payload)?)),
            Self::V2(b) => Ok(pae(&b.payload.payload_type, &decode(&b.payload.payload)?)),
            Self::V03(b) => Ok(pae(
                &b.dsse_envelope.payload_type,
                &decode(&b.dsse_envelope.payload)?,
            )),
        }
    }

    /// Raw signature bytes carried by this bundle.
    pub fn signature(&self) -> Result<Vec<u8>, Error> {
        match self {
            Self::Dsse(env) => {
                if env.signatures.len() != 1 {
                    return Err(Error::Invalid(
                        "a DSSE envelope must have exactly one signature",
                    ));
                }
                decode(&env.signatures[0].sig)
            }
            Self::V2(b) => match &b.verification_material {
                VerificationMaterialV2::PublicKey(pk) => decode(&pk.signature.signature),
                VerificationMaterialV2::TransparencyLogProof(tlp) => {
                    decode(&tlp.signature.signature)
                }
            },
            Self::V03(b) => {
                if b.dsse_envelope.signatures.len() != 1 {
                    return Err(Error::Invalid(
                        "a bundle must have exactly one DSSE signature",
                    ));
                }
                decode(&b.dsse_envelope.signatures[0].sig)
            }
        }
    }

    /// Authenticate the statement and validate its structure. Consumers must
    /// separately select usable identities, enforce required log proofs, and
    /// accept critical features before using it as build evidence.
    pub fn verify(&self, key: &LautVerifyingKey) -> Result<Value, Error> {
        match self {
            Self::Dsse(env) => verify_dsse(env, key),
            Self::V2(b) => verify_v2(b, key),
            Self::V03(b) => verify_v03(b, key),
        }
    }
}

fn verify_dsse(env: &DsseEnvelope, key: &LautVerifyingKey) -> Result<Value, Error> {
    if !key.is_post_quantum() {
        return Err(Error::Invalid(
            "plain DSSE envelopes require a post-quantum ML-DSA key",
        ));
    }
    if env.payload_type != PAYLOAD_TYPE {
        return Err(Error::Invalid("unexpected DSSE payload type"));
    }
    if env.signatures.len() != 1 {
        return Err(Error::Invalid(
            "a DSSE envelope must have exactly one signature",
        ));
    }
    let payload = decode(&env.payload)?;
    if payload.is_empty() {
        return Err(Error::Invalid("empty DSSE payload"));
    }
    let sig_bytes = decode(&env.signatures[0].sig)?;
    key.verify_mldsa(&pae(PAYLOAD_TYPE, &payload), &sig_bytes)?;
    let statement = parse_json(&payload)?;
    validate_statement(&statement, key)?;
    Ok(statement)
}

fn verify_v2(b: &BundleV2, key: &LautVerifyingKey) -> Result<Value, Error> {
    if !key.is_post_quantum() {
        return Err(Error::Invalid(
            "Sigstore Bundle v2.0 requires a post-quantum ML-DSA key",
        ));
    }
    if b.media_type != BUNDLE_V2_TYPE {
        return Err(Error::Invalid("unsupported bundle v2 mediaType"));
    }
    if b.payload.payload_type != PAYLOAD_TYPE {
        return Err(Error::Invalid("unexpected payload type"));
    }
    let payload = decode(&b.payload.payload)?;
    if payload.is_empty() {
        return Err(Error::Invalid("empty bundle payload"));
    }
    let pae_bytes = pae(PAYLOAD_TYPE, &payload);
    match &b.verification_material {
        VerificationMaterialV2::PublicKey(pk) => {
            let sig_bytes = decode(&pk.signature.signature)?;
            key.verify_mldsa(&v2_direct_signing_bytes(&pae_bytes), &sig_bytes)?;
        }
        VerificationMaterialV2::TransparencyLogProof(tlp) => {
            let raw_pub = key.raw_mldsa44_bytes().ok_or(Error::Invalid(
                "logged Sigstore Bundle v2.0 requires an ML-DSA-44 key",
            ))?;
            let proof_bytes = decode_strict_base64(&tlp.proof)?;
            if proof_bytes.is_empty() {
                return Err(Error::Invalid("empty transparency log proof"));
            }
            let ctx = parse_tlog_proof_context(&proof_bytes)?;
            let message_digest: [u8; 32] = Sha256::digest(&pae_bytes).into();
            let leaf_prefix = idleaf_prefix_mldsa44(&raw_pub, &message_digest, ctx.as_ref());
            let sig_bytes = decode(&tlp.signature.signature)?;
            key.verify_mldsa(&idleaf_signing_bytes(&leaf_prefix), &sig_bytes)?;
        }
    }
    let statement = parse_json(&payload)?;
    validate_statement(&statement, key)?;
    Ok(statement)
}

fn verify_v03(b: &BundleV03, key: &LautVerifyingKey) -> Result<Value, Error> {
    if key.is_post_quantum() {
        return Err(Error::Invalid(
            "ML-DSA keys are not valid for Sigstore Bundle v0.3",
        ));
    }
    if b.media_type != BUNDLE_V03_TYPE
        && b.media_type != "application/vnd.dev.sigstore.bundle+json;version=0.3"
    {
        return Err(Error::Invalid("unsupported bundle version"));
    }
    if b.dsse_envelope.payload_type != PAYLOAD_TYPE {
        return Err(Error::Invalid("unexpected DSSE payload type"));
    }
    if b.dsse_envelope.signatures.len() != 1 {
        return Err(Error::Invalid(
            "a bundle must have exactly one DSSE signature",
        ));
    }
    let sig_bytes = decode(&b.dsse_envelope.signatures[0].sig)?;
    // In Sigstore Bundle v0.3, DSSE `keyid` is optional when
    // `verificationMaterial.publicKey.hint` carries the hint. Reject
    // conflicting non-empty hints, but allow an omitted/empty `keyid`.
    let keyid = &b.dsse_envelope.signatures[0].keyid;
    if !keyid.is_empty() && keyid != &b.verification_material.public_key.hint {
        return Err(Error::Invalid("inconsistent key hints"));
    }
    let payload = decode(&b.dsse_envelope.payload)?;
    key.verify_pae(&pae(PAYLOAD_TYPE, &payload), &sig_bytes)?;
    let statement = parse_json(&payload)?;
    validate_statement(&statement, key)?;
    Ok(statement)
}

/// Reject duplicate object keys at all depths, including otherwise opaque metadata.
/// Independent verifiers must interpret the same authenticated JSON identically.
pub fn parse_json(bytes: &[u8]) -> Result<Value, Error> {
    struct Unique(Value);
    impl<'de> Deserialize<'de> for Unique {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = Unique;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("JSON without duplicate keys")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Unique, A::Error> {
                    let mut out = serde_json::Map::new();
                    while let Some((key, Unique(value))) = map.next_entry::<String, Unique>()? {
                        if out.insert(key, value).is_some() {
                            return Err(serde::de::Error::custom("duplicate JSON key"));
                        }
                    }
                    Ok(Unique(Value::Object(out)))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Unique, A::Error> {
                    let mut out = Vec::new();
                    while let Some(Unique(v)) = seq.next_element()? {
                        out.push(v);
                    }
                    Ok(Unique(Value::Array(out)))
                }
                fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Unique, E> {
                    Ok(Unique(json!(v)))
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_unit<E: serde::de::Error>(self) -> Result<Unique, E> {
                    Ok(Unique(Value::Null))
                }
            }
            d.deserialize_any(Visitor)
        }
    }
    Ok(serde_json::from_slice::<Unique>(bytes)?.0)
}

/// Parse a JSONL envelope line, dispatching on `mediaType` (Sigstore Bundle
/// v2.0 / v0.3) or bare DSSE v1.0 shape (no `mediaType`).
pub fn parse_bundle(bytes: &[u8]) -> Result<Bundle, Error> {
    if bytes.len() as u64 > MAX_OBJECT_BYTES {
        return Err(Error::Invalid("bundle too large"));
    }
    let value = parse_json(bytes)?;
    if let Some(mt) = value.get("mediaType") {
        return match mt.as_str() {
            Some(BUNDLE_V2_TYPE) => Ok(Bundle::V2(serde_json::from_value(value)?)),
            Some(BUNDLE_V03_TYPE | "application/vnd.dev.sigstore.bundle+json;version=0.3") => {
                Ok(Bundle::V03(serde_json::from_value(value)?))
            }
            _ => Err(Error::Invalid("unsupported bundle mediaType")),
        };
    }
    Ok(Bundle::Dsse(serde_json::from_value(value)?))
}

/// Select the complete-request identity supported by the Nix cache and reasoner
/// for CA and synthetic-IA build types.
pub fn nix_input_hash(statement: &Value) -> Option<&str> {
    let hash = statement
        .pointer("/predicate/buildDefinition/externalParameters/resolvedInput/digest")?
        .get(NIX_RESOLVED_INPUT)?
        .as_str()?;
    if hash.len() != 32 {
        return None;
    }
    let bytes = nix_compat::nixbase32::decode(hash).ok()?;
    (bytes.len() == 20 && nix_compat::nixbase32::encode(&bytes) == hash).then_some(hash)
}

/// Select the 64-char lowercase hex `nix-ia-drv-modulo` input identity for
/// direct input-addressed (`ia/v1`) statements.
pub fn nix_ia_drv_modulo(statement: &Value) -> Option<&str> {
    let hash = statement
        .pointer("/predicate/buildDefinition/externalParameters/resolvedInput/digest")?
        .get(NIX_IA_DRV_MODULO)?
        .as_str()?;
    is_lowercase_sha256_hex(hash).then_some(hash)
}

/// Select an output identity usable for Nix dependency substitution and consensus
/// in CA / synthetic-IA modes.
pub fn nix_output_path(subject: &Value) -> Option<&str> {
    let path = subject.get("digest")?.get(NIX_CA_STORE_PATH)?.as_str()?;
    crate::store_path::extract_store_hash(path).ok()?;
    Some(path)
}

/// Select an output store path from a direct IA (`ia/v1`) subject.
pub fn nix_ia_output_path(subject: &Value) -> Option<&str> {
    let path = subject.get("digest")?.get(NIX_IA_STORE_PATH)?.as_str()?;
    crate::store_path::extract_store_hash(path).ok()?;
    Some(path)
}

/// Select a 64-char lowercase hex SHA-256 NAR digest from a subject.
pub fn nix_nar_sha256(subject: &Value) -> Option<&str> {
    let hash = subject.get("digest")?.get(NIX_NAR_SHA256)?.as_str()?;
    is_lowercase_sha256_hex(hash).then_some(hash)
}

fn is_lowercase_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn build_type(statement: &Value) -> Option<&str> {
    statement
        .pointer("/predicate/buildDefinition/buildType")
        .and_then(Value::as_str)
}

pub fn from_ia(statement: &Value) -> bool {
    build_type(statement) == Some(IA_BUILD_TYPE)
}

pub fn is_ia_direct(statement: &Value) -> bool {
    build_type(statement) == Some(IA_DIRECT_BUILD_TYPE)
}

/// Validate the envelope-agnostic in-toto/SLSA statement structure without
/// binding `builder.id` to a specific managed signing key or imposing a
/// consumer's feature policy.
pub fn validate_statement_structure(s: &Value) -> Result<(), Error> {
    let invalid = || Error::Invalid("statement does not match laut's SLSA v1 profile");
    if s["_type"] != STATEMENT_TYPE || s["predicateType"] != PREDICATE_TYPE {
        return Err(invalid());
    }
    let build = &s["predicate"]["buildDefinition"];
    let bt = build["buildType"].as_str().ok_or_else(invalid)?;
    if bt != CA_BUILD_TYPE && bt != IA_BUILD_TYPE && bt != IA_DIRECT_BUILD_TYPE {
        return Err(invalid());
    }
    let params = build["externalParameters"]
        .as_object()
        .ok_or_else(invalid)?;
    if params
        .keys()
        .any(|name| name != "resolvedInput" && name != "criticalFeatures")
    {
        return Err(invalid());
    }
    if let Some(features) = params.get("criticalFeatures").filter(|v| !v.is_null()) {
        let mut seen = HashSet::new();
        for feature in features.as_array().ok_or_else(invalid)? {
            if !seen.insert(feature.as_str().ok_or_else(invalid)?) {
                return Err(invalid());
            }
        }
    }
    validate_identity_resource(params.get("resolvedInput").ok_or_else(invalid)?)?;
    let run = &s["predicate"]["runDetails"];
    if run["builder"]["id"]
        .as_str()
        .is_none_or(|id| id.is_empty())
    {
        return Err(invalid());
    }
    if let Some(versions) = run["builder"].get("version") {
        if !versions.is_null()
            && !versions
                .as_object()
                .is_some_and(|m| m.values().all(Value::is_string))
        {
            return Err(invalid());
        }
    }
    let invocation = run["metadata"]["invocationId"]
        .as_str()
        .ok_or_else(invalid)?;
    if invocation.len() != 32
        || !invocation
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid());
    }
    let subjects = s["subject"].as_array().ok_or_else(invalid)?;
    if subjects.is_empty() {
        return Err(invalid());
    }
    let mut names = HashSet::new();
    for subject in subjects {
        validate_identity_resource(subject)?;
        let name = subject["name"].as_str().ok_or_else(invalid)?;
        if name.is_empty() || !names.insert(name) {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Validate the managed-key wire contract: statement structure plus explicit
/// signer-builder binding (`builder.id == urn:laut:builder:sha256:<spki>`).
pub fn validate_statement(s: &Value, key: &LautVerifyingKey) -> Result<(), Error> {
    validate_statement_structure(s)?;
    if s["predicate"]["runDetails"]["builder"]["id"] != builder_id(key)? {
        return Err(Error::Invalid(
            "statement builder.id does not match verifying key",
        ));
    }
    Ok(())
}

/// Deterministic 48-byte SHA-384 commitment over the authenticated build claim
/// (`buildType`, `builder.id`, all `resolvedInput` digests, sorted
/// `criticalFeatures`, and all `subject` names and digests).
///
/// Explicitly excludes `byproducts` and `metadata.invocationId` so hardware
/// attestations (AWS Nitro `user_data`, SEV-SNP `report_data`, TDX
/// `reportdata`, TPM `qualifyingData`) can bind the exact build claim without
/// circular hashing when embedded in `predicate.runDetails.byproducts`.
pub fn claim_commitment(statement: &Value) -> Result<[u8; 48], Error> {
    validate_statement_structure(statement)?;

    fn update_len(h: &mut Sha384, n: usize) {
        h.update((n as u64).to_be_bytes());
    }
    fn update_str(h: &mut Sha384, s: &str) {
        update_len(h, s.len());
        h.update(s.as_bytes());
    }
    fn update_digest_set(h: &mut Sha384, map: &serde_json::Map<String, Value>) {
        let sorted: BTreeMap<&str, &str> = map
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str().expect("validated digest value")))
            .collect();
        update_len(h, sorted.len());
        for (scheme, value) in sorted {
            update_str(h, scheme);
            update_str(h, value);
        }
    }

    let mut hasher = Sha384::new();
    hasher.update(b"laut:claim:v1\0");

    let build = &statement["predicate"]["buildDefinition"];
    update_str(
        &mut hasher,
        build["buildType"].as_str().expect("validated buildType"),
    );
    update_str(
        &mut hasher,
        statement["predicate"]["runDetails"]["builder"]["id"]
            .as_str()
            .expect("validated builder.id"),
    );

    let params = build["externalParameters"]
        .as_object()
        .expect("validated externalParameters");
    update_digest_set(
        &mut hasher,
        params["resolvedInput"]["digest"]
            .as_object()
            .expect("validated resolvedInput.digest"),
    );

    let mut features = BTreeSet::new();
    if let Some(arr) = params.get("criticalFeatures").and_then(Value::as_array) {
        for f in arr {
            features.insert(f.as_str().expect("validated feature"));
        }
    }
    update_len(&mut hasher, features.len());
    for feature in features {
        update_str(&mut hasher, feature);
    }

    let mut subjects: BTreeMap<&str, &serde_json::Map<String, Value>> = BTreeMap::new();
    for subject in statement["subject"].as_array().expect("validated subjects") {
        let name = subject["name"].as_str().expect("validated subject name");
        let digests = subject["digest"]
            .as_object()
            .expect("validated subject digest");
        subjects.insert(name, digests);
    }
    update_len(&mut hasher, subjects.len());
    for (name, digests) in subjects {
        update_str(&mut hasher, name);
        update_digest_set(&mut hasher, digests);
    }

    Ok(hasher.finalize().into())
}

/// Exact payload extended into AWS Nitro `PCR16` (followed by `LockPCR(16)`)
/// before executing an untrusted derivation build.
pub fn nitro_pcr16_data(build_type: &str, input_hash: &str) -> Vec<u8> {
    let mut data = Vec::with_capacity(8 + build_type.len() + 1 + input_hash.len());
    data.extend_from_slice(b"laut:v1\0");
    data.extend_from_slice(build_type.as_bytes());
    data.push(0);
    data.extend_from_slice(input_hash.as_bytes());
    data
}

/// Expected AWS Nitro `PCR16` value after extending the zero initial PCR with
/// [`nitro_pcr16_data`]: `SHA-384(0^48 || "laut:v1\0" || buildType || "\0" || input_hash)`.
pub fn nitro_pcr16_expected(build_type: &str, input_hash: &str) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update([0u8; 48]);
    hasher.update(nitro_pcr16_data(build_type, input_hash));
    hasher.finalize().into()
}

/// Attach a raw CBOR `COSE_Sign1` AWS Nitro NSM attestation document under
/// `predicate.runDetails.byproducts`, preserving any existing byproducts (such
/// as `laut-debug-preimage`).
pub fn attach_nitro_attestation(statement: &mut Value, cose_doc: &[u8]) -> Result<(), Error> {
    if cose_doc.is_empty() {
        return Err(Error::Invalid("empty Nitro attestation document"));
    }
    let run = statement
        .pointer_mut("/predicate/runDetails")
        .and_then(Value::as_object_mut)
        .ok_or(Error::Invalid("statement missing runDetails"))?;
    let byproducts = run
        .entry("byproducts")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or(Error::Invalid("runDetails.byproducts must be an array"))?;
    if byproducts
        .iter()
        .any(|b| b.get("name").and_then(Value::as_str) == Some(NITRO_ATTESTATION_BYPRODUCT))
    {
        return Err(Error::Invalid("duplicate Nitro attestation byproduct"));
    }
    byproducts.push(json!({
        "name": NITRO_ATTESTATION_BYPRODUCT,
        "mediaType": COSE_SIGN1_MEDIA_TYPE,
        "content": encode(cose_doc),
    }));
    Ok(())
}

/// Extract the raw CBOR `COSE_Sign1` bytes of the `aws-nitro-nsm-attestation`
/// byproduct, if present. Rejects duplicate or malformed Nitro byproduct
/// entries.
pub fn extract_nitro_attestation(statement: &Value) -> Result<Option<Vec<u8>>, Error> {
    let Some(byproducts) = statement
        .pointer("/predicate/runDetails/byproducts")
        .filter(|v| !v.is_null())
    else {
        return Ok(None);
    };
    let arr = byproducts
        .as_array()
        .ok_or(Error::Invalid("runDetails.byproducts must be an array"))?;
    let mut found: Option<Vec<u8>> = None;
    for entry in arr {
        if entry.get("name").and_then(Value::as_str) != Some(NITRO_ATTESTATION_BYPRODUCT) {
            continue;
        }
        if found.is_some() {
            return Err(Error::Invalid("duplicate Nitro attestation byproduct"));
        }
        if entry.get("mediaType").and_then(Value::as_str) != Some(COSE_SIGN1_MEDIA_TYPE) {
            return Err(Error::Invalid("unexpected Nitro attestation mediaType"));
        }
        let content = entry
            .get("content")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(Error::Invalid("missing Nitro attestation content"))?;
        let bytes = decode(content)?;
        if bytes.is_empty() {
            return Err(Error::Invalid("empty Nitro attestation content"));
        }
        found = Some(bytes);
    }
    Ok(found)
}

fn validate_identity_resource(resource: &Value) -> Result<(), Error> {
    let invalid = || Error::Invalid("invalid resource descriptor");
    let fields = resource.as_object().ok_or_else(invalid)?;
    let digests = resource["digest"]
        .as_object()
        .filter(|m| !m.is_empty())
        .ok_or_else(invalid)?;
    if !digests
        .iter()
        .all(|(scheme, value)| !scheme.is_empty() && value.as_str().is_some_and(|s| !s.is_empty()))
    {
        return Err(invalid());
    }
    for name in ["name", "uri", "downloadLocation", "mediaType", "content"] {
        if fields
            .get(name)
            .is_some_and(|v| !v.is_null() && !v.is_string())
        {
            return Err(invalid());
        }
    }
    if fields
        .get("annotations")
        .is_some_and(|v| !v.is_null() && !v.is_object())
    {
        return Err(invalid());
    }
    if let Some(content) = resource["content"].as_str() {
        decode(content)?;
    }
    Ok(())
}

/// Build an unsigned in-toto Statement v1 / SLSA Provenance v1 JSON value.
///
/// Split out from [`create_trace_bundle`] so hardware-attested signers and
/// logged Bundle v2.0 signers can attach byproducts or compute `idleaf-tlog`
/// commitments before signing.
#[allow(clippy::too_many_arguments)]
pub fn build_trace_statement(
    input_hash: &str,
    debug: Option<&Value>,
    outputs: &Value,
    castore: &Value,
    invocation: u128,
    flavor: Option<&str>,
    version: Option<&str>,
    builder_id_str: &str,
    from_ia: bool,
) -> Result<Value, Error> {
    let mut subjects = Vec::new();
    for (name, output) in outputs
        .as_object()
        .ok_or(Error::Invalid("outputs must be an object"))?
    {
        let hash = output["hash"]
            .as_str()
            .and_then(|s| s.strip_prefix("sha256:"))
            .ok_or(Error::Invalid("expected a SHA-256 NAR hash"))?;
        let digest =
            nix_compat::nixbase32::decode(hash).map_err(|_| Error::Invalid("invalid NAR hash"))?;
        if digest.len() != 32 {
            return Err(Error::Invalid("expected a SHA-256 NAR hash"));
        }
        let mut metadata = output
            .as_object()
            .ok_or(Error::Invalid("invalid output"))?
            .clone();
        metadata.remove("path");
        metadata.remove("hash");
        subjects.push(json!({
            "name": name,
            "digest": {
                NIX_CA_STORE_PATH: output["path"],
                NIX_NAR_SHA256: data_encoding::HEXLOWER.encode(&digest),
                SNIX_CASTORE_ENTRY: encode(decode(castore[name].as_str().ok_or(Error::Invalid("missing castore entry"))?)?),
            },
            "annotations": {
                "laut_output": metadata,
            },
        }));
    }
    let mut versions = serde_json::Map::new();
    if let Some(f) = flavor {
        versions.insert("nixFlavor".into(), f.into());
    }
    if let Some(v) = version {
        versions.insert("nixVersion".into(), v.into());
    }
    let mut statement = json!({
        "_type": STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": if from_ia { IA_BUILD_TYPE } else { CA_BUILD_TYPE },
                "externalParameters": {
                    "resolvedInput": {"digest": {NIX_RESOLVED_INPUT: input_hash}},
                    "criticalFeatures": [],
                },
            },
            "runDetails": {
                "builder": {"id": builder_id_str, "version": versions},
                "metadata": {"invocationId": format!("{invocation:032x}")},
            },
        },
    });
    if let Some(debug) = debug {
        statement["predicate"]["runDetails"]["byproducts"] = json!([{
            "name": "laut-debug-preimage", "mediaType": "application/json",
            "content": encode(serde_json::to_vec(debug)?),
        }]);
    }
    Ok(statement)
}

#[allow(clippy::too_many_arguments)]
pub fn create_trace_bundle(
    input_hash: &str,
    debug: Option<&Value>,
    outputs: &Value,
    castore: &Value,
    invocation: u128,
    flavor: Option<&str>,
    version: Option<&str>,
    key: &LautSigningKey,
    from_ia: bool,
) -> Result<Bundle, Error> {
    let bid = builder_id(&key.verifying_key())?;
    let statement = build_trace_statement(
        input_hash,
        debug,
        outputs,
        castore,
        invocation,
        flavor,
        version,
        &bid,
        from_ia,
    )?;
    Bundle::sign(&statement, key)
}

/// Build an unsigned direct input-addressed (`ia/v1`) in-toto Statement v1 /
/// SLSA Provenance v1 covering all outputs of a derivation in a single claim,
/// keyed by `nix-ia-drv-modulo` (`hashDerivationModulo`) with signed
/// `.narinfo` metadata under `subject[i].annotations.nix_narinfo`.
pub fn build_ia_direct_statement(
    drv_modulo_hash_hex: &str,
    outputs: &[IaDirectOutput],
    invocation: u128,
    flavor: Option<&str>,
    version: Option<&str>,
    builder_id_str: &str,
) -> Result<Value, Error> {
    if !is_lowercase_sha256_hex(drv_modulo_hash_hex) {
        return Err(Error::Invalid("nix-ia-drv-modulo must be 64 lowercase hex chars"));
    }
    if outputs.is_empty() {
        return Err(Error::Invalid("ia/v1 statement requires at least one output"));
    }
    let mut subjects = Vec::with_capacity(outputs.len());
    for output in outputs {
        if !is_lowercase_sha256_hex(&output.nar_sha256_hex) {
            return Err(Error::Invalid("nix-nar-sha256 must be 64 lowercase hex chars"));
        }
        crate::store_path::extract_store_hash(&output.store_path)
            .map_err(|_| Error::Invalid("nix-ia-store-path must be a valid /nix/store path"))?;
        subjects.push(json!({
            "name": output.name,
            "digest": {
                NIX_IA_STORE_PATH: output.store_path,
                NIX_NAR_SHA256: output.nar_sha256_hex,
            },
            "annotations": {
                "nix_narinfo": serde_json::to_value(&output.narinfo)?,
            },
        }));
    }
    let mut versions = serde_json::Map::new();
    if let Some(f) = flavor {
        versions.insert("nixFlavor".into(), f.into());
    }
    if let Some(v) = version {
        versions.insert("nixVersion".into(), v.into());
    }
    Ok(json!({
        "_type": STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": IA_DIRECT_BUILD_TYPE,
                "externalParameters": {
                    "resolvedInput": {"digest": {NIX_IA_DRV_MODULO: drv_modulo_hash_hex}},
                    "criticalFeatures": [],
                },
            },
            "runDetails": {
                "builder": {"id": builder_id_str, "version": versions},
                "metadata": {"invocationId": format!("{invocation:032x}")},
            },
        },
    }))
}

/// Build and sign a direct input-addressed (`ia/v1`) Sigstore Bundle (v2.0 for
/// ML-DSA keys, v0.3 for classical keys).
pub fn create_ia_direct_bundle(
    drv_modulo_hash_hex: &str,
    outputs: &[IaDirectOutput],
    invocation: u128,
    flavor: Option<&str>,
    version: Option<&str>,
    key: &LautSigningKey,
) -> Result<Bundle, Error> {
    let bid = builder_id(&key.verifying_key())?;
    let statement = build_ia_direct_statement(
        drv_modulo_hash_hex,
        outputs,
        invocation,
        flavor,
        version,
        &bid,
    )?;
    Bundle::sign(&statement, key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyfiles::{mldsa44_from_seed, mldsa65_from_seed};
    use ed25519_dalek::{Signer, SigningKey as EdSigningKey};
    use p384::ecdsa::SigningKey as P384SigningKey;

    fn make_fixture(key: LautSigningKey) -> (LautSigningKey, Bundle) {
        let bundle = create_trace_bundle(
            &"0".repeat(32),
            None,
            &json!({"out": {"path": format!("/nix/store/{}-test", "0".repeat(32)), "hash": format!("sha256:{}", "0".repeat(52))}}),
            &json!({"out": "CgA"}),
            42,
            Some("nix"),
            Some("2.34"),
            &key,
            false,
        )
        .unwrap();
        (key, bundle)
    }

    fn mldsa65_fixture() -> (LautSigningKey, Bundle) {
        make_fixture(mldsa65_from_seed([0x65; 32]))
    }

    fn mldsa44_fixture() -> (LautSigningKey, Bundle) {
        make_fixture(mldsa44_from_seed([0x44; 32]))
    }

    fn ed25519_fixture() -> (LautSigningKey, Bundle) {
        make_fixture(LautSigningKey::Ed25519Ph(EdSigningKey::from_bytes(&[7; 32])))
    }

    fn p384_fixture() -> (LautSigningKey, Bundle) {
        make_fixture(LautSigningKey::EcdsaP384(P384SigningKey::random(
            &mut rand::rngs::OsRng,
        )))
    }

    #[test]
    fn round_trip_mldsa65_mldsa44_p384_and_ed25519ph() {
        for (key, bundle) in [
            mldsa65_fixture(),
            mldsa44_fixture(),
            p384_fixture(),
            ed25519_fixture(),
        ] {
            let expected_media = if key.is_post_quantum() {
                DSSE_MEDIA_TYPE
            } else {
                BUNDLE_V03_TYPE
            };
            assert_eq!(bundle.media_type(), expected_media);

            // Round-trip through JSON serialization and mediaType dispatch.
            let raw = serde_json::to_vec(&bundle).unwrap();
            let parsed = parse_bundle(&raw).unwrap();
            let statement = parsed.verify(&key.verifying_key()).unwrap();
            assert_eq!(
                nix_input_hash(&statement),
                Some("00000000000000000000000000000000")
            );
            assert_eq!(
                statement["predicate"]["buildDefinition"]["externalParameters"]["resolvedInput"]
                    ["digest"],
                json!({NIX_RESOLVED_INPUT: "0".repeat(32)})
            );
            assert_eq!(
                statement["predicate"]["runDetails"]["builder"]["version"]["nixVersion"],
                "2.34"
            );
            assert_eq!(
                statement["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"],
                json!([])
            );
            assert_eq!(
                statement["subject"][0]["digest"],
                json!({
                    NIX_CA_STORE_PATH: format!("/nix/store/{}-test", "0".repeat(32)),
                    NIX_NAR_SHA256: "0".repeat(64),
                    SNIX_CASTORE_ENTRY: "CgA=",
                })
            );
            assert!(statement["subject"][0].get("mediaType").is_none());

            // Exact payload bytes are signed; pretty-printing breaks verification.
            let mut altered = parsed.clone();
            match &mut altered {
                Bundle::Dsse(env) => {
                    env.payload = encode(serde_json::to_vec_pretty(&statement).unwrap());
                }
                Bundle::V2(b) => {
                    b.payload.payload = encode(serde_json::to_vec_pretty(&statement).unwrap());
                }
                Bundle::V03(b) => {
                    b.dsse_envelope.payload =
                        encode(serde_json::to_vec_pretty(&statement).unwrap());
                }
            }
            assert!(altered.verify(&key.verifying_key()).is_err());
        }

        // Pure Ed25519 is rejected under Ed25519ph.
        let (key, bundle) = ed25519_fixture();
        let LautSigningKey::Ed25519Ph(raw_ed) = &key else {
            unreachable!()
        };
        let mut altered = bundle.clone();
        let Bundle::V03(ref mut v03) = altered else {
            unreachable!()
        };
        v03.dsse_envelope.signatures[0].sig =
            encode(raw_ed.sign(&bundle.signing_bytes().unwrap()).to_bytes());
        assert!(
            altered.verify(&key.verifying_key()).is_err(),
            "pure Ed25519 is not Ed25519ph"
        );

        // Cross-algorithm and cross-container (PQ vs classical) verification fails cleanly.
        let (k65, b65) = mldsa65_fixture();
        let (k44, b44) = mldsa44_fixture();
        let (ked, bed) = ed25519_fixture();
        let (kp384, bp384) = p384_fixture();
        assert!(b65.verify(&k44.verifying_key()).is_err());
        assert!(b65.verify(&kp384.verifying_key()).is_err());
        assert!(b65.verify(&ked.verifying_key()).is_err());
        assert!(b44.verify(&k65.verifying_key()).is_err());
        assert!(bp384.verify(&k65.verifying_key()).is_err());
        assert!(bed.verify(&k44.verifying_key()).is_err());
    }

    #[test]
    fn bundle_v2_schema_domain_separation_and_ambiguous_containers() {
        // Direct ML-DSA-65 uses plain DSSE v1 with sha256:<spki-fp> keyid.
        let (key65, bundle65) = mldsa65_fixture();
        let raw_dsse = serde_json::to_value(&bundle65).unwrap();
        assert!(raw_dsse.get("mediaType").is_none());
        assert_eq!(raw_dsse["payloadType"], PAYLOAD_TYPE);
        assert_eq!(
            raw_dsse["signatures"][0]["keyid"],
            dsse_key_id(&key65.verifying_key()).unwrap()
        );
        assert_eq!(
            bundle65.key_routing_hint(),
            KeyRoutingHint::SpkiSha256(key65.verifying_key().spki_sha256().unwrap())
        );

        // Construct a Bundle v2.0 publicKey fixture directly to exercise v2.0 schema rules.
        let payload_bytes = bundle65.payload_bytes().unwrap();
        let pae65 = pae(PAYLOAD_TYPE, &payload_bytes);
        let v2_sig65 = key65.sign_mldsa(&v2_direct_signing_bytes(&pae65)).unwrap();
        let raw = json!({
            "mediaType": BUNDLE_V2_TYPE,
            "verificationMaterial": {
                "publicKey": {
                    "signature": {"signature": encode(&v2_sig65)}
                }
            },
            "payload": {
                "payloadType": PAYLOAD_TYPE,
                "payload": encode(&payload_bytes),
            }
        });

        // Optional RFC 3161 timestamps in v2 publicKey round-trip untouched.
        let mut with_ts = raw.clone();
        with_ts["verificationMaterial"]["publicKey"]["timestamps"] = json!({
            "rfc3161Timestamps": [{"signedTimestamp": "AAAA"}]
        });
        let parsed = parse_bundle(&serde_json::to_vec(&with_ts).unwrap()).unwrap();
        assert!(parsed.verify(&key65.verifying_key()).is_ok());

        // Ambiguous oneof (both publicKey and transparencyLogProof) is rejected.
        let mut both = raw.clone();
        both["verificationMaterial"]["transparencyLogProof"] = json!({
            "proof": "AAAA",
            "signature": {"signature": "AAAA"}
        });
        assert!(parse_bundle(&serde_json::to_vec(&both).unwrap()).is_err());

        // Unsupported certificate branch is rejected.
        let mut cert = raw.clone();
        cert["verificationMaterial"] = json!({"certificate": {}});
        assert!(parse_bundle(&serde_json::to_vec(&cert).unwrap()).is_err());

        // Unknown mediaType is rejected cleanly (enabling forward-compatible JSONL skip).
        let mut unknown = raw.clone();
        unknown["mediaType"] = "application/vnd.dev.sigstore.bundle.v99+json".into();
        assert!(parse_bundle(&serde_json::to_vec(&unknown).unwrap()).is_err());

        // Domain separation: an ML-DSA-44 signature over c2sp.org/idleaf-tlog
        // cannot verify as a direct plain DSSE v1 envelope OR as a direct v2.0 publicKey bundle!
        let (key44, bundle44) = mldsa44_fixture();
        let payload44 = bundle44.payload_bytes().unwrap();
        let pae_bytes = bundle44.signing_bytes().unwrap();
        let msg: [u8; 32] = Sha256::digest(&pae_bytes).into();
        let raw_pub = key44.verifying_key().raw_mldsa44_bytes().unwrap();
        let prefix = idleaf_prefix_mldsa44(&raw_pub, &msg, None);
        let logged_sig = key44.sign_mldsa(&idleaf_signing_bytes(&prefix)).unwrap();

        let mut dsse_downgraded = bundle44.clone();
        if let Bundle::Dsse(ref mut env) = dsse_downgraded {
            env.signatures[0].sig = encode(&logged_sig);
        }
        assert!(
            dsse_downgraded.verify(&key44.verifying_key()).is_err(),
            "logged idleaf-tlog signature must not verify as direct DSSE v1"
        );

        let v2_downgraded = Bundle::V2(BundleV2 {
            media_type: BUNDLE_V2_TYPE.into(),
            verification_material: VerificationMaterialV2::PublicKey(PublicKeyV2 {
                timestamps: None,
                signature: SignatureV2 {
                    signature: encode(&logged_sig),
                },
            }),
            payload: PayloadV2 {
                payload_type: PAYLOAD_TYPE.into(),
                payload: encode(&payload44),
            },
        });
        assert!(
            v2_downgraded.verify(&key44.verifying_key()).is_err(),
            "logged idleaf-tlog signature must not verify as direct sigstore.dev/v1"
        );

        // And a direct DSSE signature cannot verify as a logged transparencyLogProof bundle!
        let direct_sig = bundle44.signature().unwrap();
        let fake_proof = format!("{TLOG_PROOF_V1_HEADER}\nindex 0\n\norigin\n1\nAAAA\n\n— origin AAAA\n");
        let v2_fake_logged = Bundle::V2(BundleV2 {
            media_type: BUNDLE_V2_TYPE.into(),
            verification_material: VerificationMaterialV2::TransparencyLogProof(
                TransparencyLogProofV2 {
                    proof: encode(fake_proof.as_bytes()),
                    signature: SignatureV2 {
                        signature: encode(&direct_sig),
                    },
                },
            ),
            payload: PayloadV2 {
                payload_type: PAYLOAD_TYPE.into(),
                payload: encode(&payload44),
            },
        });
        assert!(
            v2_fake_logged.verify(&key44.verifying_key()).is_err(),
            "direct DSSE signature must not verify as logged idleaf-tlog"
        );
    }

    #[test]
    fn bundle_v03_timestamp_material_and_empty_keyid_allowed() {
        let (key, mut bundle) = p384_fixture();
        let Bundle::V03(ref mut v03) = bundle else {
            unreachable!()
        };
        v03.dsse_envelope.signatures[0].keyid.clear();
        assert!(bundle.verify(&key.verifying_key()).is_ok());

        let mut raw = serde_json::to_value(&bundle).unwrap();
        raw["verificationMaterial"]["timestampVerificationData"] = json!({
            "rfc3161Timestamps": [{"signedTimestamp": "AAAA"}]
        });
        let parsed = parse_bundle(&serde_json::to_vec(&raw).unwrap()).unwrap();
        let Bundle::V03(ref pv03) = parsed else {
            unreachable!()
        };
        assert!(pv03.verification_material.timestamp_verification_data.is_some());
        assert!(parsed.verify(&key.verifying_key()).is_ok());
    }

    #[test]
    fn hints_are_not_authorities_and_type_is_authenticated() {
        let (key, mut bundle) = ed25519_fixture();
        let Bundle::V03(ref mut v03) = bundle else {
            unreachable!()
        };
        v03.dsse_envelope.signatures[0].keyid = "another-name".into();
        assert!(bundle.verify(&key.verifying_key()).is_err());
        let Bundle::V03(ref mut v03) = bundle else {
            unreachable!()
        };
        v03.verification_material.public_key.hint = "another-name".into();
        assert!(bundle.verify(&key.verifying_key()).is_ok());
        assert!(
            bundle
                .verify(
                    &LautSigningKey::Ed25519Ph(EdSigningKey::from_bytes(&[8; 32])).verifying_key()
                )
                .is_err()
        );
        let Bundle::V03(ref mut v03) = bundle else {
            unreachable!()
        };
        v03.dsse_envelope.payload_type = "application/json".into();
        assert!(bundle.verify(&key.verifying_key()).is_err());
    }

    #[test]
    fn rejects_ambiguous_or_incomplete_claims() {
        assert!(parse_json(br#"{"x":{"y":1,"y":2}}"#).is_err());
        let (key, bundle) = mldsa65_fixture();
        let statement = bundle.verify(&key.verifying_key()).unwrap();
        for pointer in [
            "/_type",
            "/predicateType",
            "/subject",
            "/predicate/buildDefinition/buildType",
            "/predicate/buildDefinition/externalParameters",
            "/predicate/runDetails/builder/id",
            "/predicate/runDetails/metadata/invocationId",
        ] {
            let mut bad = statement.clone();
            *bad.pointer_mut(pointer).unwrap() = Value::Null;
            assert!(Bundle::sign(&bad, &key).is_err(), "{pointer}");
        }
        let mut ia = statement.clone();
        ia["predicate"]["buildDefinition"]["buildType"] = IA_BUILD_TYPE.into();
        assert!(from_ia(
            &Bundle::sign(&ia, &key)
                .unwrap()
                .verify(&key.verifying_key())
                .unwrap()
        ));
    }

    #[test]
    fn rejects_duplicate_subjects_unknown_parameters_and_ambiguous_containers() {
        let (key, bundle) = ed25519_fixture();
        let statement = bundle.verify(&key.verifying_key()).unwrap();
        let mut duplicate = statement.clone();
        duplicate["subject"]
            .as_array_mut()
            .unwrap()
            .push(statement["subject"][0].clone());
        assert!(Bundle::sign(&duplicate, &key).is_err());
        let mut extra = statement.clone();
        extra["predicate"]["buildDefinition"]["externalParameters"]["unresolvedDrv"] =
            "not-allowed".into();
        assert!(Bundle::sign(&extra, &key).is_err());
        let mut old = statement.clone();
        old["predicate"]["buildDefinition"]["externalParameters"] =
            json!({"resolvedInputHash": "0".repeat(32)});
        assert!(Bundle::sign(&old, &key).is_err(), "no old-shape fallback");
        let mut container = serde_json::to_value(&bundle).unwrap();
        container["messageSignature"] = json!({});
        assert!(parse_bundle(&serde_json::to_vec(&container).unwrap()).is_err());
        let mut multi = bundle;
        let Bundle::V03(ref mut v03) = multi else {
            unreachable!()
        };
        v03.dsse_envelope
            .signatures
            .push(v03.dsse_envelope.signatures[0].clone());
        assert!(multi.verify(&key.verifying_key()).is_err());
    }

    #[test]
    fn critical_features_are_opaque_sets_not_signing_policy() {
        let (key, bundle) = mldsa65_fixture();
        let mut statement = bundle.verify(&key.verifying_key()).unwrap();
        for features in [
            Value::Null,
            json!([]),
            json!(["gpu-access"]),
            json!(["", "GPU", "gpu", " gpu ", "arbitrary:/feature.v2"]),
        ] {
            statement["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"] =
                features;
            let signed = Bundle::sign(&statement, &key).unwrap();
            assert_eq!(signed.verify(&key.verifying_key()).unwrap(), statement);
            if statement["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"]
                .as_array()
                .is_some_and(|features| !features.is_empty())
            {
                let mut stripped = statement.clone();
                stripped["predicate"]["buildDefinition"]["externalParameters"]
                    .as_object_mut()
                    .unwrap()
                    .remove("criticalFeatures");
                let mut tampered = signed;
                let Bundle::Dsse(ref mut env) = tampered else {
                    unreachable!()
                };
                env.payload = encode(serde_json::to_vec(&stripped).unwrap());
                assert!(tampered.verify(&key.verifying_key()).is_err());
            }
        }
        for features in [
            json!("gpu-access"),
            json!({}),
            json!(false),
            json!([null]),
            json!([1]),
            json!(["gpu-access", "gpu-access"]),
        ] {
            statement["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"] =
                features.clone();
            assert!(Bundle::sign(&statement, &key).is_err(), "{features}");
            let mut malformed = bundle.clone();
            let Bundle::Dsse(ref mut env) = malformed else {
                unreachable!()
            };
            let bytes = serde_json::to_vec(&statement).unwrap();
            env.payload = encode(&bytes);
            let sig = key.sign_mldsa(&pae(PAYLOAD_TYPE, &bytes)).unwrap();
            env.signatures[0].sig = encode(sig);
            assert!(matches!(
                malformed.verify(&key.verifying_key()),
                Err(Error::Invalid(_))
            ));
        }
        statement["predicate"]["buildDefinition"]["externalParameters"]
            .as_object_mut()
            .unwrap()
            .remove("criticalFeatures");
        assert_eq!(
            Bundle::sign(&statement, &key)
                .unwrap()
                .verify(&key.verifying_key())
                .unwrap(),
            statement
        );
    }

    #[test]
    fn supplementary_evidence_and_representations_round_trip() {
        let (key, bundle) = mldsa65_fixture();
        let mut statement = bundle.verify(&key.verifying_key()).unwrap();
        statement["example_metadata"] = json!({"arbitrary": [1, null, true]});
        statement["predicate"]["runDetails"]["builder"]["example_host"] =
            json!({"hardwareEvidence": {"format": "experimental", "value": "opaque"}});
        statement["predicate"]["buildDefinition"]["externalParameters"]["resolvedInput"]["digest"]
            ["experimental-request"] = "opaque-request-id".into();
        statement["subject"][0]["digest"]["example-nar-sha512"] = "ab".repeat(64).into();
        statement["subject"][0]["digest"]["experimental-tree"] = "opaque-output-id".into();
        statement["subject"][0]["annotations"]["example_representation"] =
            json!({"format": "alternative-tree", "root": "opaque"});
        let signed = Bundle::sign(&statement, &key).unwrap();
        assert_eq!(signed.verify(&key.verifying_key()).unwrap(), statement);
        assert_eq!(
            nix_input_hash(&statement),
            Some("00000000000000000000000000000000")
        );
    }

    #[test]
    fn identity_resources_do_not_require_any_current_scheme() {
        let (key, bundle) = mldsa65_fixture();
        let mut statement = bundle.verify(&key.verifying_key()).unwrap();
        statement["predicate"]["buildDefinition"]["externalParameters"]["resolvedInput"] =
            json!({"digest": {"future-request": "request-reference"}});
        statement["subject"] = json!([{
            "name": "out", "digest": {"future-output": "output-reference"}
        }]);
        let signed = Bundle::sign(&statement, &key).unwrap();
        assert_eq!(signed.verify(&key.verifying_key()).unwrap(), statement);
        assert!(nix_input_hash(&statement).is_none());
        assert!(nix_output_path(&statement["subject"][0]).is_none());

        let original = bundle.verify(&key.verifying_key()).unwrap();
        for scheme in [NIX_CA_STORE_PATH, NIX_NAR_SHA256, SNIX_CASTORE_ENTRY] {
            statement["subject"][0]["digest"] =
                json!({scheme: original["subject"][0]["digest"][scheme]});
            assert_eq!(
                Bundle::sign(&statement, &key)
                    .unwrap()
                    .verify(&key.verifying_key())
                    .unwrap(),
                statement
            );
        }
    }

    #[test]
    fn identity_resources_require_nonempty_string_digest_sets() {
        let (key, bundle) = mldsa65_fixture();
        let statement = bundle.verify(&key.verifying_key()).unwrap();
        for pointer in [
            "/predicate/buildDefinition/externalParameters/resolvedInput",
            "/subject/0",
        ] {
            for digest in [
                Value::Null,
                json!({}),
                json!([]),
                json!("reference"),
                json!({"": "value"}),
                json!({"scheme": ""}),
                json!({"scheme": 1}),
            ] {
                let mut malformed = statement.clone();
                malformed.pointer_mut(pointer).unwrap()["digest"] = digest.clone();
                assert!(
                    Bundle::sign(&malformed, &key).is_err(),
                    "{pointer}: {digest}"
                );
            }
            let mut malformed = statement.clone();
            malformed
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove("digest");
            assert!(Bundle::sign(&malformed, &key).is_err());
        }
        let mut missing = statement;
        missing["predicate"]["buildDefinition"]["externalParameters"]
            .as_object_mut()
            .unwrap()
            .remove("resolvedInput");
        assert!(Bundle::sign(&missing, &key).is_err());
    }

    #[test]
    fn pae_vector_and_base64_variants() {
        assert_eq!(
            pae("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
        );
        for value in ["+/8=", "-_8=", "+/8", "-_8"] {
            assert_eq!(decode(value).unwrap(), [251, 255]);
        }
    }

    #[test]
    fn validate_statement_structure_is_decoupled_from_managed_key() {
        let (key, bundle) = mldsa65_fixture();
        let mut statement = bundle.verify(&key.verifying_key()).unwrap();
        statement["predicate"]["runDetails"]["builder"]["id"] =
            "urn:laut:builder:aws-nitro:pcr0:deadbeef".into();
        assert!(validate_statement_structure(&statement).is_ok());
        assert!(validate_statement(&statement, &key.verifying_key()).is_err());

        statement["predicate"]["runDetails"]["builder"]["id"] = "".into();
        assert!(validate_statement_structure(&statement).is_err());
    }

    #[test]
    fn claim_commitment_is_canonical_and_excludes_byproducts() {
        let (key_a, bundle_a) = mldsa65_fixture();
        let (key_b, _) = mldsa65_fixture();
        let mut base = bundle_a.verify(&key_a.verifying_key()).unwrap();
        base["subject"] = json!([
            {
                "name": "out",
                "digest": {
                    NIX_CA_STORE_PATH: format!("/nix/store/{}-a", "0".repeat(32)),
                    NIX_NAR_SHA256: "1".repeat(64),
                }
            },
            {
                "name": "dev",
                "digest": {
                    NIX_NAR_SHA256: "2".repeat(64),
                    NIX_CA_STORE_PATH: format!("/nix/store/{}-a-dev", "3".repeat(32)),
                }
            }
        ]);
        base["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"] =
            json!(["b-feat", "a-feat"]);

        let c_base = claim_commitment(&base).unwrap();

        let mut reordered = base.clone();
        reordered["subject"] = json!([base["subject"][1].clone(), base["subject"][0].clone()]);
        reordered["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"] =
            json!(["a-feat", "b-feat"]);
        reordered["predicate"]["runDetails"]["metadata"]["invocationId"] = "f".repeat(32).into();
        attach_nitro_attestation(&mut reordered, b"cose-bytes").unwrap();
        assert_eq!(claim_commitment(&reordered).unwrap(), c_base);

        let mut cf_empty = base.clone();
        cf_empty["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"] =
            json!([]);
        let mut cf_null = cf_empty.clone();
        cf_null["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"] =
            Value::Null;
        let mut cf_absent = cf_empty.clone();
        cf_absent["predicate"]["buildDefinition"]["externalParameters"]
            .as_object_mut()
            .unwrap()
            .remove("criticalFeatures");
        let c_empty = claim_commitment(&cf_empty).unwrap();
        assert_eq!(claim_commitment(&cf_null).unwrap(), c_empty);
        assert_eq!(claim_commitment(&cf_absent).unwrap(), c_empty);

        let mut diff_builder = base.clone();
        diff_builder["predicate"]["runDetails"]["builder"]["id"] =
            builder_id(&mldsa65_from_seed([0x99; 32]).verifying_key())
                .unwrap()
                .into();
        assert_ne!(claim_commitment(&diff_builder).unwrap(), c_base);
        let _ = key_b;

        let mut diff_build_type = base.clone();
        diff_build_type["predicate"]["buildDefinition"]["buildType"] = IA_BUILD_TYPE.into();
        assert_ne!(claim_commitment(&diff_build_type).unwrap(), c_base);

        let mut diff_input = base.clone();
        diff_input["predicate"]["buildDefinition"]["externalParameters"]["resolvedInput"]["digest"]
            [NIX_RESOLVED_INPUT] = "1".repeat(32).into();
        assert_ne!(claim_commitment(&diff_input).unwrap(), c_base);

        let mut diff_output = base.clone();
        diff_output["subject"][0]["digest"][NIX_NAR_SHA256] = "9".repeat(64).into();
        assert_ne!(claim_commitment(&diff_output).unwrap(), c_base);

        assert_ne!(c_empty, c_base);
    }

    #[test]
    fn nitro_pcr16_and_byproduct_round_trip() {
        let pcr_ca = nitro_pcr16_expected(CA_BUILD_TYPE, &"0".repeat(32));
        let pcr_ia = nitro_pcr16_expected(IA_BUILD_TYPE, &"0".repeat(32));
        let pcr_other = nitro_pcr16_expected(CA_BUILD_TYPE, &"1".repeat(32));
        assert_ne!(pcr_ca, [0u8; 48]);
        assert_ne!(pcr_ca, pcr_ia);
        assert_ne!(pcr_ca, pcr_other);

        let mut h = Sha384::new();
        h.update([0u8; 48]);
        h.update(nitro_pcr16_data(CA_BUILD_TYPE, &"0".repeat(32)));
        assert_eq!(pcr_ca, <[u8; 48]>::from(h.finalize()));

        let key = mldsa65_from_seed([0x65; 32]);
        let mut statement = build_trace_statement(
            &"0".repeat(32),
            Some(&json!({"drv_name": "test"})),
            &json!({"out": {"path": format!("/nix/store/{}-test", "0".repeat(32)), "hash": format!("sha256:{}", "0".repeat(52))}}),
            &json!({"out": "CgA"}),
            42,
            Some("nix"),
            Some("2.34"),
            &builder_id(&key.verifying_key()).unwrap(),
            false,
        )
        .unwrap();
        assert_eq!(extract_nitro_attestation(&statement).unwrap(), None);

        let cose = b"\xd2\x84synthetic-cose-bytes";
        attach_nitro_attestation(&mut statement, cose).unwrap();
        assert!(attach_nitro_attestation(&mut statement, cose).is_err());

        let bundle = Bundle::sign(&statement, &key).unwrap();
        assert_eq!(bundle.media_type(), DSSE_MEDIA_TYPE);
        let verified = bundle.verify(&key.verifying_key()).unwrap();
        assert_eq!(
            extract_nitro_attestation(&verified).unwrap().as_deref(),
            Some(cose.as_slice())
        );

        let mut bad_media = verified.clone();
        bad_media["predicate"]["runDetails"]["byproducts"][1]["mediaType"] =
            "application/octet-stream".into();
        assert!(extract_nitro_attestation(&bad_media).is_err());

        let mut dup = verified;
        let second = dup["predicate"]["runDetails"]["byproducts"][1].clone();
        dup["predicate"]["runDetails"]["byproducts"]
            .as_array_mut()
            .unwrap()
            .push(second);
        assert!(extract_nitro_attestation(&dup).is_err());
    }

    #[test]
    fn ia_direct_bundle_round_trip_with_narinfo_for_all_algorithms() {
        let drv_modulo = "a".repeat(64);
        let nar_hex_out = "b".repeat(64);
        let nar_hex_dev = "c".repeat(64);
        let out_path = format!("/nix/store/{}-pkg", "0".repeat(32));
        let dev_path = format!("/nix/store/{}-pkg-dev", "1".repeat(32));
        let outputs = vec![
            IaDirectOutput {
                name: "out".into(),
                store_path: out_path.clone(),
                nar_sha256_hex: nar_hex_out.clone(),
                narinfo: NarInfoMetadata {
                    nar_size: 4096,
                    references: vec![format!("{}-pkg", "0".repeat(32))],
                    deriver: Some(format!("{}-pkg.drv", "2".repeat(32))),
                    url: Some("nar/0000.nar.xz".into()),
                    compression: Some("xz".into()),
                    file_hash: Some(format!("sha256:{}", "d".repeat(64))),
                    file_size: Some(1024),
                    ca: None,
                },
            },
            IaDirectOutput {
                name: "dev".into(),
                store_path: dev_path.clone(),
                nar_sha256_hex: nar_hex_dev.clone(),
                narinfo: NarInfoMetadata {
                    nar_size: 512,
                    references: vec![],
                    deriver: Some(format!("{}-pkg.drv", "2".repeat(32))),
                    url: Some("nar/1111.nar.xz".into()),
                    compression: Some("xz".into()),
                    file_hash: Some(format!("sha256:{}", "e".repeat(64))),
                    file_size: Some(256),
                    ca: None,
                },
            },
        ];

        for (key, expected_media_type) in [
            (mldsa65_from_seed([0x65; 32]), DSSE_MEDIA_TYPE),
            (mldsa44_from_seed([0x44; 32]), DSSE_MEDIA_TYPE),
            (
                LautSigningKey::EcdsaP384(P384SigningKey::random(&mut rand::rngs::OsRng)),
                BUNDLE_V03_TYPE,
            ),
            (
                LautSigningKey::Ed25519Ph(EdSigningKey::from_bytes(&[9; 32])),
                BUNDLE_V03_TYPE,
            ),
        ] {
            let bundle = create_ia_direct_bundle(
                &drv_modulo,
                &outputs,
                99,
                Some("nix"),
                Some("2.37"),
                &key,
            )
            .unwrap();
            assert_eq!(bundle.media_type(), expected_media_type);
            let stmt = bundle.verify(&key.verifying_key()).unwrap();
            assert!(is_ia_direct(&stmt));
            assert!(!from_ia(&stmt));
            assert_eq!(nix_ia_drv_modulo(&stmt), Some(drv_modulo.as_str()));
            assert_eq!(nix_input_hash(&stmt), None);
            assert_eq!(nix_ia_output_path(&stmt["subject"][0]), Some(out_path.as_str()));
            assert_eq!(nix_nar_sha256(&stmt["subject"][0]), Some(nar_hex_out.as_str()));
            assert_eq!(nix_ia_output_path(&stmt["subject"][1]), Some(dev_path.as_str()));
            assert_eq!(
                stmt["subject"][0]["annotations"]["nix_narinfo"]["url"],
                "nar/0000.nar.xz"
            );
            assert_eq!(
                stmt["subject"][0]["annotations"]["nix_narinfo"]["narSize"],
                4096
            );
            assert!(claim_commitment(&stmt).is_ok());
        }
    }
}
