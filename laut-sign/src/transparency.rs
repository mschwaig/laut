//! Rekor v2 transparency-log submission and offline inclusion verification for
//! managed keys. Shared in `laut-sign` because publishers must authenticate
//! the log's response before publishing.
//!
//! Supports two strictly separated modes:
//! - **Post-quantum Sigstore Bundle v2.0 (`ML-DSA-44`)**: submits
//!   `IdentityRequestV001` to Rekor v2 `serve-identity` (`c2sp.org/idleaf-tlog`)
//!   and verifies the returned `c2sp.org/tlog-proof@v1` inclusion proof and
//!   C2SP `subtree/v1` timestamped `ML-DSA-44` checkpoint.
//!   (`ML-DSA-65` is rejected cleanly for logging until C2SP assigns an
//!   `ML-DSA-65` receipt type and Rekor supports it.)
//! - **Classical Sigstore Bundle v0.3 (`ECDSA P-384`, `Ed25519ph`)**: submits
//!   `hashedRekordRequestV002` to Rekor v2 `serve` and verifies the returned
//!   `TransparencyLogEntry` against Ed25519, ECDSA P-256, or ECDSA P-384 log
//!   checkpoints.

use std::{io::Read, path::Path, time::Duration};

use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use ml_dsa::{
    MlDsa44, Signature as MlDsaSignature, VerifyingKey as MlDsaVerifyingKey,
    signature::Verifier as _,
};
use p256::{
    ecdsa::{Signature as P256Signature, VerifyingKey as P256Key, signature::Verifier as _},
    pkcs8::DecodePublicKey as _,
};
use p384::ecdsa::{DerSignature as P384Signature, VerifyingKey as P384Key};
use pkcs8::DecodePublicKey as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::attestation::{
    self, BUNDLE_V2_TYPE, Bundle, BundleV03, BundleV2, PAYLOAD_TYPE, PayloadV2,
    RECEIPT_TYPE_MLDSA44, SignatureV2, TLOG_PROOF_V1_HEADER, TransparencyLogProofV2,
    VerificationMaterialV2, decode, decode_strict_base64, encode, idleaf_entry,
    idleaf_prefix_mldsa44, idleaf_signing_bytes, pae, parse_json, parse_tlog_proof_context,
    validate_statement,
};
use crate::keyfiles::{LautSigningKey, LautVerifyingKey};
use crate::thumbprint::ED25519_SPKI_PREFIX;

const MAX_LOG_RESPONSE: u64 = 2 * 1024 * 1024;
const MLDSA44_SIG_LEN: usize = 2420;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("transparency: {0}")]
    Invalid(&'static str),
    #[error("attestation: {0}")]
    Attestation(#[from] attestation::Error),
    #[error("key: {0}")]
    Key(#[from] crate::keyfiles::Error),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("Rekor request failed: {0}")]
    Http(String),
}

#[derive(Debug, Clone)]
enum LogKey {
    MlDsa44(Box<MlDsaVerifyingKey<MlDsa44>>),
    Ed25519(EdVerifyingKey),
    P256(P256Key),
    P384(P384Key),
}

#[derive(Debug, Clone)]
struct Log {
    url: String,
    origin: String,
    id: Vec<u8>,
    key: LogKey,
}

/// Explicitly supplied Sigstore TrustedRoot log material. Never fetched implicitly.
#[derive(Debug, Clone)]
pub struct LogTrust {
    logs: Vec<Log>,
}

#[derive(Debug, Clone)]
pub struct LogConfig {
    pub url: String,
    pub trust: LogTrust,
}

fn text<'a>(v: &'a Value, pointer: &str) -> Result<&'a str, Error> {
    v.pointer(pointer)
        .and_then(Value::as_str)
        .ok_or(Error::Invalid("missing or incorrectly typed log field"))
}

/// Build the C2SP `tlog-cosignature` (`subtree/v1`) message signed by ML-DSA-44
/// log checkpoints:
/// `"subtree/v1\n\0" || u8(len(origin)) || origin || u64_be(timestamp) || u8(len(origin)) || origin || u64_be(0) || u64_be(size) || root_hash`
pub fn subtree_v1_checkpoint_message(
    origin: &str,
    timestamp: u64,
    size: u64,
    root: &[u8],
) -> Result<Vec<u8>, Error> {
    if origin.is_empty() || origin.len() > u8::MAX as usize || root.len() != 32 {
        return Err(Error::Invalid("invalid checkpoint origin or root hash"));
    }
    let origin_bytes = origin.as_bytes();
    let mut msg = Vec::with_capacity(12 + 1 + origin_bytes.len() + 8 + 1 + origin_bytes.len() + 8 + 8 + 32);
    msg.extend_from_slice(b"subtree/v1\n\x00");
    msg.push(origin_bytes.len() as u8);
    msg.extend_from_slice(origin_bytes);
    msg.extend_from_slice(&timestamp.to_be_bytes());
    msg.push(origin_bytes.len() as u8);
    msg.extend_from_slice(origin_bytes);
    msg.extend_from_slice(&0u64.to_be_bytes());
    msg.extend_from_slice(&size.to_be_bytes());
    msg.extend_from_slice(root);
    Ok(msg)
}

impl LogTrust {
    pub fn from_file(path: &Path) -> Result<Self, Error> {
        Self::from_json(&std::fs::read(path)?)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        let root = parse_json(bytes)?;
        if root["mediaType"] != "application/vnd.dev.sigstore.trustedroot+json;version=0.1" {
            return Err(Error::Invalid("unsupported TrustedRoot media type"));
        }
        let entries = root["tlogs"]
            .as_array()
            .ok_or(Error::Invalid("TrustedRoot has no logs"))?;
        let mut logs = Vec::new();
        for entry in entries {
            let url = text(entry, "/baseUrl")?.trim_end_matches('/').to_owned();
            let origin = url
                .strip_prefix("https://")
                .or_else(|| url.strip_prefix("http://"))
                .ok_or(Error::Invalid("log URL must use HTTP(S)"))?
                .to_owned();
            if origin.is_empty()
                || origin
                    .chars()
                    .any(|c| c.is_whitespace() || matches!(c, '+' | '?' | '#' | '@'))
            {
                return Err(Error::Invalid("invalid log origin"));
            }
            let der = decode(text(entry, "/publicKey/rawBytes")?)?;
            let (key, id) = match text(entry, "/publicKey/keyDetails")? {
                "ML_DSA_44" => {
                    if origin.len() > u8::MAX as usize {
                        return Err(Error::Invalid("ML-DSA-44 log origin exceeds 255 bytes"));
                    }
                    let key = MlDsaVerifyingKey::<MlDsa44>::from_public_key_der(&der)
                        .map_err(|_| Error::Invalid("invalid ML-DSA-44 log SPKI"))?;
                    let raw = key.encode();
                    let id = Sha256::digest(
                        [origin.as_bytes(), &[b'\n', RECEIPT_TYPE_MLDSA44], raw.as_slice()]
                            .concat(),
                    )
                    .to_vec();
                    (LogKey::MlDsa44(Box::new(key)), id)
                }
                "PKIX_ED25519" => {
                    let raw: &[u8; 32] = der
                        .strip_prefix(&ED25519_SPKI_PREFIX)
                        .and_then(|b| b.try_into().ok())
                        .ok_or(Error::Invalid("invalid Ed25519 log SPKI"))?;
                    let key = EdVerifyingKey::from_bytes(raw)
                        .map_err(|_| Error::Invalid("invalid log key"))?;
                    let id = Sha256::digest([origin.as_bytes(), b"\n\x01", raw].concat()).to_vec();
                    (LogKey::Ed25519(key), id)
                }
                "PKIX_ECDSA_P256_SHA_256" => {
                    let key = P256Key::from_public_key_der(&der)
                        .map_err(|_| Error::Invalid("invalid P-256 log SPKI"))?;
                    (LogKey::P256(key), Sha256::digest(&der).to_vec())
                }
                "PKIX_ECDSA_P384_SHA_384" => {
                    let key = P384Key::from_public_key_der(&der)
                        .map_err(|_| Error::Invalid("invalid P-384 log SPKI"))?;
                    (LogKey::P384(key), Sha256::digest(&der).to_vec())
                }
                _ => return Err(Error::Invalid("unsupported checkpoint signing algorithm")),
            };
            if entry["hashAlgorithm"] != "SHA2_256" {
                return Err(Error::Invalid("unsupported Merkle hash"));
            }
            for pointer in ["/logId/keyId", "/checkpointKeyId/keyId"] {
                if let Some(value) = entry.pointer(pointer) {
                    if decode(value.as_str().ok_or(Error::Invalid("invalid log ID"))?)? != id {
                        return Err(Error::Invalid("log ID does not match origin and key"));
                    }
                }
            }
            logs.push(Log {
                url,
                origin,
                id,
                key,
            });
        }
        if logs.is_empty() {
            return Err(Error::Invalid("TrustedRoot has no logs"));
        }
        Ok(Self { logs })
    }

    /// At least one inclusion proof must verify under an explicitly trusted log.
    pub fn verify(&self, bundle: &Bundle, signer: &LautVerifyingKey) -> Result<(), Error> {
        match bundle {
            Bundle::Dsse(_) => Err(Error::Invalid(
                "direct DSSE envelope has no transparency log proof",
            )),
            Bundle::V2(v2) => {
                for log in &self.logs {
                    if log.verify_v2_proof(v2, signer).is_ok() {
                        return Ok(());
                    }
                }
                Err(Error::Invalid(
                    "no valid c2sp.org/tlog-proof inclusion proof from a trusted ML-DSA-44 log",
                ))
            }
            Bundle::V03(v03) => {
                if v03.verification_material.tlog_entries.len() > 32 {
                    return Err(Error::Invalid("too many log entries"));
                }
                for entry in &v03.verification_material.tlog_entries {
                    for log in &self.logs {
                        if log.verify_v03_entry(entry, v03, signer).is_ok() {
                            return Ok(());
                        }
                    }
                }
                Err(Error::Invalid(
                    "no valid inclusion proof from a trusted log",
                ))
            }
        }
    }
}

fn signed_metadata_v03(bundle: &BundleV03, key: &LautVerifyingKey) -> Result<Value, Error> {
    let pae_bytes = pae(
        &bundle.dsse_envelope.payload_type,
        &decode(&bundle.dsse_envelope.payload)?,
    );
    if bundle.dsse_envelope.signatures.len() != 1 {
        return Err(Error::Invalid(
            "a v0.3 bundle must have exactly one DSSE signature",
        ));
    }
    let sig_bytes = decode(&bundle.dsse_envelope.signatures[0].sig)?;
    let (algorithm, digest, key_details) = match key {
        LautVerifyingKey::Ed25519Ph(_) => (
            "SHA2_512",
            encode(Sha512::digest(&pae_bytes)),
            "PKIX_ED25519_PH",
        ),
        LautVerifyingKey::EcdsaP384(_) => (
            "SHA2_384",
            encode(Sha384::digest(&pae_bytes)),
            "PKIX_ECDSA_P384_SHA_384",
        ),
        LautVerifyingKey::MlDsa65(_) | LautVerifyingKey::MlDsa44(_) => {
            return Err(Error::Invalid(
                "ML-DSA keys are not valid for v0.3 hashedrekord entries",
            ));
        }
    };
    Ok(json!({
        "data": {"algorithm": algorithm, "digest": digest},
        "signature": {
            "content": encode(sig_bytes),
            "verifier": {
                "keyDetails": key_details,
                "publicKey": {"rawBytes": encode(key.spki_der()?)},
            },
        },
    }))
}

impl Log {
    fn verify_v2_proof(&self, bundle: &BundleV2, signer: &LautVerifyingKey) -> Result<(), Error> {
        if !matches!(self.key, LogKey::MlDsa44(_)) {
            return Err(Error::Invalid(
                "Sigstore Bundle v2.0 log verification requires an ML-DSA-44 log key",
            ));
        }
        let raw_pub = signer.raw_mldsa44_bytes().ok_or(Error::Invalid(
            "logged Sigstore Bundle v2.0 requires an ML-DSA-44 build signing key",
        ))?;
        let VerificationMaterialV2::TransparencyLogProof(tlp) = &bundle.verification_material
        else {
            return Err(Error::Invalid("bundle has no transparencyLogProof"));
        };
        let proof_bytes = decode_strict_base64(&tlp.proof)?;
        if proof_bytes.len() as u64 > MAX_LOG_RESPONSE {
            return Err(Error::Invalid("tlog proof too large"));
        }
        let proof_text = std::str::from_utf8(&proof_bytes)
            .map_err(|_| Error::Invalid("tlog proof is not valid UTF-8"))?;
        let (header_block, checkpoint) = proof_text
            .split_once("\n\n")
            .ok_or(Error::Invalid("malformed tlog proof"))?;
        let mut lines = header_block.split('\n');
        if lines.next() != Some(TLOG_PROOF_V1_HEADER) {
            return Err(Error::Invalid("unexpected tlog proof header"));
        }
        let ctx = parse_tlog_proof_context(&proof_bytes)?;
        let first_or_index = lines
            .next()
            .ok_or(Error::Invalid("truncated tlog proof"))?;
        let index_line = if first_or_index.starts_with("extra ") {
            lines
                .next()
                .ok_or(Error::Invalid("missing index in tlog proof"))?
        } else {
            first_or_index
        };
        let index_str = index_line
            .strip_prefix("index ")
            .ok_or(Error::Invalid("missing index line in tlog proof"))?;
        let index = decimal(index_str)?;

        let mut hashes = Vec::new();
        for hash_line in lines {
            if hashes.len() >= 63 {
                return Err(Error::Invalid("inclusion path too long"));
            }
            let h = decode_strict_base64(hash_line)?;
            if h.len() != 32 {
                return Err(Error::Invalid("invalid proof hash length"));
            }
            hashes.push(h);
        }

        let (size, root) = self.verify_checkpoint(checkpoint)?;

        let payload = decode(&bundle.payload.payload)?;
        let pae_bytes = pae(&bundle.payload.payload_type, &payload);
        let message: [u8; 32] = Sha256::digest(&pae_bytes).into();
        let leaf_prefix = idleaf_prefix_mldsa44(&raw_pub, &message, ctx.as_ref());
        let sig_bytes = decode(&tlp.signature.signature)?;
        let leaf_entry = idleaf_entry(&leaf_prefix, &sig_bytes);

        if !verify_inclusion(&leaf_entry, index, size, &hashes, &root) {
            return Err(Error::Invalid("invalid Merkle inclusion proof"));
        }
        Ok(())
    }

    fn verify_v03_entry(
        &self,
        entry: &Value,
        bundle: &BundleV03,
        key: &LautVerifyingKey,
    ) -> Result<(), Error> {
        if matches!(self.key, LogKey::MlDsa44(_)) {
            return Err(Error::Invalid(
                "ML-DSA-44 log keys are not supported for v0.3 bundles",
            ));
        }
        if decode(text(entry, "/logId/keyId")?)? != self.id
            || entry["kindVersion"] != json!({"kind":"hashedrekord", "version":"0.0.2"})
        {
            return Err(Error::Invalid("unexpected log or entry type"));
        }
        let body = decode(text(entry, "/canonicalizedBody")?)?;
        if body.len() as u64 > MAX_LOG_RESPONSE {
            return Err(Error::Invalid("entry too large"));
        }
        let expected = json!({"kind":"hashedrekord", "apiVersion":"0.0.2", "spec":{"hashedRekordV002": signed_metadata_v03(bundle, key)?}});
        if parse_json(&body)? != expected {
            return Err(Error::Invalid(
                "log entry does not bind this envelope, signature and key",
            ));
        }
        let checkpoint = text(entry, "/inclusionProof/checkpoint/envelope")?;
        let (size, root) = self.verify_checkpoint(checkpoint)?;
        let index = decimal(text(entry, "/logIndex")?)?;
        let hashes = entry
            .pointer("/inclusionProof/hashes")
            .and_then(Value::as_array)
            .ok_or(Error::Invalid("missing inclusion path"))?;
        if hashes.len() > 63 {
            return Err(Error::Invalid("inclusion path too long"));
        }
        let hashes: Vec<Vec<u8>> = hashes
            .iter()
            .map(|h| {
                Ok(decode(
                    h.as_str().ok_or(Error::Invalid("invalid proof hash"))?,
                )?)
            })
            .collect::<Result<_, Error>>()?;
        // Only the authenticated checkpoint supplies size/root; v2 duplicates
        // these in untrusted convenience fields that are intentionally ignored.
        if !verify_inclusion(&body, index, size, &hashes, &root) {
            return Err(Error::Invalid("invalid Merkle inclusion proof"));
        }
        Ok(())
    }

    fn verify_checkpoint(&self, checkpoint: &str) -> Result<(u64, Vec<u8>), Error> {
        let (body, signatures) = checkpoint
            .split_once("\n\n")
            .ok_or(Error::Invalid("malformed checkpoint"))?;
        let signed = format!("{body}\n");
        let lines: Vec<_> = body.split('\n').collect();
        if lines.len() < 3 || lines.iter().any(|s| s.is_empty()) || lines[0] != self.origin {
            return Err(Error::Invalid("unexpected checkpoint origin or layout"));
        }
        if matches!(self.key, LogKey::MlDsa44(_)) && lines.len() != 3 {
            return Err(Error::Invalid(
                "ML-DSA-44 checkpoints cannot carry extension lines",
            ));
        }
        let size = decimal(lines[1])?;
        let root = if matches!(self.key, LogKey::MlDsa44(_)) {
            decode_strict_base64(lines[2])?
        } else {
            decode(lines[2])?
        };
        if root.len() != 32 || size == 0 {
            return Err(Error::Invalid("invalid checkpoint tree"));
        }

        let mut authenticated = false;
        for line in signatures.lines() {
            let Some(rest) = line.strip_prefix("\u{2014} ") else {
                continue;
            };
            let Some((name, sig)) = rest.split_once(' ') else {
                continue;
            };
            if name != self.origin {
                continue;
            }
            let Ok(signature) = (if matches!(self.key, LogKey::MlDsa44(_)) {
                decode_strict_base64(sig)
            } else {
                decode(sig)
            }) else {
                continue;
            };
            if signature.len() < 5 || signature[..4] != self.id[..4] {
                continue;
            }
            authenticated |= match &self.key {
                LogKey::MlDsa44(key) => {
                    if signature.len() != 4 + 8 + MLDSA44_SIG_LEN {
                        false
                    } else {
                        let ts = u64::from_be_bytes(signature[4..12].try_into().expect("8 bytes"));
                        ts <= i64::MAX as u64
                            && subtree_v1_checkpoint_message(&self.origin, ts, size, &root)
                                .ok()
                                .and_then(|msg| {
                                    MlDsaSignature::<MlDsa44>::try_from(&signature[12..])
                                        .ok()
                                        .map(|s| key.verify(&msg, &s).is_ok())
                                })
                                .unwrap_or(false)
                    }
                }
                LogKey::Ed25519(key) => EdSignature::from_slice(&signature[4..])
                    .is_ok_and(|sig| key.verify_strict(signed.as_bytes(), &sig).is_ok()),
                LogKey::P256(key) => P256Signature::from_der(&signature[4..])
                    .is_ok_and(|sig| key.verify(signed.as_bytes(), &sig).is_ok()),
                LogKey::P384(key) => P384Signature::try_from(&signature[4..])
                    .is_ok_and(|sig| key.verify(signed.as_bytes(), &sig).is_ok()),
            };
        }
        if !authenticated {
            return Err(Error::Invalid("invalid checkpoint signature"));
        }
        Ok((size, root))
    }
}

fn decimal(value: &str) -> Result<u64, Error> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|c| c.is_ascii_digit())
    {
        return Err(Error::Invalid("invalid tree index/size"));
    }
    value
        .parse::<u64>()
        .ok()
        .filter(|n| *n <= i64::MAX as u64)
        .ok_or(Error::Invalid("tree index/size out of range"))
}

fn leaf_hash(body: &[u8]) -> Vec<u8> {
    Sha256::digest([b"\x00", body].concat()).to_vec()
}
fn node_hash(left: &[u8], right: &[u8]) -> Vec<u8> {
    Sha256::digest([b"\x01", left, right].concat()).to_vec()
}

fn verify_inclusion(body: &[u8], index: u64, size: u64, path: &[Vec<u8>], root: &[u8]) -> bool {
    if size == 0 || index >= size || path.iter().any(|h| h.len() != 32) {
        return false;
    }
    let (mut position, mut last) = (index, size - 1);
    let mut hash = leaf_hash(body);
    for sibling in path {
        if last == 0 {
            return false;
        }
        if position & 1 == 1 || position == last {
            hash = node_hash(sibling, &hash);
            while position != 0 && position & 1 == 0 {
                position >>= 1;
                last >>= 1;
            }
        } else {
            hash = node_hash(&hash, sibling);
        }
        position >>= 1;
        last >>= 1;
    }
    last == 0 && hash == root
}

fn post_log_entry(base: &str, request_json: &str) -> Result<Vec<u8>, Error> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(30))
        .redirects(0)
        .build();
    let url = format!("{base}/api/v2/log/entries");
    for attempt in 0..3 {
        match agent
            .post(&url)
            .set("Content-Type", "application/json")
            .send_string(request_json)
        {
            Ok(response) => {
                let mut body = Vec::new();
                response
                    .into_reader()
                    .take(MAX_LOG_RESPONSE + 1)
                    .read_to_end(&mut body)?;
                if body.len() as u64 > MAX_LOG_RESPONSE {
                    return Err(Error::Invalid("log response too large"));
                }
                return Ok(body);
            }
            Err(e) => {
                let retry = match &e {
                    ureq::Error::Transport(_) => true,
                    ureq::Error::Status(code, _) => *code == 429 || *code >= 500,
                };
                if !retry || attempt == 2 {
                    return Err(Error::Http(e.to_string()));
                }
                std::thread::sleep(Duration::from_millis(200 * (attempt + 1)));
            }
        }
    }
    unreachable!("bounded retry loop returns")
}

/// Sign `statement` with `key`, submit to the configured Rekor v2 endpoint,
/// authenticate the returned proof & checkpoint, and return the logged bundle.
///
/// - `ML-DSA-44`: signs with the `c2sp.org/idleaf-tlog` domain separator,
///   submits `IdentityRequestV001` to Rekor `serve-identity`, and returns a
///   logged Sigstore Bundle v2.0 (`transparencyLogProof`).
/// - `ML-DSA-65`: fails explicitly because upstream C2SP `idleaf-tlog` and
///   Rekor `serve-identity` currently only define `ML-DSA-44`.
/// - `ECDSA P-384` / `Ed25519ph`: signs a Sigstore Bundle v0.3 DSSE envelope,
///   submits `hashedRekordRequestV002` to Rekor `serve`, and attaches the
///   verified `TransparencyLogEntry`.
pub fn sign_and_submit(
    statement: &Value,
    key: &LautSigningKey,
    config: &LogConfig,
) -> Result<Bundle, Error> {
    let verifying = key.verifying_key();
    validate_statement(statement, &verifying)?;
    let base = config.url.trim_end_matches('/');
    let log = config
        .trust
        .logs
        .iter()
        .find(|l| l.url == base)
        .ok_or(Error::Invalid("Rekor URL not in configured trust root"))?;

    match key {
        LautSigningKey::MlDsa65(_) => Err(Error::Invalid(
            "ML-DSA-65 is not yet supported by Rekor serve-identity / c2sp.org/idleaf-tlog; use an ml-dsa-44 key for logged Sigstore v2.0 bundles",
        )),
        LautSigningKey::MlDsa44(_) => {
            if !matches!(log.key, LogKey::MlDsa44(_)) {
                return Err(Error::Invalid(
                    "ML-DSA-44 logged v2.0 bundles require an ML-DSA-44 Rekor identity log in TrustedRoot",
                ));
            }
            let raw_pub = verifying
                .raw_mldsa44_bytes()
                .expect("MlDsa44 has raw 1312-byte key");
            let payload = serde_json::to_vec(statement).map_err(attestation::Error::from)?;
            let pae_bytes = pae(PAYLOAD_TYPE, &payload);
            let message: [u8; 32] = Sha256::digest(&pae_bytes).into();
            let leaf_prefix = idleaf_prefix_mldsa44(&raw_pub, &message, None);
            let sig_bytes = key.sign_mldsa(&idleaf_signing_bytes(&leaf_prefix))?;

            let request = json!({
                "message": encode(message),
                "publicKey": {
                    "publicKey": encode(raw_pub),
                    "algorithm": "ML_DSA_44",
                    "signature": encode(&sig_bytes),
                }
            })
            .to_string();

            let proof_bytes = post_log_entry(base, &request)?;
            let bundle_v2 = BundleV2 {
                media_type: BUNDLE_V2_TYPE.into(),
                verification_material: VerificationMaterialV2::TransparencyLogProof(
                    TransparencyLogProofV2 {
                        proof: encode(&proof_bytes),
                        signature: SignatureV2 {
                            signature: encode(&sig_bytes),
                        },
                    },
                ),
                payload: PayloadV2 {
                    payload_type: PAYLOAD_TYPE.into(),
                    payload: encode(payload),
                },
            };
            log.verify_v2_proof(&bundle_v2, &verifying)?;
            let bundle = Bundle::V2(bundle_v2);
            bundle.verify(&verifying)?;
            Ok(bundle)
        }
        LautSigningKey::EcdsaP384(_) | LautSigningKey::Ed25519Ph(_) => {
            let mut bundle = Bundle::sign(statement, key)?;
            submit(&mut bundle, &verifying, config)?;
            Ok(bundle)
        }
    }
}

/// Submit an already-signed classical Sigstore Bundle v0.3 to Rekor v2 `serve`
/// (`hashedrekord` v0.0.2) and attach its verified `TransparencyLogEntry`.
pub fn submit(
    bundle: &mut Bundle,
    key: &LautVerifyingKey,
    config: &LogConfig,
) -> Result<(), Error> {
    bundle.verify(key)?;
    let Bundle::V03(v03) = bundle else {
        return Err(Error::Invalid(
            "Bundle v2.0 uses domain-separated logged signing; call sign_and_submit instead",
        ));
    };
    let base = config.url.trim_end_matches('/');
    let log = config
        .trust
        .logs
        .iter()
        .find(|l| l.url == base)
        .ok_or(Error::Invalid("Rekor URL not in configured trust root"))?;
    let metadata = signed_metadata_v03(v03, key)?;
    let request = json!({
        "hashedRekordRequestV002": {
            "digest": metadata["data"]["digest"],
            "signature": metadata["signature"],
        }
    })
    .to_string();
    let body = post_log_entry(base, &request)?;
    let entry = parse_json(&body)?;
    log.verify_v03_entry(&entry, v03, key)?;
    v03.verification_material.tlog_entries.push(entry);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyfiles::{LautSigningKey, mldsa44_from_seed, mldsa65_from_seed};
    use crate::thumbprint::ed25519_spki;
    use ed25519_dalek::{Signer, SigningKey as EdSigningKey};
    use ml_dsa::{Keypair as _, SigningKey as MlDsaSigningKey, signature::Signer as _};
    use p384::{
        ecdsa::{DerSignature as P384DerSig, SigningKey as P384SigningKey},
        pkcs8::EncodePublicKey as _,
    };
    use pkcs8::EncodePublicKey as _;

    fn tree(leaves: &[Vec<u8>], index: usize) -> (Vec<u8>, Vec<Vec<u8>>) {
        if leaves.len() == 1 {
            return (leaf_hash(&leaves[0]), vec![]);
        }
        let split = 1 << (usize::BITS - 1 - (leaves.len() - 1).leading_zeros());
        let (left, mut lp) = tree(&leaves[..split], index.min(split - 1));
        let (right, mut rp) = tree(&leaves[split..], index.saturating_sub(split));
        let proof = if index < split {
            lp.push(right.clone());
            lp
        } else {
            rp.push(left.clone());
            rp
        };
        (node_hash(&left, &right), proof)
    }

    fn sign_mldsa44_checkpoint(
        log_key: &MlDsaSigningKey<MlDsa44>,
        origin: &str,
        log_id: &[u8],
        size: u64,
        root: &[u8],
        timestamp: u64,
    ) -> String {
        let msg = subtree_v1_checkpoint_message(origin, timestamp, size, root).unwrap();
        let sig = log_key.sign(&msg).encode();
        let mut combined = Vec::with_capacity(4 + 8 + sig.len());
        combined.extend_from_slice(&log_id[..4]);
        combined.extend_from_slice(&timestamp.to_be_bytes());
        combined.extend_from_slice(sig.as_slice());
        format!(
            "{origin}\n{size}\n{}\n\n\u{2014} {origin} {}\n",
            encode(root),
            encode(&combined),
        )
    }

    #[test]
    fn inclusion_all_positions_and_unbalanced_trees() {
        for size in 1..70 {
            let leaves: Vec<_> = (0..size)
                .map(|i| format!("leaf-{i}").into_bytes())
                .collect();
            for index in 0..size {
                let (root, proof) = tree(&leaves, index);
                assert!(
                    verify_inclusion(&leaves[index], index as u64, size as u64, &proof, &root),
                    "{index}/{size}"
                );
                assert!(!verify_inclusion(
                    b"wrong",
                    index as u64,
                    size as u64,
                    &proof,
                    &root
                ));
                if !proof.is_empty() {
                    assert!(!verify_inclusion(
                        &leaves[index],
                        index as u64,
                        size as u64,
                        &proof[1..],
                        &root
                    ));
                }
                let mut extra = proof.clone();
                extra.push(vec![0; 32]);
                assert!(!verify_inclusion(
                    &leaves[index],
                    index as u64,
                    size as u64,
                    &extra,
                    &root
                ));
            }
        }
    }

    #[test]
    fn mldsa44_v2_tlog_proof_and_subtree_v1_checkpoint_verify_and_reject_tampering() {
        let signer = mldsa44_from_seed([0x44; 32]);
        let log_key = MlDsaSigningKey::<MlDsa44>::from_seed(&[0x99; 32].into());
        let log_spki = log_key.verifying_key().to_public_key_der().unwrap();
        let log_raw = log_key.verifying_key().encode();
        let log_id = Sha256::digest([b"rekor.pq\n\x06".as_slice(), log_raw.as_slice()].concat());
        let root_json = json!({
            "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "tlogs": [{
                "baseUrl": "https://rekor.pq",
                "hashAlgorithm": "SHA2_256",
                "logId": {"keyId": encode(log_id)},
                "publicKey": {
                    "keyDetails": "ML_DSA_44",
                    "rawBytes": encode(log_spki.as_bytes()),
                }
            }]
        });
        let trust = LogTrust::from_json(root_json.to_string().as_bytes()).unwrap();

        let bid = attestation::builder_id(&signer.verifying_key()).unwrap();
        let statement = attestation::build_trace_statement(
            &"0".repeat(32),
            None,
            &json!({"out": {"path": format!("/nix/store/{}-test", "0".repeat(32)), "hash": format!("sha256:{}", "0".repeat(52))}}),
            &json!({"out": "CgA"}),
            42,
            Some("nix"),
            Some("2.34"),
            &bid,
            false,
        )
        .unwrap();
        let payload = serde_json::to_vec(&statement).unwrap();
        let pae_bytes = pae(PAYLOAD_TYPE, &payload);
        let msg_digest: [u8; 32] = Sha256::digest(&pae_bytes).into();
        let raw_pub = signer.verifying_key().raw_mldsa44_bytes().unwrap();
        let leaf_prefix = idleaf_prefix_mldsa44(&raw_pub, &msg_digest, None);
        let sig = signer.sign_mldsa(&idleaf_signing_bytes(&leaf_prefix)).unwrap();
        let leaf_bytes = idleaf_entry(&leaf_prefix, &sig);

        // Place our leaf at index 1 in a 3-leaf tree to exercise non-empty inclusion path.
        let leaves = vec![b"other-leaf-0".to_vec(), leaf_bytes, b"other-leaf-2".to_vec()];
        let (root_hash, proof_hashes) = tree(&leaves, 1);
        let checkpoint = sign_mldsa44_checkpoint(
            &log_key,
            "rekor.pq",
            &log_id,
            3,
            &root_hash,
            1_797_000_000,
        );
        let proof_text = format!(
            "{TLOG_PROOF_V1_HEADER}\nindex 1\n{}\n\n{checkpoint}",
            proof_hashes
                .iter()
                .map(encode)
                .collect::<Vec<_>>()
                .join("\n"),
        );

        let bundle = Bundle::V2(BundleV2 {
            media_type: BUNDLE_V2_TYPE.into(),
            verification_material: VerificationMaterialV2::TransparencyLogProof(
                TransparencyLogProofV2 {
                    proof: encode(proof_text.as_bytes()),
                    signature: SignatureV2 {
                        signature: encode(&sig),
                    },
                },
            ),
            payload: PayloadV2 {
                payload_type: PAYLOAD_TYPE.into(),
                payload: encode(&payload),
            },
        });

        // Both build signature verification and offline log proof verification succeed.
        assert_eq!(bundle.verify(&signer.verifying_key()).unwrap(), statement);
        trust.verify(&bundle, &signer.verifying_key()).unwrap();

        // Wrong signer key fails log binding even if checked directly.
        let wrong_signer = mldsa44_from_seed([0x45; 32]);
        assert!(trust.verify(&bundle, &wrong_signer.verifying_key()).is_err());

        // Direct (unlogged) ML-DSA-65 / ML-DSA-44 v2 bundles fail log verification.
        let direct_65 = Bundle::sign(
            &attestation::build_trace_statement(
                &"0".repeat(32),
                None,
                &json!({"out": {"path": format!("/nix/store/{}-test", "0".repeat(32)), "hash": format!("sha256:{}", "0".repeat(52))}}),
                &json!({"out": "CgA"}),
                42,
                None,
                None,
                &attestation::builder_id(&mldsa65_from_seed([0x65; 32]).verifying_key()).unwrap(),
                false,
            )
            .unwrap(),
            &mldsa65_from_seed([0x65; 32]),
        )
        .unwrap();
        assert!(
            trust
                .verify(&direct_65, &mldsa65_from_seed([0x65; 32]).verifying_key())
                .is_err()
        );

        // ML-DSA-65 sign_and_submit fails explicitly with a clear error.
        let m65 = mldsa65_from_seed([0x65; 32]);
        let stmt65 = attestation::build_trace_statement(
            &"0".repeat(32),
            None,
            &json!({"out": {"path": format!("/nix/store/{}-test", "0".repeat(32)), "hash": format!("sha256:{}", "0".repeat(52))}}),
            &json!({"out": "CgA"}),
            42,
            None,
            None,
            &attestation::builder_id(&m65.verifying_key()).unwrap(),
            false,
        )
        .unwrap();
        let cfg = LogConfig {
            url: "https://rekor.pq".into(),
            trust: trust.clone(),
        };
        assert!(sign_and_submit(&stmt65, &m65, &cfg).is_err());

        // Tampering with index, checkpoint origin, extension line, or proof hash fails.
        for bad_proof in [
            proof_text.replace("index 1", "index 0"),
            proof_text.replace("rekor.pq\n3\n", "wrong.pq\n3\n"),
            proof_text.replace(
                &format!("{}\n\n", encode(&root_hash)),
                &format!("{}\nextension line\n\n", encode(&root_hash)),
            ),
            proof_text.replace(&encode(&proof_hashes[0]), &encode([0u8; 32])),
        ] {
            let mut bad = bundle.clone();
            let Bundle::V2(ref mut v2) = bad else {
                unreachable!()
            };
            let VerificationMaterialV2::TransparencyLogProof(ref mut tlp) = v2.verification_material
            else {
                unreachable!()
            };
            tlp.proof = encode(bad_proof.as_bytes());
            assert!(trust.verify(&bad, &signer.verifying_key()).is_err());
        }
    }

    #[test]
    fn p256_checkpoints_extensions_and_unknown_cosignatures() {
        use p256::{ecdsa::SigningKey, pkcs8::EncodePublicKey};
        let key = SigningKey::from_slice(&[11; 32]).unwrap();
        let der = key.verifying_key().to_public_key_der().unwrap();
        let id = Sha256::digest(der.as_bytes());
        let root = json!({"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "tlogs":[{"baseUrl":"https://log.example:4444/path", "hashAlgorithm":"SHA2_256",
                "logId":{"keyId":encode(id)},
                "publicKey":{"keyDetails":"PKIX_ECDSA_P256_SHA_256", "rawBytes":encode(der.as_bytes())}}]});
        let trust = LogTrust::from_json(root.to_string().as_bytes()).unwrap();
        let body = format!(
            "log.example:4444/path\n17\n{}\nopaque extension\n",
            encode([1; 32])
        );
        let sig: P256Signature = key.sign(body.as_bytes());
        let checkpoint = format!(
            "{body}\n\u{2014} unknown {}\n\u{2014} log.example:4444/path {}\n",
            encode([0; 68]),
            encode([&id[..4], sig.to_der().as_bytes()].concat())
        );
        assert_eq!(
            trust.logs[0].verify_checkpoint(&checkpoint).unwrap(),
            (17, vec![1; 32])
        );
        assert!(
            trust.logs[0]
                .verify_checkpoint(&checkpoint.replace("opaque", "tampered"))
                .is_err()
        );
        assert!(
            trust.logs[0]
                .verify_checkpoint(&checkpoint.replace("\n17\n", "\n18\n"))
                .is_err()
        );
        let mut bad_root = root;
        bad_root["tlogs"][0]["logId"]["keyId"] = encode([0; 32]).into();
        assert!(LogTrust::from_json(bad_root.to_string().as_bytes()).is_err());
        for number in ["-1", "+1", "01", "", "9223372036854775808"] {
            assert!(decimal(number).is_err());
        }
    }

    #[test]
    fn p384_checkpoint_and_p384_signer_verify() {
        let signer = LautSigningKey::EcdsaP384(P384SigningKey::random(&mut rand::rngs::OsRng));
        let log_key = P384SigningKey::random(&mut rand::rngs::OsRng);
        let der = log_key.verifying_key().to_public_key_der().unwrap();
        let id = Sha256::digest(der.as_bytes());
        let root = json!({
            "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "tlogs": [{
                "baseUrl": "https://rekor.example",
                "hashAlgorithm": "SHA2_256",
                "logId": {"keyId": encode(id)},
                "publicKey": {
                    "keyDetails": "PKIX_ECDSA_P384_SHA_384",
                    "rawBytes": encode(der.as_bytes()),
                }
            }]
        });
        let trust = LogTrust::from_json(root.to_string().as_bytes()).unwrap();
        let log = &trust.logs[0];
        let mut bundle = attestation::create_trace_bundle(
            &"0".repeat(32),
            None,
            &json!({"out":{"path":format!("/nix/store/{}-test", "0".repeat(32)),"hash":format!("sha256:{}", "0".repeat(52))}}),
            &json!({"out":"CgA"}),
            42,
            None,
            None,
            &signer,
            false,
        )
        .unwrap();
        let Bundle::V03(ref mut v03) = bundle else {
            unreachable!()
        };
        let body = json!({
            "kind": "hashedrekord",
            "apiVersion": "0.0.2",
            "spec": {"hashedRekordV002": signed_metadata_v03(v03, &signer.verifying_key()).unwrap()}
        })
        .to_string();
        let head = format!("rekor.example\n1\n{}\n", encode(leaf_hash(body.as_bytes())));
        let sig: P384DerSig = log_key.sign(head.as_bytes());
        let checkpoint = format!(
            "{head}\n\u{2014} rekor.example {}\n",
            encode([&log.id[..4], sig.as_bytes()].concat())
        );
        let entry = json!({
            "logId": {"keyId": encode(&log.id)},
            "kindVersion": {"kind": "hashedrekord", "version": "0.0.2"},
            "canonicalizedBody": encode(&body),
            "logIndex": "0",
            "inclusionProof": {"hashes": [], "checkpoint": {"envelope": checkpoint}},
        });
        v03.verification_material.tlog_entries.push(entry);
        trust.verify(&bundle, &signer.verifying_key()).unwrap();
    }

    #[test]
    fn validates_signed_checkpoint_and_all_entry_bindings() {
        let signer = LautSigningKey::Ed25519Ph(EdSigningKey::from_bytes(&[7; 32]));
        let log_key = EdSigningKey::from_bytes(&[9; 32]);
        let root = json!({"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "tlogs":[{"baseUrl":"http://log", "hashAlgorithm":"SHA2_256", "publicKey":{
                "keyDetails":"PKIX_ED25519", "rawBytes":encode(ed25519_spki(log_key.verifying_key().as_bytes()))}}]});
        let trust = LogTrust::from_json(root.to_string().as_bytes()).unwrap();
        let log = &trust.logs[0];
        let mut bundle = attestation::create_trace_bundle(
            &"0".repeat(32),
            None,
            &json!({"out":{"path":format!("/nix/store/{}-test", "0".repeat(32)),"hash":format!("sha256:{}", "0".repeat(52))}}),
            &json!({"out":"CgA"}),
            42,
            None,
            None,
            &signer,
            false,
        )
        .unwrap();
        let Bundle::V03(ref mut v03) = bundle else {
            unreachable!()
        };
        let body = json!({"kind":"hashedrekord","apiVersion":"0.0.2","spec":{"hashedRekordV002":signed_metadata_v03(v03, &signer.verifying_key()).unwrap()}}).to_string();
        let head = format!("log\n1\n{}\n", encode(leaf_hash(body.as_bytes())));
        let sig = log_key.sign(head.as_bytes());
        let checkpoint = format!(
            "{head}\n\u{2014} log {}\n",
            encode([&log.id[..4], &sig.to_bytes()].concat())
        );
        let entry = json!({"logId":{"keyId":encode(&log.id)},"kindVersion":{"kind":"hashedrekord","version":"0.0.2"},
            "canonicalizedBody":encode(&body),"logIndex":"0","inclusionProof":{"hashes":[],"checkpoint":{"envelope":checkpoint}}});
        v03.verification_material.tlog_entries.push(entry.clone());
        trust.verify(&bundle, &signer.verifying_key()).unwrap();
        let Bundle::V03(ref v03_ref) = bundle else {
            unreachable!()
        };
        for pointer in [
            "/logIndex",
            "/logId/keyId",
            "/canonicalizedBody",
            "/kindVersion/version",
            "/inclusionProof/checkpoint/envelope",
        ] {
            let mut bad = entry.clone();
            *bad.pointer_mut(pointer).unwrap() = "bad".into();
            assert!(
                log.verify_v03_entry(&bad, v03_ref, &signer.verifying_key())
                    .is_err(),
                "{pointer}"
            );
        }
        let mut wrong_binding = parse_json(body.as_bytes()).unwrap();
        wrong_binding["spec"]["hashedRekordV002"]["data"]["digest"] = encode([0; 64]).into();
        let mut wrong_entry = entry.clone();
        wrong_entry["canonicalizedBody"] = encode(wrong_binding.to_string()).into();
        assert!(
            log.verify_v03_entry(&wrong_entry, v03_ref, &signer.verifying_key())
                .is_err()
        );
        let Bundle::V03(ref mut v03) = bundle else {
            unreachable!()
        };
        v03.verification_material.tlog_entries.clear();
        assert!(trust.verify(&bundle, &signer.verifying_key()).is_err());
    }
}
