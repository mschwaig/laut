//! AWS Nitro Secure Module (NSM) `COSE_Sign1` attestation verification.
//!
//! Verifies CBOR `COSE_Sign1` (ES384) attestation documents produced by
//! `/dev/nsm` inside a confidential AWS Nitro Sandbox (Firecracker v1.18+):
//! - COSE_Sign1 envelope structure and ECDSA P-384 signature
//! - AttestationDocument syntactic rules (per AWS `attestation_process.md`)
//! - X.509 certificate chain up to an explicitly configured root CA
//!   (signatures, BasicConstraints / `pathLenConstraint`, KeyUsage, critical
//!   extensions, and validity window at the verification timestamp)
//! - Policy PCR matches (requiring at least `PCR0` or `PCR8`, and strictly
//!   rejecting all-zero debug-mode `PCR0`)
//! - Pre-build `PCR16` input commitment (`nitro_pcr16_expected`)
//! - `user_data` claim commitment (`claim_commitment`)

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use ciborium::Value as CborValue;
use const_oid::ObjectIdentifier;
use der::{Decode, DecodePem, Encode};
use p384::ecdsa::{
    DerSignature as P384DerSignature, Signature as P384RawSignature,
    VerifyingKey as P384VerifyingKey, signature::Verifier as _,
};
use p384::pkcs8::DecodePublicKey as _;
use serde::Deserialize;
use x509_cert::Certificate;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};

/// Maximum Nitro attestation document payload size (16 KiB per AWS spec).
const MAX_ATTESTATION_PAYLOAD_BYTES: usize = 16 * 1024;
/// Maximum COSE_Sign1 envelope size.
const MAX_COSE_BYTES: usize = 32 * 1024;
/// Maximum CA bundle entries (`[ROOT, INTERM_1, ..., INTERM_N]`).
const MAX_CABUNDLE_LEN: usize = 8;
/// Clock-skew tolerance (seconds) between Nitro Hypervisor `doc.timestamp` and
/// a trusted log/TSA timestamp `T_log`.
const MAX_CLOCK_SKEW_SECS: u64 = 60;

/// COSE algorithm identifier for ECDSA w/ SHA-384 (RFC 8152 Table 5).
const COSE_ALG_ES384: i128 = -35;
/// COSE header parameter key `alg`.
const COSE_HEADER_ALG: i128 = 1;
/// CBOR tag for `COSE_Sign1` (RFC 8152 §4.2).
const CBOR_TAG_COSE_SIGN1: u64 = 18;

const OID_ECDSA_WITH_SHA384: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const OID_SUBJECT_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
const OID_AUTHORITY_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");
const OID_EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("nitro attestation: {0}")]
    Invalid(&'static str),
    #[error("nitro policy: {0}")]
    Policy(String),
    #[error("reading nitro root certificate {path:?}: {source}")]
    RootCertIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid nitro root certificate {path:?}: {reason}")]
    RootCertInvalid { path: PathBuf, reason: String },
}

/// Declarative AWS Nitro attestation policy from `verify.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NitroPolicySpec {
    /// Path to the PEM-encoded trusted Nitro root CA certificate (for AWS
    /// commercial partitions, `AWS_NitroEnclaves_Root-G1`).
    pub root_cert: PathBuf,
    #[serde(default)]
    pub pcr0: Option<String>,
    #[serde(default)]
    pub pcr1: Option<String>,
    #[serde(default)]
    pub pcr2: Option<String>,
    #[serde(default)]
    pub pcr3: Option<String>,
    #[serde(default)]
    pub pcr4: Option<String>,
    #[serde(default)]
    pub pcr5: Option<String>,
    #[serde(default)]
    pub pcr8: Option<String>,
    /// Allow verifying the ~3-hour Nitro leaf certificate against the
    /// document's own signed `timestamp` when no trusted signing timestamp
    /// (witnessed Rekor checkpoint or RFC 3161 TSA) is available.
    ///
    /// Defaults to `false` (fail-closed) because a compromised expired Nitro
    /// leaf key could backdate `doc.timestamp`.
    #[serde(default)]
    pub allow_self_timestamp: bool,
}

/// Validated and resolved AWS Nitro attestation policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NitroPolicy {
    pub root_cert_der: Vec<u8>,
    pub expected_pcrs: BTreeMap<u16, [u8; 48]>,
    pub allow_self_timestamp: bool,
}

/// Timestamp source used to check the ~3-hour Nitro leaf certificate window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationTime {
    /// Trusted signing-time upper bound (Unix seconds) from a witnessed
    /// transparency log checkpoint or RFC 3161 TSA.
    Trusted(u64),
    /// Fall back to `AttestationDocument.timestamp` (only permitted when
    /// `NitroPolicy::allow_self_timestamp` is true).
    DocumentSelfTimestamp,
}

/// Parsed fields of a verified Nitro attestation document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedNitroAttestation {
    pub module_id: String,
    pub timestamp_ms: u64,
    pub pcrs: BTreeMap<u16, [u8; 48]>,
}

impl NitroPolicySpec {
    /// Validate PCR syntax and security invariants without reading `root_cert`
    /// from disk (so `--check-config` works inside a Nix build sandbox).
    pub fn validate(&self) -> Result<BTreeMap<u16, [u8; 48]>, Error> {
        let mut expected = BTreeMap::new();
        for (idx, maybe_hex) in [
            (0u16, &self.pcr0),
            (1, &self.pcr1),
            (2, &self.pcr2),
            (3, &self.pcr3),
            (4, &self.pcr4),
            (5, &self.pcr5),
            (8, &self.pcr8),
        ] {
            if let Some(hex) = maybe_hex {
                let bytes = parse_pcr_hex(idx, hex)?;
                if bytes == [0u8; 48] {
                    return Err(Error::Policy(format!(
                        "pcr{idx} must not be all-zero (debug-mode sandboxes zero image PCRs)"
                    )));
                }
                expected.insert(idx, bytes);
            }
        }
        // Nitro Sandboxes keep PCR3 and PCR4 populated even in debug_mode; a
        // policy MUST pin at least one image measurement (PCR0 or PCR8).
        if !expected.contains_key(&0) && !expected.contains_key(&8) {
            return Err(Error::Policy(
                "aws_nitro policy must require at least pcr0 or pcr8".into(),
            ));
        }
        if self.root_cert.as_os_str().is_empty() {
            return Err(Error::Policy(
                "aws_nitro policy root_cert path must not be empty".into(),
            ));
        }
        Ok(expected)
    }

    /// Validate and load `root_cert` PEM from disk.
    pub fn resolve(&self) -> Result<NitroPolicy, Error> {
        let expected_pcrs = self.validate()?;
        let pem = std::fs::read(&self.root_cert).map_err(|source| Error::RootCertIo {
            path: self.root_cert.clone(),
            source,
        })?;
        let cert = Certificate::from_pem(&pem).map_err(|e| Error::RootCertInvalid {
            path: self.root_cert.clone(),
            reason: e.to_string(),
        })?;
        validate_ca_extensions(&cert, 0).map_err(|e| Error::RootCertInvalid {
            path: self.root_cert.clone(),
            reason: e.to_string(),
        })?;
        // Ensure the trust anchor carries a valid ECDSA P-384 SPKI.
        extract_p384_key(&cert).map_err(|e| Error::RootCertInvalid {
            path: self.root_cert.clone(),
            reason: e.to_string(),
        })?;
        let root_cert_der = cert.to_der().map_err(|e| Error::RootCertInvalid {
            path: self.root_cert.clone(),
            reason: e.to_string(),
        })?;
        Ok(NitroPolicy {
            root_cert_der,
            expected_pcrs,
            allow_self_timestamp: self.allow_self_timestamp,
        })
    }
}

fn parse_pcr_hex(idx: u16, hex: &str) -> Result<[u8; 48], Error> {
    let trimmed = hex.trim();
    if trimmed.len() != 96 {
        return Err(Error::Policy(format!(
            "pcr{idx} must be 96 hex characters (48-byte SHA-384), got {}",
            trimmed.len()
        )));
    }
    let decoded = data_encoding::HEXLOWER_PERMISSIVE
        .decode(trimmed.as_bytes())
        .map_err(|e| Error::Policy(format!("pcr{idx} invalid hex: {e}")))?;
    decoded
        .try_into()
        .map_err(|_| Error::Policy(format!("pcr{idx} must be 48 bytes")))
}

/// Verify a raw CBOR `COSE_Sign1` AWS Nitro NSM attestation document against
/// `policy`, the pre-build `PCR16` commitment, the 48-byte claim commitment
/// `expected_user_data`, and `verification_time`.
pub fn verify_attestation(
    cose_bytes: &[u8],
    policy: &NitroPolicy,
    expected_pcr16: &[u8; 48],
    expected_user_data: &[u8; 48],
    verification_time: VerificationTime,
) -> Result<VerifiedNitroAttestation, Error> {
    if cose_bytes.is_empty() || cose_bytes.len() > MAX_COSE_BYTES {
        return Err(Error::Invalid("COSE_Sign1 document empty or too large"));
    }

    let cose = parse_cose_sign1(cose_bytes)?;
    let doc = parse_attestation_document(&cose.payload)?;

    let doc_secs = doc.timestamp_ms / 1000;
    let chain_check_secs = match verification_time {
        VerificationTime::Trusted(t_secs) => {
            if doc_secs > t_secs.saturating_add(MAX_CLOCK_SKEW_SECS) {
                return Err(Error::Invalid(
                    "attestation timestamp is after trusted signing timestamp",
                ));
            }
            t_secs
        }
        VerificationTime::DocumentSelfTimestamp => {
            if !policy.allow_self_timestamp {
                return Err(Error::Invalid(
                    "trusted timestamp required to verify Nitro leaf certificate",
                ));
            }
            doc_secs
        }
    };

    let leaf_key = verify_cert_chain(
        &doc.certificate,
        &doc.cabundle,
        &policy.root_cert_der,
        chain_check_secs,
        doc_secs,
    )?;

    // Verify COSE_Sign1 ES384 signature over RFC 8152 Sig_structure.
    let sig_structure = encode_sig_structure(&cose.protected, &cose.payload)?;
    let sig = P384RawSignature::from_slice(&cose.signature)
        .map_err(|_| Error::Invalid("malformed ES384 COSE signature"))?;
    leaf_key
        .verify(&sig_structure, &sig)
        .map_err(|_| Error::Invalid("invalid COSE_Sign1 signature"))?;

    // Belt-and-suspenders debug_mode defense: PCR0 must always exist and be
    // non-zero even when the policy matches PCR8 only.
    match doc.pcrs.get(&0) {
        Some(pcr0) if *pcr0 != [0u8; 48] => {}
        _ => return Err(Error::Invalid("missing or all-zero PCR0 (debug mode)")),
    }

    // Configured PCR policy checks.
    for (idx, expected) in &policy.expected_pcrs {
        match doc.pcrs.get(idx) {
            Some(actual) if actual == expected => {}
            _ => return Err(Error::Invalid("PCR value does not match policy")),
        }
    }

    // Pre-build input commitment in PCR16.
    match doc.pcrs.get(&16) {
        Some(actual) if actual == expected_pcr16 => {}
        _ => return Err(Error::Invalid("PCR16 does not match resolved input commitment")),
    }

    // Output + builder.id + criticalFeatures claim commitment in user_data.
    match doc.user_data.as_deref() {
        Some(actual) if actual == expected_user_data => {}
        _ => return Err(Error::Invalid("user_data does not match claim commitment")),
    }

    Ok(VerifiedNitroAttestation {
        module_id: doc.module_id,
        timestamp_ms: doc.timestamp_ms,
        pcrs: doc.pcrs,
    })
}

struct ParsedCose {
    protected: Vec<u8>,
    payload: Vec<u8>,
    signature: [u8; 96],
}

fn parse_cose_sign1(bytes: &[u8]) -> Result<ParsedCose, Error> {
    let mut cursor = std::io::Cursor::new(bytes);
    let value: CborValue = ciborium::from_reader(&mut cursor)
        .map_err(|_| Error::Invalid("malformed CBOR in COSE_Sign1"))?;
    if cursor.position() as usize != bytes.len() {
        return Err(Error::Invalid("trailing bytes after COSE_Sign1"));
    }

    let inner = match value {
        CborValue::Tag(CBOR_TAG_COSE_SIGN1, boxed) => *boxed,
        arr @ CborValue::Array(_) => arr,
        _ => return Err(Error::Invalid("expected COSE_Sign1 tag 18 or array")),
    };

    let CborValue::Array(items) = inner else {
        return Err(Error::Invalid("COSE_Sign1 must be a 4-element array"));
    };
    if items.len() != 4 {
        return Err(Error::Invalid("COSE_Sign1 must have exactly 4 elements"));
    }
    let mut iter = items.into_iter();
    let CborValue::Bytes(protected) = iter.next().unwrap() else {
        return Err(Error::Invalid("COSE protected header must be bytes"));
    };
    let CborValue::Map(unprotected) = iter.next().unwrap() else {
        return Err(Error::Invalid("COSE unprotected header must be a map"));
    };
    if !unprotected.is_empty() {
        return Err(Error::Invalid("COSE unprotected header must be empty"));
    }
    let CborValue::Bytes(payload) = iter.next().unwrap() else {
        return Err(Error::Invalid("COSE payload must be bytes"));
    };
    if payload.is_empty() || payload.len() > MAX_ATTESTATION_PAYLOAD_BYTES {
        return Err(Error::Invalid("COSE payload size out of range"));
    }
    let CborValue::Bytes(sig_vec) = iter.next().unwrap() else {
        return Err(Error::Invalid("COSE signature must be bytes"));
    };
    let signature: [u8; 96] = sig_vec
        .try_into()
        .map_err(|_| Error::Invalid("COSE ES384 signature must be 96 bytes"))?;

    // Protected header must decode to `{ 1: -35 }` (alg = ES384) and nothing else.
    let mut prot_cursor = std::io::Cursor::new(protected.as_slice());
    let prot_val: CborValue = ciborium::from_reader(&mut prot_cursor)
        .map_err(|_| Error::Invalid("malformed COSE protected header"))?;
    if prot_cursor.position() as usize != protected.len() {
        return Err(Error::Invalid("trailing bytes in COSE protected header"));
    }
    let CborValue::Map(prot_map) = prot_val else {
        return Err(Error::Invalid("COSE protected header must be a map"));
    };
    if prot_map.len() != 1 {
        return Err(Error::Invalid(
            "COSE protected header must contain only alg",
        ));
    }
    let (k, v) = &prot_map[0];
    let key_int = k
        .as_integer()
        .map(i128::from)
        .ok_or(Error::Invalid("COSE header key must be integer"))?;
    let val_int = v
        .as_integer()
        .map(i128::from)
        .ok_or(Error::Invalid("COSE alg value must be integer"))?;
    if key_int != COSE_HEADER_ALG || val_int != COSE_ALG_ES384 {
        return Err(Error::Invalid("unsupported COSE algorithm (expected ES384)"));
    }

    Ok(ParsedCose {
        protected,
        payload,
        signature,
    })
}

fn encode_sig_structure(protected: &[u8], payload: &[u8]) -> Result<Vec<u8>, Error> {
    let structure = CborValue::Array(vec![
        CborValue::Text("Signature1".into()),
        CborValue::Bytes(protected.to_vec()),
        CborValue::Bytes(Vec::new()),
        CborValue::Bytes(payload.to_vec()),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&structure, &mut out)
        .map_err(|_| Error::Invalid("failed to encode COSE Sig_structure"))?;
    Ok(out)
}

struct ParsedDocument {
    module_id: String,
    timestamp_ms: u64,
    pcrs: BTreeMap<u16, [u8; 48]>,
    certificate: Vec<u8>,
    cabundle: Vec<Vec<u8>>,
    user_data: Option<Vec<u8>>,
}

fn parse_attestation_document(payload: &[u8]) -> Result<ParsedDocument, Error> {
    let mut cursor = std::io::Cursor::new(payload);
    let value: CborValue = ciborium::from_reader(&mut cursor)
        .map_err(|_| Error::Invalid("malformed CBOR in attestation document"))?;
    if cursor.position() as usize != payload.len() {
        return Err(Error::Invalid("trailing bytes in attestation document"));
    }
    let CborValue::Map(entries) = value else {
        return Err(Error::Invalid("attestation document must be a CBOR map"));
    };

    let mut seen_keys = HashSet::new();
    let mut module_id: Option<String> = None;
    let mut digest: Option<String> = None;
    let mut timestamp_ms: Option<u64> = None;
    let mut pcrs: Option<BTreeMap<u16, [u8; 48]>> = None;
    let mut certificate: Option<Vec<u8>> = None;
    let mut cabundle: Option<Vec<Vec<u8>>> = None;
    let mut user_data: Option<Vec<u8>> = None;

    for (k, v) in entries {
        let CborValue::Text(key) = k else {
            return Err(Error::Invalid("attestation document keys must be text"));
        };
        if !seen_keys.insert(key.clone()) {
            return Err(Error::Invalid("duplicate key in attestation document"));
        }
        match key.as_str() {
            "module_id" => {
                let CborValue::Text(s) = v else {
                    return Err(Error::Invalid("module_id must be text"));
                };
                if s.is_empty() {
                    return Err(Error::Invalid("module_id must be non-empty"));
                }
                module_id = Some(s);
            }
            "digest" => {
                let CborValue::Text(s) = v else {
                    return Err(Error::Invalid("digest must be text"));
                };
                if s != "SHA384" {
                    return Err(Error::Invalid("unsupported digest (expected SHA384)"));
                }
                digest = Some(s);
            }
            "timestamp" => {
                let n = v
                    .as_integer()
                    .and_then(|i| u64::try_from(i).ok())
                    .filter(|n| *n > 0)
                    .ok_or(Error::Invalid("timestamp must be a positive integer"))?;
                timestamp_ms = Some(n);
            }
            "pcrs" => {
                let CborValue::Map(pcr_entries) = v else {
                    return Err(Error::Invalid("pcrs must be a CBOR map"));
                };
                if pcr_entries.is_empty() || pcr_entries.len() > 32 {
                    return Err(Error::Invalid("pcrs map size must be in 1..=32"));
                }
                let mut map = BTreeMap::new();
                for (pk, pv) in pcr_entries {
                    let idx = pk
                        .as_integer()
                        .and_then(|i| u16::try_from(i).ok())
                        .filter(|i| *i < 32)
                        .ok_or(Error::Invalid("PCR index must be integer in 0..32"))?;
                    let CborValue::Bytes(raw) = pv else {
                        return Err(Error::Invalid("PCR value must be bytes"));
                    };
                    let arr: [u8; 48] = raw
                        .try_into()
                        .map_err(|_| Error::Invalid("SHA384 PCR must be 48 bytes"))?;
                    if map.insert(idx, arr).is_some() {
                        return Err(Error::Invalid("duplicate PCR index"));
                    }
                }
                pcrs = Some(map);
            }
            "certificate" => {
                let CborValue::Bytes(raw) = v else {
                    return Err(Error::Invalid("certificate must be bytes"));
                };
                if raw.is_empty() {
                    return Err(Error::Invalid("certificate must be non-empty"));
                }
                certificate = Some(raw);
            }
            "cabundle" => {
                let CborValue::Array(certs) = v else {
                    return Err(Error::Invalid("cabundle must be an array"));
                };
                if certs.is_empty() || certs.len() > MAX_CABUNDLE_LEN {
                    return Err(Error::Invalid("cabundle length out of range"));
                }
                let mut out = Vec::with_capacity(certs.len());
                for item in certs {
                    let CborValue::Bytes(raw) = item else {
                        return Err(Error::Invalid("cabundle entry must be bytes"));
                    };
                    if raw.is_empty() {
                        return Err(Error::Invalid("cabundle entry must be non-empty"));
                    }
                    out.push(raw);
                }
                cabundle = Some(out);
            }
            "public_key" => match v {
                CborValue::Null => {}
                CborValue::Bytes(b) if !b.is_empty() && b.len() <= 1024 => {}
                _ => return Err(Error::Invalid("invalid public_key field")),
            },
            "user_data" => match v {
                CborValue::Null => {}
                CborValue::Bytes(b) if b.len() <= 1024 => user_data = Some(b),
                _ => return Err(Error::Invalid("invalid user_data field")),
            },
            "nonce" => match v {
                CborValue::Null => {}
                CborValue::Bytes(b) if b.len() <= 1024 => {}
                _ => return Err(Error::Invalid("invalid nonce field")),
            },
            _ => return Err(Error::Invalid("unknown field in attestation document")),
        }
    }

    let _ = digest.ok_or(Error::Invalid("missing digest field"))?;
    Ok(ParsedDocument {
        module_id: module_id.ok_or(Error::Invalid("missing module_id field"))?,
        timestamp_ms: timestamp_ms.ok_or(Error::Invalid("missing timestamp field"))?,
        pcrs: pcrs.ok_or(Error::Invalid("missing pcrs field"))?,
        certificate: certificate.ok_or(Error::Invalid("missing certificate field"))?,
        cabundle: cabundle.ok_or(Error::Invalid("missing cabundle field"))?,
        user_data,
    })
}

/// Verify `[leaf, INTERM_N, ..., INTERM_1, root]` against `trusted_root_der`.
fn verify_cert_chain(
    leaf_der: &[u8],
    cabundle: &[Vec<u8>],
    trusted_root_der: &[u8],
    chain_check_secs: u64,
    doc_secs: u64,
) -> Result<P384VerifyingKey, Error> {
    // AWS cabundle order is [ROOT, INTERM_1, ..., INTERM_N].
    let root_cert = Certificate::from_der(trusted_root_der)
        .map_err(|_| Error::Invalid("malformed configured root certificate"))?;
    let claimed_root = Certificate::from_der(&cabundle[0])
        .map_err(|_| Error::Invalid("malformed root certificate in cabundle"))?;
    let claimed_root_der = claimed_root
        .to_der()
        .map_err(|_| Error::Invalid("failed to encode cabundle root"))?;
    if claimed_root_der != trusted_root_der {
        return Err(Error::Invalid(
            "attestation cabundle root does not match trusted root certificate",
        ));
    }

    let leaf = Certificate::from_der(leaf_der)
        .map_err(|_| Error::Invalid("malformed leaf certificate"))?;

    // Build chain from leaf up to root: [leaf, INTERM_N, ..., INTERM_1, root].
    let mut chain = Vec::with_capacity(cabundle.len() + 1);
    chain.push(leaf);
    for interm_der in cabundle[1..].iter().rev() {
        let cert = Certificate::from_der(interm_der)
            .map_err(|_| Error::Invalid("malformed intermediate certificate"))?;
        chain.push(cert);
    }
    chain.push(root_cert);

    // Validate leaf extensions and validity (both at chain_check_secs and doc_secs).
    validate_leaf_extensions(&chain[0])?;
    check_cert_validity(&chain[0], chain_check_secs)?;
    check_cert_validity(&chain[0], doc_secs)?;

    // Validate every CA certificate in the chain (intermediates + root).
    for (ca_pos, ca_cert) in chain[1..].iter().enumerate() {
        // ca_pos == 0 is the leaf's direct issuer (0 intermediate CAs below it).
        validate_ca_extensions(ca_cert, ca_pos)?;
        check_cert_validity(ca_cert, chain_check_secs)?;
    }

    // Verify each (child, issuer) link along the chain.
    for pair in chain.windows(2) {
        verify_cert_signature(&pair[0], &pair[1])?;
    }

    extract_p384_key(&chain[0])
}

fn check_cert_validity(cert: &Certificate, at_secs: u64) -> Result<(), Error> {
    let validity = &cert.tbs_certificate.validity;
    let not_before = validity.not_before.to_unix_duration().as_secs();
    let not_after = validity.not_after.to_unix_duration().as_secs();
    if at_secs < not_before || at_secs > not_after {
        return Err(Error::Invalid(
            "certificate not valid at verification timestamp",
        ));
    }
    Ok(())
}

fn check_critical_extensions(cert: &Certificate) -> Result<(), Error> {
    if let Some(exts) = &cert.tbs_certificate.extensions {
        for ext in exts {
            if ext.critical
                && !matches!(
                    ext.extn_id,
                    OID_BASIC_CONSTRAINTS
                        | OID_KEY_USAGE
                        | OID_SUBJECT_KEY_ID
                        | OID_AUTHORITY_KEY_ID
                        | OID_EXT_KEY_USAGE
                        | OID_SUBJECT_ALT_NAME
                )
            {
                return Err(Error::Invalid("unrecognized critical X.509 extension"));
            }
        }
    }
    Ok(())
}

fn find_extension<T: for<'a> Decode<'a>>(
    cert: &Certificate,
    oid: ObjectIdentifier,
) -> Result<Option<T>, Error> {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return Ok(None);
    };
    let mut found = None;
    for ext in exts {
        if ext.extn_id == oid {
            if found.is_some() {
                return Err(Error::Invalid("duplicate X.509 extension"));
            }
            let decoded = T::from_der(ext.extn_value.as_bytes())
                .map_err(|_| Error::Invalid("malformed X.509 extension"))?;
            found = Some(decoded);
        }
    }
    Ok(found)
}

fn validate_leaf_extensions(cert: &Certificate) -> Result<(), Error> {
    check_critical_extensions(cert)?;
    if let Some(bc) = find_extension::<BasicConstraints>(cert, OID_BASIC_CONSTRAINTS)?
        && (bc.ca || bc.path_len_constraint.is_some())
    {
        return Err(Error::Invalid(
            "leaf certificate must not be a CA or set pathLenConstraint",
        ));
    }
    let ku = find_extension::<KeyUsage>(cert, OID_KEY_USAGE)?
        .ok_or(Error::Invalid("leaf certificate missing KeyUsage"))?;
    if !ku.0.contains(KeyUsages::DigitalSignature) {
        return Err(Error::Invalid(
            "leaf certificate missing digitalSignature key usage",
        ));
    }
    Ok(())
}

fn validate_ca_extensions(cert: &Certificate, intermediates_below: usize) -> Result<(), Error> {
    check_critical_extensions(cert)?;
    let bc = find_extension::<BasicConstraints>(cert, OID_BASIC_CONSTRAINTS)?
        .ok_or(Error::Invalid("CA certificate missing BasicConstraints"))?;
    if !bc.ca {
        return Err(Error::Invalid("CA certificate BasicConstraints CA=false"));
    }
    if let Some(max_len) = bc.path_len_constraint
        && intermediates_below > usize::from(max_len)
    {
        return Err(Error::Invalid(
            "certificate chain exceeds CA pathLenConstraint",
        ));
    }
    let ku = find_extension::<KeyUsage>(cert, OID_KEY_USAGE)?
        .ok_or(Error::Invalid("CA certificate missing KeyUsage"))?;
    if !ku.0.contains(KeyUsages::KeyCertSign) {
        return Err(Error::Invalid("CA certificate missing keyCertSign key usage"));
    }
    Ok(())
}

fn extract_p384_key(cert: &Certificate) -> Result<P384VerifyingKey, Error> {
    let spki_der = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| Error::Invalid("failed to encode certificate SPKI"))?;
    P384VerifyingKey::from_public_key_der(&spki_der)
        .map_err(|_| Error::Invalid("certificate public key is not ECDSA P-384"))
}

fn verify_cert_signature(child: &Certificate, issuer: &Certificate) -> Result<(), Error> {
    if child.tbs_certificate.issuer != issuer.tbs_certificate.subject {
        return Err(Error::Invalid("certificate issuer does not match parent subject"));
    }
    if child.signature_algorithm.oid != OID_ECDSA_WITH_SHA384
        || child.tbs_certificate.signature != child.signature_algorithm
    {
        return Err(Error::Invalid(
            "unsupported certificate signature algorithm (expected ecdsa-with-SHA384)",
        ));
    }
    let tbs_der = child
        .tbs_certificate
        .to_der()
        .map_err(|_| Error::Invalid("failed to encode TBSCertificate"))?;
    let sig = P384DerSignature::from_bytes(child.signature.raw_bytes())
        .map_err(|_| Error::Invalid("malformed DER ECDSA P-384 certificate signature"))?;
    let issuer_key = extract_p384_key(issuer)?;
    issuer_key
        .verify(&tbs_der, &sig)
        .map_err(|_| Error::Invalid("invalid certificate chain signature"))
}

#[cfg(test)]
pub(crate) mod test_pki {
    //! Synthetic ECDSA P-384 Nitro PKI + COSE_Sign1 document minting for unit
    //! and orchestrator tests without live Nitro hardware.

    use std::str::FromStr;
    use std::time::Duration;

    use ciborium::Value as CborValue;
    use der::asn1::{BitString, OctetString, Uint};
    use der::{Decode, Encode, EncodePem};
    use p384::ecdsa::{
        DerSignature as P384DerSignature, Signature as P384RawSignature,
        SigningKey as P384SigningKey, signature::Signer as _,
    };
    use p384::pkcs8::EncodePublicKey as _;
    use x509_cert::Certificate;
    use x509_cert::certificate::{TbsCertificate, Version};
    use x509_cert::ext::Extension;
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use x509_cert::time::{Time, Validity};

    use super::*;

    pub struct TestNitroPki {
        pub root_cert_der: Vec<u8>,
        pub root_cert_pem: String,
        pub interm_cert_der: Vec<u8>,
        pub leaf_cert_der: Vec<u8>,
        pub leaf_key: P384SigningKey,
        pub leaf_valid_until_secs: u64,
    }

    impl TestNitroPki {
        pub fn generate(now_secs: u64) -> Self {
            let root_key = P384SigningKey::random(&mut rand::rngs::OsRng);
            let interm_key = P384SigningKey::random(&mut rand::rngs::OsRng);
            let leaf_key = P384SigningKey::random(&mut rand::rngs::OsRng);

            let root_name = Name::from_str("CN=aws.nitro-enclaves,O=Amazon,OU=AWS,C=US").unwrap();
            let interm_name =
                Name::from_str("CN=aws.nitro-enclaves.interm,O=Amazon,OU=AWS,C=US").unwrap();
            let leaf_name =
                Name::from_str("CN=i-0123456789abcdef0.nitro,O=Amazon,OU=AWS,C=US").unwrap();

            let root_cert = mint_cert(
                1,
                &root_name,
                &root_name,
                &root_key,
                &root_key,
                now_secs - 86_400,
                now_secs + 30 * 365 * 86_400,
                true,
                Some(2),
            );
            let interm_cert = mint_cert(
                2,
                &root_name,
                &interm_name,
                &interm_key,
                &root_key,
                now_secs - 86_400,
                now_secs + 365 * 86_400,
                true,
                Some(0),
            );
            // Match Nitro's real ~3-hour leaf certificate validity window.
            let leaf_valid_until_secs = now_secs + 3 * 3600;
            let leaf_cert = mint_cert(
                3,
                &interm_name,
                &leaf_name,
                &leaf_key,
                &interm_key,
                now_secs - 60,
                leaf_valid_until_secs,
                false,
                None,
            );

            Self {
                root_cert_der: root_cert.to_der().unwrap(),
                root_cert_pem: root_cert.to_pem(der::pem::LineEnding::LF).unwrap(),
                interm_cert_der: interm_cert.to_der().unwrap(),
                leaf_cert_der: leaf_cert.to_der().unwrap(),
                leaf_key,
                leaf_valid_until_secs,
            }
        }

        pub fn mint_attestation(
            &self,
            timestamp_ms: u64,
            pcrs: &BTreeMap<u16, [u8; 48]>,
            user_data: Option<&[u8]>,
        ) -> Vec<u8> {
            let pcr_entries: Vec<(CborValue, CborValue)> = pcrs
                .iter()
                .map(|(k, v)| (CborValue::Integer((*k).into()), CborValue::Bytes(v.to_vec())))
                .collect();
            let doc = CborValue::Map(vec![
                (
                    CborValue::Text("module_id".into()),
                    CborValue::Text("i-0123456789abcdef0-enc01".into()),
                ),
                (
                    CborValue::Text("digest".into()),
                    CborValue::Text("SHA384".into()),
                ),
                (
                    CborValue::Text("timestamp".into()),
                    CborValue::Integer(timestamp_ms.into()),
                ),
                (CborValue::Text("pcrs".into()), CborValue::Map(pcr_entries)),
                (
                    CborValue::Text("certificate".into()),
                    CborValue::Bytes(self.leaf_cert_der.clone()),
                ),
                (
                    CborValue::Text("cabundle".into()),
                    CborValue::Array(vec![
                        CborValue::Bytes(self.root_cert_der.clone()),
                        CborValue::Bytes(self.interm_cert_der.clone()),
                    ]),
                ),
                (CborValue::Text("public_key".into()), CborValue::Null),
                (
                    CborValue::Text("user_data".into()),
                    match user_data {
                        Some(b) => CborValue::Bytes(b.to_vec()),
                        None => CborValue::Null,
                    },
                ),
                (CborValue::Text("nonce".into()), CborValue::Null),
            ]);
            sign_cose_payload(&doc, &self.leaf_key)
        }
    }

    pub fn sign_cose_payload(doc: &CborValue, key: &P384SigningKey) -> Vec<u8> {
        let mut protected = Vec::new();
        ciborium::into_writer(
            &CborValue::Map(vec![(
                CborValue::Integer(1.into()),
                CborValue::Integer((-35).into()),
            )]),
            &mut protected,
        )
        .unwrap();

        let mut payload = Vec::new();
        ciborium::into_writer(doc, &mut payload).unwrap();

        let sig_structure = encode_sig_structure(&protected, &payload).unwrap();
        let sig: P384RawSignature = key.sign(&sig_structure);

        let cose = CborValue::Tag(
            CBOR_TAG_COSE_SIGN1,
            Box::new(CborValue::Array(vec![
                CborValue::Bytes(protected),
                CborValue::Map(vec![]),
                CborValue::Bytes(payload),
                CborValue::Bytes(sig.to_bytes().to_vec()),
            ])),
        );
        let mut out = Vec::new();
        ciborium::into_writer(&cose, &mut out).unwrap();
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mint_cert(
        serial: u64,
        issuer: &Name,
        subject: &Name,
        subject_key: &P384SigningKey,
        issuer_key: &P384SigningKey,
        not_before_secs: u64,
        not_after_secs: u64,
        is_ca: bool,
        path_len: Option<u8>,
    ) -> Certificate {
        let spki_der = subject_key.verifying_key().to_public_key_der().unwrap();
        let spki = SubjectPublicKeyInfoOwned::from_der(spki_der.as_bytes()).unwrap();
        let alg = AlgorithmIdentifierOwned {
            oid: OID_ECDSA_WITH_SHA384,
            parameters: None,
        };
        let bc = BasicConstraints {
            ca: is_ca,
            path_len_constraint: path_len,
        };
        let ku = KeyUsage(if is_ca {
            KeyUsages::KeyCertSign.into()
        } else {
            KeyUsages::DigitalSignature.into()
        });
        let extensions = vec![
            Extension {
                extn_id: OID_BASIC_CONSTRAINTS,
                critical: true,
                extn_value: OctetString::new(bc.to_der().unwrap()).unwrap(),
            },
            Extension {
                extn_id: OID_KEY_USAGE,
                critical: true,
                extn_value: OctetString::new(ku.to_der().unwrap()).unwrap(),
            },
        ];
        let tbs = TbsCertificate {
            version: Version::V3,
            serial_number: SerialNumber::new(Uint::new(&serial.to_be_bytes()).unwrap().as_bytes())
                .unwrap(),
            signature: alg.clone(),
            issuer: issuer.clone(),
            validity: Validity {
                not_before: Time::from(
                    der::asn1::GeneralizedTime::from_unix_duration(Duration::from_secs(
                        not_before_secs,
                    ))
                    .unwrap(),
                ),
                not_after: Time::from(
                    der::asn1::GeneralizedTime::from_unix_duration(Duration::from_secs(
                        not_after_secs,
                    ))
                    .unwrap(),
                ),
            },
            subject: subject.clone(),
            subject_public_key_info: spki,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Some(extensions),
        };
        let tbs_der = tbs.to_der().unwrap();
        let sig: P384DerSignature = issuer_key.sign(&tbs_der);
        Certificate {
            tbs_certificate: tbs,
            signature_algorithm: alg,
            signature: BitString::from_bytes(sig.as_bytes()).unwrap(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_pki::TestNitroPki;
    use super::*;
    use laut_sign::attestation;

    const NOW: u64 = 1_797_000_000; // Dec 2026

    fn base_pcrs(pcr0: [u8; 48], pcr16: [u8; 48]) -> BTreeMap<u16, [u8; 48]> {
        let mut m = BTreeMap::new();
        m.insert(0, pcr0);
        m.insert(1, [0x11; 48]);
        m.insert(2, [0x22; 48]);
        m.insert(3, [0x33; 48]);
        m.insert(4, [0x44; 48]);
        m.insert(5, [0x55; 48]);
        m.insert(16, pcr16);
        m
    }

    fn hex48(b: [u8; 48]) -> String {
        data_encoding::HEXLOWER.encode(&b)
    }

    #[test]
    fn verifies_valid_attestation_with_trusted_timestamp() {
        let pki = TestNitroPki::generate(NOW);
        let pcr0 = [0xaa; 48];
        let pcr16 = attestation::nitro_pcr16_expected(attestation::CA_BUILD_TYPE, &"0".repeat(32));
        let user_data = [0xbb; 48];
        let cose = pki.mint_attestation(NOW * 1000, &base_pcrs(pcr0, pcr16), Some(&user_data));

        let policy = NitroPolicy {
            root_cert_der: pki.root_cert_der.clone(),
            expected_pcrs: BTreeMap::from([(0, pcr0), (3, [0x33; 48])]),
            allow_self_timestamp: false,
        };

        let verified = verify_attestation(
            &cose,
            &policy,
            &pcr16,
            &user_data,
            VerificationTime::Trusted(NOW + 120),
        )
        .unwrap();
        assert_eq!(verified.module_id, "i-0123456789abcdef0-enc01");
        assert_eq!(verified.timestamp_ms, NOW * 1000);
        assert_eq!(verified.pcrs[&0], pcr0);
    }

    #[test]
    fn enforces_3h_leaf_cert_expiry_and_timestamp_rules() {
        let pki = TestNitroPki::generate(NOW);
        let pcr0 = [0xaa; 48];
        let pcr16 = [0xcc; 48];
        let user_data = [0xbb; 48];
        let cose = pki.mint_attestation(NOW * 1000, &base_pcrs(pcr0, pcr16), Some(&user_data));

        let mut policy = NitroPolicy {
            root_cert_der: pki.root_cert_der.clone(),
            expected_pcrs: BTreeMap::from([(0, pcr0)]),
            allow_self_timestamp: false,
        };

        // Trusted timestamp after the 3h leaf cert expired -> rejected.
        assert!(
            verify_attestation(
                &cose,
                &policy,
                &pcr16,
                &user_data,
                VerificationTime::Trusted(pki.leaf_valid_until_secs + 1),
            )
            .is_err()
        );

        // Trusted timestamp before doc.timestamp (beyond skew) -> rejected.
        assert!(
            verify_attestation(
                &cose,
                &policy,
                &pcr16,
                &user_data,
                VerificationTime::Trusted(NOW - 300),
            )
            .is_err()
        );

        // Self-timestamp rejected by default (fail-closed), accepted only on opt-in.
        assert!(
            verify_attestation(
                &cose,
                &policy,
                &pcr16,
                &user_data,
                VerificationTime::DocumentSelfTimestamp,
            )
            .is_err()
        );
        policy.allow_self_timestamp = true;
        assert!(
            verify_attestation(
                &cose,
                &policy,
                &pcr16,
                &user_data,
                VerificationTime::DocumentSelfTimestamp,
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_debug_mode_wrong_pcr16_wrong_user_data_and_wrong_root() {
        let pki = TestNitroPki::generate(NOW);
        let other_pki = TestNitroPki::generate(NOW);
        let pcr0 = [0xaa; 48];
        let pcr8 = [0x88; 48];
        let pcr16 = attestation::nitro_pcr16_expected(attestation::CA_BUILD_TYPE, &"0".repeat(32));
        let pcr16_other =
            attestation::nitro_pcr16_expected(attestation::CA_BUILD_TYPE, &"1".repeat(32));
        let user_data = [0xbb; 48];

        let policy = NitroPolicy {
            root_cert_der: pki.root_cert_der.clone(),
            expected_pcrs: BTreeMap::from([(0, pcr0)]),
            allow_self_timestamp: false,
        };

        // Cross-derivation forgery: PCR16 locked to H_evil != H_victim.
        let cose_wrong_pcr16 =
            pki.mint_attestation(NOW * 1000, &base_pcrs(pcr0, pcr16_other), Some(&user_data));
        assert!(
            verify_attestation(
                &cose_wrong_pcr16,
                &policy,
                &pcr16,
                &user_data,
                VerificationTime::Trusted(NOW + 10),
            )
            .is_err()
        );

        // Tampered outputs / wrong builder.id: user_data mismatch.
        let cose_wrong_ud =
            pki.mint_attestation(NOW * 1000, &base_pcrs(pcr0, pcr16), Some(&[0xdd; 48]));
        assert!(
            verify_attestation(
                &cose_wrong_ud,
                &policy,
                &pcr16,
                &user_data,
                VerificationTime::Trusted(NOW + 10),
            )
            .is_err()
        );

        // Untrusted root CA rejected.
        let cose_other_root =
            other_pki.mint_attestation(NOW * 1000, &base_pcrs(pcr0, pcr16), Some(&user_data));
        assert!(
            verify_attestation(
                &cose_other_root,
                &policy,
                &pcr16,
                &user_data,
                VerificationTime::Trusted(NOW + 10),
            )
            .is_err()
        );

        // Debug mode (all-zero PCR0) rejected even if policy only pins PCR8.
        let mut debug_pcrs = base_pcrs([0u8; 48], pcr16);
        debug_pcrs.insert(8, pcr8);
        let cose_debug = pki.mint_attestation(NOW * 1000, &debug_pcrs, Some(&user_data));
        let pcr8_policy = NitroPolicy {
            root_cert_der: pki.root_cert_der.clone(),
            expected_pcrs: BTreeMap::from([(8, pcr8)]),
            allow_self_timestamp: false,
        };
        assert!(
            verify_attestation(
                &cose_debug,
                &pcr8_policy,
                &pcr16,
                &user_data,
                VerificationTime::Trusted(NOW + 10),
            )
            .is_err()
        );

        // Non-zero PCR0 with matching PCR8 succeeds.
        let mut good_pcr8 = base_pcrs(pcr0, pcr16);
        good_pcr8.insert(8, pcr8);
        let cose_pcr8 = pki.mint_attestation(NOW * 1000, &good_pcr8, Some(&user_data));
        assert!(
            verify_attestation(
                &cose_pcr8,
                &pcr8_policy,
                &pcr16,
                &user_data,
                VerificationTime::Trusted(NOW + 10),
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_tampered_signature_and_bad_policy_specs() {
        let pki = TestNitroPki::generate(NOW);
        let pcr0 = [0xaa; 48];
        let pcr16 = [0xcc; 48];
        let user_data = [0xbb; 48];
        let mut cose = pki.mint_attestation(NOW * 1000, &base_pcrs(pcr0, pcr16), Some(&user_data));
        // Flip a bit in the trailing ES384 signature.
        let last = cose.len() - 1;
        cose[last] ^= 0x01;

        let policy = NitroPolicy {
            root_cert_der: pki.root_cert_der.clone(),
            expected_pcrs: BTreeMap::from([(0, pcr0)]),
            allow_self_timestamp: false,
        };
        assert!(
            verify_attestation(
                &cose,
                &policy,
                &pcr16,
                &user_data,
                VerificationTime::Trusted(NOW + 10),
            )
            .is_err()
        );

        // Policy spec validation: parent-only PCR3 without PCR0/PCR8 rejected.
        let parent_only = NitroPolicySpec {
            root_cert: "/etc/laut/root.pem".into(),
            pcr0: None,
            pcr1: None,
            pcr2: None,
            pcr3: Some(hex48([0x33; 48])),
            pcr4: None,
            pcr5: None,
            pcr8: None,
            allow_self_timestamp: false,
        };
        assert!(parent_only.validate().is_err());

        // Policy spec validation: all-zero PCR0 rejected.
        let zero_pcr0 = NitroPolicySpec {
            root_cert: "/etc/laut/root.pem".into(),
            pcr0: Some(hex48([0x00; 48])),
            pcr1: None,
            pcr2: None,
            pcr3: None,
            pcr4: None,
            pcr5: None,
            pcr8: None,
            allow_self_timestamp: false,
        };
        assert!(zero_pcr0.validate().is_err());

        // Valid spec resolves against a real PEM file.
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), &pki.root_cert_pem).unwrap();
        let valid_spec = NitroPolicySpec {
            root_cert: tmp.path().to_path_buf(),
            pcr0: Some(hex48(pcr0)),
            pcr1: None,
            pcr2: None,
            pcr3: None,
            pcr4: None,
            pcr5: None,
            pcr8: None,
            allow_self_timestamp: false,
        };
        let resolved = valid_spec.resolve().unwrap();
        assert_eq!(resolved.root_cert_der, pki.root_cert_der);
    }

    #[test]
    fn enforces_x509_ca_constraints_and_path_len() {
        use std::str::FromStr;
        use p384::ecdsa::SigningKey as P384SigningKey;
        use x509_cert::name::Name;

        let root_key = P384SigningKey::random(&mut rand::rngs::OsRng);
        let interm_key = P384SigningKey::random(&mut rand::rngs::OsRng);
        let leaf_key = P384SigningKey::random(&mut rand::rngs::OsRng);
        let root_name = Name::from_str("CN=root,O=Test,C=US").unwrap();
        let interm_name = Name::from_str("CN=interm,O=Test,C=US").unwrap();
        let leaf_name = Name::from_str("CN=leaf,O=Test,C=US").unwrap();

        // Root with pathLenConstraint=0 cannot sign an intermediate CA.
        let root_pl0 = test_pki::mint_cert(
            1, &root_name, &root_name, &root_key, &root_key,
            NOW - 60, NOW + 3600, true, Some(0),
        );
        let interm = test_pki::mint_cert(
            2, &root_name, &interm_name, &interm_key, &root_key,
            NOW - 60, NOW + 3600, true, Some(0),
        );
        let leaf = test_pki::mint_cert(
            3, &interm_name, &leaf_name, &leaf_key, &interm_key,
            NOW - 60, NOW + 3600, false, None,
        );
        let bad_pki = TestNitroPki {
            root_cert_der: root_pl0.to_der().unwrap(),
            root_cert_pem: String::new(),
            interm_cert_der: interm.to_der().unwrap(),
            leaf_cert_der: leaf.to_der().unwrap(),
            leaf_key: leaf_key.clone(),
            leaf_valid_until_secs: NOW + 3600,
        };
        let pcr0 = [0xaa; 48];
        let pcr16 = [0xcc; 48];
        let ud = [0xbb; 48];
        let cose = bad_pki.mint_attestation(NOW * 1000, &base_pcrs(pcr0, pcr16), Some(&ud));
        let policy = NitroPolicy {
            root_cert_der: bad_pki.root_cert_der.clone(),
            expected_pcrs: BTreeMap::from([(0, pcr0)]),
            allow_self_timestamp: false,
        };
        assert!(
            verify_attestation(&cose, &policy, &pcr16, &ud, VerificationTime::Trusted(NOW + 10))
                .is_err()
        );

        // Leaf with CA=true must be rejected.
        let root_ok = test_pki::mint_cert(
            1, &root_name, &root_name, &root_key, &root_key,
            NOW - 60, NOW + 3600, true, Some(2),
        );
        let ca_leaf = test_pki::mint_cert(
            4, &root_name, &leaf_name, &leaf_key, &root_key,
            NOW - 60, NOW + 3600, true, None,
        );
        let ca_leaf_doc = CborValue::Map(vec![
            (CborValue::Text("module_id".into()), CborValue::Text("m".into())),
            (CborValue::Text("digest".into()), CborValue::Text("SHA384".into())),
            (CborValue::Text("timestamp".into()), CborValue::Integer((NOW * 1000).into())),
            (
                CborValue::Text("pcrs".into()),
                CborValue::Map(
                    base_pcrs(pcr0, pcr16)
                        .into_iter()
                        .map(|(k, v)| (CborValue::Integer(k.into()), CborValue::Bytes(v.to_vec())))
                        .collect(),
                ),
            ),
            (CborValue::Text("certificate".into()), CborValue::Bytes(ca_leaf.to_der().unwrap())),
            (
                CborValue::Text("cabundle".into()),
                CborValue::Array(vec![CborValue::Bytes(root_ok.to_der().unwrap())]),
            ),
            (CborValue::Text("user_data".into()), CborValue::Bytes(ud.to_vec())),
        ]);
        let ca_leaf_cose = test_pki::sign_cose_payload(&ca_leaf_doc, &leaf_key);
        let ok_policy = NitroPolicy {
            root_cert_der: root_ok.to_der().unwrap(),
            expected_pcrs: BTreeMap::from([(0, pcr0)]),
            allow_self_timestamp: false,
        };
        assert!(
            verify_attestation(
                &ca_leaf_cose,
                &ok_policy,
                &pcr16,
                &ud,
                VerificationTime::Trusted(NOW + 10),
            )
            .is_err()
        );
    }
}
