//! Algorithm-typed signing and verifying keys, keyfile parsing, and generation.
//!
//! Supports:
//! - **ML-DSA-65 (FIPS 204, NIST Level 3)** — default for `laut generate-key`.
//!   RFC 9881 PKCS#8 PEM private keys (seed-only or seed+expanded); RFC 9881
//!   SPKI PEM or `[name:]ml-dsa-65:<base64-spki-der>` public keys. Produces
//!   Sigstore Bundle v2.0 direct bundles.
//! - **ML-DSA-44 (FIPS 204, NIST Level 2)** — shorter post-quantum key
//!   supporting both direct and logged Sigstore Bundle v2.0 bundles (via Rekor
//!   `serve-identity` / `c2sp.org/idleaf-tlog` + `c2sp.org/tlog-proof@v1`).
//!   RFC 9881 PKCS#8 PEM private keys; RFC 9881 SPKI PEM or
//!   `[name:]ml-dsa-44:<base64-spki-der>` public keys.
//! - **ECDSA P-384 (SHA-384)** — classical Sigstore Bundle v0.3 compatibility.
//!   PKCS#8 / SEC1 PEM private keys; SPKI PEM or
//!   `[name:]ecdsa-p384:<base64-spki-der>` public keys.
//! - **Ed25519ph (SHA-512)** — classical Sigstore Bundle v0.3 / legacy Nix
//!   keyfile compatibility. PKCS#8 PEM or Nix `name:<base64>` private keys;
//!   SPKI PEM, `[name:]ed25519[ph]:<base64>`, or Nix `name:<base64>` public keys.
//!
//! Dispatch is always driven by the configured key type, never by untrusted
//! wire headers. Post-quantum keys (ML-DSA) and classical keys (ECDSA/Ed25519)
//! are never commingled across Bundle v2.0 and Bundle v0.3 containers.

use std::fs::{OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use base64::Engine as _;
use data_encoding::BASE64;
use ed25519_dalek::{
    Signature as EdSignature, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey,
    pkcs8::{DecodePrivateKey as _, DecodePublicKey as _},
};
use ml_dsa::{
    Keypair as _, MlDsa44, MlDsa65, MlDsaParams,
    Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
    signature::{Signer as _, Verifier as _},
};
use nix_compat::narinfo::{
    SigningKeyError, VerifyingKey as NixVerifyingKey, VerifyingKeyError, parse_keypair,
};
use p384::ecdsa::{
    DerSignature as P384DerSignature, SigningKey as P384SigningKey,
    VerifyingKey as P384VerifyingKey,
    signature::{Signer as _, Verifier as _},
};
use p384::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _, LineEnding};
use pkcs8::{
    DecodePrivateKey as _, DecodePublicKey as _, EncodePrivateKey as _, EncodePublicKey as _,
    LineEnding as Pkcs8LineEnding, PrivateKeyInfoRef,
    der::{Decode as _, Reader as _, SliceReader, asn1::OctetStringRef},
    spki::AssociatedAlgorithmIdentifier,
};
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};

use crate::thumbprint;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    MlDsa65,
    MlDsa44,
    EcdsaP384,
    Ed25519Ph,
}

impl FromStr for KeyAlgorithm {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ml-dsa-65" | "mldsa-65" | "mldsa65" => Ok(Self::MlDsa65),
            "ml-dsa-44" | "mldsa-44" | "mldsa44" => Ok(Self::MlDsa44),
            "ecdsa-p384" | "p384" => Ok(Self::EcdsaP384),
            "ed25519" | "ed25519ph" => Ok(Self::Ed25519Ph),
            other => Err(format!(
                "unsupported key algorithm {other:?} (expected 'ml-dsa-65', 'ml-dsa-44', 'ecdsa-p384', or 'ed25519')"
            )),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("failed to access key file {path:?}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{0}")]
    NixPrivate(#[from] SigningKeyError),
    #[error("{0}")]
    NixPublic(#[from] VerifyingKeyError),
    #[error("invalid key encoding: {0}")]
    InvalidKey(String),
    #[error("unsupported key algorithm {0:?}")]
    UnsupportedAlgorithm(String),
    #[error("signature error: {0}")]
    Signature(String),
}

/// Algorithm-typed signing key.
#[derive(Clone)]
pub enum LautSigningKey {
    MlDsa65(Box<MlDsaSigningKey<MlDsa65>>),
    MlDsa44(Box<MlDsaSigningKey<MlDsa44>>),
    Ed25519Ph(EdSigningKey),
    EcdsaP384(P384SigningKey),
}

impl std::fmt::Debug for LautSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MlDsa65(_) => f.write_str("LautSigningKey::MlDsa65(..)"),
            Self::MlDsa44(_) => f.write_str("LautSigningKey::MlDsa44(..)"),
            Self::Ed25519Ph(_) => f.write_str("LautSigningKey::Ed25519Ph(..)"),
            Self::EcdsaP384(_) => f.write_str("LautSigningKey::EcdsaP384(..)"),
        }
    }
}

/// Algorithm-typed verifying key.
#[derive(Debug, Clone, PartialEq)]
pub enum LautVerifyingKey {
    MlDsa65(Box<MlDsaVerifyingKey<MlDsa65>>),
    MlDsa44(Box<MlDsaVerifyingKey<MlDsa44>>),
    Ed25519Ph(EdVerifyingKey),
    EcdsaP384(P384VerifyingKey),
}

impl Eq for LautVerifyingKey {}

impl LautSigningKey {
    pub fn verifying_key(&self) -> LautVerifyingKey {
        match self {
            Self::MlDsa65(k) => LautVerifyingKey::MlDsa65(Box::new(k.verifying_key().clone())),
            Self::MlDsa44(k) => LautVerifyingKey::MlDsa44(Box::new(k.verifying_key().clone())),
            Self::Ed25519Ph(k) => LautVerifyingKey::Ed25519Ph(k.verifying_key()),
            Self::EcdsaP384(k) => LautVerifyingKey::EcdsaP384(*k.verifying_key()),
        }
    }

    pub fn is_post_quantum(&self) -> bool {
        matches!(self, Self::MlDsa65(_) | Self::MlDsa44(_))
    }

    /// Sign a domain-separated message using pure FIPS 204 ML-DSA (empty context).
    /// Only valid for post-quantum ML-DSA keys (Sigstore Bundle v2.0).
    pub fn sign_mldsa(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::MlDsa65(k) => Ok(k.sign(message).encode().to_vec()),
            Self::MlDsa44(k) => Ok(k.sign(message).encode().to_vec()),
            Self::Ed25519Ph(_) | Self::EcdsaP384(_) => Err(Error::UnsupportedAlgorithm(
                "Sigstore v2.0 ML-DSA signing requires an ML-DSA-65 or ML-DSA-44 key".into(),
            )),
        }
    }

    /// Sign DSSE Pre-Authentication Encoding bytes for Sigstore Bundle v0.3.
    ///
    /// - `Ed25519Ph`: RFC 8032 Ed25519ph (SHA-512 prehash, empty context), 64 bytes.
    /// - `EcdsaP384`: RFC 6979 ECDSA over P-384 with SHA-384, ASN.1 DER encoded.
    pub fn sign_pae(&self, pae: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::Ed25519Ph(k) => {
                let sig = k
                    .sign_prehashed(Sha512::new_with_prefix(pae), None)
                    .map_err(|e| Error::Signature(e.to_string()))?;
                Ok(sig.to_bytes().to_vec())
            }
            Self::EcdsaP384(k) => {
                let sig: P384DerSignature = k.sign(pae);
                Ok(sig.as_bytes().to_vec())
            }
            Self::MlDsa65(_) | Self::MlDsa44(_) => Err(Error::UnsupportedAlgorithm(
                "ML-DSA keys use Sigstore Bundle v2.0, not v0.3 DSSE envelopes".into(),
            )),
        }
    }
}

impl LautVerifyingKey {
    pub fn algorithm_name(&self) -> &'static str {
        match self {
            Self::MlDsa65(_) => "ml-dsa-65",
            Self::MlDsa44(_) => "ml-dsa-44",
            Self::Ed25519Ph(_) => "ed25519ph",
            Self::EcdsaP384(_) => "ecdsa-p384",
        }
    }

    pub fn is_post_quantum(&self) -> bool {
        matches!(self, Self::MlDsa65(_) | Self::MlDsa44(_))
    }

    /// Raw 1,312-byte FIPS 204 public key bytes for ML-DSA-44 (used as the
    /// `leaf owner` in `c2sp.org/idleaf-tlog` and Rekor `serve-identity`).
    pub fn raw_mldsa44_bytes(&self) -> Option<[u8; 1312]> {
        match self {
            Self::MlDsa44(k) => {
                let encoded = k.encode();
                encoded.as_slice().try_into().ok()
            }
            _ => None,
        }
    }

    /// DER-encoded SubjectPublicKeyInfo (RFC 9881 for ML-DSA).
    pub fn spki_der(&self) -> Result<Vec<u8>, Error> {
        match self {
            Self::MlDsa65(k) => Ok(k
                .to_public_key_der()
                .map_err(|e| Error::InvalidKey(e.to_string()))?
                .as_bytes()
                .to_vec()),
            Self::MlDsa44(k) => Ok(k
                .to_public_key_der()
                .map_err(|e| Error::InvalidKey(e.to_string()))?
                .as_bytes()
                .to_vec()),
            Self::Ed25519Ph(k) => Ok(thumbprint::ed25519_spki(k.as_bytes())),
            Self::EcdsaP384(k) => Ok(k
                .to_public_key_der()
                .map_err(|e| Error::InvalidKey(e.to_string()))?
                .as_bytes()
                .to_vec()),
        }
    }

    /// Standard PKIX / RFC 9881 SPKI PEM (`-----BEGIN PUBLIC KEY-----`).
    pub fn to_spki_pem(&self) -> Result<String, Error> {
        match self {
            Self::MlDsa65(k) => k
                .to_public_key_pem(Pkcs8LineEnding::LF)
                .map_err(|e| Error::InvalidKey(e.to_string())),
            Self::MlDsa44(k) => k
                .to_public_key_pem(Pkcs8LineEnding::LF)
                .map_err(|e| Error::InvalidKey(e.to_string())),
            Self::Ed25519Ph(k) => k
                .to_public_key_pem(LineEnding::LF)
                .map_err(|e| Error::InvalidKey(e.to_string())),
            Self::EcdsaP384(k) => k
                .to_public_key_pem(LineEnding::LF)
                .map_err(|e| Error::InvalidKey(e.to_string())),
        }
    }

    /// Raw 32-byte SHA-256 of DER SubjectPublicKeyInfo.
    pub fn spki_sha256(&self) -> Result<[u8; 32], Error> {
        Ok(Sha256::digest(self.spki_der()?).into())
    }

    /// Lowercase hex SHA-256 of DER SubjectPublicKeyInfo.
    pub fn spki_fingerprint(&self) -> Result<String, Error> {
        Ok(thumbprint::spki_fingerprint(&self.spki_der()?))
    }

    /// SLSA `runDetails.builder.id` derived from the verifying key's SPKI.
    pub fn builder_id(&self) -> Result<String, Error> {
        Ok(format!("urn:laut:builder:sha256:{}", self.spki_fingerprint()?))
    }

    /// Match `go-securesystemslib`'s `dsse.SHA256KeyID` (`ssh.FingerprintSHA256`)
    /// for classical Sigstore Bundle v0.3 envelopes. Bundle v2.0 omits key hints.
    pub fn ssh_key_hint(&self) -> Result<String, Error> {
        let ssh_wire = match self {
            Self::Ed25519Ph(k) => [
                b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20".as_slice(),
                k.as_bytes(),
            ]
            .concat(),
            Self::EcdsaP384(k) => {
                // RFC 5656: string("ecdsa-sha2-nistp384") || string("nistp384") || string(Q)
                // where Q is the 97-byte uncompressed SEC1 point (0x04 || X || Y).
                let point = k.to_encoded_point(false);
                debug_assert_eq!(point.as_bytes().len(), 97);
                [
                    b"\x00\x00\x00\x13ecdsa-sha2-nistp384\x00\x00\x00\x08nistp384\x00\x00\x00\x61"
                        .as_slice(),
                    point.as_bytes(),
                ]
                .concat()
            }
            Self::MlDsa65(_) | Self::MlDsa44(_) => {
                return Err(Error::UnsupportedAlgorithm(
                    "ML-DSA keys do not use v0.3 SSH DSSE key hints".into(),
                ));
            }
        };
        Ok(format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(ssh_wire))
        ))
    }

    /// Verify a pure FIPS 204 ML-DSA signature (empty context) over `message`.
    pub fn verify_mldsa(&self, message: &[u8], sig_bytes: &[u8]) -> Result<(), Error> {
        match self {
            Self::MlDsa65(k) => {
                let sig = MlDsaSignature::<MlDsa65>::try_from(sig_bytes)
                    .map_err(|_| Error::Signature("invalid ML-DSA-65 signature encoding".into()))?;
                k.verify(message, &sig)
                    .map_err(|e| Error::Signature(e.to_string()))
            }
            Self::MlDsa44(k) => {
                let sig = MlDsaSignature::<MlDsa44>::try_from(sig_bytes)
                    .map_err(|_| Error::Signature("invalid ML-DSA-44 signature encoding".into()))?;
                k.verify(message, &sig)
                    .map_err(|e| Error::Signature(e.to_string()))
            }
            Self::Ed25519Ph(_) | Self::EcdsaP384(_) => Err(Error::UnsupportedAlgorithm(
                "Sigstore v2.0 ML-DSA verification requires an ML-DSA-65 or ML-DSA-44 key".into(),
            )),
        }
    }

    /// Verify a classical DSSE signature over `pae` for Sigstore Bundle v0.3.
    pub fn verify_pae(&self, pae: &[u8], sig_bytes: &[u8]) -> Result<(), Error> {
        match self {
            Self::Ed25519Ph(k) => {
                let sig = EdSignature::from_slice(sig_bytes)
                    .map_err(|e| Error::Signature(e.to_string()))?;
                k.verify_prehashed_strict(Sha512::new_with_prefix(pae), None, &sig)
                    .map_err(|e| Error::Signature(e.to_string()))
            }
            Self::EcdsaP384(k) => {
                let sig = P384DerSignature::try_from(sig_bytes)
                    .map_err(|e| Error::Signature(e.to_string()))?;
                k.verify(pae, &sig)
                    .map_err(|e| Error::Signature(e.to_string()))
            }
            Self::MlDsa65(_) | Self::MlDsa44(_) => Err(Error::UnsupportedAlgorithm(
                "ML-DSA keys use Sigstore Bundle v2.0, not v0.3 DSSE envelopes".into(),
            )),
        }
    }

    /// Format as a single-line string accepted by [`parse_public_key_spec`].
    pub fn to_spec_string(&self, name: &str) -> Result<String, Error> {
        match self {
            Self::MlDsa65(_) => Ok(format!("{name}:ml-dsa-65:{}", BASE64.encode(&self.spki_der()?))),
            Self::MlDsa44(_) => Ok(format!("{name}:ml-dsa-44:{}", BASE64.encode(&self.spki_der()?))),
            Self::Ed25519Ph(k) => Ok(NixVerifyingKey::new(name.to_owned(), *k).to_string()),
            Self::EcdsaP384(_) => {
                Ok(format!("{name}:ecdsa-p384:{}", BASE64.encode(&self.spki_der()?)))
            }
        }
    }
}

/// Decode an RFC 9881 PKCS#8 ML-DSA private key from PEM, accepting both:
/// - `seed [0] IMPLICIT OCTET STRING (SIZE (32))` (written by `ml-dsa` and Go), and
/// - `both SEQUENCE { seed OCTET STRING (SIZE (32)), expandedKey OCTET STRING }`
///   (default output of `openssl genpkey -algorithm ML-DSA-{44,65}`), verifying
///   seed/expandedKey consistency per RFC 9881 Section 6.
fn decode_mldsa_pkcs8_pem<P>(pem: &str) -> Option<Result<MlDsaSigningKey<P>, Error>>
where
    P: MlDsaParams + AssociatedAlgorithmIdentifier<Params = pkcs8::der::AnyRef<'static>>,
{
    if let Ok(key) = MlDsaSigningKey::<P>::from_pkcs8_pem(pem) {
        return Some(Ok(key));
    }
    let (label, doc) = pkcs8::SecretDocument::from_pem(pem).ok()?;
    if label != "PRIVATE KEY" {
        return None;
    }
    let info = PrivateKeyInfoRef::from_der(doc.as_bytes()).ok()?;
    if info.algorithm.oid != P::ALGORITHM_IDENTIFIER.oid {
        return None;
    }
    if info.algorithm.parameters.is_some() {
        return Some(Err(Error::InvalidKey(
            "ML-DSA PKCS#8 algorithm parameters must be absent".into(),
        )));
    }
    let inner = info.private_key.as_bytes();
    let parse_both = || -> Result<MlDsaSigningKey<P>, Error> {
        let mut reader = SliceReader::new(inner)
            .map_err(|e| Error::InvalidKey(format!("invalid ML-DSA PKCS#8 DER: {e}")))?;
        let key = reader
            .sequence(|seq| {
                let seed_os: &OctetStringRef = seq.decode()?;
                let expanded_os: &OctetStringRef = seq.decode()?;
                Ok((seed_os.as_bytes(), expanded_os.as_bytes()))
            })
            .map_err(|e: pkcs8::der::Error| {
                Error::InvalidKey(format!("invalid ML-DSA PKCS#8 key body: {e}"))
            })?;
        reader
            .finish()
            .map_err(|e| Error::InvalidKey(format!("trailing bytes in ML-DSA PKCS#8: {e}")))?;
        let seed: [u8; 32] = key
            .0
            .try_into()
            .map_err(|_| Error::InvalidKey("ML-DSA seed must be 32 bytes".into()))?;
        let signing = MlDsaSigningKey::<P>::from_seed(&seed.into());
        #[allow(deprecated)]
        if signing.expanded_key().to_expanded().as_slice() != key.1 {
            return Err(Error::InvalidKey(
                "ML-DSA PKCS#8 expandedKey does not match seed".into(),
            ));
        }
        Ok(signing)
    };
    Some(parse_both())
}

/// Parse a private key from PEM (RFC 9881 PKCS#8 for ML-DSA-65 or ML-DSA-44,
/// PKCS#8/SEC1 ECDSA P-384, or PKCS#8 Ed25519) or Nix `name:base64(seed||pk)`.
pub fn parse_private_key_content(content: &str) -> Result<LautSigningKey, Error> {
    let trimmed = content.trim();
    if trimmed.starts_with("-----BEGIN ") {
        if let Some(res) = decode_mldsa_pkcs8_pem::<MlDsa65>(trimmed) {
            return Ok(LautSigningKey::MlDsa65(Box::new(res?)));
        }
        if let Some(res) = decode_mldsa_pkcs8_pem::<MlDsa44>(trimmed) {
            return Ok(LautSigningKey::MlDsa44(Box::new(res?)));
        }
        if let Ok(key) = P384SigningKey::from_pkcs8_pem(trimmed) {
            return Ok(LautSigningKey::EcdsaP384(key));
        }
        if let Ok(secret) = p384::SecretKey::from_sec1_pem(trimmed) {
            return Ok(LautSigningKey::EcdsaP384(P384SigningKey::from(secret)));
        }
        if let Ok(key) = EdSigningKey::from_pkcs8_pem(trimmed) {
            return Ok(LautSigningKey::Ed25519Ph(key));
        }
        return Err(Error::InvalidKey(
            "unsupported PEM private key (expected RFC 9881 PKCS#8 ML-DSA-65/ML-DSA-44, PKCS#8/SEC1 ECDSA P-384, or PKCS#8 Ed25519)"
                .into(),
        ));
    }
    let (snix_key, _verifying) = parse_keypair(trimmed)?;
    Ok(LautSigningKey::Ed25519Ph(snix_key.signing_key().clone()))
}

/// Read and parse a private key file from disk.
pub fn parse_private_key_file(path: &Path) -> Result<LautSigningKey, Error> {
    let content = std::fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.display().to_string(),
        source,
    })?;
    parse_private_key_content(&content)
}

/// Parse a public key spec into `(display_name, key)`.
///
/// Accepts:
/// - Standard SPKI PEM (`-----BEGIN PUBLIC KEY-----`) for ML-DSA-65, ML-DSA-44,
///   ECDSA P-384, or Ed25519.
/// - Tagged `<name>:ml-dsa-65:<base64-spki-der>` or `ml-dsa-65:<base64-spki-der>`.
/// - Tagged `<name>:ml-dsa-44:<base64-spki-der>` or `ml-dsa-44:<base64-spki-der>`.
/// - Tagged `<name>:ecdsa-p384:<base64-spki-der>` or `ecdsa-p384:<base64-spki-der>`.
/// - Tagged `<name>:ed25519:<base64>` / `<name>:ed25519ph:<base64>` (raw 32B or DER SPKI).
/// - Legacy Nix Ed25519 `<name>:<base64-raw-32B>`.
pub fn parse_public_key_spec(spec: &str) -> Result<(String, LautVerifyingKey), Error> {
    let trimmed = spec.trim();
    if trimmed.starts_with("-----BEGIN ") {
        let key = if let Ok(k) = MlDsaVerifyingKey::<MlDsa65>::from_public_key_pem(trimmed) {
            LautVerifyingKey::MlDsa65(Box::new(k))
        } else if let Ok(k) = MlDsaVerifyingKey::<MlDsa44>::from_public_key_pem(trimmed) {
            LautVerifyingKey::MlDsa44(Box::new(k))
        } else if let Ok(k) = P384VerifyingKey::from_public_key_pem(trimmed) {
            LautVerifyingKey::EcdsaP384(k)
        } else if let Ok(k) = EdVerifyingKey::from_public_key_pem(trimmed) {
            LautVerifyingKey::Ed25519Ph(k)
        } else {
            return Err(Error::InvalidKey(
                "unsupported PEM public key (expected RFC 9881 SPKI ML-DSA-65/ML-DSA-44, ECDSA P-384, or Ed25519)"
                    .into(),
            ));
        };
        return Ok((key.algorithm_name().to_owned(), key));
    }

    let parts: Vec<&str> = trimmed.split(':').collect();
    match parts.as_slice() {
        [name, alg, b64] => {
            if name.is_empty() || name.chars().any(char::is_whitespace) {
                return Err(Error::InvalidKey(format!("invalid key name {name:?}")));
            }
            let key = parse_tagged_public_key(alg, b64)?;
            Ok(((*name).to_owned(), key))
        }
        ["ml-dsa-65", b64] => {
            let key = parse_tagged_public_key("ml-dsa-65", b64)?;
            Ok((key.algorithm_name().to_owned(), key))
        }
        ["ml-dsa-44", b64] => {
            let key = parse_tagged_public_key("ml-dsa-44", b64)?;
            Ok((key.algorithm_name().to_owned(), key))
        }
        ["ecdsa-p384", b64] => {
            let key = parse_tagged_public_key("ecdsa-p384", b64)?;
            Ok((key.algorithm_name().to_owned(), key))
        }
        ["ed25519" | "ed25519ph", b64] => {
            let key = parse_tagged_public_key("ed25519ph", b64)?;
            Ok((key.algorithm_name().to_owned(), key))
        }
        _ => {
            let parsed = NixVerifyingKey::parse(trimmed)?;
            Ok((
                parsed.name().to_owned(),
                LautVerifyingKey::Ed25519Ph(*parsed.verifying_key()),
            ))
        }
    }
}

fn parse_tagged_public_key(alg: &str, b64: &str) -> Result<LautVerifyingKey, Error> {
    let bytes = BASE64
        .decode(b64.as_bytes())
        .map_err(|e| Error::InvalidKey(format!("invalid base64: {e}")))?;
    match alg {
        "ml-dsa-65" => {
            let k = MlDsaVerifyingKey::<MlDsa65>::from_public_key_der(&bytes)
                .map_err(|e| Error::InvalidKey(format!("invalid ML-DSA-65 SPKI: {e}")))?;
            Ok(LautVerifyingKey::MlDsa65(Box::new(k)))
        }
        "ml-dsa-44" => {
            let k = MlDsaVerifyingKey::<MlDsa44>::from_public_key_der(&bytes)
                .map_err(|e| Error::InvalidKey(format!("invalid ML-DSA-44 SPKI: {e}")))?;
            Ok(LautVerifyingKey::MlDsa44(Box::new(k)))
        }
        "ecdsa-p384" => {
            let k = P384VerifyingKey::from_public_key_der(&bytes)
                .map_err(|e| Error::InvalidKey(format!("invalid ECDSA P-384 SPKI: {e}")))?;
            Ok(LautVerifyingKey::EcdsaP384(k))
        }
        "ed25519" | "ed25519ph" => {
            if bytes.len() == 32 {
                let raw: [u8; 32] = bytes.try_into().expect("checked length");
                let k = EdVerifyingKey::from_bytes(&raw)
                    .map_err(|e| Error::InvalidKey(format!("invalid Ed25519 key: {e}")))?;
                Ok(LautVerifyingKey::Ed25519Ph(k))
            } else {
                let k = EdVerifyingKey::from_public_key_der(&bytes)
                    .map_err(|e| Error::InvalidKey(format!("invalid Ed25519 SPKI: {e}")))?;
                Ok(LautVerifyingKey::Ed25519Ph(k))
            }
        }
        other => Err(Error::UnsupportedAlgorithm(other.to_owned())),
    }
}

/// Where [`generate_keypair`] puts the public half of the key at `secret`.
pub fn public_key_path(secret: &Path) -> PathBuf {
    let mut p = secret.as_os_str().to_owned();
    p.push(".public");
    p.into()
}

/// Generate a keypair: the secret key at `path` (mode 0600) and its public half
/// at [`public_key_path`] (mode 0644). No-op returning `false` if `path`
/// already exists. The public half is renamed into place first, so an existing
/// secret always has its public half next to it.
///
/// For ML-DSA-65 and ML-DSA-44, writes standard RFC 9881 PKCS#8 private PEM
/// and SPKI public PEM.
pub fn generate_keypair(path: &Path, algorithm: KeyAlgorithm) -> Result<bool, Error> {
    if path.exists() {
        return Ok(false);
    }
    let (secret, public) = match algorithm {
        KeyAlgorithm::MlDsa65 => {
            let mut seed = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut seed);
            let signing = MlDsaSigningKey::<MlDsa65>::from_seed(&seed.into());
            let secret = signing
                .to_pkcs8_pem(Pkcs8LineEnding::LF)
                .map_err(|e| Error::InvalidKey(e.to_string()))?
                .to_string();
            let public = signing
                .verifying_key()
                .to_public_key_pem(Pkcs8LineEnding::LF)
                .map_err(|e| Error::InvalidKey(e.to_string()))?;
            (secret, public)
        }
        KeyAlgorithm::MlDsa44 => {
            let mut seed = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut seed);
            let signing = MlDsaSigningKey::<MlDsa44>::from_seed(&seed.into());
            let secret = signing
                .to_pkcs8_pem(Pkcs8LineEnding::LF)
                .map_err(|e| Error::InvalidKey(e.to_string()))?
                .to_string();
            let public = signing
                .verifying_key()
                .to_public_key_pem(Pkcs8LineEnding::LF)
                .map_err(|e| Error::InvalidKey(e.to_string()))?;
            (secret, public)
        }
        KeyAlgorithm::EcdsaP384 => {
            let signing = P384SigningKey::random(&mut rand::rngs::OsRng);
            let secret = signing
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| Error::InvalidKey(e.to_string()))?
                .to_string();
            let public = LautVerifyingKey::EcdsaP384(*signing.verifying_key())
                .to_spec_string("local")?;
            (secret, public)
        }
        KeyAlgorithm::Ed25519Ph => {
            let mut seed = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut seed);
            let signing = EdSigningKey::from_bytes(&seed);
            nix_keypair_strings("local", &signing)
        }
    };
    write_atomic(&public_key_path(path), 0o644, &public)?;
    write_atomic(path, 0o600, &secret)?;
    Ok(true)
}

/// Deterministic test helper: build an ML-DSA-65 signing key from a 32-byte seed.
pub fn mldsa65_from_seed(seed: [u8; 32]) -> LautSigningKey {
    LautSigningKey::MlDsa65(Box::new(MlDsaSigningKey::<MlDsa65>::from_seed(&seed.into())))
}

/// Deterministic test helper: build an ML-DSA-44 signing key from a 32-byte seed.
pub fn mldsa44_from_seed(seed: [u8; 32]) -> LautSigningKey {
    LautSigningKey::MlDsa44(Box::new(MlDsaSigningKey::<MlDsa44>::from_seed(&seed.into())))
}

/// Nix's `name:base64(seed||pk)` secret and `name:base64(pk)` public key strings.
fn nix_keypair_strings(name: &str, key: &EdSigningKey) -> (String, String) {
    let secret = format!("{name}:{}", BASE64.encode(&key.to_keypair_bytes()));
    let public = NixVerifyingKey::new(name.to_owned(), key.verifying_key()).to_string();
    (secret, public)
}

fn write_atomic(path: &Path, mode: u32, content: &str) -> Result<(), Error> {
    let io_err = |source| Error::Io {
        path: path.display().to_string(),
        source,
    };
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .map_err(io_err)?;
    // `mode()` only applies on creation and is masked by the umask.
    f.set_permissions(Permissions::from_mode(mode))
        .map_err(io_err)?;
    f.write_all(content.as_bytes()).map_err(io_err)?;
    f.sync_all().map_err(io_err)?;
    std::fs::rename(&tmp, path).map_err(io_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SECRET_KEY_LENGTH;
    use pkcs8::der::Encode as _;

    fn nix_format(name: &str, seed: &[u8; SECRET_KEY_LENGTH]) -> String {
        nix_keypair_strings(name, &EdSigningKey::from_bytes(seed)).0
    }

    #[test]
    fn parses_nix_ed25519_keypair() {
        let seed = [7u8; SECRET_KEY_LENGTH];
        let signing = parse_private_key_content(&nix_format("builderA", &seed)).unwrap();
        match signing {
            LautSigningKey::Ed25519Ph(k) => assert_eq!(k.to_bytes(), seed),
            _ => panic!("expected Ed25519Ph"),
        }
    }

    #[test]
    fn parses_pem_ed25519_p384_and_mldsa_keys() {
        let ed = EdSigningKey::from_bytes(&[9u8; 32]);
        let ed_pem = ed.to_pkcs8_pem(LineEnding::LF).unwrap();
        let parsed = parse_private_key_content(&ed_pem).unwrap();
        assert_eq!(
            parsed.verifying_key(),
            LautVerifyingKey::Ed25519Ph(ed.verifying_key())
        );

        let p384 = P384SigningKey::random(&mut rand::rngs::OsRng);
        let p384_pem = p384.to_pkcs8_pem(LineEnding::LF).unwrap();
        let parsed = parse_private_key_content(&p384_pem).unwrap();
        assert_eq!(
            parsed.verifying_key(),
            LautVerifyingKey::EcdsaP384(*p384.verifying_key())
        );

        let pub_pem = p384
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let (name, parsed_pub) = parse_public_key_spec(&pub_pem).unwrap();
        assert_eq!(name, "ecdsa-p384");
        assert_eq!(parsed_pub, LautVerifyingKey::EcdsaP384(*p384.verifying_key()));

        for (sk, expected_name, expected_raw_len, expected_sig_len) in [
            (mldsa65_from_seed([0x65; 32]), "ml-dsa-65", 1952usize, 3309usize),
            (mldsa44_from_seed([0x44; 32]), "ml-dsa-44", 1312usize, 2420usize),
        ] {
            let vk = sk.verifying_key();
            assert!(sk.is_post_quantum());
            assert!(vk.is_post_quantum());
            assert_eq!(vk.algorithm_name(), expected_name);
            assert_eq!(
                vk.raw_mldsa44_bytes().map(|b| b.len()),
                (expected_raw_len == 1312).then_some(1312)
            );

            let spki_pem = vk.to_spki_pem().unwrap();
            assert!(spki_pem.starts_with("-----BEGIN PUBLIC KEY-----"));
            let (name, parsed_pub) = parse_public_key_spec(&spki_pem).unwrap();
            assert_eq!(name, expected_name);
            assert_eq!(parsed_pub, vk);

            let tagged = vk.to_spec_string("builderPQ").unwrap();
            let (tname, tpub) = parse_public_key_spec(&tagged).unwrap();
            assert_eq!(tname, "builderPQ");
            assert_eq!(tpub, vk);

            let sig = sk.sign_mldsa(b"domain-separated msg").unwrap();
            assert_eq!(sig.len(), expected_sig_len);
            vk.verify_mldsa(b"domain-separated msg", &sig).unwrap();
            assert!(vk.verify_mldsa(b"tampered", &sig).is_err());

            // ML-DSA keys cannot be commingled into classical v0.3 PAE signing.
            assert!(sk.sign_pae(b"pae").is_err());
            assert!(vk.verify_pae(b"pae", &sig).is_err());
            assert!(vk.ssh_key_hint().is_err());
        }
    }

    #[test]
    fn parses_rfc9881_both_seed_and_expanded_pkcs8_pem() {
        // OpenSSL 3.5+ writes RFC 9881 `both SEQUENCE { seed, expandedKey }` by default.
        let encode_both = |seed: &[u8], expanded: &[u8]| -> Vec<u8> {
            let seed_der = OctetStringRef::new(seed).unwrap().to_der().unwrap();
            let exp_der = OctetStringRef::new(expanded).unwrap().to_der().unwrap();
            let body = [seed_der, exp_der].concat();
            let header = pkcs8::der::Header::new(
                pkcs8::der::Tag::Sequence,
                pkcs8::der::Length::try_from(body.len()).unwrap(),
            );
            [header.to_der().unwrap(), body].concat()
        };

        let seed = [0x42u8; 32];
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed.into());
        #[allow(deprecated)]
        let expanded = sk.expanded_key().to_expanded();
        let both_der = encode_both(&seed, expanded.as_slice());
        let pki = PrivateKeyInfoRef::new(
            MlDsa65::ALGORITHM_IDENTIFIER,
            OctetStringRef::new(&both_der).unwrap(),
        );
        let pem = pkcs8::SecretDocument::encode_msg(&pki)
            .unwrap()
            .to_pem("PRIVATE KEY", Pkcs8LineEnding::LF)
            .unwrap();
        let parsed = parse_private_key_content(&pem).unwrap();
        assert_eq!(
            parsed.verifying_key(),
            LautVerifyingKey::MlDsa65(Box::new(sk.verifying_key().clone()))
        );

        // Inconsistent seed vs expandedKey MUST be rejected per RFC 9881 Section 6.
        let mut bad_expanded = expanded.as_slice().to_vec();
        bad_expanded[0] ^= 0xff;
        let bad_both = encode_both(&seed, &bad_expanded);
        let bad_pki = PrivateKeyInfoRef::new(
            MlDsa65::ALGORITHM_IDENTIFIER,
            OctetStringRef::new(&bad_both).unwrap(),
        );
        let bad_pem = pkcs8::SecretDocument::encode_msg(&bad_pki)
            .unwrap()
            .to_pem("PRIVATE KEY", Pkcs8LineEnding::LF)
            .unwrap();
        assert!(parse_private_key_content(&bad_pem).is_err());
    }

    #[test]
    fn trims_whitespace() {
        let seed = [3u8; SECRET_KEY_LENGTH];
        let content = format!("\n  {}\n", nix_format("builderB", &seed));
        let signing = parse_private_key_content(&content).unwrap();
        match signing {
            LautSigningKey::Ed25519Ph(k) => assert_eq!(k.to_bytes(), seed),
            _ => panic!("expected Ed25519Ph"),
        }
    }

    #[test]
    fn rejects_missing_colon() {
        let err = parse_private_key_content("no-colon-here").unwrap_err();
        assert!(matches!(
            err,
            Error::NixPrivate(SigningKeyError::MissingSeparator)
        ));
    }

    #[test]
    fn rejects_wrong_length() {
        let short = BASE64.encode(&[1u8; 32]);
        let err = parse_private_key_content(&format!("name:{}", short)).unwrap_err();
        assert!(matches!(
            err,
            Error::NixPrivate(SigningKeyError::InvalidSigningKeyLen(_))
        ));
    }

    #[test]
    fn generated_keypairs_round_trip_for_all_algorithms() {
        for alg in [
            KeyAlgorithm::MlDsa65,
            KeyAlgorithm::MlDsa44,
            KeyAlgorithm::EcdsaP384,
            KeyAlgorithm::Ed25519Ph,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let secret = dir.path().join("local.key");
            assert!(generate_keypair(&secret, alg).unwrap());

            let signing = parse_private_key_file(&secret).unwrap();
            let public_str = std::fs::read_to_string(public_key_path(&secret)).unwrap();
            let (name, public) = parse_public_key_spec(&public_str).unwrap();
            assert_eq!(public, signing.verifying_key());

            if signing.is_post_quantum() {
                assert!(public_str.starts_with("-----BEGIN PUBLIC KEY-----"));
                assert_eq!(name, public.algorithm_name());
                let sig = signing.sign_mldsa(b"test msg").unwrap();
                public.verify_mldsa(b"test msg", &sig).unwrap();
                assert!(public.verify_mldsa(b"wrong msg", &sig).is_err());
            } else {
                assert_eq!(name, "local");
                let sig = signing.sign_pae(b"test pae").unwrap();
                public.verify_pae(b"test pae", &sig).unwrap();
                assert!(public.verify_pae(b"wrong pae", &sig).is_err());
            }

            let mode = std::fs::metadata(&secret).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);

            let before = std::fs::read(&secret).unwrap();
            assert!(!generate_keypair(&secret, alg).unwrap());
            assert_eq!(std::fs::read(&secret).unwrap(), before);
        }
    }
}
