//! Algorithm-typed signing and verifying keys, keyfile parsing, and generation.
//!
//! Supports:
//! - **ECDSA P-384 (SHA-384)** — PKCS#8 / SEC1 PEM private keys; SPKI PEM or
//!   `[name:]ecdsa-p384:<base64-spki-der>` public keys.
//! - **Ed25519ph (SHA-512)** — PKCS#8 PEM or legacy Nix `name:<base64>` private
//!   keys; SPKI PEM, `name:ed25519[ph]:<base64>`, or legacy Nix `name:<base64>`
//!   public keys.
//!
//! Dispatch is always driven by the configured key type, never by untrusted
//! wire headers.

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
use nix_compat::narinfo::{SigningKeyError, VerifyingKey as NixVerifyingKey, VerifyingKeyError, parse_keypair};
use p384::ecdsa::{
    DerSignature as P384DerSignature, SigningKey as P384SigningKey,
    VerifyingKey as P384VerifyingKey,
    signature::{Signer as _, Verifier as _},
};
use p384::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _, LineEnding};
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};

use crate::thumbprint;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    EcdsaP384,
    Ed25519Ph,
}

impl FromStr for KeyAlgorithm {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ecdsa-p384" | "p384" => Ok(Self::EcdsaP384),
            "ed25519" | "ed25519ph" => Ok(Self::Ed25519Ph),
            other => Err(format!(
                "unsupported key algorithm {other:?} (expected 'ecdsa-p384' or 'ed25519')"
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
    Ed25519Ph(EdSigningKey),
    EcdsaP384(P384SigningKey),
}

impl std::fmt::Debug for LautSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ed25519Ph(_) => f.write_str("LautSigningKey::Ed25519Ph(..)"),
            Self::EcdsaP384(_) => f.write_str("LautSigningKey::EcdsaP384(..)"),
        }
    }
}

/// Algorithm-typed verifying key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LautVerifyingKey {
    Ed25519Ph(EdVerifyingKey),
    EcdsaP384(P384VerifyingKey),
}

impl LautSigningKey {
    pub fn verifying_key(&self) -> LautVerifyingKey {
        match self {
            Self::Ed25519Ph(k) => LautVerifyingKey::Ed25519Ph(k.verifying_key()),
            Self::EcdsaP384(k) => LautVerifyingKey::EcdsaP384(*k.verifying_key()),
        }
    }

    /// Sign DSSE Pre-Authentication Encoding bytes using this key's algorithm.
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
        }
    }
}

impl LautVerifyingKey {
    pub fn algorithm_name(&self) -> &'static str {
        match self {
            Self::Ed25519Ph(_) => "ed25519ph",
            Self::EcdsaP384(_) => "ecdsa-p384",
        }
    }

    /// DER-encoded SubjectPublicKeyInfo.
    pub fn spki_der(&self) -> Result<Vec<u8>, Error> {
        match self {
            Self::Ed25519Ph(k) => Ok(thumbprint::ed25519_spki(k.as_bytes())),
            Self::EcdsaP384(k) => Ok(k
                .to_public_key_der()
                .map_err(|e| Error::InvalidKey(e.to_string()))?
                .as_bytes()
                .to_vec()),
        }
    }

    /// Lowercase hex SHA-256 of DER SubjectPublicKeyInfo.
    pub fn spki_fingerprint(&self) -> Result<String, Error> {
        Ok(thumbprint::spki_fingerprint(&self.spki_der()?))
    }

    /// SLSA `runDetails.builder.id` derived from the verifying key's SPKI.
    pub fn builder_id(&self) -> Result<String, Error> {
        Ok(format!("urn:laut:builder:sha256:{}", self.spki_fingerprint()?))
    }

    /// Match `go-securesystemslib`'s `dsse.SHA256KeyID` (`ssh.FingerprintSHA256`).
    /// This is only an unauthenticated routing hint; authority comes from the
    /// configured verifying key.
    pub fn ssh_key_hint(&self) -> String {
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
        };
        format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(ssh_wire))
        )
    }

    /// Verify a DSSE signature over `pae` using this key's algorithm.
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
        }
    }

    /// Format as a single-line string accepted by [`parse_public_key_spec`].
    pub fn to_spec_string(&self, name: &str) -> Result<String, Error> {
        match self {
            Self::Ed25519Ph(k) => Ok(NixVerifyingKey::new(name.to_owned(), *k).to_string()),
            Self::EcdsaP384(_) => Ok(format!("{name}:ecdsa-p384:{}", BASE64.encode(&self.spki_der()?))),
        }
    }
}

/// Parse a private key from PEM (PKCS#8 for Ed25519 or ECDSA P-384, or SEC1 EC
/// PEM for P-384) or Nix `name:base64(seed||pk)` format.
pub fn parse_private_key_content(content: &str) -> Result<LautSigningKey, Error> {
    let trimmed = content.trim();
    if trimmed.starts_with("-----BEGIN ") {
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
            "unsupported PEM private key (expected PKCS#8/SEC1 ECDSA P-384 or PKCS#8 Ed25519)"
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
/// - Standard SPKI PEM (`-----BEGIN PUBLIC KEY-----`) for ECDSA P-384 or Ed25519.
/// - Tagged `<name>:ecdsa-p384:<base64-spki-der>` or `ecdsa-p384:<base64-spki-der>`.
/// - Tagged `<name>:ed25519:<base64>` / `<name>:ed25519ph:<base64>` (raw 32B or DER SPKI).
/// - Legacy Nix Ed25519 `<name>:<base64-raw-32B>`.
pub fn parse_public_key_spec(spec: &str) -> Result<(String, LautVerifyingKey), Error> {
    let trimmed = spec.trim();
    if trimmed.starts_with("-----BEGIN ") {
        let key = if let Ok(k) = P384VerifyingKey::from_public_key_pem(trimmed) {
            LautVerifyingKey::EcdsaP384(k)
        } else if let Ok(k) = EdVerifyingKey::from_public_key_pem(trimmed) {
            LautVerifyingKey::Ed25519Ph(k)
        } else {
            return Err(Error::InvalidKey(
                "unsupported PEM public key (expected SPKI ECDSA P-384 or Ed25519)".into(),
            ));
        };
        let name = format!("{}:{}", key.algorithm_name(), &key.spki_fingerprint()?[..16]);
        return Ok((name, key));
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
        ["ecdsa-p384", b64] => {
            let key = parse_tagged_public_key("ecdsa-p384", b64)?;
            let name = format!("ecdsa-p384:{}", &key.spki_fingerprint()?[..16]);
            Ok((name, key))
        }
        ["ed25519" | "ed25519ph", b64] => {
            let key = parse_tagged_public_key("ed25519ph", b64)?;
            let name = format!("ed25519ph:{}", &key.spki_fingerprint()?[..16]);
            Ok((name, key))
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

/// Generate a keypair named `local`: the secret key at `path` (mode 0600) and
/// its public half at [`public_key_path`] (mode 0644). No-op returning `false`
/// if `path` already exists. The public half is renamed into place first, so
/// an existing secret always has its public half next to it.
pub fn generate_keypair(path: &Path, algorithm: KeyAlgorithm) -> Result<bool, Error> {
    if path.exists() {
        return Ok(false);
    }
    let (secret, public) = match algorithm {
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
    fn parses_pem_ed25519_and_p384_keys() {
        let ed = EdSigningKey::from_bytes(&[9u8; 32]);
        let ed_pem = ed.to_pkcs8_pem(LineEnding::LF).unwrap();
        let parsed = parse_private_key_content(&ed_pem).unwrap();
        assert_eq!(parsed.verifying_key(), LautVerifyingKey::Ed25519Ph(ed.verifying_key()));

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
        let (_name, parsed_pub) = parse_public_key_spec(&pub_pem).unwrap();
        assert_eq!(parsed_pub, LautVerifyingKey::EcdsaP384(*p384.verifying_key()));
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
    fn generated_p384_and_ed25519_keypairs_round_trip() {
        for alg in [KeyAlgorithm::EcdsaP384, KeyAlgorithm::Ed25519Ph] {
            let dir = tempfile::tempdir().unwrap();
            let secret = dir.path().join("local.key");
            assert!(generate_keypair(&secret, alg).unwrap());

            let signing = parse_private_key_file(&secret).unwrap();
            let public_str = std::fs::read_to_string(public_key_path(&secret)).unwrap();
            let (name, public) = parse_public_key_spec(&public_str).unwrap();
            assert_eq!(name, "local");
            assert_eq!(public, signing.verifying_key());

            let sig = signing.sign_pae(b"test pae").unwrap();
            public.verify_pae(b"test pae", &sig).unwrap();
            assert!(public.verify_pae(b"wrong pae", &sig).is_err());

            let mode = std::fs::metadata(&secret).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);

            let before = std::fs::read(&secret).unwrap();
            assert!(!generate_keypair(&secret, alg).unwrap());
            assert_eq!(std::fs::read(&secret).unwrap(), before);
        }
    }
}
