//! ML-DSA-65 key files: RFC 9881 seed-only PKCS#8 and SPKI in PEM.
use std::fs::{OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ml_dsa::{Keypair, MlDsa65};
use pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rand::RngCore;
use sha2::{Digest, Sha256};

pub type SigningKey = ml_dsa::SigningKey<MlDsa65>;
pub type VerifyingKey = ml_dsa::VerifyingKey<MlDsa65>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("failed to read key file {path:?}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("expected an ML-DSA-65 seed-only PKCS#8 private key: {0}")]
    Private(#[from] pkcs8::Error),
    #[error("ML-DSA-65 SPKI public key: {0}")]
    Public(#[from] pkcs8::spki::Error),
}

pub fn parse_public_key(content: &str) -> Result<VerifyingKey, Error> {
    Ok(VerifyingKey::from_public_key_pem(content.trim())?)
}

pub fn key_id(key: &VerifyingKey) -> Result<String, Error> {
    let hash = Sha256::digest(key.to_public_key_der()?.as_bytes());
    Ok(format!("sha256:{}", data_encoding::HEXLOWER.encode(&hash)))
}

pub fn builder_id(key: &VerifyingKey) -> Result<String, Error> {
    Ok(format!("urn:laut:builder:{}", key_id(key)?))
}

pub fn parse_private_key_file(path: &Path) -> Result<SigningKey, Error> {
    let content = std::fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok(SigningKey::from_pkcs8_pem(content.trim())?)
}

/// Where [`generate_keypair`] puts the public half of the key at `secret`.
pub fn public_key_path(secret: &Path) -> PathBuf {
    let mut p = secret.as_os_str().to_owned();
    p.push(".public");
    p.into()
}

/// Generate an ML-DSA-65 keypair: the secret key at `path`
/// (mode 0600) and its public half at [`public_key_path`] (mode 0644). No-op
/// returning `false` if `path` already exists. The public half is renamed
/// into place first, so an existing secret always has its public half next
/// to it.
pub fn generate_keypair(path: &Path) -> Result<bool, Error> {
    if path.exists() {
        return Ok(false);
    }
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let key = SigningKey::from_seed(&seed.into());
    let secret = key.to_pkcs8_pem(LineEnding::LF)?;
    let public = key.verifying_key().to_public_key_pem(LineEnding::LF)?;
    write_atomic(&public_key_path(path), 0o644, &public)?;
    write_atomic(path, 0o600, &secret)?;
    Ok(true)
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
    #[test]
    fn generated_keys_match_and_are_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        assert!(generate_keypair(&path).unwrap());
        let public =
            parse_public_key(&std::fs::read_to_string(public_key_path(&path)).unwrap()).unwrap();
        assert!(!generate_keypair(&path).unwrap());
        assert_eq!(
            parse_private_key_file(&path).unwrap().verifying_key(),
            public
        );
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
}
