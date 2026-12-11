//! SPKI SHA-256 fingerprints for public keys.
//!
//! `builder.id` in laut's SLSA provenance profile is
//! `urn:laut:builder:sha256:<spki_fingerprint>`, computed over the DER-encoded
//! SubjectPublicKeyInfo of any supported signing key algorithm.

use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

pub const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Encode a raw 32-byte Ed25519 public key as DER SubjectPublicKeyInfo.
pub fn ed25519_spki(public_key: &[u8; 32]) -> Vec<u8> {
    let mut spki = Vec::with_capacity(ED25519_SPKI_PREFIX.len() + 32);
    spki.extend_from_slice(&ED25519_SPKI_PREFIX);
    spki.extend_from_slice(public_key);
    spki
}

/// Lowercase hex SHA-256 digest of a DER-encoded SubjectPublicKeyInfo.
pub fn spki_fingerprint(spki_der: &[u8]) -> String {
    HEXLOWER.encode(&Sha256::digest(spki_der))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_spki_fingerprint_is_64_lowercase_hex() {
        let spki = ed25519_spki(&[0u8; 32]);
        assert_eq!(spki.len(), 44);
        let fp = spki_fingerprint(&spki);
        assert_eq!(fp.len(), 64);
        assert!(fp.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }
}
