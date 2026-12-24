//! Declarative trust-model configuration.
//!
//! The trust model is the `trust_model` field of the verify config file (see
//! [`crate::config`]). It deserializes into [`TrustModelSpec`], which is then
//! resolved into a [`TrustModel`] the verifier understands.
//! [`check_spec`] validates a spec without reading generated keys.

use std::path::PathBuf;

use nix_compat::narinfo::VerifyingKey;
use serde::Deserialize;

use crate::string_interner::{KeyId, StringInterner};
use crate::verifier::TrustModel;
use laut_sign::keyfiles;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid key {spec:?} (expected 'ML-DSA-65 SPKI PEM'): {source}")]
    InvalidKey {
        spec: String,
        #[source]
        source: keyfiles::Error,
    },
    #[error("invalid Nix Ed25519 public key (expected 'name:base64'): {0}")]
    InvalidLegacyKey(#[from] nix_compat::narinfo::VerifyingKeyError),
    #[error("trust model validation: {0}")]
    Validation(String),
    #[error("reading generated public key {path:?}: {source}")]
    GeneratedKey {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// A declarative trust-model spec, isomorphic to [`TrustModel`] but with
/// keys expressed as strings instead of interned
/// [`KeyId`]s. Unknown fields are rejected so e.g. `{key, of}` doesn't
/// silently parse as a single key.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum TrustModelSpec {
    /// A single trusted key. `key` is `ML-DSA-65 SPKI PEM`.
    Key { key: String },
    /// A single legacy trusted key. Only allowed as a direct child of a
    /// top-level `Threshold { threshold: 1, ... }`.
    KeyLegacy { key_legacy: String },
    /// The key `laut generate-key` generated at this secret-key path. Only
    /// its public half is read.
    Generated { generated: PathBuf },
    /// A threshold of sub-models. `threshold` of the `of` children must be
    /// satisfied.
    Threshold {
        threshold: usize,
        of: Vec<TrustModelSpec>,
    },
}

/// A key signatures are accepted from.
#[derive(Debug, Clone, PartialEq)]
pub struct TrustedKey {
    /// SPKI fingerprint derived from this configured key.
    pub kid: String,
    pub key: keyfiles::VerifyingKey,
}

#[derive(Debug, Default, PartialEq)]
pub struct TrustedKeys {
    pub dsse: Vec<TrustedKey>,
    pub legacy: Vec<(KeyId, VerifyingKey)>,
}

/// Resolve a [`TrustModelSpec`] into a validated [`TrustModel`], interning
/// each leaf's kid and separating DSSE keys from Nix cache keys.
pub fn resolve_spec(
    spec: &TrustModelSpec,
    interner: &mut StringInterner,
) -> Result<(TrustModel, TrustedKeys), Error> {
    resolve_validated(spec, interner, true)
}

/// Validate `spec` like [`resolve_spec`] but without reading generated keys,
/// which may not exist yet (e.g. in a Nix build sandbox). Each `generated`
/// leaf stands in as a placeholder key identified by its path.
pub fn check_spec(spec: &TrustModelSpec) -> Result<(), Error> {
    resolve_validated(spec, &mut StringInterner::new(), false).map(|_| ())
}

fn resolve_validated(
    spec: &TrustModelSpec,
    interner: &mut StringInterner,
    read_generated: bool,
) -> Result<(TrustModel, TrustedKeys), Error> {
    let mut resolver = Resolver {
        interner,
        keys: TrustedKeys::default(),
        read_generated,
    };
    let model = resolver.resolve(spec)?;
    model.validate().map_err(Error::Validation)?;
    Ok((model, resolver.keys))
}

struct Resolver<'a> {
    interner: &'a mut StringInterner,
    keys: TrustedKeys,
    read_generated: bool,
}

impl Resolver<'_> {
    fn resolve(&mut self, spec: &TrustModelSpec) -> Result<TrustModel, Error> {
        Ok(match spec {
            TrustModelSpec::Key { key } => TrustModel::Key(self.resolve_key(key)?),
            TrustModelSpec::KeyLegacy { key_legacy } => {
                let key = VerifyingKey::parse(key_legacy.trim())?;
                // Nix key names are aliases. Count the same key material only once,
                // and keep it out of the DSSE verification key set.
                let material = data_encoding::BASE64.encode(key.verifying_key().as_bytes());
                let id = self.interner.key(&format!("ed25519:{material}"));
                self.keys.legacy.push((id, key));
                TrustModel::KeyLegacy(id)
            }
            TrustModelSpec::Generated { generated } if self.read_generated => {
                let path = keyfiles::public_key_path(generated);
                let key = std::fs::read_to_string(&path)
                    .map_err(|source| Error::GeneratedKey { path, source })?;
                TrustModel::Key(self.resolve_key(key.trim())?)
            }
            TrustModelSpec::Generated { generated } => TrustModel::Key(
                self.interner
                    .key(&format!("generated:{}", generated.display())),
            ),
            TrustModelSpec::Threshold { threshold, of } => TrustModel::Threshold(
                *threshold,
                of.iter()
                    .map(|child| self.resolve(child))
                    .collect::<Result<_, _>>()?,
            ),
        })
    }

    fn resolve_key(&mut self, spec: &str) -> Result<KeyId, Error> {
        let invalid = |source| Error::InvalidKey {
            spec: spec.to_owned(),
            source,
        };
        let key = keyfiles::parse_public_key(spec).map_err(invalid)?;
        let kid = keyfiles::key_id(&key).map_err(invalid)?;
        if !self.keys.dsse.iter().any(|k| k.kid == kid) {
            self.keys.dsse.push(TrustedKey {
                kid: kid.clone(),
                key,
            });
        }
        Ok(self.interner.key(&kid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `laut generate-key` key in a tempdir: (dir guard, secret path,
    /// public PEM).
    fn generated_key() -> (tempfile::TempDir, PathBuf, String) {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("local.key");
        keyfiles::generate_keypair(&secret).unwrap();
        let public = std::fs::read_to_string(keyfiles::public_key_path(&secret)).unwrap();
        (dir, secret, public)
    }

    const NIX_KEY: &str = "builderA:diZIhvLSthXHFH+qz5dY/Fegz/u7Z+8aMekjrabc+fI=";

    fn key_spec(seed: &[u8; 32]) -> String {
        use ml_dsa::Keypair;
        use pkcs8::EncodePublicKey;
        keyfiles::SigningKey::from_seed(&(*seed).into())
            .verifying_key()
            .to_public_key_pem(pkcs8::LineEnding::LF)
            .unwrap()
    }
    #[test]
    fn single_key_resolves() {
        let spec = TrustModelSpec::Key {
            key: key_spec(&[1u8; 32]),
        };
        let (tm, _) = resolve_spec(&spec, &mut StringInterner::new()).unwrap();
        assert!(matches!(tm, TrustModel::Key(_)));
    }

    #[test]
    fn threshold_of_two_resolves() {
        let spec = TrustModelSpec::Threshold {
            threshold: 2,
            of: vec![
                TrustModelSpec::Key {
                    key: key_spec(&[1u8; 32]),
                },
                TrustModelSpec::Key {
                    key: key_spec(&[2u8; 32]),
                },
            ],
        };
        let (tm, _) = resolve_spec(&spec, &mut StringInterner::new()).unwrap();
        match tm {
            TrustModel::Threshold(t, children) => {
                assert_eq!(t, 2);
                assert_eq!(children.len(), 2);
            }
            _ => panic!("expected Threshold"),
        }
    }

    #[test]
    fn legacy_at_top_level_threshold_one_ok() {
        let spec = TrustModelSpec::Threshold {
            threshold: 1,
            of: vec![
                TrustModelSpec::KeyLegacy {
                    key_legacy: NIX_KEY.into(),
                },
                TrustModelSpec::Key {
                    key: key_spec(&[4u8; 32]),
                },
            ],
        };
        let (tm, keys) = resolve_spec(&spec, &mut StringInterner::new()).unwrap();
        assert!(matches!(tm, TrustModel::Threshold(1, _)));
        assert_eq!(keys.dsse.len(), 1);
        assert_eq!(keys.legacy.len(), 1);
    }

    #[test]
    fn legacy_inside_nested_threshold_rejected() {
        let spec = TrustModelSpec::Threshold {
            threshold: 1,
            of: vec![TrustModelSpec::Threshold {
                threshold: 1,
                of: vec![TrustModelSpec::KeyLegacy {
                    key_legacy: NIX_KEY.into(),
                }],
            }],
        };
        let err = resolve_spec(&spec, &mut StringInterner::new()).unwrap_err();
        assert!(matches!(err, Error::Validation(_)));
    }

    /// A key may not appear in two leaves of the same kind (otherwise one
    /// signature could light several leaves at once),
    /// whether it comes inline, as legacy, or generated.
    #[test]
    fn same_key_in_two_leaves_rejected() {
        let nested = TrustModelSpec::Threshold {
            threshold: 2,
            of: vec![
                TrustModelSpec::Key {
                    key: key_spec(&[1u8; 32]),
                },
                TrustModelSpec::Threshold {
                    threshold: 1,
                    of: vec![
                        TrustModelSpec::Key {
                            key: key_spec(&[1u8; 32]),
                        },
                        TrustModelSpec::Key {
                            key: key_spec(&[2u8; 32]),
                        },
                    ],
                },
            ],
        };
        let (_dir, generated, public) = generated_key();
        let inline_and_generated = TrustModelSpec::Threshold {
            threshold: 2,
            of: vec![
                TrustModelSpec::Key { key: public },
                TrustModelSpec::Generated { generated },
            ],
        };
        for spec in [nested, inline_and_generated] {
            let err = resolve_spec(&spec, &mut StringInterner::new()).unwrap_err();
            assert!(matches!(err, Error::Validation(_)), "{err}");
        }
    }

    #[test]
    fn legacy_rejects_laut_keys_and_duplicate_nix_key_aliases() {
        let legacy = |key_legacy| TrustModelSpec::KeyLegacy { key_legacy };
        let check_pair = |second| {
            check_spec(&TrustModelSpec::Threshold {
                threshold: 1,
                of: vec![legacy(NIX_KEY.into()), legacy(second)],
            })
        };
        assert!(matches!(
            check_pair(key_spec(&[1; 32])),
            Err(Error::InvalidLegacyKey(_))
        ));
        assert!(matches!(
            check_pair(NIX_KEY.replace("builderA", "alias")),
            Err(Error::Validation(_))
        ));
    }

    /// Signer sets are u64 bitmasks in the verifier.
    #[test]
    fn more_than_64_keys_rejected() {
        let spec = TrustModelSpec::Threshold {
            threshold: 1,
            of: (0..65u8)
                .map(|i| TrustModelSpec::Key {
                    key: key_spec(&[i; 32]),
                })
                .collect(),
        };
        let err = resolve_spec(&spec, &mut StringInterner::new()).unwrap_err();
        assert!(matches!(err, Error::Validation(_)), "{err}");
    }

    #[test]
    fn rejects_bad_key_format() {
        for bad in [
            "no-colon",
            "a:short",
            "bad name:diZIhvLSthXHFH+qz5dY/Fegz/u7Z+8aMekjrabc+fI=",
        ] {
            let spec = TrustModelSpec::Key {
                key: bad.to_owned(),
            };
            let err = resolve_spec(&spec, &mut StringInterner::new()).unwrap_err();
            assert!(matches!(err, Error::InvalidKey { .. }), "{bad}: {err}");
        }
    }

    /// `check_spec` runs where generated keys don't exist yet (Nix build
    /// sandbox).
    #[test]
    fn check_spec_skips_generated_keys() {
        let spec = TrustModelSpec::Threshold {
            threshold: 2,
            of: vec![
                TrustModelSpec::Key {
                    key: key_spec(&[1u8; 32]),
                },
                TrustModelSpec::Generated {
                    generated: "/nonexistent/local.key".into(),
                },
            ],
        };
        check_spec(&spec).unwrap();
        let err = resolve_spec(&spec, &mut StringInterner::new()).unwrap_err();
        assert!(matches!(err, Error::GeneratedKey { .. }));
    }

    #[test]
    fn serde_key_from_json() {
        let json = r#"{"key":"<ML-DSA-65 public key PEM>"}"#;
        let spec: TrustModelSpec = serde_json::from_str(json).unwrap();
        assert!(matches!(spec, TrustModelSpec::Key { .. }));
    }

    #[test]
    fn serde_threshold_from_json() {
        let json = r#"{"threshold":2,"of":[{"key":"<ML-DSA-65 public key PEM>"},{"key":"<ML-DSA-65 public key PEM>"}]}"#;
        let spec: TrustModelSpec = serde_json::from_str(json).unwrap();
        assert!(matches!(
            spec,
            TrustModelSpec::Threshold { threshold: 2, .. }
        ));
    }

    #[test]
    fn serde_legacy_from_json() {
        let json = r#"{"key_legacy":"<ML-DSA-65 public key PEM>"}"#;
        let spec: TrustModelSpec = serde_json::from_str(json).unwrap();
        assert!(matches!(spec, TrustModelSpec::KeyLegacy { .. }));
    }

    #[test]
    fn generated_resolves_like_key() {
        let (_dir, generated, public) = generated_key();
        let (_, generated_keys) = resolve_spec(
            &TrustModelSpec::Generated { generated },
            &mut StringInterner::new(),
        )
        .unwrap();
        let (_, inline_keys) = resolve_spec(
            &TrustModelSpec::Key { key: public },
            &mut StringInterner::new(),
        )
        .unwrap();
        assert_eq!(generated_keys, inline_keys);
    }

    #[test]
    fn serde_rejects_unknown_fields() {
        let json = r#"{"key":"<ML-DSA-65 public key PEM>","of":[]}"#;
        assert!(serde_json::from_str::<TrustModelSpec>(json).is_err());
    }
}
