//! Declarative trust-model configuration.
//!
//! The trust model is the `trust_model` field of the verify config file (see
//! [`crate::config`]). It deserializes into [`TrustModelSpec`], which is then
//! resolved into a [`TrustModel`] the verifier understands.
//!
//! ## Format
//!
//! ```json
//! { "threshold": 2, "of": [
//!     { "key": "builderA:ecdsa-p384:<base64-spki>" },
//!     { "key": "builderB:Dwxy6SpfvApt2NHfA8luc1Lj6sobZoX99epUTo3im6M=" }
//! ] }
//! ```
//!
//! `key` and `key_legacy` accept any public key format supported by
//! [`laut_sign::keyfiles::parse_public_key_spec`]: tagged ECDSA P-384
//! (`name:ecdsa-p384:<base64-spki>`), tagged Ed25519, SPKI PEM, or legacy Nix
//! Ed25519 (`name:<base64>`).
//! `generated` names the secret key `laut generate-key` created on this host
//! (the only key not known when the config is written); its public half is
//! read at resolution time and it then counts as a plain `key`.
//! [`check_spec`] validates a spec without reading generated keys.

use std::path::PathBuf;

use serde::Deserialize;

use crate::string_interner::{KeyId, StringInterner};
use crate::verifier::TrustModel;
use laut_sign::keyfiles::{self, LautVerifyingKey};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid key {spec:?}: {source}")]
    InvalidKey {
        spec: String,
        #[source]
        source: keyfiles::Error,
    },
    #[error("the same public key appears under two names in the trust model ({first:?} and {second:?})")]
    DuplicateKey { first: String, second: String },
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
/// keys expressed as public-key strings instead of interned [`KeyId`]s.
/// Unknown fields are rejected so e.g. `{key, of}` doesn't silently parse as a
/// single key.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum TrustModelSpec {
    /// A single trusted key.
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

/// A configured trusted verifying key and its display/interner identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    /// Configured identity string (`name:<spki-fingerprint-16>`); derived from
    /// trust configuration, never from unsigned envelope hints.
    pub kid: String,
    pub key: LautVerifyingKey,
}

/// Resolve a [`TrustModelSpec`] into a validated [`TrustModel`], interning
/// each leaf's kid. Also returns one [`TrustedKey`] per distinct key for
/// signature verification.
pub fn resolve_spec(
    spec: &TrustModelSpec,
    interner: &mut StringInterner,
) -> Result<(TrustModel, Vec<TrustedKey>), Error> {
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
) -> Result<(TrustModel, Vec<TrustedKey>), Error> {
    let mut resolver = Resolver {
        interner,
        keys: Vec::new(),
        read_generated,
    };
    let model = resolver.resolve(spec)?;
    model.validate().map_err(Error::Validation)?;
    Ok((model, resolver.keys))
}

struct Resolver<'a> {
    interner: &'a mut StringInterner,
    keys: Vec<TrustedKey>,
    read_generated: bool,
}

impl Resolver<'_> {
    fn resolve(&mut self, spec: &TrustModelSpec) -> Result<TrustModel, Error> {
        Ok(match spec {
            TrustModelSpec::Key { key } => TrustModel::Key(self.resolve_key(key)?),
            TrustModelSpec::KeyLegacy { key_legacy } => {
                TrustModel::KeyLegacy(self.resolve_key(key_legacy)?)
            }
            TrustModelSpec::Generated { generated } if self.read_generated => {
                let path = keyfiles::public_key_path(generated);
                let key = std::fs::read_to_string(&path)
                    .map_err(|source| Error::GeneratedKey { path, source })?;
                TrustModel::Key(self.resolve_key(key.trim())?)
            }
            TrustModelSpec::Generated { generated } => {
                TrustModel::Key(self.interner.key(&format!("generated:{}", generated.display())))
            }
            TrustModelSpec::Threshold { threshold, of } => TrustModel::Threshold(
                *threshold,
                of.iter()
                    .map(|child| self.resolve(child))
                    .collect::<Result<_, _>>()?,
            ),
        })
    }

    /// Parse a public key spec and intern its configured identity. Rejects key
    /// material already used under another name, which `validate()` can't see
    /// because it only compares kids.
    fn resolve_key(&mut self, spec: &str) -> Result<KeyId, Error> {
        let (name, key) = keyfiles::parse_public_key_spec(spec).map_err(|source| Error::InvalidKey {
            spec: spec.to_owned(),
            source,
        })?;
        let fp = key.spki_fingerprint().map_err(|source| Error::InvalidKey {
            spec: spec.to_owned(),
            source,
        })?;
        let kid = format!("{name}:{}", &fp[..16]);
        match self.keys.iter().find(|k| k.key == key) {
            Some(prev) if prev.kid != kid => {
                return Err(Error::DuplicateKey {
                    first: prev.kid.clone(),
                    second: kid,
                });
            }
            Some(_) => {}
            None => self.keys.push(TrustedKey {
                kid: kid.clone(),
                key,
            }),
        }
        Ok(self.interner.key(&kid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::BASE64;
    use ed25519_dalek::SigningKey;
    use laut_sign::keyfiles::KeyAlgorithm;

    fn generated_key(alg: KeyAlgorithm) -> (tempfile::TempDir, PathBuf, String) {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("local.key");
        keyfiles::generate_keypair(&secret, alg).unwrap();
        let public = std::fs::read_to_string(keyfiles::public_key_path(&secret)).unwrap();
        (dir, secret, public)
    }

    fn key_spec(name: &str, seed: &[u8; 32]) -> String {
        let pk = SigningKey::from_bytes(seed).verifying_key().to_bytes();
        format!("{}:{}", name, BASE64.encode(&pk))
    }

    #[test]
    fn single_key_resolves_ed25519_and_p384() {
        let spec = TrustModelSpec::Key {
            key: key_spec("builderA", &[1u8; 32]),
        };
        let (tm, keys) = resolve_spec(&spec, &mut StringInterner::new()).unwrap();
        assert!(matches!(tm, TrustModel::Key(_)));
        assert!(matches!(keys[0].key, LautVerifyingKey::Ed25519Ph(_)));

        let (_dir, _secret, p384_pub) = generated_key(KeyAlgorithm::EcdsaP384);
        let p384_spec = TrustModelSpec::Key { key: p384_pub };
        let (tm, keys) = resolve_spec(&p384_spec, &mut StringInterner::new()).unwrap();
        assert!(matches!(tm, TrustModel::Key(_)));
        assert!(matches!(keys[0].key, LautVerifyingKey::EcdsaP384(_)));
    }

    #[test]
    fn hybrid_threshold_of_ed25519_and_p384_resolves() {
        let (_dir, _secret, p384_pub) = generated_key(KeyAlgorithm::EcdsaP384);
        let spec = TrustModelSpec::Threshold {
            threshold: 2,
            of: vec![
                TrustModelSpec::Key {
                    key: key_spec("a", &[1u8; 32]),
                },
                TrustModelSpec::Key { key: p384_pub },
            ],
        };
        let (tm, keys) = resolve_spec(&spec, &mut StringInterner::new()).unwrap();
        assert_eq!(keys.len(), 2);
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
                    key_legacy: key_spec("cache", &[3u8; 32]),
                },
                TrustModelSpec::Key {
                    key: key_spec("self", &[4u8; 32]),
                },
            ],
        };
        let (tm, _) = resolve_spec(&spec, &mut StringInterner::new()).unwrap();
        assert!(matches!(tm, TrustModel::Threshold(1, _)));
    }

    #[test]
    fn legacy_inside_nested_threshold_rejected() {
        let spec = TrustModelSpec::Threshold {
            threshold: 1,
            of: vec![TrustModelSpec::Threshold {
                threshold: 1,
                of: vec![TrustModelSpec::KeyLegacy {
                    key_legacy: key_spec("cache", &[3u8; 32]),
                }],
            }],
        };
        let err = resolve_spec(&spec, &mut StringInterner::new()).unwrap_err();
        assert!(matches!(err, Error::Validation(_)));
    }

    #[test]
    fn same_key_in_two_leaves_rejected() {
        let nested = TrustModelSpec::Threshold {
            threshold: 2,
            of: vec![
                TrustModelSpec::Key {
                    key: key_spec("a", &[1u8; 32]),
                },
                TrustModelSpec::Threshold {
                    threshold: 1,
                    of: vec![
                        TrustModelSpec::Key {
                            key: key_spec("a", &[1u8; 32]),
                        },
                        TrustModelSpec::Key {
                            key: key_spec("b", &[2u8; 32]),
                        },
                    ],
                },
            ],
        };
        let renamed_legacy = TrustModelSpec::Threshold {
            threshold: 1,
            of: vec![
                TrustModelSpec::KeyLegacy {
                    key_legacy: key_spec("cache", &[1u8; 32]),
                },
                TrustModelSpec::Key {
                    key: key_spec("self", &[1u8; 32]),
                },
            ],
        };
        let (_dir, generated, public) = generated_key(KeyAlgorithm::EcdsaP384);
        let renamed_generated = TrustModelSpec::Threshold {
            threshold: 2,
            of: vec![
                TrustModelSpec::Key {
                    key: public.replacen("local", "a", 1),
                },
                TrustModelSpec::Generated { generated },
            ],
        };
        let err = resolve_spec(&nested, &mut StringInterner::new()).unwrap_err();
        assert!(matches!(err, Error::Validation(_)), "{err}");
        for spec in [renamed_legacy, renamed_generated] {
            let err = resolve_spec(&spec, &mut StringInterner::new()).unwrap_err();
            assert!(matches!(err, Error::DuplicateKey { .. }), "{err}");
        }
    }

    #[test]
    fn same_key_as_legacy_and_key_resolves() {
        let spec = TrustModelSpec::Threshold {
            threshold: 1,
            of: vec![
                TrustModelSpec::KeyLegacy {
                    key_legacy: key_spec("cache", &[1u8; 32]),
                },
                TrustModelSpec::Threshold {
                    threshold: 2,
                    of: vec![
                        TrustModelSpec::Key {
                            key: key_spec("cache", &[1u8; 32]),
                        },
                        TrustModelSpec::Key {
                            key: key_spec("b", &[2u8; 32]),
                        },
                    ],
                },
            ],
        };
        let (_, keys) = resolve_spec(&spec, &mut StringInterner::new()).unwrap();
        assert_eq!(keys.len(), 2);
    }

    #[test]
    fn more_than_64_keys_rejected() {
        let spec = TrustModelSpec::Threshold {
            threshold: 1,
            of: (0..65u8)
                .map(|i| TrustModelSpec::Key {
                    key: key_spec(&format!("k{i}"), &[i; 32]),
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
            "a:unknown-alg:AAAA",
        ] {
            let spec = TrustModelSpec::Key {
                key: bad.to_owned(),
            };
            let err = resolve_spec(&spec, &mut StringInterner::new()).unwrap_err();
            assert!(matches!(err, Error::InvalidKey { .. }), "{bad}: {err}");
        }
    }

    #[test]
    fn check_spec_skips_generated_keys() {
        let spec = TrustModelSpec::Threshold {
            threshold: 2,
            of: vec![
                TrustModelSpec::Key {
                    key: key_spec("a", &[1u8; 32]),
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
    fn generated_resolves_like_key() {
        let (_dir, generated, public) = generated_key(KeyAlgorithm::EcdsaP384);
        let (_, generated_keys) =
            resolve_spec(&TrustModelSpec::Generated { generated }, &mut StringInterner::new())
                .unwrap();
        let (_, inline_keys) =
            resolve_spec(&TrustModelSpec::Key { key: public }, &mut StringInterner::new()).unwrap();
        assert_eq!(generated_keys, inline_keys);
    }

    #[test]
    fn serde_rejects_unknown_fields() {
        let json = r#"{"key":"a:diZIhvLSthXHFH+qz5dY/Fegz/u7Z+8aMekjrabc+fI=","of":[]}"#;
        assert!(serde_json::from_str::<TrustModelSpec>(json).is_err());
    }
}
