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
//!     { "key": "builderA:diZIhvLSthXHFH+qz5dY/Fegz/u7Z+8aMekjrabc+fI=" },
//!     { "key": "builderB:Dwxy6SpfvApt2NHfA8luc1Lj6sobZoX99epUTo3im6M=" }
//! ] }
//! ```
//!
//! `key` and `key_legacy` carry `name:base64-public-key` strings (the same
//! format Nix uses for `trusted-public-keys`). The resolver decodes the
//! public key, computes the JWK thumbprint, and builds the `kid =
//! name:thumbprint16` that signers put in the JWS header.
//! `generated` names the secret key `laut generate-key` created on this host
//! (the only key not known when the config is written); its public half is
//! read at resolution time and it then counts as a plain `key`.
//! [`check_spec`] validates a spec without reading generated keys.

use std::path::PathBuf;

use nix_compat::narinfo::{VerifyingKey, VerifyingKeyError};
use serde::Deserialize;

use crate::string_interner::{KeyId, StringInterner};
use crate::verifier::TrustModel;
use laut_sign::{keyfiles, thumbprint};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid key {spec:?} (expected 'name:base64-public-key'): {source}")]
    InvalidKey {
        spec: String,
        #[source]
        source: VerifyingKeyError,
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
/// keys expressed as `name:base64-public-key` strings instead of interned
/// [`KeyId`]s. Unknown fields are rejected so e.g. `{key, of}` doesn't
/// silently parse as a single key.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum TrustModelSpec {
    /// A single trusted key. `key` is `name:base64-public-key`.
    Key {
        key: String,
    },
    /// A single legacy trusted key. Only allowed as a direct child of a
    /// top-level `Threshold { threshold: 1, ... }`.
    KeyLegacy {
        key_legacy: String,
    },
    /// The key `laut generate-key` generated at this secret-key path. Only
    /// its public half is read.
    Generated {
        generated: PathBuf,
    },
    /// A threshold of sub-models. `threshold` of the `of` children must be
    /// satisfied.
    Threshold {
        threshold: usize,
        of: Vec<TrustModelSpec>,
    },
}

/// A key signatures are accepted from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    /// `name:thumbprint16`; a signature's header `kid` must equal it exactly.
    pub kid: String,
    pub key: ed25519_dalek::VerifyingKey,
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
    let mut resolver = Resolver { interner, keys: Vec::new(), read_generated };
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

    /// Parse `name:base64-public-key` and intern its kid. Rejects key
    /// material already used under another name, which `validate()` can't
    /// see because it only compares kids. `validate()` rejects a kid repeated
    /// in leaves of the same kind.
    fn resolve_key(&mut self, spec: &str) -> Result<KeyId, Error> {
        let parsed = VerifyingKey::parse(spec).map_err(|source| Error::InvalidKey {
            spec: spec.to_owned(),
            source,
        })?;
        let key = *parsed.verifying_key();
        let kid = thumbprint::kid(parsed.name(), key.as_bytes());
        match self.keys.iter().find(|k| k.key == key) {
            Some(prev) if prev.kid != kid => {
                return Err(Error::DuplicateKey { first: prev.kid.clone(), second: kid });
            }
            Some(_) => {}
            None => self.keys.push(TrustedKey { kid: kid.clone(), key }),
        }
        Ok(self.interner.key(&kid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::BASE64;
    use ed25519_dalek::SigningKey;

    /// A `laut generate-key` key in a tempdir: (dir guard, secret path,
    /// public `name:base64`).
    fn generated_key() -> (tempfile::TempDir, PathBuf, String) {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("local.key");
        keyfiles::generate_keypair(&secret).unwrap();
        let public = std::fs::read_to_string(keyfiles::public_key_path(&secret)).unwrap();
        (dir, secret, public)
    }

    fn key_spec(name: &str, seed: &[u8; 32]) -> String {
        let pk = SigningKey::from_bytes(seed).verifying_key().to_bytes();
        format!("{}:{}", name, BASE64.encode(&pk))
    }

    #[test]
    fn single_key_resolves() {
        let spec = TrustModelSpec::Key {
            key: key_spec("builderA", &[1u8; 32]),
        };
        let (tm, _) = resolve_spec(&spec, &mut StringInterner::new()).unwrap();
        assert!(matches!(tm, TrustModel::Key(_)));
    }

    #[test]
    fn threshold_of_two_resolves() {
        let spec = TrustModelSpec::Threshold {
            threshold: 2,
            of: vec![
                TrustModelSpec::Key { key: key_spec("a", &[1u8; 32]) },
                TrustModelSpec::Key { key: key_spec("b", &[2u8; 32]) },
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
                TrustModelSpec::KeyLegacy { key_legacy: key_spec("cache", &[3u8; 32]) },
                TrustModelSpec::Key { key: key_spec("self", &[4u8; 32]) },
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
                of: vec![TrustModelSpec::KeyLegacy { key_legacy: key_spec("cache", &[3u8; 32]) }],
            }],
        };
        let err = resolve_spec(&spec, &mut StringInterner::new()).unwrap_err();
        assert!(matches!(err, Error::Validation(_)));
    }

    /// A key may not appear in two leaves of the same kind (otherwise one
    /// signature could light several leaves at once), nor under two names,
    /// whether it comes inline, as legacy, or generated.
    #[test]
    fn same_key_in_two_leaves_rejected() {
        let nested = TrustModelSpec::Threshold {
            threshold: 2,
            of: vec![
                TrustModelSpec::Key { key: key_spec("a", &[1u8; 32]) },
                TrustModelSpec::Threshold {
                    threshold: 1,
                    of: vec![
                        TrustModelSpec::Key { key: key_spec("a", &[1u8; 32]) },
                        TrustModelSpec::Key { key: key_spec("b", &[2u8; 32]) },
                    ],
                },
            ],
        };
        let renamed_legacy = TrustModelSpec::Threshold {
            threshold: 1,
            of: vec![
                TrustModelSpec::KeyLegacy { key_legacy: key_spec("cache", &[1u8; 32]) },
                TrustModelSpec::Key { key: key_spec("self", &[1u8; 32]) },
            ],
        };
        let (_dir, generated, public) = generated_key();
        let renamed_generated = TrustModelSpec::Threshold {
            threshold: 2,
            of: vec![
                TrustModelSpec::Key { key: public.replacen("local", "a", 1) },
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

    /// A signer migrating from legacy to laut trust keeps its key: one
    /// `key_legacy` and one `key` leaf with the same name resolve to one
    /// trusted key.
    #[test]
    fn same_key_as_legacy_and_key_resolves() {
        let spec = TrustModelSpec::Threshold {
            threshold: 1,
            of: vec![
                TrustModelSpec::KeyLegacy { key_legacy: key_spec("cache", &[1u8; 32]) },
                TrustModelSpec::Threshold {
                    threshold: 2,
                    of: vec![
                        TrustModelSpec::Key { key: key_spec("cache", &[1u8; 32]) },
                        TrustModelSpec::Key { key: key_spec("b", &[2u8; 32]) },
                    ],
                },
            ],
        };
        let (_, keys) = resolve_spec(&spec, &mut StringInterner::new()).unwrap();
        assert_eq!(keys.len(), 2);
    }

    /// Signer sets are u64 bitmasks in the verifier.
    #[test]
    fn more_than_64_keys_rejected() {
        let spec = TrustModelSpec::Threshold {
            threshold: 1,
            of: (0..65u8)
                .map(|i| TrustModelSpec::Key { key: key_spec(&format!("k{i}"), &[i; 32]) })
                .collect(),
        };
        let err = resolve_spec(&spec, &mut StringInterner::new()).unwrap_err();
        assert!(matches!(err, Error::Validation(_)), "{err}");
    }

    #[test]
    fn rejects_bad_key_format() {
        for bad in ["no-colon", "a:short", "bad name:diZIhvLSthXHFH+qz5dY/Fegz/u7Z+8aMekjrabc+fI="] {
            let spec = TrustModelSpec::Key { key: bad.to_owned() };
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
                TrustModelSpec::Key { key: key_spec("a", &[1u8; 32]) },
                TrustModelSpec::Generated { generated: "/nonexistent/local.key".into() },
            ],
        };
        check_spec(&spec).unwrap();
        let err = resolve_spec(&spec, &mut StringInterner::new()).unwrap_err();
        assert!(matches!(err, Error::GeneratedKey { .. }));
    }

    #[test]
    fn serde_key_from_json() {
        let json = r#"{"key":"builderA:diZIhvLSthXHFH+qz5dY/Fegz/u7Z+8aMekjrabc+fI="}"#;
        let spec: TrustModelSpec = serde_json::from_str(json).unwrap();
        assert!(matches!(spec, TrustModelSpec::Key { .. }));
    }

    #[test]
    fn serde_threshold_from_json() {
        let json = r#"{"threshold":2,"of":[{"key":"a:diZIhvLSthXHFH+qz5dY/Fegz/u7Z+8aMekjrabc+fI="},{"key":"b:Dwxy6SpfvApt2NHfA8luc1Lj6sobZoX99epUTo3im6M="}]}"#;
        let spec: TrustModelSpec = serde_json::from_str(json).unwrap();
        assert!(matches!(spec, TrustModelSpec::Threshold { threshold: 2, .. }));
    }

    #[test]
    fn serde_legacy_from_json() {
        let json = r#"{"key_legacy":"cache:diZIhvLSthXHFH+qz5dY/Fegz/u7Z+8aMekjrabc+fI="}"#;
        let spec: TrustModelSpec = serde_json::from_str(json).unwrap();
        assert!(matches!(spec, TrustModelSpec::KeyLegacy { .. }));
    }

    #[test]
    fn generated_resolves_like_key() {
        let (_dir, generated, public) = generated_key();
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
