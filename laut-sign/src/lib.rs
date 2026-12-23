//! Core functionality shared by signing and verification.
//!
//! This crate holds the pieces that are needed regardless of which side of the
//! signing/verification boundary the caller is on: derivation-path computation,
//! content hashing, ML-DSA-65 keys, SLSA provenance and DSSE envelopes.
//!
//! Verification-specific logic lives in `laut-verify`.

#[cfg(feature = "experimental-bundle-v2")]
pub mod bundle_v2;
pub mod cache;
pub mod constructive_trace;
pub mod content_hash;
pub mod derivation;
pub mod drv_json;
pub mod dsse;
pub mod http_cache;
pub mod ia_closure;
pub mod keyfiles;
pub mod nix_cmd;
pub mod sign;
pub mod statement;
pub mod store_path;
pub mod trace_db;
