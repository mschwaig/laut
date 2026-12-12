//! clap derive definitions for the `laut` CLI surface.
//!
//! The `Verify` subcommand variant is gated on the `verify` feature so the
//! sign-only build's `laut --help` doesn't advertise a command its binary
//! cannot run.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "laut", about = "Nix build trace signature tool", version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Sign a derivation and write the Sigstore bundle (v2.0 for ML-DSA, v0.3
    /// for classical keys) to stdout.
    Sign(SignArgs),
    /// Sign a derivation, optionally submit it to Rekor v2, record the bundle
    /// in the local trace DB, and optionally upload it to an HTTP cache.
    #[command(name = "sign-and-upload")]
    SignAndUpload(SignAndUploadArgs),
    /// Generate a signing key at PATH (and its public half at PATH.public)
    /// unless PATH already exists.
    #[command(name = "generate-key")]
    GenerateKey(GenerateKeyArgs),
    /// Verify signatures for a derivation or flake reference.
    #[cfg(feature = "verify")]
    Verify(VerifyArgs),
}

#[derive(Debug, Args)]
pub struct SignArgs {
    /// Path to the derivation (.drv) being signed.
    pub drv_path: PathBuf,

    /// Path to the secret key file (PKCS#8/SEC1 PEM for ECDSA P-384 or
    /// Ed25519, or legacy Nix `name:base64` Ed25519 format).
    #[arg(long)]
    pub secret_key_file: PathBuf,

    /// Space-separated list of output paths. Falls back to `$OUT_PATHS`
    /// (which `nix` sets in the post-build hook). In `--ia-direct` mode may
    /// be left empty to sign all outputs declared on the derivation.
    #[arg(long, env = "OUT_PATHS", default_value = "")]
    pub out_paths: String,

    /// Sign an input-addressed derivation in direct unresolved `ia/v1` mode
    /// (keyed by `nix-ia-drv-modulo` with signed `.narinfo` metadata) instead
    /// of synthetic-CA mode.
    #[arg(long)]
    pub ia_direct: bool,

    /// Embed the resolved ATerm preimage in the signed `laut-debug-preimage`
    /// byproduct. Test/dev only — production signers should keep this off so
    /// preimages never leak into shared caches.
    #[arg(long)]
    pub include_preimage: bool,

    /// Submit the signed DSSE metadata to this Rekor v2 transparency log and
    /// attach the verified inclusion proof and checkpoint to the bundle.
    #[arg(long, requires = "trusted_root", value_parser = laut_sign::http_cache::parse_http_cache_url)]
    pub rekor: Option<String>,

    /// Path to a local Sigstore TrustedRoot v0.1 JSON file authenticating the
    /// Rekor v2 log.
    #[arg(long, requires = "rekor")]
    pub trusted_root: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct SignAndUploadArgs {
    /// Path to the derivation (.drv) being signed.
    pub drv_path: PathBuf,

    /// Path to the secret key file (PKCS#8/SEC1 PEM for ECDSA P-384 or
    /// Ed25519, or legacy Nix `name:base64` Ed25519 format).
    #[arg(long)]
    pub secret_key_file: PathBuf,

    /// Local trace DB to record the signed bundle in. A failure to record
    /// only warns.
    #[arg(long, default_value = laut_sign::trace_db::SYSTEM_DB)]
    pub db: PathBuf,

    /// HTTP cache to also upload the signed bundle to (e.g. http://cache:9000).
    #[arg(long = "to", value_parser = laut_sign::http_cache::parse_http_cache_url)]
    pub to: Option<String>,

    /// Space-separated list of output paths. Falls back to `$OUT_PATHS`.
    /// In `--ia-direct` mode may be left empty to sign all declared outputs.
    #[arg(long, env = "OUT_PATHS", default_value = "")]
    pub out_paths: String,

    /// Sign an input-addressed derivation in direct unresolved `ia/v1` mode
    /// (keyed by `nix-ia-drv-modulo` with signed `.narinfo` metadata,
    /// uploading uncompressed NARs alongside the bundle when `--to` is set).
    #[arg(long)]
    pub ia_direct: bool,

    /// Embed the resolved ATerm preimage in the signed `laut-debug-preimage`
    /// byproduct.
    #[arg(long)]
    pub include_preimage: bool,

    /// Submit the signed DSSE metadata to this Rekor v2 transparency log and
    /// attach the verified inclusion proof and checkpoint before publishing.
    #[arg(long, requires = "trusted_root", value_parser = laut_sign::http_cache::parse_http_cache_url)]
    pub rekor: Option<String>,

    /// Path to a local Sigstore TrustedRoot v0.1 JSON file authenticating the
    /// Rekor v2 log.
    #[arg(long, requires = "rekor")]
    pub trusted_root: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct GenerateKeyArgs {
    /// Where to write the secret key.
    pub path: PathBuf,

    /// Key algorithm to generate (`ml-dsa-65`, `ml-dsa-44`, `ecdsa-p384`, or `ed25519`).
    #[arg(long, default_value = "ml-dsa-65")]
    pub algorithm: laut_sign::keyfiles::KeyAlgorithm,
}

#[cfg(feature = "verify")]
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Either a derivation path (`/nix/store/....drv`) or a flake reference
    /// (`nixpkgs#hello`); the type is inferred from the format.
    #[arg(required_unless_present = "check_config")]
    pub target: Option<String>,

    /// Only validate the config file and exit (0 if valid). Needs no network
    /// and doesn't read `generated` keys, so it works in a Nix build sandbox.
    #[arg(long, conflicts_with_all = ["target", "cache", "db", "debug_preimage_corpus", "debug_out_dir"])]
    pub check_config: bool,

    /// This host's trace DB (what `laut sign-and-upload` writes), read in
    /// addition to the caches. Skipped if missing, and with a warning if
    /// unreadable. Verified bundles fetched from caches are kept in
    /// `$XDG_CACHE_HOME/laut/traces.sqlite` when it is writable.
    #[arg(long, default_value = laut_sign::trace_db::SYSTEM_DB)]
    pub db: PathBuf,

    /// Signature cache to query (`http(s)://` or `file://`). Repeatable.
    /// When given, replaces the config file's `caches`.
    #[arg(long = "cache", value_parser = laut_sign::cache::parse_cache_url)]
    pub cache: Vec<laut_sign::cache::CacheTransport>,

    /// JSON config with `caches`, `trust_model`, and optional log policy
    /// (`require_log`, `trusted_root`).
    /// The NixOS module writes it from `services.laut.verify`.
    #[arg(long, env = "LAUT_CONFIG", default_value = laut_verify::config::DEFAULT_PATH)]
    pub config: PathBuf,

    /// Require every admitted bundle to carry a valid Rekor v2 inclusion proof
    /// verified offline against `--trusted-root` (or `trusted_root` in config).
    #[arg(long)]
    pub require_log: bool,

    /// Path to a local Sigstore TrustedRoot v0.1 JSON file authenticating
    /// trusted Rekor v2 logs. Overrides `trusted_root` in the config file.
    #[arg(long)]
    pub trusted_root: Option<PathBuf>,

    /// Cache URL to scan for signer-side debug preimages. When a
    /// resolved-input-hash lookup misses, runs difft against any preimage
    /// with a matching drv-name. Requires the cache to expose a
    /// `GET /laut/nix-ca-rdrv/` listing endpoint; production caches refuse.
    #[arg(long)]
    pub debug_preimage_corpus: Option<String>,

    /// Directory to drop preimage artifacts into for `--debug-preimage-corpus`.
    /// Defaults to a temp dir.
    #[arg(long)]
    pub debug_out_dir: Option<PathBuf>,
}
