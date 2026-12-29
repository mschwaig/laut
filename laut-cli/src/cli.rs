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
    /// Sign a derivation and write the DSSE envelope to stdout.
    Sign(SignArgs),
    /// Sign a derivation, record the DSSE envelope in the local trace DB, and
    /// optionally upload it to an HTTP cache.
    #[command(name = "sign-and-upload")]
    SignAndUpload(SignAndUploadArgs),
    /// Generate an ML-DSA-65 key at PATH (and its public half at
    /// PATH.public) unless PATH already exists.
    #[command(name = "generate-key")]
    GenerateKey(GenerateKeyArgs),
    /// Verify signatures for a derivation or flake reference.
    #[cfg(feature = "verify")]
    Verify(VerifyArgs),
    /// Check one installed IA output map against an explicitly trusted key, without grounding its inputs.
    #[cfg(feature = "verify")]
    VerifyIaDirect(DirectArgs),
    /// Compare local output identities from two DSSE envelopes or cache collections. No trust check.
    #[cfg(feature = "verify")]
    CompareOutputs {
        left: PathBuf,
        right: PathBuf,
        /// Output name on both root derivations.
        #[arg(long, default_value = "out")]
        output: String,
        /// Scan a trace DB for dependency statements. Repeatable.
        #[arg(long)]
        db: Vec<PathBuf>,
        /// Scan the resolved trace index of a file:// or listable HTTP cache. Repeatable.
        #[arg(long, value_parser = laut_sign::cache::parse_cache_url)]
        cache: Vec<laut_sign::cache::CacheTransport>,
    },
}

#[cfg(feature = "verify")]
#[derive(Debug, Args)]
pub struct DirectArgs {
    pub drv_path: String,
    #[arg(long)]
    pub public_key_file: PathBuf,
    #[arg(long, default_value = laut_sign::trace_db::SYSTEM_DB)]
    pub db: PathBuf,
    #[arg(long, value_parser = laut_sign::cache::parse_cache_url)]
    pub cache: Vec<laut_sign::cache::CacheTransport>,
}

#[derive(Debug, Args)]
pub struct SignArgs {
    /// Path to the derivation (.drv) being signed.
    pub drv_path: PathBuf,

    /// Path to the secret key file.
    #[arg(long)]
    pub secret_key_file: PathBuf,

    /// Space-separated list of output paths. Falls back to `$OUT_PATHS`
    /// (which `nix` sets in the post-build hook).
    #[arg(long, env = "OUT_PATHS")]
    pub out_paths: String,

    /// Embed the resolved ATerm preimage in the signed debug byproduct.
    /// Test/dev only — production signers should keep this off so preimages
    /// never leak into shared caches.
    #[arg(long)]
    pub include_preimage: bool,
}

#[derive(Debug, Args)]
pub struct SignAndUploadArgs {
    /// Path to the derivation (.drv) being signed.
    pub drv_path: PathBuf,

    /// Path to the secret key file.
    #[arg(long)]
    pub secret_key_file: PathBuf,

    /// Local trace DB to record the signed trace in. A failure to record
    /// only warns.
    #[arg(long, default_value = laut_sign::trace_db::SYSTEM_DB)]
    pub db: PathBuf,

    /// HTTP cache to also upload the signed trace to (e.g. http://cache:9000).
    #[arg(long = "to", value_parser = laut_sign::http_cache::parse_http_cache_url)]
    pub to: Option<String>,

    /// Space-separated list of output paths. Falls back to `$OUT_PATHS`.
    #[arg(long, env = "OUT_PATHS")]
    pub out_paths: String,

    /// Embed the resolved ATerm preimage in the signed debug byproduct.
    #[arg(long)]
    pub include_preimage: bool,
}

#[derive(Debug, Args)]
pub struct GenerateKeyArgs {
    /// Where to write the secret key.
    pub path: PathBuf,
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
    /// unreadable. Signatures fetched from caches are kept in
    /// `$XDG_CACHE_HOME/laut/traces.sqlite` when it is writable.
    #[arg(long, default_value = laut_sign::trace_db::SYSTEM_DB)]
    pub db: PathBuf,

    /// Signature cache to query (`http(s)://` or `file://`). Repeatable.
    /// When given, replaces the config file's `caches`.
    #[arg(long = "cache", value_parser = laut_sign::cache::parse_cache_url)]
    pub cache: Vec<laut_sign::cache::CacheTransport>,

    /// JSON config with `caches` and `trust_model`, e.g.:
    ///   {"caches": ["https://cache"], "trust_model": {"threshold": 2, "of": [{"key": "ML-DSA-65 public key PEM"}, ...]}}
    /// The NixOS module writes it from `services.laut.verify`.
    #[arg(long, env = "LAUT_CONFIG", default_value = laut_verify::config::DEFAULT_PATH)]
    pub config: PathBuf,

    /// Cache URL to scan for signer-side debug preimages. When a
    /// resolved-input-hash lookup misses, runs difft against any preimage
    /// with a matching drv-name. Requires the cache to expose a
    /// `GET /laut/nix-ca-rdrv/` listing endpoint; production caches will refuse.
    #[arg(long)]
    pub debug_preimage_corpus: Option<String>,

    /// Directory to drop preimage artifacts into for `--debug-preimage-corpus`.
    /// Defaults to a temp dir.
    #[arg(long)]
    pub debug_out_dir: Option<PathBuf>,
}
