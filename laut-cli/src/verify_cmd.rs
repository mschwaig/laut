//! Verify command handler. Behind `--features verify`.
//!
//! Resolves flake-ref targets via `nix eval --raw <ref>.drvPath`, loads the
//! config file (caches + trust model) and opens the trace DBs, then hands
//! everything to [`laut_verify::orchestrator`]. Exit code `118` matches the
//! Python CLI's "verification failed" code so post-build hooks can
//! distinguish failure from a hard error.
//!
//! `--check-config` stops after loading and statically validating the config.

use std::path::Path;
use std::process::{Command, ExitCode};

use laut_sign::trace_db::{self, TraceDb};
use laut_verify::backend::RealBackend;
use laut_verify::config;
use laut_verify::debug::{DebugProbe, DifftProbe, NullProbe, build_corpus_from_cache};
use laut_verify::orchestrator::{Config, Orchestrator};
use laut_verify::trust_model;

use crate::cli::VerifyArgs;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Direct(#[from] laut_verify::direct::Error),
    #[error("verifier: {0}")]
    Orchestrator(#[from] laut_verify::orchestrator::Error),
    #[error("debug corpus: {0}")]
    DebugCorpus(#[from] laut_verify::debug::CorpusError),
    #[error("config: {0}")]
    Config(#[from] config::Error),
    #[error("config: {0}")]
    TrustModel(#[from] trust_model::Error),
    #[error("{0}")]
    TraceDb(#[from] trace_db::Error),
    #[error("temp dir: {0}")]
    Io(#[from] std::io::Error),
    #[error(
        "invalid target {target:?}: must be a /nix/store/*.drv path or a flake reference (pkg#attr)"
    )]
    InvalidTarget { target: String },
    #[error("derivation file {0:?} does not exist")]
    DerivationMissing(String),
    #[error("flake resolution failed for {target:?}: exit {code}: {stderr}")]
    FlakeResolveFailed {
        target: String,
        code: i32,
        stderr: String,
    },
    #[error("flake resolution for {0:?} produced non-UTF8 output")]
    FlakeResolveNonUtf8(String),
}

pub fn direct(args: crate::cli::DirectArgs) -> Result<ExitCode, Error> {
    let key =
        laut_sign::keyfiles::parse_public_key(&std::fs::read_to_string(args.public_key_file)?)
            .map_err(laut_verify::direct::Error::from)?;
    let db = TraceDb::open_read_only(&args.db)?;
    if laut_verify::direct::verify(&args.drv_path, key, db.as_ref(), &args.cache)? {
        println!(
            "direct IA authorization succeeded for {} (build inputs not verified)",
            args.drv_path
        );
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!("no directly authorized output map for {}", args.drv_path);
        Ok(ExitCode::from(118))
    }
}

pub fn run(args: VerifyArgs) -> Result<ExitCode, Error> {
    // Cheap; fail on a bad config before flake resolution or corpus building.
    let file_cfg = config::load(&args.config)?;
    if args.check_config {
        trust_model::check_spec(&file_cfg.trust_model)?;
        return Ok(ExitCode::SUCCESS);
    }
    let target = args
        .target
        .expect("clap requires a target without --check-config");
    let caches = if args.cache.is_empty() {
        file_cfg.caches
    } else {
        args.cache
    };

    let drv_path = resolve_target(&target)?;

    let probe: Box<dyn DebugProbe> = match &args.debug_preimage_corpus {
        Some(corpus_url) => {
            let index = build_corpus_from_cache(corpus_url)?;
            let out_dir = args
                .debug_out_dir
                .clone()
                .unwrap_or_else(std::env::temp_dir);
            Box::new(DifftProbe::new(index, out_dir)?)
        }
        None => Box::new(NullProbe),
    };

    let cfg = Config {
        root_drv_path: drv_path.clone(),
        caches,
        read_dbs: open_host_db(&args.db),
        user_db: open_user_db()?,
        trust_model: file_cfg.trust_model,
        debug_probe: probe,
    };
    let mut orch = Orchestrator::new(RealBackend, cfg)?;
    let verified = orch.verify()?;

    if let Some(first) = verified.first() {
        println!("successfully resolved {} to {}", target, first);
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!("failed to resolve {}", target);
        Ok(ExitCode::from(118))
    }
}

/// The host DB, or none if it's missing or unreadable: verification can still
/// succeed from the caches.
fn open_host_db(path: &Path) -> Vec<TraceDb> {
    match TraceDb::open_read_only(path) {
        Ok(db) => db.into_iter().collect(),
        Err(e) => {
            eprintln!("warning: skipping trace db {}: {e}", path.display());
            Vec::new()
        }
    }
}

/// The per-user DB, or an in-memory one if it can't be opened (e.g. no
/// writable home). It only caches remote signatures.
fn open_user_db() -> Result<TraceDb, Error> {
    match trace_db::user_db_path().and_then(|path| TraceDb::open(&path)) {
        Ok(db) => Ok(db),
        Err(e) => {
            eprintln!("warning: not caching fetched signatures: {e}");
            Ok(TraceDb::in_memory()?)
        }
    }
}

fn resolve_target(target: &str) -> Result<String, Error> {
    if target.starts_with("/nix/store/") && target.ends_with(".drv") {
        if !Path::new(target).exists() {
            return Err(Error::DerivationMissing(target.to_owned()));
        }
        return Ok(target.to_owned());
    }
    if target.contains('#') {
        return resolve_flake(target);
    }
    Err(Error::InvalidTarget {
        target: target.to_owned(),
    })
}

fn resolve_flake(flake_ref: &str) -> Result<String, Error> {
    let output = Command::new("nix")
        .args(["eval", "--raw", &format!("{}.drvPath", flake_ref)])
        .output()?;
    if !output.status.success() {
        return Err(Error::FlakeResolveFailed {
            target: flake_ref.to_owned(),
            code: output.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    let stdout = String::from_utf8(output.stdout)
        .map_err(|_| Error::FlakeResolveNonUtf8(flake_ref.to_owned()))?;
    Ok(stdout.trim().to_owned())
}
