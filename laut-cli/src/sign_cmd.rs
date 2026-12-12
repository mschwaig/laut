//! Sign / sign-and-upload / generate-key command handlers.
//!
//! Translate clap args into `laut_sign::sign::SignConfig`, dispatch, and
//! pick the right exit code. Exit code `117` is preserved from the Python
//! CLI to signal "post-build hook fired on unresolved drv, nothing to do".

use std::path::PathBuf;
use std::process::ExitCode;

use laut_sign::keyfiles;
use laut_sign::sign::{self, IaSignMode, SignConfig};
use laut_sign::transparency::{self, LogConfig, LogTrust};

use crate::cli::{GenerateKeyArgs, SignAndUploadArgs, SignArgs};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Sign(#[from] sign::Error),
    #[error("{0}")]
    Key(#[from] keyfiles::Error),
    #[error("{0}")]
    Transparency(#[from] transparency::Error),
}

pub fn run_sign(args: SignArgs) -> Result<ExitCode, Error> {
    let rekor = load_log_config(args.rekor, args.trusted_root)?;
    let cfg = SignConfig {
        drv_path: path_to_string(&args.drv_path),
        out_paths: split_out_paths(&args.out_paths),
        secret_key_file: args.secret_key_file,
        include_preimage: args.include_preimage,
        rekor,
        ia_mode: if args.ia_direct {
            IaSignMode::Direct
        } else {
            IaSignMode::Synthetic
        },
    };
    match sign::sign(&cfg)? {
        Some((_input_hash, bundle_json)) => {
            println!("{}", bundle_json);
            Ok(ExitCode::SUCCESS)
        }
        None => Ok(ExitCode::from(117)),
    }
}

pub fn run_sign_and_upload(args: SignAndUploadArgs) -> Result<ExitCode, Error> {
    let rekor = load_log_config(args.rekor, args.trusted_root)?;
    let cfg = SignConfig {
        drv_path: path_to_string(&args.drv_path),
        out_paths: split_out_paths(&args.out_paths),
        secret_key_file: args.secret_key_file,
        include_preimage: args.include_preimage,
        rekor,
        ia_mode: if args.ia_direct {
            IaSignMode::Direct
        } else {
            IaSignMode::Synthetic
        },
    };
    sign::sign_and_upload(&cfg, &args.db, args.to.as_deref())?;
    Ok(ExitCode::SUCCESS)
}

pub fn run_generate_key(args: GenerateKeyArgs) -> Result<ExitCode, Error> {
    if !keyfiles::generate_keypair(&args.path, args.algorithm)? {
        eprintln!("{} exists, keeping it", args.path.display());
    }
    Ok(ExitCode::SUCCESS)
}

fn load_log_config(
    url: Option<String>,
    trusted_root: Option<PathBuf>,
) -> Result<Option<LogConfig>, Error> {
    match (url, trusted_root) {
        (Some(url), Some(root_path)) => Ok(Some(LogConfig {
            url,
            trust: LogTrust::from_file(&root_path)?,
        })),
        (None, None) => Ok(None),
        _ => unreachable!("clap enforces --rekor and --trusted-root together"),
    }
}

fn path_to_string(p: &std::path::Path) -> String {
    p.to_string_lossy().into_owned()
}

fn split_out_paths(blob: &str) -> Vec<String> {
    blob.split_whitespace().map(str::to_owned).collect()
}
