//! Replay real IA outputs through the production reader and walker, without signing.
use std::collections::BTreeMap;
use std::io;

use laut_sign::{drv_json::DrvJson, ia_closure::Walker, nix_cmd};
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::env::args().nth(1).ok_or("expected root .drv")?;
    let native_store = std::env::args().nth(2).map(std::path::PathBuf::from);
    let raw = nix_cmd::read_derivations(&root, true, |path| {
        std::fs::read_to_string(path).map_err(|e| nix_cmd::Error::Derivation {
            path: path.into(),
            reason: e.to_string(),
        })
    })?;
    let drvs: BTreeMap<String, DrvJson> = serde_json::from_str(&raw)?;
    let mut walker = Walker::from_derivations(drvs.values())?;
    let mut outputs = BTreeMap::new();
    for line in io::stdin().lines() {
        let path = line?;
        let result = walker.root_result(&path)?;
        if let Some(store) = &native_store {
            let native = store.join(result.synthetic_ca_path.to_string());
            let entry = laut_compat::content_hash::create_castore_entry(&native)?;
            if entry != result.castore_entry_base64 {
                return Err(format!("castore mismatch: {path}").into());
            }
        }
        outputs.insert(
            path,
            json!({
                "path": result.synthetic_ca_path.to_absolute_path(),
                "nar_hash": data_encoding::HEXLOWER.encode(result.nar_hash.digest_as_bytes()),
                "nar_size": result.nar_size,
                "castore": result.castore_entry_base64,
            }),
        );
    }
    println!("{}", serde_json::to_string_pretty(&outputs)?);
    Ok(())
}
