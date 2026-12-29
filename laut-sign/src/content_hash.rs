//! NAR hash and castore-entry helpers used by signing.

use std::path::Path;

use crate::{local_content::LocalContent, statement::NarInfo};
use laut_compat::content_hash;
use nix_compat::nar::writer::r#async::Layout;
use snix_castore::{
    Node, blobservice::memory::MemoryBlobService, directoryservice::memory::MemoryDirectoryService,
    import::fs::ingest_path,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Inner(String),
}

pub fn calculate_nar_hash(path: &Path) -> Result<String, Error> {
    let (hash, _size) =
        content_hash::calculate_nar_hash(path, None).map_err(|e| Error::Inner(format!("{}", e)))?;
    Ok(content_hash::format_nar_hash(&hash))
}

/// Share the original serialization between synthetic pass 1 and native CA
/// signing. The layout delimits raw fields independently of write boundaries.
pub(crate) fn render_nar(path: &Path) -> Result<(Node, Vec<u8>, Layout), Error> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::Inner(e.to_string()))?;
    runtime.block_on(async {
        let blobs = MemoryBlobService::default();
        let dirs = MemoryDirectoryService::default();
        let node = ingest_path::<_, _, _, String>(blobs.clone(), dirs.clone(), path, None)
            .await
            .map_err(|e| Error::Inner(e.to_string()))?;
        let mut nar = Vec::new();
        let mut layout = Layout::default();
        snix_store::nar::write_nar_with_layout(&mut nar, &node, blobs, dirs, Some(&mut layout))
            .await
            .map_err(|e| Error::Inner(e.to_string()))?;
        Ok((node, nar, layout))
    })
}

pub(crate) fn native_output(path: &Path, info: &NarInfo) -> Result<(String, LocalContent), Error> {
    if info.references.is_empty() {
        let entry =
            content_hash::create_castore_entry(path).map_err(|e| Error::Inner(e.to_string()))?;
        return Ok((entry, LocalContent::unreferenced(info.hash)));
    }
    let (node, nar, layout) = render_nar(path)?;
    let entry = snix_castore::proto::Entry::from_name_and_node("".into(), node);
    let encoded = data_encoding::BASE64URL_NOPAD.encode(&prost::Message::encode_to_vec(&entry));
    Ok((
        encoded,
        LocalContent::compute(path, &info.references, &nar, &layout).ok_or_else(|| {
            Error::Inner(format!("cannot order references of {}", path.display()))
        })?,
    ))
}
