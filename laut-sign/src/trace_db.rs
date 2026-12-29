//! Local trace database: signed traces keyed by resolved input hash.
//!
//! The first tier of the storage hierarchy, read before remote caches. The
//! post-build hook runs `laut sign-and-upload` as root, which records
//! its signature in the system DB.
//! `laut verify` reads the system DB and a per-user DB, and stores signatures
//! it fetched (and verified) from remote caches in the per-user one.
//!
//! The default rollback journal (not WAL) lets unprivileged readers open the
//! root-owned system DB with read permission alone. Concurrent post-build
//! hooks serialize on sqlite's own locking. A reader holding a transaction
//! open blocks writers, so a failed write must not fail the hook (see
//! `sign::sign_and_upload`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, params};

pub const SYSTEM_DB: &str = "/var/lib/laut/traces.sqlite";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("opening trace db {path:?}: {source}")]
    Open {
        path: PathBuf,
        #[source]
        source: rusqlite::Error,
    },
    #[error("trace db: {0}")]
    Query(#[from] rusqlite::Error),
    #[error("creating {path:?}: {source}")]
    CreateDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("neither XDG_CACHE_HOME nor HOME is set; can't locate the user trace db")]
    NoCacheDir,
}

/// `$XDG_CACHE_HOME/laut/traces.sqlite`, falling back to `~/.cache`.
/// Empty variables count as unset, so we never resolve relative to the cwd.
pub fn user_db_path() -> Result<PathBuf, Error> {
    let var = |name| std::env::var_os(name).filter(|v| !v.is_empty());
    let base = match var("XDG_CACHE_HOME") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(var("HOME").ok_or(Error::NoCacheDir)?).join(".cache"),
    };
    Ok(base.join("laut").join("traces.sqlite"))
}

pub struct TraceDb(Connection);

impl TraceDb {
    /// Open for reading and writing, creating the file and schema if needed.
    pub fn open(path: &Path) -> Result<Self, Error> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|source| Error::CreateDir {
                path: dir.to_owned(),
                source,
            })?;
        }
        Self::init(connect(path, OpenFlags::default())?)
    }

    /// Open read-only; `None` if there is no DB at `path` (nothing signed on
    /// this host yet). Reads once, so a DB that can't be read (e.g. a hot
    /// journal only a writer can roll back) fails here rather than later.
    pub fn open_read_only(path: &Path) -> Result<Option<Self>, Error> {
        if !path.exists() {
            return Ok(None);
        }
        let db = TraceDb(connect(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?);
        db.signatures("")?;
        Ok(Some(db))
    }

    /// An empty DB that lives only in this process.
    pub fn in_memory() -> Result<Self, Error> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, Error> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS traces (
                input_hash TEXT NOT NULL,
                signature TEXT NOT NULL,
                PRIMARY KEY (input_hash, signature)
            ) WITHOUT ROWID;",
        )?;
        Ok(TraceDb(conn))
    }

    /// Existing resolved keys are bare 32-character hashes. Qualify the IA
    /// index by scheme so future direct formats can share the same table.
    pub fn insert_trace(&self, trace: &crate::sign::SignedTrace) -> Result<(), Error> {
        let tx = self.0.unchecked_transaction()?;
        let direct = trace
            .masked
            .as_ref()
            .map(|h| format!("{}/{h}", crate::statement::IA_MASKED));
        for key in std::iter::once(&trace.resolved).chain(direct.iter()) {
            tx.execute(
                "INSERT OR IGNORE INTO traces (input_hash, signature) VALUES (?1, ?2)",
                params![key, trace.envelope],
            )?;
        }
        Ok(tx.commit()?)
    }

    /// Record `signatures` for `input_hash` in one transaction, skipping any
    /// already there.
    pub fn insert<'s>(
        &self,
        input_hash: &str,
        signatures: impl IntoIterator<Item = &'s str>,
    ) -> Result<(), Error> {
        let tx = self.0.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO traces (input_hash, signature) VALUES (?1, ?2)",
            )?;
            for signature in signatures {
                stmt.execute(params![input_hash, signature])?;
            }
        }
        Ok(tx.commit()?)
    }

    /// Visit the resolved index once, excluding duplicate direct IA rows.
    pub fn visit_resolved(&self, mut visit: impl FnMut(&str)) -> Result<(), Error> {
        let mut stmt = self
            .0
            .prepare("SELECT signature FROM traces WHERE length(input_hash) = 32")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            visit(&row.get::<_, String>(0)?);
        }
        Ok(())
    }

    pub fn signatures(&self, input_hash: &str) -> Result<Vec<String>, Error> {
        let mut stmt = self
            .0
            .prepare_cached("SELECT signature FROM traces WHERE input_hash = ?1")?;
        let rows = stmt.query_map([input_hash], |row| row.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

fn connect(path: &Path, flags: OpenFlags) -> Result<Connection, Error> {
    let err = |source| Error::Open {
        path: path.to_owned(),
        source,
    };
    let conn = Connection::open_with_flags(path, flags).map_err(err)?;
    conn.busy_timeout(Duration::from_secs(5)).map_err(err)?;
    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_dedups_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/traces.sqlite");
        let db = TraceDb::open(&path).unwrap();
        db.insert("h", ["a", "b"]).unwrap();
        db.insert("h", ["a"]).unwrap();
        db.insert("other", ["c"]).unwrap();

        let ro = TraceDb::open_read_only(&path).unwrap().unwrap();
        let mut sigs = ro.signatures("h").unwrap();
        sigs.sort();
        assert_eq!(sigs, ["a", "b"]);
        assert!(ro.insert("h", ["d"]).is_err());
    }

    /// E.g. a DB created but not yet initialized: reading it fails at open.
    #[test]
    fn read_only_unreadable_is_err() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.sqlite");
        std::fs::write(&path, b"").unwrap();
        assert!(TraceDb::open_read_only(&path).is_err());
    }

    #[test]
    fn read_only_missing_is_none() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            TraceDb::open_read_only(&dir.path().join("nope.sqlite"))
                .unwrap()
                .is_none()
        );
    }
}
