// SPDX-License-Identifier: MIT

use crate::error::{CoreError, Result};
use crate::paths::{harden_dir_permissions_0700, harden_file_permissions_0600};
use rand::Rng;
use rusqlite::{Connection, ErrorCode, OpenFlags, Transaction, TransactionBehavior};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::sync::{oneshot, Semaphore};

pub type MigrationFn = fn(&Transaction<'_>) -> Result<()>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbProfile {
    Memory,
    Sessions,
    ReadOnly,
    McpDirect,
    ModelHub,
    Sync,
}

impl DbProfile {
    fn cache_size_kib(self) -> i64 {
        match self {
            DbProfile::Memory => -16000,
            DbProfile::Sessions => -32000,
            DbProfile::ReadOnly | DbProfile::McpDirect | DbProfile::ModelHub | DbProfile::Sync => -8000,
        }
    }
}

/// Apply the PRAGMA golden baseline on a SQLite connection.
/// Order invariant: `busy_timeout = 5000` MUST execute before `journal_mode = WAL`.
pub fn configure_connection(
    conn: &Connection,
    profile: DbProfile,
    is_writer: bool,
    is_new_empty_db: bool,
) -> Result<()> {
    if is_new_empty_db && is_writer {
        conn.execute_batch("PRAGMA page_size = 4096; PRAGMA auto_vacuum = INCREMENTAL;")
            .map_err(|e| CoreError::Runtime(format!("SQLite init page pragma failed: {e}")))?;
    }

    let mut sql = String::from(
        "PRAGMA busy_timeout = 5000;\n\
         PRAGMA foreign_keys = ON;\n",
    );
    if is_writer {
        sql.push_str("PRAGMA journal_mode = WAL;\n");
    } else {
        sql.push_str("PRAGMA query_only = ON;\n");
    }
    sql.push_str(&format!(
        "PRAGMA synchronous = NORMAL;\n\
         PRAGMA temp_store = MEMORY;\n\
         PRAGMA cache_size = {};\n\
         PRAGMA wal_autocheckpoint = 1000;\n\
         PRAGMA journal_size_limit = 67108864;\n\
         PRAGMA mmap_size = 0;\n",
        profile.cache_size_kib()
    ));
    if is_writer {
        sql.push_str("PRAGMA optimize = 0x10002;\n");
    }

    conn.execute_batch(&sql)
        .map_err(|e| CoreError::Runtime(format!("SQLite pragma setup failed: {e}")))?;
    Ok(())
}

/// Run ordered atomic schema migrations tracked by `PRAGMA user_version`.
pub fn run_migrations(conn: &mut Connection, migrations: &[(u32, MigrationFn)]) -> Result<()> {
    let current: u32 = conn
        .query_row("PRAGMA user_version;", [], |row| row.get(0))
        .map_err(|e| CoreError::Runtime(format!("Failed reading user_version: {e}")))?;

    for (version, migrate) in migrations {
        if *version <= current {
            continue;
        }
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| CoreError::Runtime(format!("Migration v{version} begin failed: {e}")))?;
        migrate(&tx)?;
        tx.execute_batch(&format!("PRAGMA user_version = {version};"))
            .map_err(|e| {
                CoreError::Runtime(format!("Migration v{version} user_version failed: {e}"))
            })?;
        tx.commit()
            .map_err(|e| CoreError::Runtime(format!("Migration v{version} commit failed: {e}")))?;
    }
    Ok(())
}

/// Open a short-lived direct read/write connection (e.g. standalone `mcp-memory --stdio`).
pub fn open_direct_writer(
    path: &Path,
    profile: DbProfile,
    migrations: &[(u32, MigrationFn)],
) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        harden_dir_permissions_0700(parent);
    }
    let is_new = !path.exists() || std::fs::metadata(path).map(|m| m.len() == 0).unwrap_or(true);
    let mut conn = Connection::open(path)
        .map_err(|e| CoreError::Runtime(format!("Failed to open SQLite {}: {e}", path.display())))?;
    harden_file_permissions_0600(path);
    configure_connection(&conn, profile, true, is_new)?;
    run_migrations(&mut conn, migrations)?;
    Ok(conn)
}

/// Execute a write closure inside `BEGIN IMMEDIATE` with bounded jittered retry on BUSY.
pub fn with_immediate_tx<T>(
    conn: &mut Connection,
    mut f: impl FnMut(&Transaction<'_>) -> Result<T>,
) -> Result<T> {
    const MAX_RETRIES: usize = 4;
    let mut attempt = 0usize;
    loop {
        match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
            Ok(tx) => match f(&tx) {
                Ok(val) => {
                    tx.commit().map_err(|e| CoreError::Runtime(e.to_string()))?;
                    return Ok(val);
                }
                Err(err) => {
                    let _ = tx.rollback();
                    return Err(err);
                }
            },
            Err(err) if is_busy_error(&err) && attempt < MAX_RETRIES => {
                attempt += 1;
                let jitter_ms = rand::thread_rng().gen_range(25u64..=200u64);
                thread::sleep(Duration::from_millis(jitter_ms));
            }
            Err(err) => return Err(CoreError::Runtime(format!("SQLite write tx failed: {err}"))),
        }
    }
}

fn is_busy_error(err: &rusqlite::Error) -> bool {
    match err {
        rusqlite::Error::SqliteFailure(e, _) => {
            matches!(e.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
        }
        _ => false,
    }
}

/// Safely decode little-endian f32 vector BLOBs without unaligned pointer casts.
pub fn decode_f32_le_blob(bytes: &[u8]) -> Option<Vec<f32>> {
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }
    Some(
        bytes
            .chunks_exact(4)
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect(),
    )
}

enum WriterCommand {
    Write(Box<dyn FnOnce(&mut Connection) + Send + 'static>),
    Shutdown,
}

struct DbPoolInner {
    path: PathBuf,
    writer_tx: Mutex<Option<mpsc::Sender<WriterCommand>>>,
    writer_handle: Mutex<Option<JoinHandle<()>>>,
    read_pool: Arc<Mutex<Vec<Connection>>>,
    read_sem: Arc<Semaphore>,
    reader_count: usize,
}

impl Drop for DbPoolInner {
    fn drop(&mut self) {
        if let Ok(mut conns) = self.read_pool.lock() {
            conns.clear();
        }
        if let Ok(mut tx_guard) = self.writer_tx.lock() {
            if let Some(tx) = tx_guard.take() {
                let _ = tx.send(WriterCommand::Shutdown);
            }
        }
        if let Ok(mut handle_guard) = self.writer_handle.lock() {
            if let Some(handle) = handle_guard.take() {
                let _ = handle.join();
            }
        }
    }
}

/// Minimal single-writer thread + bounded read-only connection pool for WAL SQLite.
#[derive(Clone)]
pub struct DbPool {
    inner: Arc<DbPoolInner>,
}

impl DbPool {
    pub fn open(
        path: PathBuf,
        writer_profile: DbProfile,
        reader_count: usize,
        migrations: &'static [(u32, MigrationFn)],
    ) -> Result<Self> {
        let reader_count = reader_count.clamp(1, 4);
        let init_conn = open_direct_writer(&path, writer_profile, migrations)?;

        let (tx, rx) = mpsc::channel::<WriterCommand>();
        let writer_path = path.clone();
        let handle = thread::Builder::new()
            .name(format!(
                "prism-db-{}",
                writer_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("sqlite")
            ))
            .spawn(move || {
                let mut conn = init_conn;
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        WriterCommand::Write(job) => job(&mut conn),
                        WriterCommand::Shutdown => break,
                    }
                }
                let _ = conn.execute_batch("PRAGMA optimize;");
            })
            .map_err(|e| CoreError::Runtime(format!("Failed spawning SQLite writer thread: {e}")))?;

        let read_pool = Arc::new(Mutex::new(Vec::with_capacity(reader_count)));
        let read_sem = Arc::new(Semaphore::new(reader_count));
        Self::fill_readers(&path, &read_pool, reader_count)?;

        Ok(Self {
            inner: Arc::new(DbPoolInner {
                path,
                writer_tx: Mutex::new(Some(tx)),
                writer_handle: Mutex::new(Some(handle)),
                read_pool,
                read_sem,
                reader_count,
            }),
        })
    }

    fn open_reader(path: &Path) -> Result<Connection> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .map_err(|e| CoreError::Runtime(format!("Failed opening read-only SQLite: {e}")))?;
        configure_connection(&conn, DbProfile::ReadOnly, false, false)?;
        Ok(conn)
    }

    fn fill_readers(path: &Path, pool: &Mutex<Vec<Connection>>, count: usize) -> Result<()> {
        let mut guard = pool
            .lock()
            .map_err(|_| CoreError::Runtime("Read pool mutex poisoned".to_string()))?;
        while guard.len() < count {
            guard.push(Self::open_reader(path)?);
        }
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    pub fn write_tx_sync<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>) -> Result<T> + Send + 'static,
    {
        let (done_tx, done_rx) = mpsc::channel();
        let tx = self
            .inner
            .writer_tx
            .lock()
            .map_err(|_| CoreError::Runtime("Writer mutex poisoned".to_string()))?
            .clone()
            .ok_or_else(|| CoreError::Runtime("SQLite writer closed".to_string()))?;

        let mut opt_f = Some(f);
        tx.send(WriterCommand::Write(Box::new(move |conn| {
            let res = with_immediate_tx(conn, |transaction| {
                let job = opt_f
                    .take()
                    .ok_or_else(|| CoreError::Runtime("Write closure already executed".to_string()))?;
                job(transaction)
            });
            let _ = done_tx.send(res);
        })))
        .map_err(|_| CoreError::Runtime("SQLite writer thread stopped".to_string()))?;

        done_rx
            .recv()
            .map_err(|_| CoreError::Runtime("SQLite writer response dropped".to_string()))?
    }

    pub async fn write_tx<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>) -> Result<T> + Send + 'static,
    {
        let (done_tx, done_rx) = oneshot::channel();
        let tx = self
            .inner
            .writer_tx
            .lock()
            .map_err(|_| CoreError::Runtime("Writer mutex poisoned".to_string()))?
            .clone()
            .ok_or_else(|| CoreError::Runtime("SQLite writer closed".to_string()))?;

        let mut opt_f = Some(f);
        tx.send(WriterCommand::Write(Box::new(move |conn| {
            let res = with_immediate_tx(conn, |transaction| {
                let job = opt_f
                    .take()
                    .ok_or_else(|| CoreError::Runtime("Write closure already executed".to_string()))?;
                job(transaction)
            });
            let _ = done_tx.send(res);
        })))
        .map_err(|_| CoreError::Runtime("SQLite writer thread stopped".to_string()))?;

        done_rx
            .await
            .map_err(|_| CoreError::Runtime("SQLite writer response dropped".to_string()))?
    }

    pub fn read_sync<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&Connection) -> Result<T>,
    {
        let conn = {
            let mut guard = self
                .inner
                .read_pool
                .lock()
                .map_err(|_| CoreError::Runtime("Read pool mutex poisoned".to_string()))?;
            match guard.pop() {
                Some(c) => c,
                None => Self::open_reader(&self.inner.path)?,
            }
        };
        let res = f(&conn);
        if let Ok(mut guard) = self.inner.read_pool.lock() {
            if guard.len() < self.inner.reader_count {
                guard.push(conn);
            }
        }
        res
    }

    pub async fn read<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
    {
        let _permit = self
            .inner
            .read_sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| CoreError::Runtime("Read semaphore closed".to_string()))?;
        let pool = self.clone();
        tokio::task::spawn_blocking(move || {
            let out = pool.read_sync(f);
            drop(_permit);
            out
        })
        .await
        .map_err(|e| CoreError::Runtime(format!("SQLite read task failed: {e}")))?
    }

    /// Safely drop and recreate tables in place (avoids Windows open-handle unlink failures).
    pub fn rebuild_in_place(
        &self,
        drop_sql: &'static str,
        migrations: &'static [(u32, MigrationFn)],
    ) -> Result<()> {
        let (done_tx, done_rx) = mpsc::channel();
        let tx = self
            .inner
            .writer_tx
            .lock()
            .map_err(|_| CoreError::Runtime("Writer mutex poisoned".to_string()))?
            .clone()
            .ok_or_else(|| CoreError::Runtime("SQLite writer closed".to_string()))?;

        // Drain read-only handles before schema drop/VACUUM.
        if let Ok(mut guard) = self.inner.read_pool.lock() {
            guard.clear();
        }

        tx.send(WriterCommand::Write(Box::new(move |conn| {
            let result = (|| -> Result<()> {
                conn.execute_batch("PRAGMA foreign_keys = OFF;")
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                let drop_res = conn.execute_batch(drop_sql);
                let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
                drop_res.map_err(|e| CoreError::Runtime(format!("Rebuild drop failed: {e}")))?;
                conn.execute_batch("PRAGMA user_version = 0; VACUUM;")
                    .map_err(|e| CoreError::Runtime(format!("Rebuild vacuum failed: {e}")))?;
                run_migrations(conn, migrations)?;
                Ok(())
            })();
            let _ = done_tx.send(result);
        })))
        .map_err(|_| CoreError::Runtime("SQLite writer thread stopped".to_string()))?;

        let outcome = done_rx
            .recv()
            .map_err(|_| CoreError::Runtime("SQLite rebuild response dropped".to_string()))?;
        let _ = Self::fill_readers(&self.inner.path, &self.inner.read_pool, self.inner.reader_count);
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn mig_v1(tx: &Transaction<'_>) -> Result<()> {
        tx.execute_batch("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT NOT NULL);")
            .map_err(|e| CoreError::Runtime(e.to_string()))
    }

    static TEST_MIGS: &[(u32, MigrationFn)] = &[(1, mig_v1)];

    #[test]
    fn enforces_pragma_golden_baseline_and_0600_perms() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("test.sqlite");
        let pool = DbPool::open(db_path.clone(), DbProfile::Memory, 2, TEST_MIGS).unwrap();

        let (busy, jm, fk, mmap, uv): (i64, String, i64, i64, i64) = pool
            .read_sync(|conn| {
                Ok((
                    conn.query_row("PRAGMA busy_timeout;", [], |r| r.get(0)).unwrap(),
                    conn.query_row("PRAGMA journal_mode;", [], |r| r.get(0)).unwrap(),
                    conn.query_row("PRAGMA foreign_keys;", [], |r| r.get(0)).unwrap(),
                    conn.query_row("PRAGMA mmap_size;", [], |r| r.get(0)).unwrap(),
                    conn.query_row("PRAGMA user_version;", [], |r| r.get(0)).unwrap(),
                ))
            })
            .unwrap();
        assert_eq!(busy, 5000);
        assert_eq!(jm.to_lowercase(), "wal");
        assert_eq!(fk, 1);
        assert_eq!(mmap, 0);
        assert_eq!(uv, 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Write and read back, plus verify read connection rejects writes.
        pool.write_tx_sync(|tx| {
            tx.execute("INSERT INTO items (id, val) VALUES (1, 'ok')", [])
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })
        .unwrap();

        let val: String = pool
            .read_sync(|c| {
                assert!(c.execute("DELETE FROM items", []).is_err());
                c.query_row("SELECT val FROM items WHERE id = 1", [], |r| r.get(0))
                    .map_err(|e| CoreError::Runtime(e.to_string()))
            })
            .unwrap();
        assert_eq!(val, "ok");

        // Rebuild in place clears rows and re-runs migration cleanly.
        pool.rebuild_in_place("DROP TABLE IF EXISTS items;", TEST_MIGS)
            .unwrap();
        let count: i64 = pool
            .read_sync(|c| {
                c.query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))
                    .map_err(|e| CoreError::Runtime(e.to_string()))
            })
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn decodes_unaligned_f32_le_blob_safely() {
        let mut buf = vec![0u8]; // force unaligned slice start
        buf.extend_from_slice(&1.5f32.to_le_bytes());
        buf.extend_from_slice(&(-2.25f32).to_le_bytes());
        let decoded = decode_f32_le_blob(&buf[1..]).unwrap();
        assert_eq!(decoded, vec![1.5, -2.25]);
        assert!(decode_f32_le_blob(&[1, 2, 3]).is_none());
    }
}
