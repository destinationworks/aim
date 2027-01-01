mod agents;
mod artifacts;
mod claims;
mod messages;
mod schema;
mod visibility;

use visibility::HostVisibility;
pub use visibility::{
    host_can_view_message, host_can_view_message_with_authz, HostAuthzPolicy, SharedHostAuthz,
};

use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::GroupConfig;
use aim_proto::wire::check_sha256;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::Value;

pub(super) const VISIBLE_MESSAGE_LIMIT: usize = 200;

#[derive(Clone, Debug)]
pub enum StoreError {
    BadRequest(String),
    Forbidden(String),
    NotFound(String),
    Conflict(String),
    QuotaExceeded(String),
    StorageFull(String),
    Internal(String),
}

impl StoreError {
    pub(super) fn from_db(err: rusqlite::Error) -> Self {
        Self::Internal(format!("database error: {err}"))
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        Self::from_db(err)
    }
}

#[derive(Clone, Debug)]
pub struct StoreConfig {
    pub agent_ttl_ms: i64,
    pub default_message_ttl_ms: i64,
    pub default_claim_ttl_ms: i64,
    pub claim_stale_grace_ms: i64,
    pub default_accept_lease_ms: i64,
    pub max_messages: usize,
    pub max_messages_per_host: usize,
    pub max_agents: usize,
    pub max_agents_per_host: usize,
    pub max_claims_per_host: usize,
    pub max_claims_per_agent: usize,
    pub max_artifacts_total_bytes: u64,
    pub max_artifacts_bytes_per_host: u64,
    pub agent_retention_ms: i64,
    pub groups: Vec<GroupConfig>,
    pub authz: SharedHostAuthz,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            agent_ttl_ms: 300_000,
            default_message_ttl_ms: 7 * 24 * 3600 * 1000,
            default_claim_ttl_ms: 1800 * 1000,
            claim_stale_grace_ms: 1200 * 1000,
            default_accept_lease_ms: 900 * 1000,
            max_messages: 50_000,
            max_messages_per_host: 10_000,
            max_agents: 2_000,
            max_agents_per_host: 256,
            max_claims_per_host: 256,
            max_claims_per_agent: 64,
            max_artifacts_total_bytes: 512 * 1024 * 1024,
            max_artifacts_bytes_per_host: 128 * 1024 * 1024,
            agent_retention_ms: 30 * 24 * 3600 * 1000,
            groups: Vec::new(),
            authz: SharedHostAuthz::default(),
        }
    }
}

pub(super) struct ReadPool {
    db_path: PathBuf,
    state: Mutex<ReadPoolState>,
    available: Condvar,
    max_size: usize,
}

pub(super) struct ReadPoolState {
    conns: Vec<Connection>,
    active: usize,
}

impl ReadPool {
    pub(super) fn new(db_path: PathBuf, max_size: usize) -> Self {
        Self {
            db_path,
            state: Mutex::new(ReadPoolState {
                conns: Vec::new(),
                active: 0,
            }),
            available: Condvar::new(),
            max_size: max_size.max(1),
        }
    }

    pub(super) fn acquire(&self) -> Result<PooledConn<'_>, StoreError> {
        let conn = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| StoreError::Internal("read pool lock poisoned".into()))?;
            while state.active >= self.max_size {
                state = self
                    .available
                    .wait(state)
                    .map_err(|_| StoreError::Internal("read pool lock poisoned".into()))?;
            }
            state.active += 1;
            state.conns.pop()
        };

        // The lease owns the admission slot before connection creation. Its
        // Drop implementation releases the slot if opening the connection
        // returns an error or unwinds.
        let mut lease = PooledConn { conn, pool: self };
        if lease.conn.is_none() {
            let conn = Connection::open_with_flags(
                &self.db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
            )
            .map_err(|e| StoreError::Internal(format!("sqlite read open failed: {e}")))?;
            let _ = conn.busy_timeout(Duration::from_secs(5));
            let _ = conn.execute_batch("PRAGMA query_only=ON;");
            lease.conn = Some(conn);
        }

        Ok(lease)
    }

    fn release(&self, conn: Option<Connection>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(conn) = conn {
            if state.conns.len() < self.max_size {
                state.conns.push(conn);
            }
        }
        state.active = state.active.saturating_sub(1);
        drop(state);
        self.available.notify_one();
    }
}

pub(super) struct PooledConn<'a> {
    pub(super) conn: Option<Connection>,
    pool: &'a ReadPool,
}

impl<'a> std::ops::Deref for PooledConn<'a> {
    type Target = Connection;
    fn deref(&self) -> &Self::Target {
        self.conn.as_ref().unwrap()
    }
}

impl<'a> Drop for PooledConn<'a> {
    fn drop(&mut self) {
        self.pool.release(self.conn.take());
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendNotify {
    pub seq: u64,
    /// `None` wakes all host subscribers; `Some(hosts)` wakes only listed hosts.
    pub target_hosts: Option<Vec<String>>,
}

#[derive(Clone)]
pub struct Store {
    pub(super) conn: Arc<Mutex<Connection>>,
    pub(super) read_pool: Arc<ReadPool>,
    pub(super) artifacts_dir: PathBuf,
    pub(super) artifact_io_lock: Arc<Mutex<()>>,
    pub(super) cfg: StoreConfig,
    pub(super) keyring: Option<crate::auth::KeyRing>,
    /// Owner silence measured before this time may be the hub's own downtime.
    pub(super) silence_trusted_from_ms: Arc<std::sync::atomic::AtomicI64>,
}

pub(super) struct CachedAgentMeta {
    pub(super) repo: Option<String>,
    pub(super) caps: Vec<String>,
    pub(super) read_position: u64,
    pub(super) seen_ms: Option<i64>,
    pub(super) active_ms: Option<i64>,
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// Reads only attachment fields with an explicit digest shape. Free-text
/// occurrences and unrelated nested JSON values are never treated as shares.
pub(super) fn explicit_artifact_refs(payload: Option<&Value>) -> Result<Vec<String>, String> {
    let Some(object) = payload.and_then(Value::as_object) else {
        return Ok(Vec::new());
    };

    let mut refs = Vec::new();
    if let Some(Value::String(sha256)) = object.get("artifact") {
        if check_sha256(sha256).is_ok() {
            refs.push(sha256.clone());
        }
    }

    if let Some(artifacts) = object.get("artifacts") {
        let Some(artifacts) = artifacts.as_array() else {
            return Err("payload.artifacts must be an array of attachment references".into());
        };
        for artifact in artifacts {
            let sha256 = if let Some(sha256) = artifact.as_str() {
                sha256
            } else if let Some(sha256) = artifact.get("sha256").and_then(Value::as_str) {
                sha256
            } else {
                return Err(
                    "each payload.artifacts entry must be a SHA-256 string or an object with a sha256 string".into(),
                );
            };
            check_sha256(sha256).map_err(|_| {
                "payload attachment sha256 must be 64 lowercase hex characters".to_string()
            })?;
            if !refs.iter().any(|existing| existing == sha256) {
                refs.push(sha256.to_string());
            }
        }
    }

    Ok(refs)
}

impl Store {
    pub fn authz(&self) -> arc_swap::Guard<Arc<HostAuthzPolicy>> {
        self.cfg.authz.load()
    }

    pub fn reload_authz(&self, policy: HostAuthzPolicy) {
        self.cfg.authz.store(policy);
    }

    pub fn checkpoint_truncate(&self) -> Result<(), StoreError> {
        let db = self
            .conn
            .lock()
            .map_err(|_| StoreError::Internal("db lock poisoned".into()))?;
        let _ = db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        Ok(())
    }

    pub fn prune_expired(&self) -> Result<(usize, usize, usize), StoreError> {
        let now = now_ms();
        let _io_guard = self
            .artifact_io_lock
            .lock()
            .map_err(|_| StoreError::Internal("artifact lock poisoned".into()))?;

        let (msgs, claims, arts, expired_shas) = {
            let mut db = self
                .conn
                .lock()
                .map_err(|_| StoreError::Internal("db lock poisoned".into()))?;
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

            // Prune stale agents (claims past grace first so offline owners don't leave ghosts).
            let msgs = tx.execute("DELETE FROM messages WHERE expires_ms <= ?1", [now])?;
            let claims = self.reap_stale_claims(&tx, now)?;
            let agent_cutoff = now.saturating_sub(self.cfg.agent_retention_ms);
            let _ = tx.execute("DELETE FROM agents WHERE seen_ms <= ?1", [agent_cutoff])?;

            let mut expired_shas = Vec::new();
            {
                let mut stmt = tx.prepare("SELECT sha256 FROM artifacts WHERE expires_ms <= ?1")?;
                let mut rows = stmt.query([now])?;
                while let Some(row) = rows.next()? {
                    expired_shas.push(row.get::<_, String>(0)?);
                }
            }
            let arts = tx.execute("DELETE FROM artifacts WHERE expires_ms <= ?1", [now])?;
            let _ = tx.execute("DELETE FROM artifact_owners WHERE expires_ms <= ?1", [now])?;
            tx.commit()?;

            let _ = db.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
            (msgs, claims, arts, expired_shas)
        };

        // Release SQLite write lock before touching the filesystem so writers
        // are never starved during directory scans or file unlinks.
        for sha in &expired_shas {
            let _ = std::fs::remove_file(self.artifacts_dir.join(format!("{sha}.br")));
        }

        if let Ok(entries) = std::fs::read_dir(&self.artifacts_dir) {
            let mut br_candidates = Vec::new();
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("br") {
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                        br_candidates.push((stem.to_string(), path));
                    }
                } else if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                    if name.starts_with(".staging.") && name.ends_with(".tmp") {
                        if let Ok(meta) = entry.metadata() {
                            if let Ok(modified) = meta.modified() {
                                if modified
                                    .elapsed()
                                    .is_ok_and(|age| age > Duration::from_secs(3600))
                                {
                                    let _ = std::fs::remove_file(&path);
                                }
                            }
                        }
                    }
                }
            }

            if !br_candidates.is_empty() {
                let read_db = self.read_pool.acquire()?;
                let mut stmt = read_db.prepare("SELECT 1 FROM artifacts WHERE sha256=?1")?;
                for (stem, path) in br_candidates {
                    let exists: bool = stmt
                        .query_row([&stem], |_| Ok(true))
                        .optional()
                        .unwrap_or(None)
                        .unwrap_or(false);
                    if !exists {
                        let _ = std::fs::remove_file(&path);
                    }
                }
            }
        }

        Ok((msgs, claims, arts))
    }
}

#[cfg(test)]
mod read_pool_tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;

    fn initialized_pool(max_size: usize) -> (tempfile::TempDir, Arc<ReadPool>) {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("read-pool.sqlite");
        let db = Connection::open(&db_path).unwrap();
        db.execute_batch("CREATE TABLE probe(value INTEGER);")
            .unwrap();
        drop(db);
        (dir, Arc::new(ReadPool::new(db_path, max_size)))
    }

    #[test]
    fn read_pool_blocks_above_active_limit_and_releases_admission_on_drop() {
        let (_dir, pool) = initialized_pool(1);
        let held = pool.acquire().unwrap();
        assert_eq!(pool.state.lock().unwrap().active, 1);

        let pool_for_thread = pool.clone();
        let (started_tx, started_rx) = mpsc::channel();
        let (acquired_tx, acquired_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            started_tx.send(()).unwrap();
            let conn = pool_for_thread.acquire().unwrap();
            let active = pool_for_thread.state.lock().unwrap().active;
            acquired_tx.send(active).unwrap();
            drop(conn);
        });

        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(acquired_rx.recv_timeout(Duration::from_millis(50)).is_err());

        drop(held);
        assert_eq!(acquired_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 1);
        worker.join().unwrap();

        let state = pool.state.lock().unwrap();
        assert_eq!(state.active, 0);
        assert_eq!(state.conns.len(), 1);
    }

    #[test]
    fn failed_read_connection_open_releases_its_reserved_slot() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("missing.sqlite");
        let pool = ReadPool::new(db_path.clone(), 1);

        assert!(pool.acquire().is_err());
        assert_eq!(pool.state.lock().unwrap().active, 0);

        let db = Connection::open(&db_path).unwrap();
        db.execute_batch("CREATE TABLE probe(value INTEGER);")
            .unwrap();
        drop(db);
        assert!(pool.acquire().is_ok());
    }
}
