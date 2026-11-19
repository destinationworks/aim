use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::{GroupConfig, GroupRole};
use aim_proto::address::{deliverable, AgentId, Recipient, Selector};
use aim_proto::artifact::{compress_q6, decompress_verified};
use aim_proto::guard::artifact_content_issue;
use aim_proto::names::check_name;
use aim_proto::wire::{
    check_artifact_name, check_sha256, paths_overlap, AckRequest, AckResponse, AgentInfo,
    ArtifactInfo, ClaimInfo, ClaimRequest, ClaimResponse, InboxResponse, Message, MultiInboxEntry,
    MultiInboxRequest, MultiInboxResponse, OpenRequest, RegisterRequest, RegisterResponse,
    ReleaseRequest, SendRequest, SendResponse, StatusResponse, ThreadResponse, MAX_EXPIRY_SECS,
};
use aim_proto::{Performative, MAX_ARTIFACT_BR_BYTES, MAX_INBOX_LIMIT, UNTRUSTED_NOTICE};
use rand::RngCore;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde_json::Value;
use sha2::{Digest, Sha256};

const VISIBLE_MESSAGE_LIMIT: usize = 200;

#[derive(Clone, Debug)]
pub enum StoreError {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    QuotaExceeded(String),
    StorageFull(String),
    Internal(String),
}

impl StoreError {
    fn from_db(err: rusqlite::Error) -> Self {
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
    pub default_accept_lease_ms: i64,
    pub max_messages: usize,
    pub max_agents: usize,
    pub max_claims_per_host: usize,
    pub max_artifacts_total_bytes: u64,
    pub agent_retention_ms: i64,
    pub groups: Vec<GroupConfig>,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            agent_ttl_ms: 300_000,
            default_message_ttl_ms: 7 * 24 * 3600 * 1000,
            default_claim_ttl_ms: 3600 * 1000,
            default_accept_lease_ms: 900 * 1000,
            max_messages: 50_000,
            max_agents: 2_000,
            max_claims_per_host: 256,
            max_artifacts_total_bytes: 512 * 1024 * 1024,
            agent_retention_ms: 30 * 24 * 3600 * 1000,
            groups: Vec::new(),
        }
    }
}

struct ReadPool {
    db_path: PathBuf,
    state: Mutex<ReadPoolState>,
    available: Condvar,
    max_size: usize,
}

struct ReadPoolState {
    conns: Vec<Connection>,
    active: usize,
}

impl ReadPool {
    fn new(db_path: PathBuf, max_size: usize) -> Self {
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

    fn acquire(&self) -> Result<PooledConn<'_>, StoreError> {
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

struct PooledConn<'a> {
    conn: Option<Connection>,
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
    conn: Arc<Mutex<Connection>>,
    read_pool: Arc<ReadPool>,
    artifacts_dir: PathBuf,
    artifact_io_lock: Arc<Mutex<()>>,
    cfg: StoreConfig,
    keyring: Option<crate::auth::KeyRing>,
}

struct CachedAgentMeta {
    repo: Option<String>,
    caps: Vec<String>,
    read_position: u64,
    seen_ms: Option<i64>,
}

struct ExistingSendRequest {
    seq: i64,
    msg_id: String,
    thread: String,
    expires_ms: i64,
    assigned_group: Option<String>,
    assigned_to: Option<String>,
    task_category: Option<String>,
    assigned_role: Option<String>,
    not_before_ms: Option<i64>,
    idempotency_fingerprint: Option<String>,
    created_ms: i64,
    to_json: String,
    performative: String,
    reply_to: Option<i64>,
    body: String,
    payload_json: Option<String>,
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// Reads only attachment fields with an explicit digest shape. Free-text
/// occurrences and unrelated nested JSON values are never treated as shares.
fn explicit_artifact_refs(payload: Option<&Value>) -> Result<Vec<String>, String> {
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

/// Existing rows can be migrated only if their structured payload explicitly
/// names the artifact and its recorded first upload predates the message from
/// that same host. This avoids granting access retroactively based on a later
/// upload of the same digest.
fn migrate_artifact_shares(conn: &Connection, now: i64) -> Result<(), rusqlite::Error> {
    const BATCH_SIZE: i64 = 128;
    let tx = conn.unchecked_transaction()?;
    let migrated: bool = tx
        .query_row(
            "SELECT 1 FROM schema_migrations WHERE name='artifact_shares_v1'",
            [],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if migrated {
        tx.commit()?;
        return Ok(());
    }

    let mut after_seq = 0_i64;
    loop {
        let messages = {
            let mut stmt = tx.prepare(
                "SELECT seq, sender, created_ms, payload_json FROM messages
                 WHERE seq > ?1 AND expires_ms > ?2 AND payload_json IS NOT NULL
                 ORDER BY seq LIMIT ?3",
            )?;
            let rows = stmt.query_map(params![after_seq, now, BATCH_SIZE], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if messages.is_empty() {
            break;
        }

        for (seq, sender, message_created_ms, payload_json) in messages {
            after_seq = seq;
            let Some((sender_host, _)) = sender.split_once(':') else {
                continue;
            };
            let Ok(payload) = serde_json::from_str::<Value>(&payload_json) else {
                continue;
            };
            let Ok(refs) = explicit_artifact_refs(Some(&payload)) else {
                continue;
            };
            for sha256 in refs {
                let artifact: Option<(String, i64)> = tx
                    .query_row(
                        "SELECT host, created_ms FROM artifacts
                         WHERE sha256=?1 AND expires_ms > ?2",
                        params![sha256, now],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()?;
                let Some((first_owner_host, artifact_created_ms)) = artifact else {
                    continue;
                };
                // Legacy rows do not timestamp secondary owners. Only the
                // first owner can be proven to own the blob at message time.
                if first_owner_host == sender_host && artifact_created_ms < message_created_ms {
                    tx.execute(
                        "INSERT OR IGNORE INTO artifact_shares(sha256, message_seq, shared_by_host)
                         VALUES(?1, ?2, ?3)",
                        params![sha256, seq, sender_host],
                    )?;
                }
            }
        }
    }
    tx.execute(
        "INSERT INTO schema_migrations(name, completed_ms)
         VALUES('artifact_shares_v1', ?1)",
        [now],
    )?;
    tx.commit()
}

fn new_msg_id(now: i64) -> String {
    let mut r = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut r);
    let rand_u64 = u64::from_be_bytes(r);
    format!("msg-{now:012x}-{rand_u64:016x}")
}

fn new_thread_id(now: i64) -> String {
    let mut r = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut r);
    let rand_u64 = u64::from_be_bytes(r);
    format!("thr-{now:012x}-{rand_u64:016x}")
}

fn normalize_path(path: &str) -> String {
    aim_proto::wire::normalize_claim_path(path)
}

fn ensure_assignment_columns(conn: &Connection) -> Result<(), String> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(messages)")
        .map_err(|e| format!("cannot inspect message schema: {e}"))?;
    let columns = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| format!("cannot inspect message schema: {e}"))?
        .collect::<Result<std::collections::HashSet<_>, _>>()
        .map_err(|e| format!("cannot read message schema: {e}"))?;
    drop(stmt);

    if !columns.contains("assigned_group") {
        conn.execute("ALTER TABLE messages ADD COLUMN assigned_group TEXT", [])
            .map_err(|e| format!("cannot add group assignment provenance: {e}"))?;
    }
    if !columns.contains("assigned_to") {
        conn.execute("ALTER TABLE messages ADD COLUMN assigned_to TEXT", [])
            .map_err(|e| format!("cannot add group assignment target: {e}"))?;
    }
    if !columns.contains("task_category") {
        conn.execute("ALTER TABLE messages ADD COLUMN task_category TEXT", [])
            .map_err(|e| format!("cannot add task category: {e}"))?;
    }
    if !columns.contains("assigned_role") {
        conn.execute("ALTER TABLE messages ADD COLUMN assigned_role TEXT", [])
            .map_err(|e| format!("cannot add assignment role: {e}"))?;
    }
    if !columns.contains("not_before_ms") {
        conn.execute("ALTER TABLE messages ADD COLUMN not_before_ms INTEGER", [])
            .map_err(|e| format!("cannot add scheduled delivery time: {e}"))?;
    }
    if !columns.contains("idempotency_fingerprint") {
        conn.execute(
            "ALTER TABLE messages ADD COLUMN idempotency_fingerprint TEXT",
            [],
        )
        .map_err(|e| format!("cannot add idempotency request fingerprint: {e}"))?;
    }
    conn.execute_batch(
        "DROP INDEX IF EXISTS idx_messages_assignment;
         CREATE INDEX IF NOT EXISTS idx_messages_assignment_category
         ON messages(assigned_group, task_category, assigned_to, seq);",
    )
    .map_err(|e| format!("cannot index group assignments: {e}"))?;
    Ok(())
}

fn ensure_recipient_index(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS message_recipients (
             seq INTEGER NOT NULL,
             selector TEXT NOT NULL,
             PRIMARY KEY (seq, selector),
             FOREIGN KEY (seq) REFERENCES messages(seq) ON DELETE CASCADE
         );
         CREATE INDEX IF NOT EXISTS idx_message_recipients_selector_seq
             ON message_recipients(selector, seq);",
    )
    .map_err(|e| format!("cannot initialize recipient index: {e}"))?;

    let mut missing_rows = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT seq, to_json FROM messages
                 WHERE NOT EXISTS (
                     SELECT 1 FROM message_recipients mr WHERE mr.seq = messages.seq
                 )",
            )
            .map_err(|e| format!("cannot inspect unindexed messages: {e}"))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| format!("cannot query unindexed messages: {e}"))?;
        while let Some(row) = rows
            .next()
            .map_err(|e| format!("cannot read unindexed message row: {e}"))?
        {
            let seq: i64 = row
                .get(0)
                .map_err(|e| format!("cannot read unindexed message seq: {e}"))?;
            let to_json: String = row
                .get(1)
                .map_err(|e| format!("cannot read unindexed message recipients: {e}"))?;
            missing_rows.push((seq, to_json));
        }
    }

    if !missing_rows.is_empty() {
        let mut insert = conn
            .prepare("INSERT OR IGNORE INTO message_recipients(seq, selector) VALUES(?1, ?2)")
            .map_err(|e| format!("cannot prepare recipient backfill: {e}"))?;
        for (seq, to_json) in missing_rows {
            let recipients: Vec<String> = serde_json::from_str(&to_json).unwrap_or_default();
            for raw in recipients {
                if let Ok(sel) = Selector::parse(&raw) {
                    insert
                        .execute(params![seq, sel.to_string()])
                        .map_err(|e| format!("cannot backfill recipient index: {e}"))?;
                }
            }
        }
    }
    Ok(())
}

fn insert_message_recipients(
    tx: &rusqlite::Transaction<'_>,
    seq: i64,
    to: &[String],
) -> Result<(), StoreError> {
    let mut stmt =
        tx.prepare("INSERT OR IGNORE INTO message_recipients(seq, selector) VALUES(?1, ?2)")?;
    for raw in to {
        if let Ok(sel) = Selector::parse(raw) {
            stmt.execute(params![seq, sel.to_string()])?;
        }
    }
    Ok(())
}

fn notify_targets(to: &[String]) -> Option<Vec<String>> {
    let mut hosts = Vec::new();
    for raw in to {
        let Ok(sel) = Selector::parse(raw) else {
            return None;
        };
        let host = match sel {
            Selector::Host(h) => h,
            Selector::Agent(id) => id.host,
            _ => return None,
        };
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    if hosts.is_empty() {
        None
    } else {
        Some(hosts)
    }
}

fn send_request_fingerprint(request: &SendRequest) -> Result<String, StoreError> {
    let encoded = serde_json::to_vec(request).map_err(|error| {
        StoreError::Internal(format!("cannot encode request fingerprint: {error}"))
    })?;
    let digest = Sha256::digest(encoded);
    let hex = b"0123456789abcdef";
    let mut fingerprint = String::with_capacity(digest.len() * 2);
    for byte in digest {
        fingerprint.push(hex[(byte >> 4) as usize] as char);
        fingerprint.push(hex[(byte & 0x0f) as usize] as char);
    }
    Ok(fingerprint)
}

fn touch_sender(
    tx: &rusqlite::Transaction<'_>,
    sender_id: &AgentId,
    sender: &str,
    now: i64,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO agents(id, host, harness, session, caps_json, seen_ms, read_position)
         VALUES(?1, ?2, ?3, ?4, '[]', ?5, 0)
         ON CONFLICT(id) DO UPDATE SET seen_ms=excluded.seen_ms",
        params![
            sender,
            sender_id.host,
            sender_id.harness,
            sender_id.session,
            now
        ],
    )?;
    Ok(())
}

impl Store {
    pub fn open(data_dir: &Path, cfg: StoreConfig) -> Result<Self, String> {
        Self::open_inner(data_dir, cfg, None)
    }

    pub fn open_with_keyring(
        data_dir: &Path,
        cfg: StoreConfig,
        keyring: crate::auth::KeyRing,
    ) -> Result<Self, String> {
        Self::open_inner(data_dir, cfg, Some(keyring))
    }

    fn open_inner(
        data_dir: &Path,
        cfg: StoreConfig,
        keyring: Option<crate::auth::KeyRing>,
    ) -> Result<Self, String> {
        aim_fs::ensure_private_dir(data_dir)
            .map_err(|e| format!("cannot prepare data_dir {}: {e}", data_dir.display()))?;
        let artifacts_dir = data_dir.join("artifacts");
        aim_fs::ensure_private_dir(&artifacts_dir).map_err(|e| {
            format!(
                "cannot prepare artifacts dir {}: {e}",
                artifacts_dir.display()
            )
        })?;

        let db_path = data_dir.join("aim.sqlite");
        let file = aim_fs::open_private_rw(&db_path)
            .map_err(|e| format!("cannot open database {}: {e}", db_path.display()))?;
        aim_fs::verify_private_file(&file)
            .map_err(|e| format!("database {} is not private: {e}", db_path.display()))?;
        if !aim_fs::same_file(&file, &db_path).map_err(|e| e.to_string())? {
            return Err("database changed during open".into());
        }
        drop(file);

        let conn = Connection::open(&db_path)
            .map_err(|e| format!("sqlite open failed for {}: {e}", db_path.display()))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| e.to_string())?;
        conn.execute_batch(
            "
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            PRAGMA foreign_keys=ON;

            CREATE TABLE IF NOT EXISTS agents (
                id TEXT PRIMARY KEY,
                host TEXT NOT NULL,
                harness TEXT NOT NULL,
                session TEXT NOT NULL,
                repo TEXT,
                worktree TEXT,
                branch TEXT,
                head TEXT,
                caps_json TEXT NOT NULL,
                note TEXT,
                seen_ms INTEGER NOT NULL,
                read_position INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_agents_host_seen ON agents(host, seen_ms);

            CREATE TABLE IF NOT EXISTS messages (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                msg_id TEXT NOT NULL UNIQUE,
                created_ms INTEGER NOT NULL,
                expires_ms INTEGER NOT NULL,
                sender TEXT NOT NULL,
                to_json TEXT NOT NULL,
                performative TEXT NOT NULL,
                thread TEXT NOT NULL,
                reply_to INTEGER,
                body TEXT NOT NULL,
                payload_json TEXT,
                idempotency_key TEXT,
                idempotency_fingerprint TEXT,
                assigned_group TEXT,
                assigned_to TEXT,
                task_category TEXT,
                assigned_role TEXT,
                not_before_ms INTEGER,
                accepted_by TEXT,
                accept_expires_ms INTEGER,
                closed INTEGER NOT NULL DEFAULT 0
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_idem
                ON messages(sender, idempotency_key)
                WHERE idempotency_key IS NOT NULL;
            CREATE INDEX IF NOT EXISTS idx_messages_thread
                ON messages(thread, seq);
            CREATE INDEX IF NOT EXISTS idx_messages_expires
                ON messages(expires_ms);

            CREATE TABLE IF NOT EXISTS message_recipients (
                seq INTEGER NOT NULL,
                selector TEXT NOT NULL,
                PRIMARY KEY (seq, selector),
                FOREIGN KEY (seq) REFERENCES messages(seq) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_message_recipients_selector_seq
                ON message_recipients(selector, seq);

            CREATE TABLE IF NOT EXISTS claims (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent TEXT NOT NULL,
                repo TEXT NOT NULL,
                path TEXT NOT NULL,
                note TEXT,
                created_ms INTEGER NOT NULL,
                expires_ms INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_claims_repo
                ON claims(repo, expires_ms);
            CREATE INDEX IF NOT EXISTS idx_claims_agent
                ON claims(agent, expires_ms);

            CREATE TABLE IF NOT EXISTS artifacts (
                sha256 TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                sender TEXT NOT NULL,
                host TEXT NOT NULL,
                raw_bytes INTEGER NOT NULL,
                br_bytes INTEGER NOT NULL,
                created_ms INTEGER NOT NULL,
                expires_ms INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_artifacts_host
                ON artifacts(host, expires_ms);

            CREATE TABLE IF NOT EXISTS artifact_owners (
                sha256 TEXT NOT NULL,
                host TEXT NOT NULL,
                expires_ms INTEGER NOT NULL,
                PRIMARY KEY (sha256, host)
            );

            CREATE TABLE IF NOT EXISTS artifact_shares (
                sha256 TEXT NOT NULL,
                message_seq INTEGER NOT NULL,
                shared_by_host TEXT NOT NULL,
                PRIMARY KEY (sha256, message_seq),
                FOREIGN KEY (sha256) REFERENCES artifacts(sha256) ON DELETE CASCADE,
                FOREIGN KEY (message_seq) REFERENCES messages(seq) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_artifact_shares_message
                ON artifact_shares(message_seq);

            CREATE TABLE IF NOT EXISTS schema_migrations (
                name TEXT PRIMARY KEY,
                completed_ms INTEGER NOT NULL
            );
            ",
        )
        .map_err(|e| format!("failed initializing schema: {e}"))?;
        ensure_assignment_columns(&conn)?;
        ensure_recipient_index(&conn)?;

        // Import legacy artifact ownership once only. Repeating this on each
        // startup would resurrect expired owners from artifact metadata.
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let owners_migrated: bool = conn
            .query_row(
                "SELECT 1 FROM schema_migrations WHERE name='artifact_owners_v1'",
                [],
                |_| Ok(true),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .unwrap_or(false);
        if version == 0 && !owners_migrated {
            let now = now_ms();
            let tx = conn
                .unchecked_transaction()
                .map_err(|e| format!("failed starting artifact_owners migration: {e}"))?;
            tx.execute(
                "INSERT OR IGNORE INTO artifact_owners(sha256, host, expires_ms)
                 SELECT sha256, host, expires_ms FROM artifacts",
                [],
            )
            .map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT OR IGNORE INTO schema_migrations(name, completed_ms)
                 VALUES('artifact_owners_v1', ?1)",
                [now],
            )
            .map_err(|e| e.to_string())?;
            tx.pragma_update(None, "user_version", 1_i64)
                .map_err(|e| e.to_string())?;
            tx.commit().map_err(|e| e.to_string())?;
        }

        migrate_artifact_shares(&conn, now_ms())
            .map_err(|e| format!("failed migrating artifact shares: {e}"))?;

        let read_pool = Arc::new(ReadPool::new(db_path, 4));
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            read_pool,
            artifacts_dir,
            artifact_io_lock: Arc::new(Mutex::new(())),
            cfg,
            keyring,
        })
    }

    fn check_agent_quota(&self, db: &Connection, agent: &str) -> Result<(), StoreError> {
        let exists: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM agents WHERE id=?1)",
            [agent],
            |r| r.get(0),
        )?;
        if !exists {
            let count: i64 = db.query_row("SELECT COUNT(*) FROM agents", [], |r| r.get(0))?;
            if count as usize >= self.cfg.max_agents {
                return Err(StoreError::QuotaExceeded(format!(
                    "maximum retained agents ({}) reached",
                    self.cfg.max_agents
                )));
            }
        }
        Ok(())
    }

    pub fn checkpoint_truncate(&self) -> Result<(), StoreError> {
        let db = self
            .conn
            .lock()
            .map_err(|_| StoreError::Internal("db lock poisoned".into()))?;
        let _ = db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        Ok(())
    }

    pub fn register(
        &self,
        host: &str,
        req: RegisterRequest,
    ) -> Result<RegisterResponse, StoreError> {
        req.validate().map_err(StoreError::BadRequest)?;
        let agent_id = AgentId::from_local(host, &req.agent).map_err(StoreError::BadRequest)?;
        let agent_str = agent_id.to_string();
        let caps_json =
            serde_json::to_string(&req.caps).map_err(|e| StoreError::Internal(e.to_string()))?;
        let now = now_ms();

        let mut db = self
            .conn
            .lock()
            .map_err(|_| StoreError::Internal("db lock poisoned".into()))?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM claims WHERE expires_ms <= ?1", [now])?;

        let cutoff = now.saturating_sub(self.cfg.agent_ttl_ms);
        self.check_agent_quota(&tx, &agent_str)?;

        tx.execute(
            "INSERT INTO agents(id, host, harness, session, repo, worktree, branch, head, caps_json, note, seen_ms, read_position)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0)
             ON CONFLICT(id) DO UPDATE SET
               host=excluded.host,
               harness=excluded.harness,
               session=excluded.session,
               repo=excluded.repo,
               worktree=excluded.worktree,
               branch=excluded.branch,
               head=excluded.head,
               caps_json=excluded.caps_json,
               note=excluded.note,
               seen_ms=excluded.seen_ms",
            params![
                agent_str,
                agent_id.host,
                agent_id.harness,
                agent_id.session,
                req.repo,
                req.worktree,
                req.branch,
                req.head,
                caps_json,
                req.note,
                now,
            ],
        )?;

        let read_position: i64 = tx.query_row(
            "SELECT read_position FROM agents WHERE id=?1",
            [&agent_str],
            |r| r.get(0),
        )?;
        let seq_head: i64 =
            tx.query_row("SELECT COALESCE(MAX(seq), 0) FROM messages", [], |r| {
                r.get(0)
            })?;
        let live_agents: i64 = tx.query_row(
            "SELECT COUNT(*) FROM agents WHERE seen_ms >= ?1",
            [cutoff],
            |r| r.get(0),
        )?;

        let mut conflicts = Vec::new();
        if let Some(ref repo) = req.repo {
            let mut stmt = tx.prepare(
                "SELECT id, agent, repo, path, note, expires_ms FROM claims
                 WHERE repo=?1 AND agent != ?2 AND expires_ms > ?3 ORDER BY id",
            )?;
            let mut rows = stmt.query(params![repo, &agent_str, now])?;
            while let Some(row) = rows.next()? {
                conflicts.push(ClaimInfo {
                    id: row.get(0)?,
                    agent: row.get(1)?,
                    repo: row.get(2)?,
                    path: row.get(3)?,
                    note: row.get(4)?,
                    expires_ms: row.get(5)?,
                });
            }
        }

        tx.commit()?;
        Ok(RegisterResponse {
            notice: UNTRUSTED_NOTICE.to_string(),
            agent: agent_str,
            host: host.to_string(),
            seq_head: seq_head.max(0) as u64,
            read_position: read_position.max(0) as u64,
            live_agents: live_agents.max(0) as usize,
            conflicts,
        })
    }

    pub fn send(
        &self,
        host: &str,
        mut req: SendRequest,
    ) -> Result<(SendResponse, Option<SendNotify>), StoreError> {
        let selectors = req.validate().map_err(StoreError::BadRequest)?;
        let request_fingerprint = req
            .idempotency_key
            .as_ref()
            .map(|_| send_request_fingerprint(&req))
            .transpose()?;
        let sender_id = AgentId::from_local(host, &req.agent).map_err(StoreError::BadRequest)?;
        let sender_str = sender_id.to_string();
        let now = now_ms();
        let requested_group = selectors.iter().find_map(|selector| match selector {
            Selector::Group(name) => Some(name.as_str()),
            _ => None,
        });
        let mut db = self
            .conn
            .lock()
            .map_err(|_| StoreError::Internal("db lock poisoned".into()))?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        if let Some(ref idem) = req.idempotency_key {
            let existing: Option<ExistingSendRequest> = tx
                .query_row(
                    "SELECT seq, msg_id, thread, expires_ms, assigned_group, assigned_to,
                            task_category, assigned_role, not_before_ms,
                            idempotency_fingerprint, created_ms, to_json, performative,
                            reply_to, body, payload_json
                     FROM messages WHERE sender=?1 AND idempotency_key=?2",
                    params![&sender_str, idem],
                    |r| {
                        Ok(ExistingSendRequest {
                            seq: r.get(0)?,
                            msg_id: r.get(1)?,
                            thread: r.get(2)?,
                            expires_ms: r.get(3)?,
                            assigned_group: r.get(4)?,
                            assigned_to: r.get(5)?,
                            task_category: r.get(6)?,
                            assigned_role: r.get(7)?,
                            not_before_ms: r.get(8)?,
                            idempotency_fingerprint: r.get(9)?,
                            created_ms: r.get(10)?,
                            to_json: r.get(11)?,
                            performative: r.get(12)?,
                            reply_to: r.get(13)?,
                            body: r.get(14)?,
                            payload_json: r.get(15)?,
                        })
                    },
                )
                .optional()?;
            if let Some(existing) = existing {
                let ExistingSendRequest {
                    seq,
                    msg_id,
                    thread,
                    expires_ms,
                    assigned_group: stored_group,
                    assigned_to: stored_assignee,
                    task_category: stored_category,
                    assigned_role: stored_role,
                    not_before_ms: stored_not_before_ms,
                    idempotency_fingerprint: stored_fingerprint,
                    created_ms,
                    to_json: stored_to_json,
                    performative: stored_performative,
                    reply_to: stored_reply_to,
                    body: stored_body,
                    payload_json: stored_payload_json,
                } = existing;
                if expires_ms <= now {
                    return Err(StoreError::Conflict(
                        "idempotency key belongs to an expired retained message".into(),
                    ));
                }
                let legacy_request_matches = || -> Result<bool, StoreError> {
                    let request_to_json = serde_json::to_string(&req.to)
                        .map_err(|error| StoreError::Internal(error.to_string()))?;
                    let request_payload_json = req
                        .payload
                        .as_ref()
                        .map(serde_json::to_string)
                        .transpose()
                        .map_err(|error| StoreError::Internal(error.to_string()))?;
                    let requested_ttl_ms = req
                        .expires_in_secs
                        .map(|secs| (secs as i64).saturating_mul(1000))
                        .unwrap_or(self.cfg.default_message_ttl_ms);
                    let expiry_matches = expires_ms.saturating_sub(created_ms) == requested_ttl_ms;
                    let recipient_matches = if let Some(group) = stored_group.as_deref() {
                        let group_selector = vec![format!("group:{group}")];
                        let assigned_recipient = stored_assignee
                            .as_ref()
                            .map(|assignee| vec![assignee.clone()])
                            .map(|recipient| serde_json::to_string(&recipient))
                            .transpose()
                            .map_err(|error| StoreError::Internal(error.to_string()))?;
                        requested_group == Some(group)
                            && req.to == group_selector
                            && assigned_recipient.as_deref() == Some(stored_to_json.as_str())
                            && stored_assignee.is_some()
                            && stored_role.is_some()
                            && req.task_category == stored_category
                            && req.not_before_ms == stored_not_before_ms
                    } else {
                        requested_group.is_none()
                            && stored_assignee.is_none()
                            && stored_role.is_none()
                            && req.task_category == stored_category
                            && req.not_before_ms == stored_not_before_ms
                            && request_to_json == stored_to_json
                    };
                    Ok(stored_fingerprint.is_none()
                        && req.lease_secs.is_none()
                        && recipient_matches
                        && req.performative.as_str() == stored_performative
                        && req.reply_to.map(|seq| seq as i64) == stored_reply_to
                        && req.thread.as_ref().is_none_or(|value| value == &thread)
                        && req.body == stored_body
                        && request_payload_json == stored_payload_json
                        && expiry_matches)
                };
                if stored_fingerprint
                    .as_deref()
                    .is_some_and(|stored| request_fingerprint.as_deref() == Some(stored))
                    || (stored_fingerprint.is_none() && legacy_request_matches()?)
                {
                    self.check_agent_quota(&tx, &sender_str)?;
                    touch_sender(&tx, &sender_id, &sender_str, now)?;
                    tx.commit()?;
                    return Ok((
                        SendResponse {
                            seq: seq as u64,
                            msg_id,
                            thread,
                            duplicate: true,
                            assigned_to: stored_assignee,
                            assigned_group: stored_group,
                            task_category: stored_category,
                            assigned_role: stored_role,
                            not_before_ms: stored_not_before_ms,
                        },
                        None,
                    ));
                }
                return Err(StoreError::Conflict(
                    "idempotency key was already used with different request content".into(),
                ));
            }
        }

        let requested_category = req.task_category.as_deref();
        let group_config = requested_group
            .map(|group_name| {
                let (group, enabled_hosts) = match &self.keyring {
                    Some(keyring) => keyring
                        .group_policy(group_name)
                        .map(|(group, hosts)| (Some(group), Some(hosts)))
                        .unwrap_or((None, None)),
                    None => (
                        self.cfg
                            .groups
                            .iter()
                            .find(|group| group.name == group_name)
                            .cloned(),
                        None,
                    ),
                };
                let group = group.ok_or_else(|| StoreError::NotFound("group not found".into()))?;
                let category =
                    requested_category.expect("group request validation requires task_category");
                let permission = group.posting_permissions.iter().find(|permission| {
                    permission.host == host
                        && permission
                            .task_categories
                            .iter()
                            .any(|allowed| allowed == category)
                });
                let Some(permission) = permission else {
                    return Err(StoreError::NotFound("group not found".into()));
                };
                let max_schedule_delay_secs = permission.max_schedule_delay_secs;
                let expires_in_secs = req
                    .expires_in_secs
                    .expect("group request validation requires expires_in_secs");
                if expires_in_secs > permission.max_expires_in_secs {
                    return Err(StoreError::BadRequest(
                        "expires_in_secs exceeds the group posting grant".into(),
                    ));
                }
                Ok((group, enabled_hosts, max_schedule_delay_secs))
            })
            .transpose()?;

        // Keep sender's last-seen fresh without overwriting registered metadata.
        self.check_agent_quota(&tx, &sender_str)?;
        touch_sender(&tx, &sender_id, &sender_str, now)?;

        if let Some(not_before_ms) = req.not_before_ms {
            let max_schedule_delay_secs = group_config
                .as_ref()
                .map(|(_, _, max_delay)| *max_delay)
                .unwrap_or(MAX_EXPIRY_SECS);
            let ttl_ms = req
                .expires_in_secs
                .map(|secs| (secs as i64).saturating_mul(1000))
                .unwrap_or(self.cfg.default_message_ttl_ms);
            let expires_ms = now.saturating_add(ttl_ms);
            let latest_not_before_ms =
                now.saturating_add((max_schedule_delay_secs as i64).saturating_mul(1000));
            if not_before_ms <= now
                || not_before_ms > latest_not_before_ms
                || not_before_ms >= expires_ms
            {
                return Err(StoreError::BadRequest(
                    "not_before_ms is outside the allowed schedule horizon or message lifetime"
                        .into(),
                ));
            }
        }

        // Existing idempotent messages remain retryable when the storage quota
        // has since filled.
        let msg_count: i64 = tx.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))?;
        if msg_count as usize >= self.cfg.max_messages {
            return Err(StoreError::StorageFull(format!(
                "message storage full (max {} messages)",
                self.cfg.max_messages
            )));
        }

        let (assigned_to, assigned_role) = if let Some((group, enabled_hosts, _)) = group_config {
            let cutoff_ms = now.saturating_sub(self.cfg.agent_ttl_ms);
            let category = requested_category.expect("group request validation requires category");
            let candidates: Vec<String> = group
                .members
                .iter()
                .filter(|member| {
                    let permitted_role = match req.performative {
                        Performative::Request => member.role == GroupRole::Specialist,
                        Performative::RequestVerify => member.role == GroupRole::Reviewer,
                        _ => false,
                    };
                    permitted_role
                        && member
                            .responsibilities
                            .iter()
                            .any(|responsibility| responsibility == category)
                        && enabled_hosts.as_ref().is_none_or(|hosts| {
                            AgentId::parse_full(&member.agent)
                                .is_ok_and(|agent| hosts.contains(&agent.host))
                        })
                })
                .map(|member| member.agent.clone())
                .collect();
            let assignee = crate::assignment::choose(
                &tx,
                &group.name,
                category,
                &candidates,
                cutoff_ms,
                &sender_str,
            )?;
            let selected_member = group
                .members
                .iter()
                .find(|member| member.agent == assignee)
                .ok_or_else(|| StoreError::Internal("selected group member disappeared".into()))?;
            req.to = vec![assignee.clone()];
            (
                Some(assignee),
                Some(selected_member.role.as_str().to_string()),
            )
        } else {
            (None, None)
        };
        let assigned_group = requested_group.map(str::to_string);
        let task_category = req.task_category.clone();
        let not_before_ms = req.not_before_ms;

        let artifact_refs =
            explicit_artifact_refs(req.payload.as_ref()).map_err(StoreError::BadRequest)?;
        let mut shareable_artifact_refs = Vec::new();
        for sha256 in &artifact_refs {
            let owned_and_live: bool = tx
                .query_row(
                    "SELECT 1 FROM artifacts a
                     JOIN artifact_owners o ON o.sha256 = a.sha256
                     WHERE a.sha256=?1 AND a.expires_ms > ?2 AND o.host=?3 AND o.expires_ms > ?2",
                    params![sha256, now, host],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false);
            // Keep an arbitrary non-owner reference as message data, but never
            // let it grant access to the referenced artifact.
            if owned_and_live {
                shareable_artifact_refs.push(sha256.clone());
            }
        }

        let msg_id = new_msg_id(now);
        let thread = if let Some(parent_seq_u64) = req.reply_to {
            let parent_seq = i64::try_from(parent_seq_u64)
                .map_err(|_| StoreError::BadRequest("reply_to out of range".into()))?;
            struct ParentRow {
                sender: String,
                to_json: String,
                perf_str: String,
                thread: String,
                accepted_by: Option<String>,
                accept_expires_ms: Option<i64>,
                closed: i64,
                expires_ms: i64,
                assigned_group: Option<String>,
                assigned_to: Option<String>,
            }
            let parent_row: Option<ParentRow> = tx
                .query_row(
                    "SELECT sender, to_json, performative, thread, accepted_by, accept_expires_ms, closed, expires_ms,
                            assigned_group, assigned_to
                     FROM messages WHERE seq=?1",
                    [parent_seq],
                    |r| {
                        Ok(ParentRow {
                            sender: r.get(0)?,
                            to_json: r.get(1)?,
                            perf_str: r.get(2)?,
                            thread: r.get(3)?,
                            accepted_by: r.get(4)?,
                            accept_expires_ms: r.get(5)?,
                            closed: r.get(6)?,
                            expires_ms: r.get(7)?,
                            assigned_group: r.get(8)?,
                            assigned_to: r.get(9)?,
                        })
                    },
                )
                .optional()?;
            let Some(ParentRow {
                sender: parent_sender,
                to_json: parent_to_json,
                perf_str: parent_perf_str,
                thread: parent_thread,
                accepted_by,
                accept_expires_ms,
                closed,
                expires_ms: parent_expires,
                assigned_group: parent_assigned_group,
                assigned_to: parent_assigned_to,
            }) = parent_row
            else {
                return Err(StoreError::NotFound(format!(
                    "parent message seq {parent_seq_u64} not found"
                )));
            };

            // Host isolation: can caller host view this parent message?
            if !host_can_view_message(&tx, host, &parent_sender, &parent_to_json)? {
                return Err(StoreError::NotFound(format!(
                    "parent message seq {parent_seq_u64} not found"
                )));
            }

            if parent_expires <= now {
                return Err(StoreError::BadRequest(format!(
                    "parent message seq {parent_seq_u64} has expired"
                )));
            }
            let parent_perf = Performative::parse(&parent_perf_str)
                .ok_or_else(|| StoreError::Internal("corrupt parent performative".into()))?;
            if !req.performative.may_reply_to(parent_perf) {
                return Err(StoreError::BadRequest(format!(
                    "{} cannot reply to {}",
                    req.performative.as_str(),
                    parent_perf.as_str()
                )));
            }
            if let Some(ref req_thread) = req.thread {
                if req_thread != &parent_thread {
                    return Err(StoreError::BadRequest(format!(
                        "reply thread '{req_thread}' must match parent thread '{parent_thread}'"
                    )));
                }
            }

            if parent_perf.is_request() {
                if closed != 0 {
                    return Err(StoreError::Conflict(format!(
                        "request seq {parent_seq_u64} is already closed"
                    )));
                }
                let sender_is_direct_recipient = parent_assigned_to.as_deref()
                    == Some(sender_str.as_str())
                    || (parent_assigned_group.is_none()
                        && serde_json::from_str::<Vec<String>>(&parent_to_json)
                            .unwrap_or_default()
                            .iter()
                            .any(|raw| {
                                Selector::parse(raw)
                                    .is_ok_and(|sel| sel.is_direct_match(&sender_id))
                            }));
                let sender_requester_progress = req.performative == Performative::Progress
                    && parent_sender == sender_str
                    && !sender_is_direct_recipient;
                if parent_assigned_group.is_some()
                    && matches!(
                        req.performative,
                        Performative::Accept
                            | Performative::Reject
                            | Performative::Progress
                            | Performative::Result
                    )
                    && !sender_requester_progress
                    && parent_assigned_to.as_deref() != Some(sender_str.as_str())
                {
                    return Err(StoreError::Conflict(
                        "group task controls are limited to the persisted assignee".into(),
                    ));
                }
                if sender_requester_progress && req.lease_secs.is_some() {
                    return Err(StoreError::BadRequest(
                        "original requester cannot set lease_secs on own request".into(),
                    ));
                }
                let lease_ms = req
                    .lease_secs
                    .map(|s| (s as i64).saturating_mul(1000))
                    .unwrap_or(self.cfg.default_accept_lease_ms);
                let active_holder = accepted_by
                    .as_deref()
                    .filter(|holder| *holder != sender_str && accept_expires_ms.unwrap_or(0) > now);

                match req.performative {
                    Performative::Accept => {
                        if let Some(holder) = active_holder {
                            return Err(StoreError::Conflict(format!(
                                "request seq {parent_seq_u64} is already accepted by {holder}"
                            )));
                        }
                        tx.execute(
                            "UPDATE messages SET accepted_by=?1, accept_expires_ms=?2 WHERE seq=?3",
                            params![&sender_str, now.saturating_add(lease_ms), parent_seq],
                        )?;
                    }
                    Performative::Progress => {
                        if !sender_requester_progress {
                            if let Some(holder) = active_holder {
                                return Err(StoreError::Conflict(format!(
                                    "request seq {parent_seq_u64} is accepted by {holder}"
                                )));
                            }
                            tx.execute(
                                "UPDATE messages SET accepted_by=?1, accept_expires_ms=?2 WHERE seq=?3",
                                params![&sender_str, now.saturating_add(lease_ms), parent_seq],
                            )?;
                        }
                    }
                    Performative::Reject => {
                        if let Some(holder) = active_holder {
                            return Err(StoreError::Conflict(format!(
                                "request seq {parent_seq_u64} is accepted by {holder}"
                            )));
                        }
                        if accepted_by.as_deref() == Some(sender_str.as_str()) {
                            tx.execute(
                                "UPDATE messages SET accepted_by=NULL, accept_expires_ms=NULL WHERE seq=?1",
                                [parent_seq],
                            )?;
                        }
                    }
                    Performative::Result => {
                        if let Some(holder) = active_holder {
                            return Err(StoreError::Conflict(format!(
                                "request seq {parent_seq_u64} is leased by {holder}"
                            )));
                        }
                        // RESULT closes the request; accept_expires_ms is cleared to NULL
                        tx.execute(
                            "UPDATE messages SET closed=1, accepted_by=COALESCE(accepted_by, ?1), accept_expires_ms=NULL WHERE seq=?2",
                            params![&sender_str, parent_seq],
                        )?;
                    }
                    Performative::Cancel => {
                        if parent_sender != sender_str {
                            return Err(StoreError::Conflict(
                                "only the original sender may CANCEL a request or query".into(),
                            ));
                        }
                        tx.execute(
                            "UPDATE messages SET closed=1, accept_expires_ms=NULL WHERE seq=?1",
                            [parent_seq],
                        )?;
                    }
                    _ => {}
                }
            } else if parent_perf == Performative::Query {
                if closed != 0 {
                    return Err(StoreError::Conflict(format!(
                        "query seq {parent_seq_u64} is already closed"
                    )));
                }
                if req.performative == Performative::Cancel {
                    if parent_sender != sender_str {
                        return Err(StoreError::Conflict(
                            "only the original sender may CANCEL a request or query".into(),
                        ));
                    }
                    tx.execute("UPDATE messages SET closed=1 WHERE seq=?1", [parent_seq])?;
                }
            } else if req.performative == Performative::Cancel {
                if parent_sender != sender_str {
                    return Err(StoreError::Conflict(
                        "only the original sender may CANCEL a request or query".into(),
                    ));
                }
                if closed != 0 {
                    return Err(StoreError::Conflict(format!(
                        "query seq {parent_seq_u64} is already closed"
                    )));
                }
                tx.execute("UPDATE messages SET closed=1 WHERE seq=?1", [parent_seq])?;
            }
            parent_thread
        } else {
            // New root message: block injecting into an existing thread
            if let Some(ref req_thread) = req.thread {
                let thread_exists: bool = tx
                    .query_row(
                        "SELECT 1 FROM messages WHERE thread=?1 LIMIT 1",
                        [req_thread],
                        |_| Ok(true),
                    )
                    .optional()?
                    .unwrap_or(false);
                if thread_exists {
                    return Err(StoreError::Conflict(format!(
                        "thread '{req_thread}' already exists; use reply_to to participate"
                    )));
                }
                req_thread.clone()
            } else {
                new_thread_id(now)
            }
        };

        let ttl_ms = req
            .expires_in_secs
            .map(|s| (s as i64).saturating_mul(1000))
            .unwrap_or(self.cfg.default_message_ttl_ms);
        let expires_ms = now.saturating_add(ttl_ms);
        let to_json =
            serde_json::to_string(&req.to).map_err(|e| StoreError::Internal(e.to_string()))?;
        let payload_json = req
            .payload
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| StoreError::Internal(e.to_string()))?;

        let reply_to_i64 = match req.reply_to {
            Some(v) => Some(
                i64::try_from(v)
                    .map_err(|_| StoreError::BadRequest("reply_to out of range".into()))?,
            ),
            None => None,
        };

        tx.execute(
            "INSERT INTO messages(msg_id, created_ms, expires_ms, sender, to_json, performative, thread,
             reply_to, body, payload_json, idempotency_key, idempotency_fingerprint,
             assigned_group, assigned_to, task_category, assigned_role, not_before_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                msg_id,
                now,
                expires_ms,
                sender_str,
                to_json,
                req.performative.as_str(),
                thread,
                reply_to_i64,
                req.body,
                payload_json,
                req.idempotency_key,
                request_fingerprint.as_deref(),
                assigned_group,
                assigned_to,
                task_category,
                assigned_role,
                not_before_ms,
            ],
        )?;
        let seq = tx.last_insert_rowid() as u64;
        for sha256 in shareable_artifact_refs {
            tx.execute(
                "INSERT INTO artifact_shares(sha256, message_seq, shared_by_host)
                 VALUES(?1, ?2, ?3)",
                params![sha256, seq as i64, host],
            )?;
        }
        insert_message_recipients(&tx, seq as i64, &req.to)?;
        let target_hosts = notify_targets(&req.to);
        tx.commit()?;

        Ok((
            SendResponse {
                seq,
                msg_id,
                thread,
                duplicate: false,
                assigned_to,
                assigned_group,
                task_category,
                assigned_role,
                not_before_ms,
            },
            Some(SendNotify { seq, target_hosts }),
        ))
    }

    pub fn inbox(
        &self,
        host: &str,
        agent: &str,
        after: Option<u64>,
        limit: Option<u32>,
        thread: Option<&str>,
        include_self: bool,
    ) -> Result<InboxResponse, StoreError> {
        let agent_id = AgentId::from_local(host, agent).map_err(StoreError::BadRequest)?;
        if let Some(t) = thread {
            check_name("thread", t).map_err(StoreError::BadRequest)?;
        }
        let after_i64 = match after {
            Some(v) => Some(
                i64::try_from(v)
                    .map_err(|_| StoreError::BadRequest("after out of range".into()))?,
            ),
            None => None,
        };
        let max_rows = limit.unwrap_or(100).clamp(1, MAX_INBOX_LIMIT) as usize;
        let now = now_ms();

        let db = self.read_pool.acquire()?;
        let tx = db.unchecked_transaction()?;

        let agent_str = agent_id.to_string();
        let meta = Self::lookup_agent_meta(&tx, &agent_str)?;
        let read_position = meta.read_position;
        let seen_ms = meta.seen_ms;

        // Read the boundary and recipient-visible messages from the same
        // SQLite snapshot. A send committed after this snapshot is established
        // is deferred to the next request and cannot be skipped by a persisted
        // `next_after` cursor.
        let seq_head: i64 =
            tx.query_row("SELECT COALESCE(MAX(seq), 0) FROM messages", [], |r| {
                r.get(0)
            })?;
        let seq_head = seq_head.max(0) as u64;

        let (messages, next_after) = Self::inbox_in_tx(
            &tx,
            &agent_id,
            &meta,
            after_i64,
            max_rows,
            thread,
            include_self,
            now,
            seq_head,
        )?;

        tx.commit()?;
        drop(db);

        self.refresh_stale_agents(vec![(agent_str, seen_ms)], now)?;

        Ok(InboxResponse {
            notice: UNTRUSTED_NOTICE.to_string(),
            messages,
            seq_head,
            next_after,
            read_position,
        })
    }

    pub fn inbox_multi(
        &self,
        host: &str,
        req: &MultiInboxRequest,
    ) -> Result<MultiInboxResponse, StoreError> {
        req.validate().map_err(StoreError::BadRequest)?;
        let max_rows = req.limit.unwrap_or(100).clamp(1, MAX_INBOX_LIMIT) as usize;
        let now = now_ms();

        struct ResolvedQuery<'a> {
            id: AgentId,
            id_str: String,
            raw_agent: &'a str,
            after_i64: Option<i64>,
            thread: Option<&'a str>,
            include_self: bool,
        }

        let mut resolved = Vec::with_capacity(req.agents.len());
        for q in &req.agents {
            let id = AgentId::from_local(host, &q.agent).map_err(StoreError::BadRequest)?;
            let id_str = id.to_string();
            let after_i64 = match q.after {
                Some(v) => Some(
                    i64::try_from(v)
                        .map_err(|_| StoreError::BadRequest("after out of range".into()))?,
                ),
                None => None,
            };
            resolved.push(ResolvedQuery {
                id,
                id_str,
                raw_agent: q.agent.as_str(),
                after_i64,
                thread: q.thread.as_deref(),
                include_self: q.include_self,
            });
        }

        let db = self.read_pool.acquire()?;
        let tx = db.unchecked_transaction()?;

        let seq_head: i64 =
            tx.query_row("SELECT COALESCE(MAX(seq), 0) FROM messages", [], |r| {
                r.get(0)
            })?;
        let seq_head = seq_head.max(0) as u64;

        let mut meta_cache: HashMap<String, CachedAgentMeta> = HashMap::new();
        let mut stale_candidates = Vec::new();
        let mut inboxes = Vec::with_capacity(resolved.len());

        for q in &resolved {
            if !meta_cache.contains_key(&q.id_str) {
                let meta = Self::lookup_agent_meta(&tx, &q.id_str)?;
                stale_candidates.push((q.id_str.clone(), meta.seen_ms));
                meta_cache.insert(q.id_str.clone(), meta);
            }
            let meta = &meta_cache[&q.id_str];
            let (messages, next_after) = Self::inbox_in_tx(
                &tx,
                &q.id,
                meta,
                q.after_i64,
                max_rows,
                q.thread,
                q.include_self,
                now,
                seq_head,
            )?;
            inboxes.push(MultiInboxEntry {
                agent: q.raw_agent.to_string(),
                thread: q.thread.map(str::to_string),
                messages,
                seq_head,
                next_after,
                read_position: meta.read_position,
            });
        }

        tx.commit()?;
        drop(db);

        self.refresh_stale_agents(stale_candidates, now)?;

        Ok(MultiInboxResponse {
            notice: UNTRUSTED_NOTICE.to_string(),
            seq_head,
            inboxes,
        })
    }

    fn lookup_agent_meta(
        tx: &rusqlite::Transaction<'_>,
        agent_str: &str,
    ) -> Result<CachedAgentMeta, StoreError> {
        let row: Option<(Option<String>, String, i64, i64)> = tx
            .query_row(
                "SELECT repo, caps_json, read_position, seen_ms FROM agents WHERE id=?1",
                [agent_str],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        Ok(match row {
            Some((repo, caps_json, rp, seen_ms)) => {
                let caps: Vec<String> = serde_json::from_str(&caps_json).unwrap_or_default();
                CachedAgentMeta {
                    repo,
                    caps,
                    read_position: rp.max(0) as u64,
                    seen_ms: Some(seen_ms),
                }
            }
            None => CachedAgentMeta {
                repo: None,
                caps: Vec::new(),
                read_position: 0,
                seen_ms: None,
            },
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn inbox_in_tx(
        tx: &rusqlite::Transaction<'_>,
        agent_id: &AgentId,
        meta: &CachedAgentMeta,
        after_i64: Option<i64>,
        max_rows: usize,
        thread: Option<&str>,
        include_self: bool,
        now: i64,
        seq_head: u64,
    ) -> Result<(Vec<Message>, u64), StoreError> {
        use rusqlite::types::Value as SqlValue;

        let recipient = Recipient {
            id: agent_id,
            repo: meta.repo.as_deref(),
            caps: &meta.caps,
        };
        let effective_after = after_i64.unwrap_or(meta.read_position as i64);

        let mut candidate_selectors = vec![
            "*".to_string(),
            format!("host:{}", agent_id.host),
            format!("harness:{}", agent_id.harness),
            agent_id.to_string(),
            agent_id.session.clone(),
        ];
        if let Some(ref repo) = meta.repo {
            candidate_selectors.push(format!("repo:{repo}"));
        }
        for cap in &meta.caps {
            candidate_selectors.push(format!("cap:{cap}"));
        }

        let start_idx = if thread.is_some() { 4 } else { 3 };
        let placeholders = (0..candidate_selectors.len())
            .map(|offset| format!("?{}", start_idx + offset))
            .collect::<Vec<_>>()
            .join(", ");

        let sql = if thread.is_some() {
            format!(
                "SELECT m.seq, m.msg_id, m.created_ms, m.expires_ms, m.sender, m.to_json, m.performative, m.thread, m.reply_to, m.body, m.payload_json,
                        m.assigned_group, m.task_category, m.assigned_role, m.not_before_ms
                 FROM messages m
                 WHERE m.thread = ?3 AND m.seq > ?1 AND m.expires_ms > ?2
                   AND EXISTS (
                       SELECT 1 FROM message_recipients mr
                       WHERE mr.seq = m.seq AND mr.selector IN ({placeholders})
                   )
                 ORDER BY m.seq ASC"
            )
        } else {
            format!(
                "SELECT DISTINCT m.seq, m.msg_id, m.created_ms, m.expires_ms, m.sender, m.to_json, m.performative, m.thread, m.reply_to, m.body, m.payload_json,
                        m.assigned_group, m.task_category, m.assigned_role, m.not_before_ms
                 FROM message_recipients mr
                 JOIN messages m ON m.seq = mr.seq
                 WHERE mr.selector IN ({placeholders}) AND mr.seq > ?1 AND m.expires_ms > ?2
                 ORDER BY m.seq ASC"
            )
        };

        let mut sql_params: Vec<SqlValue> = Vec::with_capacity(3 + candidate_selectors.len());
        sql_params.push(SqlValue::Integer(effective_after));
        sql_params.push(SqlValue::Integer(now));
        if let Some(t) = thread {
            sql_params.push(SqlValue::Text(t.to_string()));
        }
        for sel in candidate_selectors {
            sql_params.push(SqlValue::Text(sel));
        }

        let mut messages = Vec::new();
        let mut hit_limit = false;
        let mut stmt = tx.prepare(&sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(sql_params))?;
        while let Some(row) = rows.next()? {
            let sender: String = row.get(4)?;
            let Ok(sender_id) = AgentId::parse_full(&sender) else {
                continue;
            };
            let to_json: String = row.get(5)?;
            let to_strings: Vec<String> = serde_json::from_str(&to_json).unwrap_or_default();
            let selectors: Vec<Selector> = to_strings
                .iter()
                .filter_map(|s| Selector::parse(s).ok())
                .collect();
            if deliverable(&selectors, &sender_id, &recipient, include_self) {
                if messages.len() >= max_rows {
                    hit_limit = true;
                    break;
                }
                messages.push(decode_message_row(row)?);
            }
        }
        drop(rows);
        drop(stmt);

        let last_seq = messages
            .last()
            .map_or(effective_after.max(0) as u64, |message| message.seq);
        let next_after = if !hit_limit && thread.is_none() {
            seq_head.max(last_seq).max(effective_after.max(0) as u64)
        } else {
            last_seq
        };

        Ok((messages, next_after))
    }

    fn refresh_stale_agents(
        &self,
        candidates: Vec<(String, Option<i64>)>,
        now: i64,
    ) -> Result<(), StoreError> {
        // Refresh presence after read snapshots close. Authenticated inbox reads
        // act as listener heartbeats, throttled to a fraction of the TTL.
        let heartbeat_cutoff = now.saturating_sub((self.cfg.agent_ttl_ms / 3).clamp(1, 60_000));
        let mut due_ids = HashSet::new();
        for (id, seen_ms) in candidates {
            if seen_ms.is_some_and(|seen| seen <= heartbeat_cutoff) {
                due_ids.insert(id);
            }
        }
        if due_ids.is_empty() {
            return Ok(());
        }

        let mut db = self
            .conn
            .lock()
            .map_err(|_| StoreError::Internal("db lock poisoned".into()))?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        for id in due_ids {
            tx.execute(
                "UPDATE agents SET seen_ms=?2 WHERE id=?1 AND seen_ms<=?3",
                params![id, now, heartbeat_cutoff],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn ack(&self, host: &str, req: AckRequest) -> Result<AckResponse, StoreError> {
        req.validate().map_err(StoreError::BadRequest)?;
        let agent_id = AgentId::from_local(host, &req.agent).map_err(StoreError::BadRequest)?;
        let agent_str = agent_id.to_string();
        let now = now_ms();
        let read_to_i64 = i64::try_from(req.read_to)
            .map_err(|_| StoreError::BadRequest("read_to out of range".into()))?;

        let mut db = self
            .conn
            .lock()
            .map_err(|_| StoreError::Internal("db lock poisoned".into()))?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let seq_head: i64 =
            tx.query_row("SELECT COALESCE(MAX(seq), 0) FROM messages", [], |r| {
                r.get(0)
            })?;
        let clamped_read_to = read_to_i64.min(seq_head);
        self.check_agent_quota(&tx, &agent_str)?;

        tx.execute(
            "INSERT INTO agents(id, host, harness, session, caps_json, seen_ms, read_position)
             VALUES(?1, ?2, ?3, ?4, '[]', ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
               seen_ms=excluded.seen_ms,
               read_position=MAX(agents.read_position, excluded.read_position)",
            params![
                agent_str,
                agent_id.host,
                agent_id.harness,
                agent_id.session,
                now,
                clamped_read_to,
            ],
        )?;
        let read_position: i64 = tx.query_row(
            "SELECT read_position FROM agents WHERE id=?1",
            [&agent_str],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(AckResponse {
            agent: agent_str,
            read_position: read_position.max(0) as u64,
        })
    }

    pub fn claim(&self, host: &str, mut req: ClaimRequest) -> Result<ClaimResponse, StoreError> {
        req.validate().map_err(StoreError::BadRequest)?;
        let agent_id = AgentId::from_local(host, &req.agent).map_err(StoreError::BadRequest)?;
        let agent_str = agent_id.to_string();
        let ttl_ms = req
            .ttl_secs
            .map(|s| (s as i64).saturating_mul(1000))
            .unwrap_or(self.cfg.default_claim_ttl_ms);

        // Normalize and deduplicate paths
        let mut unique_paths = Vec::with_capacity(req.paths.len());
        for p in req.paths {
            let norm = normalize_path(&p);
            if !unique_paths.contains(&norm) {
                unique_paths.push(norm);
            }
        }
        req.paths = unique_paths;

        let mut db = self
            .conn
            .lock()
            .map_err(|_| StoreError::Internal("db lock poisoned".into()))?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = now_ms();
        let expires_ms = now.saturating_add(ttl_ms);
        tx.execute("DELETE FROM claims WHERE expires_ms <= ?1", [now])?;

        // Match the host literally, including any underscores in its name.
        let host_prefix = format!("{host}:");
        let current_claims: i64 = tx.query_row(
            "SELECT COUNT(*) FROM claims WHERE SUBSTR(agent, 1, ?1) = ?2 AND expires_ms > ?3",
            params![host_prefix.len() as i64, host_prefix, now],
            |r| r.get(0),
        )?;
        let mut available_slots = self
            .cfg
            .max_claims_per_host
            .saturating_sub(current_claims as usize);

        // Keep agent last-seen fresh
        self.check_agent_quota(&tx, &agent_str)?;
        tx.execute(
            "INSERT INTO agents(id, host, harness, session, caps_json, seen_ms, read_position)
             VALUES(?1, ?2, ?3, ?4, '[]', ?5, 0)
             ON CONFLICT(id) DO UPDATE SET seen_ms=excluded.seen_ms",
            params![
                agent_str,
                agent_id.host,
                agent_id.harness,
                agent_id.session,
                now
            ],
        )?;

        // Gather existing live claims in this repo by OTHER agents to compute conflicts.
        let mut other_claims = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT id, agent, repo, path, note, expires_ms FROM claims
                 WHERE repo=?1 AND agent != ?2 AND expires_ms > ?3 ORDER BY id",
            )?;
            let mut rows = stmt.query(params![&req.repo, &agent_str, now])?;
            while let Some(row) = rows.next()? {
                other_claims.push(ClaimInfo {
                    id: row.get(0)?,
                    agent: row.get(1)?,
                    repo: row.get(2)?,
                    path: row.get(3)?,
                    note: row.get(4)?,
                    expires_ms: row.get(5)?,
                });
            }
        }

        let mut conflicts = Vec::new();
        for existing in &other_claims {
            if req.paths.iter().any(|p| paths_overlap(&existing.path, p)) {
                conflicts.push(existing.clone());
            }
        }

        let mut claims = Vec::new();
        for path in &req.paths {
            let existing_id: Option<i64> = tx
                .query_row(
                    "SELECT id FROM claims WHERE agent=?1 AND repo=?2 AND path=?3",
                    params![&agent_str, &req.repo, path],
                    |r| r.get(0),
                )
                .optional()?;
            let id = if let Some(id) = existing_id {
                tx.execute(
                    "UPDATE claims SET note=?1, created_ms=?2, expires_ms=?3 WHERE id=?4",
                    params![&req.note, now, expires_ms, id],
                )?;
                id
            } else {
                if available_slots == 0 {
                    return Err(StoreError::QuotaExceeded(format!(
                        "claim quota exceeded for host '{host}' (max {})",
                        self.cfg.max_claims_per_host
                    )));
                }
                available_slots -= 1;
                tx.execute(
                    "INSERT INTO claims(agent, repo, path, note, created_ms, expires_ms)
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                    params![&agent_str, &req.repo, path, &req.note, now, expires_ms],
                )?;
                tx.last_insert_rowid()
            };
            claims.push(ClaimInfo {
                id,
                agent: agent_str.clone(),
                repo: req.repo.clone(),
                path: path.clone(),
                note: req.note.clone(),
                expires_ms,
            });
        }
        tx.commit()?;
        Ok(ClaimResponse {
            notice: UNTRUSTED_NOTICE.to_string(),
            claims,
            conflicts,
        })
    }

    pub fn release(&self, host: &str, req: ReleaseRequest) -> Result<usize, StoreError> {
        req.validate().map_err(StoreError::BadRequest)?;
        let agent_id = AgentId::from_local(host, &req.agent).map_err(StoreError::BadRequest)?;
        let agent_str = agent_id.to_string();

        let mut db = self
            .conn
            .lock()
            .map_err(|_| StoreError::Internal("db lock poisoned".into()))?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let removed = match (req.claim_id, &req.repo) {
            (Some(cid), Some(repo)) => tx.execute(
                "DELETE FROM claims WHERE agent=?1 AND id=?2 AND repo=?3",
                params![&agent_str, cid, repo],
            )?,
            (Some(cid), None) => tx.execute(
                "DELETE FROM claims WHERE agent=?1 AND id=?2",
                params![&agent_str, cid],
            )?,
            (None, Some(repo)) => tx.execute(
                "DELETE FROM claims WHERE agent=?1 AND repo=?2",
                params![&agent_str, repo],
            )?,
            (None, None) => tx.execute("DELETE FROM claims WHERE agent=?1", [&agent_str])?,
        };
        tx.commit()?;
        Ok(removed)
    }

    pub fn status(&self, caller_host: &str) -> Result<StatusResponse, StoreError> {
        self.status_filtered(caller_host, false)
    }

    pub fn status_filtered(
        &self,
        caller_host: &str,
        live_only: bool,
    ) -> Result<StatusResponse, StoreError> {
        let now = now_ms();
        let cutoff = now.saturating_sub(self.cfg.agent_ttl_ms);
        let db = self.read_pool.acquire()?;

        let seq_head: i64 =
            db.query_row("SELECT COALESCE(MAX(seq), 0) FROM messages", [], |r| {
                r.get(0)
            })?;

        let mut agents = Vec::new();
        {
            let sql = if live_only {
                "SELECT id, host, harness, session, repo, worktree, branch, head, caps_json, note, seen_ms
                 FROM agents WHERE seen_ms >= ?1 ORDER BY seen_ms DESC LIMIT 200"
            } else {
                "SELECT id, host, harness, session, repo, worktree, branch, head, caps_json, note, seen_ms
                 FROM agents ORDER BY seen_ms DESC LIMIT 200"
            };
            let mut stmt = db.prepare(sql)?;
            let mut rows = if live_only {
                stmt.query([cutoff])?
            } else {
                stmt.query([])?
            };
            while let Some(row) = rows.next()? {
                let caps_json: String = row.get(8)?;
                let caps: Vec<String> = serde_json::from_str(&caps_json).unwrap_or_default();
                let seen_ms: i64 = row.get(10)?;
                agents.push(AgentInfo {
                    id: row.get(0)?,
                    host: row.get(1)?,
                    harness: row.get(2)?,
                    session: row.get(3)?,
                    repo: row.get(4)?,
                    worktree: row.get(5)?,
                    branch: row.get(6)?,
                    head: row.get(7)?,
                    caps,
                    note: row.get(9)?,
                    seen_ms,
                    live: seen_ms >= cutoff,
                });
            }
        }

        let mut claims = Vec::new();
        {
            let mut stmt = db.prepare(
                "SELECT id, agent, repo, path, note, expires_ms FROM claims
                 WHERE expires_ms > ?1 ORDER BY id ASC LIMIT 200",
            )?;
            let mut rows = stmt.query([now])?;
            while let Some(row) = rows.next()? {
                claims.push(ClaimInfo {
                    id: row.get(0)?,
                    agent: row.get(1)?,
                    repo: row.get(2)?,
                    path: row.get(3)?,
                    note: row.get(4)?,
                    expires_ms: row.get(5)?,
                });
            }
        }

        let mut open_requests = Vec::new();
        {
            let mut visibility = HostVisibility::new(&db, caller_host);
            let mut stmt = db.prepare(
                "SELECT seq, thread, sender, to_json, performative, body, accepted_by, accept_expires_ms, created_ms
                 FROM messages
                 WHERE performative IN ('REQUEST', 'REQUEST_VERIFY') AND closed = 0 AND expires_ms > ?1
                 ORDER BY seq ASC",
            )?;
            let mut rows = stmt.query([now])?;
            while let Some(row) = rows.next()? {
                let sender: String = row.get(2)?;
                let to_json: String = row.get(3)?;
                if !visibility.can_view(&sender, &to_json)? {
                    continue;
                }
                let to: Vec<String> = serde_json::from_str(&to_json).unwrap_or_default();
                let perf_str: String = row.get(4)?;
                let Some(performative) = Performative::parse(&perf_str) else {
                    continue;
                };
                let body: String = row.get(5)?;
                let summary: String = body
                    .lines()
                    .next()
                    .unwrap_or("")
                    .chars()
                    .take(160)
                    .collect();
                let accepted_by: Option<String> = row.get(6)?;
                let accept_expires_ms: Option<i64> = row.get(7)?;
                let active_acceptor = accepted_by.filter(|_| accept_expires_ms.unwrap_or(0) > now);
                let active_exp = active_acceptor.as_ref().and(accept_expires_ms);
                open_requests.push(OpenRequest {
                    seq: row.get::<_, i64>(0)? as u64,
                    thread: row.get(1)?,
                    sender,
                    to,
                    performative,
                    summary,
                    accepted_by: active_acceptor,
                    accept_expires_ms: active_exp,
                    created_ms: row.get(8)?,
                });
                if open_requests.len() == VISIBLE_MESSAGE_LIMIT {
                    break;
                }
            }
        }

        Ok(StatusResponse {
            notice: UNTRUSTED_NOTICE.to_string(),
            host: caller_host.to_string(),
            seq_head: seq_head.max(0) as u64,
            agents,
            claims,
            open_requests,
        })
    }

    pub fn thread(&self, caller_host: &str, thread: &str) -> Result<ThreadResponse, StoreError> {
        self.thread_after(caller_host, thread, None)
    }

    pub fn thread_after(
        &self,
        caller_host: &str,
        thread: &str,
        after: Option<u64>,
    ) -> Result<ThreadResponse, StoreError> {
        check_name("thread", thread).map_err(StoreError::BadRequest)?;
        if let Some(cursor) = after {
            if i64::try_from(cursor).is_err() {
                return Err(StoreError::BadRequest("after out of range".into()));
            }
        }
        let now = now_ms();
        let db = self.read_pool.acquire()?;

        let mut messages = Vec::new();
        let mut accepted_by = None;
        let mut accept_expires_ms = None;
        let mut closed = false;
        let mut visibility = HostVisibility::new(&db, caller_host);
        let mut caller_has_visible = false;
        let mut truncated = false;

        // Scan unexpired rows in chronological order so thread existence, host
        // authorization, and request lease/closure state remain accurate even
        // when `after` skips earlier messages.
        let mut stmt = db.prepare(
            "SELECT seq, msg_id, created_ms, expires_ms, sender, to_json, performative, thread, reply_to, body, payload_json,
                    assigned_group, task_category, assigned_role, not_before_ms,
                    accepted_by, accept_expires_ms, closed
             FROM messages WHERE thread=?1 AND expires_ms > ?2 ORDER BY seq ASC",
        )?;
        let mut rows = stmt.query(params![thread, now])?;
        while let Some(row) = rows.next()? {
            let perf: String = row.get(6)?;
            let is_request = Performative::parse(&perf).is_some_and(Performative::is_request);
            // After the page fills, only later visible requests can change the lease summary.
            if truncated && !is_request {
                continue;
            }
            let sender: String = row.get(4)?;
            let to_json: String = row.get(5)?;
            if !visibility.can_view(&sender, &to_json)? {
                continue;
            }
            caller_has_visible = true;
            if is_request {
                let ab: Option<String> = row.get(15)?;
                let ae: Option<i64> = row.get(16)?;
                closed = row.get::<_, i64>(17)? != 0;
                accepted_by = ab.filter(|_| ae.unwrap_or(0) > now || closed);
                accept_expires_ms = if closed {
                    None
                } else {
                    accepted_by.as_ref().and(ae)
                };
            }
            let seq = row.get::<_, i64>(0)? as u64;
            if after.is_none_or(|cursor| seq > cursor) {
                if messages.len() < VISIBLE_MESSAGE_LIMIT {
                    messages.push(decode_message_row(row)?);
                } else {
                    truncated = true;
                }
            }
        }
        drop(rows);
        drop(stmt);

        if !caller_has_visible {
            return Err(StoreError::NotFound(format!("thread '{thread}' not found")));
        }

        Ok(ThreadResponse {
            notice: UNTRUSTED_NOTICE.to_string(),
            thread: thread.to_string(),
            messages,
            accepted_by,
            accept_expires_ms,
            closed,
            truncated,
        })
    }

    pub fn put_artifact(
        &self,
        host: &str,
        agent: &str,
        sha256: &str,
        name: &str,
        compressed_br: &[u8],
    ) -> Result<ArtifactInfo, StoreError> {
        let agent_id = AgentId::from_local(host, agent).map_err(StoreError::BadRequest)?;
        check_sha256(sha256).map_err(StoreError::BadRequest)?;
        check_artifact_name(name).map_err(StoreError::BadRequest)?;

        if compressed_br.len() > MAX_ARTIFACT_BR_BYTES {
            return Err(StoreError::BadRequest(format!(
                "artifact exceeds maximum size of {MAX_ARTIFACT_BR_BYTES} bytes"
            )));
        }

        let raw = decompress_verified(compressed_br, sha256).map_err(StoreError::BadRequest)?;
        if let Some(rule) = artifact_content_issue(&raw) {
            return Err(StoreError::BadRequest(format!(
                "artifact rejected by content policy: {rule}"
            )));
        }

        // Lock file IO before DB connection to enforce consistent lock order with prune_expired
        let _io_guard = self
            .artifact_io_lock
            .lock()
            .map_err(|_| StoreError::Internal("artifact lock poisoned".into()))?;

        let db = self
            .conn
            .lock()
            .map_err(|_| StoreError::Internal("db lock poisoned".into()))?;
        let now = now_ms();

        let existing_exp: Option<i64> = db
            .query_row(
                "SELECT expires_ms FROM artifacts WHERE sha256 = ?1",
                [sha256],
                |r| r.get(0),
            )
            .optional()?;
        let already_unexpired = existing_exp.is_some_and(|exp| exp > now);

        if !already_unexpired {
            // A previous share must not become live again if the same digest
            // is uploaded after expiry while its old message still exists.
            db.execute("DELETE FROM artifact_shares WHERE sha256=?1", [sha256])?;
            db.execute("DELETE FROM artifact_owners WHERE sha256=?1", [sha256])?;
        }

        // Canonical Q6 storage prevents alternate encodings of the same content
        // from replacing a small accounted blob with a much larger one.
        let (_, canonical_br) = compress_q6(&raw).map_err(StoreError::BadRequest)?;
        let old_bytes: i64 = db
            .query_row(
                "SELECT br_bytes FROM artifacts WHERE sha256=?1",
                [sha256],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        // Expired files occupy disk until pruning actually removes them.
        let current_bytes: i64 = db.query_row(
            "SELECT COALESCE(SUM(br_bytes), 0) FROM artifacts",
            [],
            |r| r.get(0),
        )?;
        let next_bytes = (current_bytes as u64)
            .saturating_sub(old_bytes as u64)
            .saturating_add(canonical_br.len() as u64);
        if next_bytes > self.cfg.max_artifacts_total_bytes {
            return Err(StoreError::StorageFull(format!(
                "artifact storage quota exceeded (max {} bytes)",
                self.cfg.max_artifacts_total_bytes
            )));
        }

        let blob_path = self.artifacts_dir.join(format!("{sha256}.br"));
        aim_fs::write_private_atomic(&blob_path, &canonical_br, true)
            .map_err(StoreError::Internal)?;

        let expires_ms = now.saturating_add(self.cfg.default_message_ttl_ms);
        let info = ArtifactInfo {
            sha256: sha256.to_string(),
            name: name.to_string(),
            raw_bytes: raw.len() as u64,
            br_bytes: canonical_br.len() as u64,
            sender: agent_id.to_string(),
            created_ms: now,
            expires_ms,
        };

        db.execute(
            "INSERT INTO artifacts(sha256, name, sender, host, raw_bytes, br_bytes, created_ms, expires_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(sha256) DO UPDATE SET
               name = CASE WHEN artifacts.expires_ms <= excluded.created_ms THEN excluded.name ELSE artifacts.name END,
               sender = CASE WHEN artifacts.expires_ms <= excluded.created_ms THEN excluded.sender ELSE artifacts.sender END,
               host = CASE WHEN artifacts.expires_ms <= excluded.created_ms THEN excluded.host ELSE artifacts.host END,
               raw_bytes = CASE WHEN artifacts.expires_ms <= excluded.created_ms THEN excluded.raw_bytes ELSE artifacts.raw_bytes END,
               br_bytes = excluded.br_bytes,
               created_ms = CASE WHEN artifacts.expires_ms <= excluded.created_ms THEN excluded.created_ms ELSE artifacts.created_ms END,
               expires_ms = MAX(artifacts.expires_ms, excluded.expires_ms)",
            params![
                &info.sha256,
                &info.name,
                &info.sender,
                host,
                info.raw_bytes as i64,
                info.br_bytes as i64,
                info.created_ms,
                info.expires_ms,
            ],
        )?;
        db.execute(
            "INSERT INTO artifact_owners(sha256, host, expires_ms)
             VALUES(?1, ?2, ?3)
             ON CONFLICT(sha256, host) DO UPDATE SET
               expires_ms = MAX(artifact_owners.expires_ms, excluded.expires_ms)",
            params![&info.sha256, host, info.expires_ms],
        )?;

        Ok(info)
    }

    pub fn get_artifact(
        &self,
        caller_host: &str,
        sha256: &str,
        as_br: bool,
    ) -> Result<(String, Vec<u8>), StoreError> {
        check_sha256(sha256).map_err(StoreError::BadRequest)?;
        let now = now_ms();
        let db = self.read_pool.acquire()?;

        let row: Option<String> = db
            .query_row(
                "SELECT name FROM artifacts WHERE sha256=?1 AND expires_ms > ?2",
                params![sha256, now],
                |r| r.get(0),
            )
            .optional()?;

        let Some(name) = row else {
            return Err(StoreError::NotFound(format!("artifact {sha256} not found")));
        };

        let caller_is_owner: bool = db
            .query_row(
                "SELECT 1 FROM artifact_owners WHERE sha256=?1 AND host=?2 AND expires_ms > ?3",
                params![sha256, caller_host, now],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);

        // A non-owner can access an artifact only through a share recorded when
        // its owner explicitly referenced it in a message.
        if !caller_is_owner {
            let mut is_authorized = false;
            let mut visibility = HostVisibility::new(&db, caller_host);
            let mut stmt = db.prepare(
                "SELECT m.sender, m.to_json, s.shared_by_host
                 FROM artifact_shares s
                 JOIN messages m ON m.seq = s.message_seq
                 WHERE s.sha256=?1 AND m.expires_ms > ?2",
            )?;
            let mut rows = stmt.query(params![sha256, now])?;
            while let Some(r) = rows.next()? {
                let sender: String = r.get(0)?;
                let Some((sender_host, _)) = sender.split_once(':') else {
                    continue;
                };
                let shared_by_host: String = r.get(2)?;
                if sender_host != shared_by_host {
                    continue;
                }
                let to_json: String = r.get(1)?;
                if visibility.can_view(&sender, &to_json)? {
                    is_authorized = true;
                    break;
                }
            }
            if !is_authorized {
                return Err(StoreError::NotFound(format!("artifact {sha256} not found")));
            }
        }

        let blob_path = self.artifacts_dir.join(format!("{sha256}.br"));
        let br_bytes = aim_fs::read_private_bytes(&blob_path, MAX_ARTIFACT_BR_BYTES)
            .map_err(|e| StoreError::Internal(format!("missing artifact blob: {e}")))?;
        if as_br {
            Ok((name, br_bytes))
        } else {
            let raw = decompress_verified(&br_bytes, sha256).map_err(StoreError::Internal)?;
            Ok((name, raw))
        }
    }

    pub fn prune_expired(&self) -> Result<(usize, usize, usize), StoreError> {
        let now = now_ms();
        let _io_guard = self
            .artifact_io_lock
            .lock()
            .map_err(|_| StoreError::Internal("artifact lock poisoned".into()))?;
        let mut db = self
            .conn
            .lock()
            .map_err(|_| StoreError::Internal("db lock poisoned".into()))?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        // Prune stale agents
        let agent_cutoff = now.saturating_sub(self.cfg.agent_retention_ms);
        let _ = tx.execute("DELETE FROM agents WHERE seen_ms <= ?1", [agent_cutoff])?;

        let msgs = tx.execute("DELETE FROM messages WHERE expires_ms <= ?1", [now])?;
        let claims = tx.execute("DELETE FROM claims WHERE expires_ms <= ?1", [now])?;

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

        // Clean up artifact files
        for sha in &expired_shas {
            let _ = std::fs::remove_file(self.artifacts_dir.join(format!("{sha}.br")));
        }

        // Clean up orphan artifact files
        if let Ok(entries) = std::fs::read_dir(&self.artifacts_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("br") {
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                        let exists: bool = db
                            .query_row("SELECT 1 FROM artifacts WHERE sha256=?1", [stem], |_| {
                                Ok(true)
                            })
                            .optional()
                            .unwrap_or(None)
                            .unwrap_or(false);
                        if !exists {
                            let _ = std::fs::remove_file(&path);
                        }
                    }
                }
            }
        }

        let _ = db.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        Ok((msgs, claims, arts))
    }
}

/// Reuse the host's registered selectors across a scan of the same SQLite snapshot.
struct HostVisibility<'a> {
    db: &'a Connection,
    host: &'a str,
    registered_selectors: Option<HashSet<Selector>>,
}

impl<'a> HostVisibility<'a> {
    fn new(db: &'a Connection, host: &'a str) -> Self {
        Self {
            db,
            host,
            registered_selectors: None,
        }
    }

    fn load_registered_selectors(&self) -> rusqlite::Result<HashSet<Selector>> {
        let mut selectors = HashSet::new();
        let mut stmt = self
            .db
            .prepare("SELECT harness, session, repo, caps_json FROM agents WHERE host=?1")?;
        let mut agents = stmt.query([self.host])?;
        while let Some(row) = agents.next()? {
            selectors.insert(Selector::Harness(row.get(0)?));
            selectors.insert(Selector::Session(row.get(1)?));
            if let Some(repo) = row.get(2)? {
                selectors.insert(Selector::Repo(repo));
            }
            let caps: String = row.get(3)?;
            let caps: Vec<String> = serde_json::from_str(&caps).unwrap_or_default();
            selectors.extend(caps.into_iter().map(Selector::Cap));
        }
        Ok(selectors)
    }

    fn can_view(&mut self, sender: &str, to_json: &str) -> rusqlite::Result<bool> {
        if sender
            .split_once(':')
            .is_some_and(|(host, _)| host == self.host)
        {
            return Ok(true);
        }
        let recipients: Vec<String> = serde_json::from_str(to_json).unwrap_or_default();
        for recipient in recipients {
            let Ok(selector) = Selector::parse(&recipient) else {
                continue;
            };
            let visible = match selector {
                Selector::All => true,
                Selector::Host(host) => host == self.host,
                Selector::Agent(id) => id.host == self.host,
                group => {
                    let registered = match &self.registered_selectors {
                        Some(registered) => registered,
                        None => {
                            let registered = self.load_registered_selectors()?;
                            self.registered_selectors.insert(registered)
                        }
                    };
                    registered.contains(&group)
                }
            };
            if visible {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

pub fn host_can_view_message(
    conn: &Connection,
    caller_host: &str,
    sender_str: &str,
    to_json: &str,
) -> rusqlite::Result<bool> {
    HostVisibility::new(conn, caller_host).can_view(sender_str, to_json)
}

fn decode_message_row(row: &rusqlite::Row<'_>) -> Result<Message, rusqlite::Error> {
    let seq: i64 = row.get(0)?;
    let to_json: String = row.get(5)?;
    let to: Vec<String> = serde_json::from_str(&to_json).unwrap_or_default();
    let perf_str: String = row.get(6)?;
    let performative = Performative::parse(&perf_str).unwrap_or(Performative::Announce);
    let reply_to: Option<i64> = row.get(8)?;
    let payload_json: Option<String> = row.get(10)?;
    let payload: Option<Value> = payload_json.and_then(|s| serde_json::from_str(&s).ok());
    Ok(Message {
        seq: seq as u64,
        msg_id: row.get(1)?,
        created_ms: row.get(2)?,
        expires_ms: row.get(3)?,
        sender: row.get(4)?,
        to,
        assigned_group: row.get(11)?,
        task_category: row.get(12)?,
        assigned_role: row.get(13)?,
        not_before_ms: row.get(14)?,
        performative,
        thread: row.get(7)?,
        reply_to: reply_to.map(|v| v as u64),
        body: row.get(9)?,
        payload,
    })
}

#[cfg(test)]
mod artifact_share_tests {
    use super::*;

    #[test]
    fn legacy_share_migration_requires_explicit_reference_and_proven_ownership() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE messages(
                 seq INTEGER PRIMARY KEY, sender TEXT, created_ms INTEGER,
                 payload_json TEXT, expires_ms INTEGER
             );
             CREATE TABLE artifacts(
                 sha256 TEXT PRIMARY KEY, host TEXT, created_ms INTEGER,
                 expires_ms INTEGER
             );
             CREATE TABLE artifact_shares(
                 sha256 TEXT, message_seq INTEGER, shared_by_host TEXT,
                 PRIMARY KEY(sha256, message_seq)
             );
             CREATE TABLE schema_migrations(
                 name TEXT PRIMARY KEY, completed_ms INTEGER
             );",
        )
        .unwrap();

        let safe = "a".repeat(64);
        let later_upload = "b".repeat(64);
        let same_millisecond = "c".repeat(64);
        let secondary_owner = "d".repeat(64);
        let no_explicit_ref = "e".repeat(64);
        let unrelated_nested_ref = "f".repeat(64);
        let canonical = "0".repeat(64);
        for (sha, owner, artifact_created) in [
            (&safe, "owner", 10),
            (&later_upload, "owner", 30),
            (&same_millisecond, "owner", 20),
            (&secondary_owner, "owner", 10),
            (&no_explicit_ref, "owner", 10),
            (&unrelated_nested_ref, "owner", 10),
            (&canonical, "owner", 10),
        ] {
            conn.execute(
                "INSERT INTO artifacts(sha256, host, created_ms, expires_ms)
                 VALUES(?1, ?2, ?3, 1000)",
                params![sha, owner, artifact_created],
            )
            .unwrap();
        }

        let payloads = [
            (
                "owner:codex:safe",
                20,
                serde_json::json!({"artifact": safe}),
            ),
            (
                "owner:codex:later",
                20,
                serde_json::json!({"artifact": later_upload}),
            ),
            (
                "owner:codex:same-ms",
                20,
                serde_json::json!({"artifact": same_millisecond}),
            ),
            (
                "secondary:codex:old",
                20,
                serde_json::json!({"artifact": secondary_owner}),
            ),
            (
                "owner:codex:text-only",
                20,
                serde_json::json!({"metadata": "not a typed attachment"}),
            ),
            (
                "owner:codex:nested",
                20,
                serde_json::json!({"metadata": {"artifact": unrelated_nested_ref}}),
            ),
            (
                "owner:codex:canonical",
                20,
                serde_json::json!({"artifacts": [{"sha256": canonical}]}),
            ),
        ];
        for (index, (sender, created_ms, payload)) in payloads.iter().enumerate() {
            conn.execute(
                "INSERT INTO messages(seq, sender, created_ms, payload_json, expires_ms)
                 VALUES(?1, ?2, ?3, ?4, 1000)",
                params![index as i64 + 1, sender, created_ms, payload.to_string()],
            )
            .unwrap();
        }

        migrate_artifact_shares(&conn, 100).unwrap();
        let shares: Vec<(String, i64, String)> = {
            let mut stmt = conn
                .prepare("SELECT sha256, message_seq, shared_by_host FROM artifact_shares ORDER BY message_seq")
                .unwrap();
            stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        assert_eq!(
            shares,
            vec![(safe, 1, "owner".into()), (canonical, 7, "owner".into())]
        );

        // The marker makes the migration one-time and prevents later uploads
        // from creating grants while subsequent server starts are occurring.
        conn.execute(
            "INSERT INTO artifacts(sha256, host, created_ms, expires_ms)
             VALUES(?1, 'owner', 10, 1000)",
            [&"9".repeat(64)],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO messages(seq, sender, created_ms, payload_json, expires_ms)
             VALUES(8, 'owner:codex:late', 20, ?1, 1000)",
            [serde_json::json!({"artifact": "9".repeat(64)}).to_string()],
        )
        .unwrap();
        migrate_artifact_shares(&conn, 100).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM artifact_shares", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 2);
    }

    #[test]
    fn expired_artifact_reupload_discards_old_shares() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let raw = b"same content, reuploaded after expiry";
        let (sha256, compressed) = aim_proto::artifact::compress_q6(raw).unwrap();
        store
            .put_artifact("owner", "codex:s1", &sha256, "receipt.log", &compressed)
            .unwrap();
        {
            let db = store.conn.lock().unwrap();
            db.execute(
                "INSERT INTO messages(msg_id, created_ms, expires_ms, sender, to_json,
                     performative, thread, body)
                 VALUES('old-share', ?1, ?2, 'owner:codex:s1', '[\"host:recipient\"]',
                     'ANNOUNCE', 'thr-old-share', 'old attachment share')",
                params![now_ms(), now_ms().saturating_add(60_000)],
            )
            .unwrap();
            db.execute(
                "INSERT INTO artifact_shares(sha256, message_seq, shared_by_host)
                 SELECT ?1, seq, 'owner' FROM messages WHERE msg_id='old-share'",
                [&sha256],
            )
            .unwrap();
            db.execute(
                "UPDATE artifacts SET expires_ms=?1 WHERE sha256=?2",
                params![now_ms().saturating_sub(1), sha256],
            )
            .unwrap();
        }

        store
            .put_artifact("new-owner", "codex:s2", &sha256, "receipt.log", &compressed)
            .unwrap();
        let db = store.conn.lock().unwrap();
        let count: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM artifact_shares WHERE sha256=?1",
                [&sha256],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn server_artifact_ingest_enforces_display_policy_and_allows_binary_data() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

        let ansi = b"\x1b[31mred output\x1b[0m";
        let (sha256, compressed) = aim_proto::artifact::compress_q6(ansi).unwrap();
        let rejected = store.put_artifact("owner", "codex:s1", &sha256, "ansi.log", &compressed);
        assert!(
            matches!(rejected, Err(StoreError::BadRequest(message)) if message.contains("ANSI escape sequence"))
        );

        let binary = [0x89, b'P', b'N', b'G', 0x00, 0xfe];
        let (sha256, compressed) = aim_proto::artifact::compress_q6(&binary).unwrap();
        store
            .put_artifact("owner", "codex:s1", &sha256, "image.bin", &compressed)
            .unwrap();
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

#[cfg(test)]
mod schema_tests {
    use super::*;
    use crate::config::{
        GroupConfig, GroupMemberConfig, GroupPostingPermission, GroupRole, KeyEntry,
    };

    #[test]
    fn inbox_refreshes_stale_registered_presence_and_throttles_recent_presence() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("data"), StoreConfig::default()).unwrap();
        let request = RegisterRequest {
            agent: "codex:worker".into(),
            ..RegisterRequest::default()
        };
        store.register("host", request).unwrap();
        let id = "host:codex:worker";
        let stale = now_ms().saturating_sub(360_000);
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE agents SET seen_ms=?2 WHERE id=?1",
                params![id, stale],
            )
            .unwrap();

        let poll_started = now_ms();
        store
            .inbox("host", "codex:worker", Some(0), Some(10), None, false)
            .unwrap();
        let refreshed: i64 = store
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT seen_ms FROM agents WHERE id=?1", [id], |row| {
                row.get(0)
            })
            .unwrap();
        assert!(refreshed >= poll_started);

        let recent = now_ms().saturating_sub(30_000);
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE agents SET seen_ms=?2 WHERE id=?1",
                params![id, recent],
            )
            .unwrap();
        store
            .inbox("host", "codex:worker", Some(0), Some(10), None, false)
            .unwrap();
        let throttled: i64 = store
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT seen_ms FROM agents WHERE id=?1", [id], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(throttled, recent);

        store
            .inbox("host", "codex:unknown", None, None, None, false)
            .unwrap();
        let unknown_registered: bool = store
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM agents WHERE id='host:codex:unknown')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!unknown_registered);
    }

    #[test]
    fn adds_group_assignment_columns_to_existing_message_schema() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE messages (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                msg_id TEXT NOT NULL,
                to_json TEXT NOT NULL
            );",
        )
        .unwrap();

        ensure_assignment_columns(&conn).unwrap();
        ensure_assignment_columns(&conn).unwrap();

        let mut stmt = conn.prepare("PRAGMA table_info(messages)").unwrap();
        let columns = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<Result<std::collections::HashSet<_>, _>>()
            .unwrap();
        assert!(columns.contains("assigned_group"));
        assert!(columns.contains("assigned_to"));
        assert!(columns.contains("task_category"));
        assert!(columns.contains("assigned_role"));
        assert!(columns.contains("not_before_ms"));
        assert!(columns.contains("idempotency_fingerprint"));
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_messages_assignment_category'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1
        );
    }

    #[test]
    fn replaces_the_old_assignment_index_with_category_scope() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE messages (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                assigned_group TEXT,
                assigned_to TEXT
            );
            CREATE INDEX idx_messages_assignment
                ON messages(assigned_group, assigned_to, seq);",
        )
        .unwrap();

        ensure_assignment_columns(&conn).unwrap();

        let old_index_count = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_messages_assignment'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        let new_index_sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='index' AND name='idx_messages_assignment_category'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(old_index_count, 0);
        assert!(new_index_sql.contains("task_category"));
    }

    #[test]
    fn group_assignment_skips_a_still_registered_but_revoked_host() {
        let dir = tempfile::tempdir().unwrap();
        let group = GroupConfig {
            name: "reviewers".into(),
            members: vec![
                GroupMemberConfig {
                    agent: "mac:codex:reviewer".into(),
                    role: GroupRole::Specialist,
                    responsibilities: vec!["build-verification".into()],
                },
                GroupMemberConfig {
                    agent: "win:claude:reviewer".into(),
                    role: GroupRole::Specialist,
                    responsibilities: vec!["build-verification".into()],
                },
            ],
            posting_permissions: vec![GroupPostingPermission {
                host: "workstation".into(),
                task_categories: vec!["build-verification".into()],
                max_expires_in_secs: 3600,
                max_schedule_delay_secs: 900,
            }],
        };
        let keyring = crate::auth::KeyRing::from_config(
            &[
                KeyEntry {
                    host: "mac".into(),
                    sha256: "ab".repeat(32),
                    enabled: true,
                },
                KeyEntry {
                    host: "win".into(),
                    sha256: "ef".repeat(32),
                    enabled: true,
                },
                KeyEntry {
                    host: "workstation".into(),
                    sha256: "cd".repeat(32),
                    enabled: true,
                },
            ],
            std::slice::from_ref(&group),
        )
        .unwrap();
        let store_cfg = StoreConfig {
            groups: vec![group.clone()],
            ..StoreConfig::default()
        };
        let store =
            Store::open_with_keyring(&dir.path().join("data"), store_cfg, keyring.clone()).unwrap();

        store
            .register(
                "mac",
                RegisterRequest {
                    agent: "codex:reviewer".into(),
                    ..RegisterRequest::default()
                },
            )
            .unwrap();
        store
            .register(
                "win",
                RegisterRequest {
                    agent: "claude:reviewer".into(),
                    ..RegisterRequest::default()
                },
            )
            .unwrap();

        keyring
            .reload_config(
                &[
                    KeyEntry {
                        host: "mac".into(),
                        sha256: "ab".repeat(32),
                        enabled: true,
                    },
                    KeyEntry {
                        host: "win".into(),
                        sha256: "ef".repeat(32),
                        enabled: false,
                    },
                    KeyEntry {
                        host: "workstation".into(),
                        sha256: "cd".repeat(32),
                        enabled: true,
                    },
                ],
                std::slice::from_ref(&group),
            )
            .unwrap();

        let request = SendRequest {
            agent: "agy:sender".into(),
            to: vec!["group:reviewers".into()],
            performative: Performative::Request,
            thread: None,
            reply_to: None,
            body: "Verify the build".into(),
            payload: None,
            idempotency_key: Some("stable-assignment".into()),
            expires_in_secs: Some(1800),
            lease_secs: None,
            task_category: Some("build-verification".into()),
            not_before_ms: Some(now_ms() + 60_000),
        };
        let (sent, _) = store.send("workstation", request.clone()).unwrap();

        assert_eq!(sent.assigned_to.as_deref(), Some("mac:codex:reviewer"));
        assert_eq!(sent.assigned_group.as_deref(), Some("reviewers"));
        assert_eq!(sent.task_category.as_deref(), Some("build-verification"));
        assert_eq!(sent.assigned_role.as_deref(), Some("specialist"));
        assert_eq!(sent.not_before_ms, request.not_before_ms);

        let expired_schedule = now_ms() - 1;
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE messages SET not_before_ms=?1 WHERE seq=?2",
                params![expired_schedule, sent.seq as i64],
            )
            .unwrap();
        let retry = store.send("workstation", request).unwrap().0;
        assert!(retry.duplicate);
        assert_eq!(retry.assigned_to, sent.assigned_to);
        assert_eq!(retry.not_before_ms, Some(expired_schedule));

        let mac_inbox = store
            .inbox("mac", "codex:reviewer", Some(0), None, None, false)
            .unwrap();
        let win_inbox = store
            .inbox("win", "claude:reviewer", Some(0), None, None, false)
            .unwrap();
        assert_eq!(mac_inbox.messages.len(), 1);
        assert_eq!(
            mac_inbox.messages[0].assigned_group.as_deref(),
            Some("reviewers")
        );
        assert_eq!(
            mac_inbox.messages[0].task_category.as_deref(),
            Some("build-verification")
        );
        assert_eq!(
            mac_inbox.messages[0].assigned_role.as_deref(),
            Some("specialist")
        );
        assert!(win_inbox.messages.is_empty());
    }

    #[test]
    fn expired_retained_message_reserves_its_idempotency_key_until_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("data"), StoreConfig::default()).unwrap();
        let request = SendRequest {
            agent: "agy:sender".into(),
            to: vec!["mac:codex:reviewer".into()],
            performative: Performative::Request,
            thread: None,
            reply_to: None,
            body: "Check one commit".into(),
            payload: None,
            idempotency_key: Some("expiring-request".into()),
            expires_in_secs: None,
            lease_secs: None,
            task_category: None,
            not_before_ms: None,
        };
        let (sent, _) = store.send("workstation", request.clone()).unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE messages SET expires_ms=?1 WHERE seq=?2",
                params![now_ms() - 1, sent.seq as i64],
            )
            .unwrap();

        assert!(matches!(
            store.send("workstation", request.clone()),
            Err(StoreError::Conflict(message)) if message.contains("expired retained message")
        ));

        store.prune_expired().unwrap();
        let mut reused = request;
        reused.body = "Check a different commit".into();
        let (new_message, created_seq) = store.send("workstation", reused).unwrap();
        assert!(!new_message.duplicate);
        assert!(created_seq.is_some());
    }

    #[test]
    fn migrated_legacy_idempotency_rows_allow_semantic_exact_retries() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("data"), StoreConfig::default()).unwrap();
        let request = SendRequest {
            agent: "agy:sender".into(),
            to: vec!["mac:codex:reviewer".into()],
            performative: Performative::Request,
            thread: None,
            reply_to: None,
            body: "Check this commit".into(),
            payload: Some(serde_json::json!({"commit": "abc123"})),
            idempotency_key: Some("legacy-replay".into()),
            expires_in_secs: None,
            lease_secs: None,
            task_category: Some("build-verification".into()),
            not_before_ms: Some(now_ms() + 60_000),
        };
        let (sent, _) = store.send("workstation", request.clone()).unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE messages SET idempotency_fingerprint=NULL WHERE seq=?1",
                [sent.seq as i64],
            )
            .unwrap();

        let (retry, _) = store.send("workstation", request.clone()).unwrap();
        assert!(retry.duplicate);
        assert_eq!(retry.seq, sent.seq);
        assert_eq!(retry.thread, sent.thread);

        let mut explicit_default = request.clone();
        explicit_default.expires_in_secs = Some(7 * 24 * 3600);
        let (retry_with_explicit_default, _) = store.send("workstation", explicit_default).unwrap();
        assert!(retry_with_explicit_default.duplicate);
        assert_eq!(retry_with_explicit_default.seq, sent.seq);

        let mut changed = request;
        changed.body = "Changed request".into();
        assert!(matches!(
            store.send("workstation", changed),
            Err(StoreError::Conflict(message)) if message.contains("different request content")
        ));
    }

    #[test]
    fn recipient_index_backfills_legacy_rows_and_cascades_on_prune() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let store = Store::open(&data_dir, StoreConfig::default()).unwrap();
        let (sent, _) = store
            .send(
                "workstation",
                SendRequest {
                    agent: "agy:sender".into(),
                    to: vec!["mac:codex:worker".into()],
                    performative: Performative::Announce,
                    thread: None,
                    reply_to: None,
                    body: "Backfill target".into(),
                    payload: None,
                    idempotency_key: None,
                    expires_in_secs: Some(60),
                    lease_secs: None,
                    task_category: None,
                    not_before_ms: None,
                },
            )
            .unwrap();
        {
            let db = store.conn.lock().unwrap();
            db.execute("DELETE FROM message_recipients", []).unwrap();
        }
        drop(store);

        let reopened = Store::open(&data_dir, StoreConfig::default()).unwrap();
        let count: i64 = reopened
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM message_recipients WHERE seq=?1 AND selector='mac:codex:worker'",
                [sent.seq as i64],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);

        let inbox = reopened
            .inbox("mac", "codex:worker", Some(0), None, None, false)
            .unwrap();
        assert_eq!(inbox.messages.len(), 1);

        reopened
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE messages SET expires_ms=?1 WHERE seq=?2",
                params![now_ms() - 1, sent.seq as i64],
            )
            .unwrap();
        reopened.prune_expired().unwrap();
        let remaining: i64 = reopened
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM message_recipients", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(remaining, 0);
    }

    #[test]
    fn sender_can_cancel_and_post_progress_without_stealing_lease() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("data"), StoreConfig::default()).unwrap();
        store
            .register(
                "mac",
                RegisterRequest {
                    agent: "codex:worker".into(),
                    ..RegisterRequest::default()
                },
            )
            .unwrap();

        let (req, _) = store
            .send(
                "workstation",
                SendRequest {
                    agent: "agy:requester".into(),
                    to: vec!["mac:codex:worker".into()],
                    performative: Performative::Request,
                    thread: None,
                    reply_to: None,
                    body: "Please run verification".into(),
                    payload: None,
                    idempotency_key: None,
                    expires_in_secs: Some(3600),
                    lease_secs: None,
                    task_category: None,
                    not_before_ms: None,
                },
            )
            .unwrap();

        store
            .send(
                "mac",
                SendRequest {
                    agent: "codex:worker".into(),
                    to: vec!["workstation:agy:requester".into()],
                    performative: Performative::Accept,
                    thread: Some(req.thread.clone()),
                    reply_to: Some(req.seq),
                    body: "Accepted".into(),
                    payload: None,
                    idempotency_key: None,
                    expires_in_secs: None,
                    lease_secs: Some(600),
                    task_category: None,
                    not_before_ms: None,
                },
            )
            .unwrap();

        assert!(matches!(
            store.send(
                "workstation",
                SendRequest {
                    agent: "agy:requester".into(),
                    to: vec!["mac:codex:worker".into()],
                    performative: Performative::Progress,
                    thread: Some(req.thread.clone()),
                    reply_to: Some(req.seq),
                    body: "Should fail with lease_secs".into(),
                    payload: None,
                    idempotency_key: None,
                    expires_in_secs: None,
                    lease_secs: Some(300),
                    task_category: None,
                    not_before_ms: None,
                },
            ),
            Err(StoreError::BadRequest(_))
        ));

        store
            .send(
                "workstation",
                SendRequest {
                    agent: "agy:requester".into(),
                    to: vec!["mac:codex:worker".into()],
                    performative: Performative::Progress,
                    thread: Some(req.thread.clone()),
                    reply_to: Some(req.seq),
                    body: "Clarification update from requester".into(),
                    payload: None,
                    idempotency_key: None,
                    expires_in_secs: None,
                    lease_secs: None,
                    task_category: None,
                    not_before_ms: None,
                },
            )
            .unwrap();

        let thread = store.thread("workstation", &req.thread).unwrap();
        assert_eq!(thread.accepted_by.as_deref(), Some("mac:codex:worker"));
        assert!(!thread.closed);

        assert!(matches!(
            store.send(
                "mac",
                SendRequest {
                    agent: "codex:worker".into(),
                    to: vec!["workstation:agy:requester".into()],
                    performative: Performative::Cancel,
                    thread: Some(req.thread.clone()),
                    reply_to: Some(req.seq),
                    body: "Unauthorized cancel".into(),
                    payload: None,
                    idempotency_key: None,
                    expires_in_secs: None,
                    lease_secs: None,
                    task_category: None,
                    not_before_ms: None,
                },
            ),
            Err(StoreError::Conflict(_))
        ));

        store
            .send(
                "workstation",
                SendRequest {
                    agent: "agy:requester".into(),
                    to: vec!["mac:codex:worker".into()],
                    performative: Performative::Cancel,
                    thread: Some(req.thread.clone()),
                    reply_to: Some(req.seq),
                    body: "No longer needed".into(),
                    payload: None,
                    idempotency_key: None,
                    expires_in_secs: None,
                    lease_secs: None,
                    task_category: None,
                    not_before_ms: None,
                },
            )
            .unwrap();

        let closed_thread = store.thread("workstation", &req.thread).unwrap();
        assert!(closed_thread.closed);
        assert!(store
            .status("workstation")
            .unwrap()
            .open_requests
            .is_empty());
    }

    #[test]
    fn cancelled_query_rejects_subsequent_replies() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("data"), StoreConfig::default()).unwrap();
        let (query, _) = store
            .send(
                "workstation",
                SendRequest {
                    agent: "agy:requester".into(),
                    to: vec!["mac:codex:worker".into()],
                    performative: Performative::Query,
                    thread: None,
                    reply_to: None,
                    body: "Still relevant?".into(),
                    payload: None,
                    idempotency_key: None,
                    expires_in_secs: Some(3600),
                    lease_secs: None,
                    task_category: None,
                    not_before_ms: None,
                },
            )
            .unwrap();

        store
            .send(
                "workstation",
                SendRequest {
                    agent: "agy:requester".into(),
                    to: vec!["mac:codex:worker".into()],
                    performative: Performative::Cancel,
                    thread: Some(query.thread.clone()),
                    reply_to: Some(query.seq),
                    body: "Never mind".into(),
                    payload: None,
                    idempotency_key: None,
                    expires_in_secs: None,
                    lease_secs: None,
                    task_category: None,
                    not_before_ms: None,
                },
            )
            .unwrap();

        assert!(matches!(
            store.send(
                "mac",
                SendRequest {
                    agent: "codex:worker".into(),
                    to: vec!["workstation:agy:requester".into()],
                    performative: Performative::Reply,
                    thread: Some(query.thread),
                    reply_to: Some(query.seq),
                    body: "Late reply".into(),
                    payload: None,
                    idempotency_key: None,
                    expires_in_secs: None,
                    lease_secs: None,
                    task_category: None,
                    not_before_ms: None,
                },
            ),
            Err(StoreError::Conflict(msg)) if msg.contains("already closed")
        ));
    }
}
