use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aim_proto::address::Selector;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

use super::{explicit_artifact_refs, now_ms, ReadPool, Store, StoreConfig};

/// Existing rows can be migrated only if their structured payload explicitly
/// names the artifact and its recorded first upload predates the message from
/// that same host. This avoids granting access retroactively based on a later
/// upload of the same digest.
pub(super) fn migrate_artifact_shares(conn: &Connection, now: i64) -> Result<(), rusqlite::Error> {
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

fn ensure_artifact_columns(conn: &Connection) -> Result<(), String> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(artifacts)")
        .map_err(|e| format!("cannot inspect artifact schema: {e}"))?;
    let columns = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| format!("cannot inspect artifact schema: {e}"))?
        .collect::<Result<std::collections::HashSet<_>, _>>()
        .map_err(|e| format!("cannot read artifact schema: {e}"))?;
    drop(stmt);

    if !columns.contains("sha384") {
        conn.execute("ALTER TABLE artifacts ADD COLUMN sha384 TEXT", [])
            .map_err(|e| format!("cannot add artifact sha384 column: {e}"))?;
    }
    Ok(())
}

fn ensure_agent_activity_column(conn: &Connection) -> Result<(), String> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(agents)")
        .map_err(|e| format!("cannot inspect agent schema: {e}"))?;
    let columns = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| format!("cannot inspect agent schema: {e}"))?
        .collect::<Result<std::collections::HashSet<_>, _>>()
        .map_err(|e| format!("cannot read agent schema: {e}"))?;
    drop(stmt);

    if !columns.contains("active_ms") {
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| format!("cannot start agent active_ms migration: {e}"))?;
        tx.execute("ALTER TABLE agents ADD COLUMN active_ms INTEGER", [])
            .map_err(|e| format!("cannot add agent active_ms column: {e}"))?;
        // Backfill interactive rows while leaving wake-owned rows NULL until
        // an interactive session call or claim heartbeat confirms activity.
        let has_wake_owners: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='wake_owners')",
                [],
                |row| row.get(0),
            )
            .map_err(|e| format!("cannot inspect wake_owners table: {e}"))?;
        if has_wake_owners {
            tx.execute(
                "UPDATE agents SET active_ms = seen_ms
                 WHERE id NOT IN (SELECT agent FROM wake_owners)",
                [],
            )
            .map_err(|e| format!("cannot backfill agent active_ms column: {e}"))?;
        } else {
            tx.execute("UPDATE agents SET active_ms = seen_ms", [])
                .map_err(|e| format!("cannot backfill agent active_ms column: {e}"))?;
        }
        tx.commit()
            .map_err(|e| format!("cannot commit agent active_ms migration: {e}"))?;
    }
    Ok(())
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
                active_ms INTEGER,
                read_position INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_agents_host_seen ON agents(host, seen_ms);

            CREATE TABLE IF NOT EXISTS wake_owners (
                agent TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
                owner TEXT NOT NULL
            );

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
                sha384 TEXT,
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
        ensure_artifact_columns(&conn)?;
        ensure_agent_activity_column(&conn)?;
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
            silence_trusted_from_ms: Arc::default(),
        })
    }
}

#[cfg(test)]
mod schema_tests {
    use super::super::*;
    use super::ensure_assignment_columns;
    use crate::config::{
        GroupConfig, GroupMemberConfig, GroupPostingPermission, GroupRole, KeyEntry,
    };
    use aim_proto::wire::*;
    use aim_proto::Performative;
    use rusqlite::{params, Connection};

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
                KeyEntry::with_sha384("mac", "ab".repeat(48), true),
                KeyEntry::with_sha384("win", "ef".repeat(48), true),
                KeyEntry::with_sha384("workstation", "cd".repeat(48), true),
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
                    KeyEntry::with_sha384("mac", "ab".repeat(48), true),
                    KeyEntry::with_sha384("win", "ef".repeat(48), false),
                    KeyEntry::with_sha384("workstation", "cd".repeat(48), true),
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

    #[test]
    fn legacy_phase1_database_upgrades_cleanly_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("hub-data");
        aim_fs::ensure_private_dir(&data_dir).unwrap();
        let artifacts_dir = data_dir.join("artifacts");
        aim_fs::ensure_private_dir(&artifacts_dir).unwrap();

        let (sha256, compressed) =
            aim_proto::artifact::compress_q6(b"legacy artifact payload").unwrap();
        aim_fs::write_private_atomic(
            &artifacts_dir.join(format!("{sha256}.br")),
            &compressed,
            true,
        )
        .unwrap();

        let db_path = data_dir.join("aim.sqlite");
        drop(aim_fs::open_private_rw(&db_path).unwrap());
        let now = now_ms();
        let future = now + 3_600_000;
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "
                CREATE TABLE agents (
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
                CREATE TABLE messages (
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
                    accepted_by TEXT,
                    accept_expires_ms INTEGER,
                    closed INTEGER NOT NULL DEFAULT 0
                );
                CREATE UNIQUE INDEX idx_messages_idem
                    ON messages(sender, idempotency_key)
                    WHERE idempotency_key IS NOT NULL;
                CREATE TABLE claims (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent TEXT NOT NULL,
                    repo TEXT NOT NULL,
                    path TEXT NOT NULL,
                    note TEXT,
                    created_ms INTEGER NOT NULL,
                    expires_ms INTEGER NOT NULL
                );
                CREATE TABLE artifacts (
                    sha256 TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    host TEXT NOT NULL,
                    raw_bytes INTEGER NOT NULL,
                    br_bytes INTEGER NOT NULL,
                    created_ms INTEGER NOT NULL,
                    expires_ms INTEGER NOT NULL
                );
                ",
            )
            .unwrap();

            conn.execute(
                "INSERT INTO agents(id, host, harness, session, caps_json, seen_ms, read_position)
                 VALUES('mac:codex:legacy-reader', 'mac', 'codex', 'legacy-reader', '[]', ?1, 0)",
                [now],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO claims(agent, repo, path, note, created_ms, expires_ms)
                 VALUES('mac:codex:legacy-reader', 'aim', 'src/main.rs', 'legacy claim', ?1, ?2)",
                params![now, future],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO artifacts(sha256, name, sender, host, raw_bytes, br_bytes, created_ms, expires_ms)
                 VALUES(?1, 'notes.txt', 'wks:agy:legacy-sender', 'wks', 23, ?2, ?3, ?4)",
                params![sha256, compressed.len() as i64, now - 1_000, future],
            )
            .unwrap();
            let payload_json = serde_json::json!({
                "artifacts": [{ "sha256": sha256 }]
            })
            .to_string();
            conn.execute(
                "INSERT INTO messages(msg_id, created_ms, expires_ms, sender, to_json, performative, thread, body, payload_json)
                 VALUES('legacy-msg-1', ?1, ?2, 'wks:agy:legacy-sender', '[\"mac:codex:legacy-reader\"]', 'ANNOUNCE', 'thr-legacy', 'Legacy message', ?3)",
                params![now, future, payload_json],
            )
            .unwrap();
        }

        let keyring = crate::auth::KeyRing::from_entries(&[
            KeyEntry::with_sha256("mac", "0".repeat(64), true),
            KeyEntry::with_sha256("wks", "1".repeat(64), true),
        ])
        .unwrap();
        let store = Store::open_with_keyring(&data_dir, StoreConfig::default(), keyring).unwrap();

        {
            let db = store.conn.lock().unwrap();
            let owners_done: bool = db
                .query_row(
                    "SELECT 1 FROM schema_migrations WHERE name='artifact_owners_v1'",
                    [],
                    |_| Ok(true),
                )
                .unwrap();
            let shares_done: bool = db
                .query_row(
                    "SELECT 1 FROM schema_migrations WHERE name='artifact_shares_v1'",
                    [],
                    |_| Ok(true),
                )
                .unwrap();
            let recipient_rows: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM message_recipients WHERE selector='mac:codex:legacy-reader'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let share_rows: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM artifact_shares WHERE sha256=?1 AND shared_by_host='wks'",
                    [&sha256],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(owners_done);
            assert!(shares_done);
            assert_eq!(recipient_rows, 1);
            assert_eq!(share_rows, 1);
        }

        let inbox = store
            .inbox("mac", "codex:legacy-reader", Some(0), None, None, false)
            .unwrap();
        assert_eq!(inbox.messages.len(), 1);

        let multi = store
            .inbox_multi(
                "mac",
                &MultiInboxRequest {
                    agents: vec![MultiInboxAgentQuery {
                        agent: "codex:legacy-reader".into(),
                        after: Some(0),
                        thread: None,
                        include_self: false,
                    }],
                    limit: Some(10),
                    wait_secs: None,
                    passive: None,
                },
            )
            .unwrap();
        assert_eq!(multi.inboxes[0].messages.len(), 1);

        let status = store.status_filtered("mac", true).unwrap();
        assert_eq!(status.agents.len(), 1);
        assert_eq!(status.claims.len(), 1);

        let thread = store.thread_after("mac", "thr-legacy", Some(0)).unwrap();
        assert_eq!(thread.messages.len(), 1);

        let (name, bytes) = store.get_artifact("mac", &sha256, false).unwrap();
        assert_eq!(name, "notes.txt");
        assert_eq!(bytes, b"legacy artifact payload");

        let dereg = store
            .deregister(
                "mac",
                DeregisterRequest {
                    agent: "codex:legacy-reader".into(),
                    release_claims: true,
                },
            )
            .unwrap();
        assert!(dereg.removed);
        assert_eq!(dereg.released_claims, 1);
    }

    #[test]
    fn migrates_agent_active_ms_and_excludes_wake_owned_rows() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agents (
                id TEXT PRIMARY KEY,
                host TEXT NOT NULL,
                harness TEXT NOT NULL,
                session TEXT NOT NULL,
                caps_json TEXT NOT NULL,
                seen_ms INTEGER NOT NULL,
                read_position INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE wake_owners (
                agent TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
                owner TEXT NOT NULL
            );
            INSERT INTO agents(id, host, harness, session, caps_json, seen_ms, read_position)
                VALUES('mac:codex:interactive', 'mac', 'codex', 'interactive', '[]', 1111, 0);
            INSERT INTO agents(id, host, harness, session, caps_json, seen_ms, read_position)
                VALUES('mac:agy:wake-only', 'mac', 'agy', 'wake-only', '[]', 2222, 0);
            INSERT INTO wake_owners(agent, owner)
                VALUES('mac:agy:wake-only', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');",
        )
        .unwrap();

        super::ensure_agent_activity_column(&conn).unwrap();
        super::ensure_agent_activity_column(&conn).unwrap();

        let interactive_active: Option<i64> = conn
            .query_row(
                "SELECT active_ms FROM agents WHERE id='mac:codex:interactive'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let wake_active: Option<i64> = conn
            .query_row(
                "SELECT active_ms FROM agents WHERE id='mac:agy:wake-only'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(interactive_active, Some(1111));
        assert_eq!(wake_active, None);
    }
}
