use std::path::PathBuf;

use aim_proto::address::AgentId;
use aim_proto::artifact::{compress_q6, decompress_verified_with_sha384};
use aim_proto::guard::artifact_content_issue;
use aim_proto::wire::{check_artifact_name, check_sha256, ArtifactInfo};
use aim_proto::MAX_ARTIFACT_BR_BYTES;
use rand::RngCore;
use rusqlite::{params, OptionalExtension};

use super::{now_ms, HostVisibility, Store, StoreError};

struct StagingFileGuard(Option<PathBuf>);

impl Drop for StagingFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn promote_staging_file(staging_path: &PathBuf, blob_path: &PathBuf) -> Result<(), StoreError> {
    if let Ok(meta) = std::fs::symlink_metadata(blob_path) {
        if meta.file_type().is_symlink() {
            return Err(StoreError::Internal(format!(
                "refusing to overwrite symlink {}",
                blob_path.display()
            )));
        }
    }
    #[cfg(windows)]
    if blob_path.exists() {
        let _ = std::fs::remove_file(blob_path);
    }
    std::fs::rename(staging_path, blob_path).map_err(|e| {
        StoreError::Internal(format!(
            "cannot place artifact {}: {e}",
            blob_path.display()
        ))
    })
}

impl Store {
    pub fn put_artifact(
        &self,
        host: &str,
        agent: &str,
        sha256: &str,
        name: &str,
        compressed_br: &[u8],
    ) -> Result<ArtifactInfo, StoreError> {
        self.put_artifact_verified(host, agent, sha256, None, name, compressed_br)
    }

    pub fn put_artifact_verified(
        &self,
        host: &str,
        agent: &str,
        sha256: &str,
        expected_sha384: Option<&str>,
        name: &str,
        compressed_br: &[u8],
    ) -> Result<ArtifactInfo, StoreError> {
        let agent_id = AgentId::from_local(host, agent).map_err(StoreError::BadRequest)?;
        let authz = self.authz();
        authz
            .check_agent_identity(&agent_id)
            .map_err(StoreError::Forbidden)?;
        check_sha256(sha256).map_err(StoreError::BadRequest)?;
        check_artifact_name(name).map_err(StoreError::BadRequest)?;

        if compressed_br.len() > MAX_ARTIFACT_BR_BYTES {
            return Err(StoreError::BadRequest(format!(
                "artifact exceeds maximum size of {MAX_ARTIFACT_BR_BYTES} bytes"
            )));
        }

        let (raw, sha384) = decompress_verified_with_sha384(compressed_br, sha256, expected_sha384)
            .map_err(StoreError::BadRequest)?;
        if let Some(rule) = artifact_content_issue(&raw) {
            return Err(StoreError::BadRequest(format!(
                "artifact rejected by content policy: {rule}"
            )));
        }

        // Perform CPU-heavy compression and disk staging + fsync before
        // acquiring SQLite write locks so concurrent DB writers are never starved.
        // Canonical Q6 storage prevents alternate encodings of the same content
        // from replacing a small accounted blob with a much larger one.
        let (_, canonical_br) = compress_q6(&raw).map_err(StoreError::BadRequest)?;
        let canonical_len = canonical_br.len() as u64;
        if canonical_len > self.cfg.max_artifacts_total_bytes {
            return Err(StoreError::StorageFull(format!(
                "artifact storage quota exceeded (max {} bytes)",
                self.cfg.max_artifacts_total_bytes
            )));
        }
        if canonical_len > self.cfg.max_artifacts_bytes_per_host {
            return Err(StoreError::StorageFull(format!(
                "per-host artifact storage quota exceeded for host '{host}' (max {} bytes)",
                self.cfg.max_artifacts_bytes_per_host
            )));
        }

        let mut suffix = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let staging_path = self.artifacts_dir.join(format!(
            ".staging.{sha256}.{:016x}.tmp",
            u64::from_le_bytes(suffix)
        ));
        aim_fs::write_private_atomic(&staging_path, &canonical_br, false)
            .map_err(StoreError::Internal)?;
        let mut staging_guard = StagingFileGuard(Some(staging_path.clone()));

        // Lock file IO before DB connection to enforce consistent lock order with prune_expired
        let _io_guard = self
            .artifact_io_lock
            .lock()
            .map_err(|_| StoreError::Internal("artifact lock poisoned".into()))?;

        let mut db = self
            .conn
            .lock()
            .map_err(|_| StoreError::Internal("db lock poisoned".into()))?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = now_ms();

        let existing_exp: Option<i64> = tx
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
            tx.execute("DELETE FROM artifact_shares WHERE sha256=?1", [sha256])?;
            tx.execute("DELETE FROM artifact_owners WHERE sha256=?1", [sha256])?;
        }

        let old_bytes: i64 = tx
            .query_row(
                "SELECT br_bytes FROM artifacts WHERE sha256=?1",
                [sha256],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        // Expired files occupy disk until pruning actually removes them.
        let current_bytes: i64 = tx.query_row(
            "SELECT COALESCE(SUM(br_bytes), 0) FROM artifacts",
            [],
            |r| r.get(0),
        )?;
        let next_bytes = (current_bytes as u64)
            .saturating_sub(old_bytes as u64)
            .saturating_add(canonical_len);
        if next_bytes > self.cfg.max_artifacts_total_bytes {
            return Err(StoreError::StorageFull(format!(
                "artifact storage quota exceeded (max {} bytes)",
                self.cfg.max_artifacts_total_bytes
            )));
        }

        let host_owns_existing: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM artifact_owners WHERE sha256=?1 AND host=?2)",
            params![sha256, host],
            |r| r.get(0),
        )?;
        let host_current_bytes: i64 = tx.query_row(
            "SELECT COALESCE(SUM(a.br_bytes), 0)
             FROM artifacts a
             JOIN artifact_owners o ON o.sha256 = a.sha256
             WHERE o.host = ?1",
            [host],
            |r| r.get(0),
        )?;
        let old_host_bytes = if host_owns_existing {
            old_bytes as u64
        } else {
            0
        };
        let next_host_bytes = (host_current_bytes as u64)
            .saturating_sub(old_host_bytes)
            .saturating_add(canonical_len);
        if next_host_bytes > self.cfg.max_artifacts_bytes_per_host {
            return Err(StoreError::StorageFull(format!(
                "per-host artifact storage quota exceeded for host '{host}' (max {} bytes)",
                self.cfg.max_artifacts_bytes_per_host
            )));
        }

        let expires_ms = now.saturating_add(self.cfg.default_message_ttl_ms);
        let info = ArtifactInfo {
            sha256: sha256.to_string(),
            sha384: Some(sha384.clone()),
            name: name.to_string(),
            raw_bytes: raw.len() as u64,
            br_bytes: canonical_len,
            sender: agent_id.to_string(),
            created_ms: now,
            expires_ms,
        };

        tx.execute(
            "INSERT INTO artifacts(sha256, sha384, name, sender, host, raw_bytes, br_bytes, created_ms, expires_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(sha256) DO UPDATE SET
               sha384 = COALESCE(artifacts.sha384, excluded.sha384),
               name = CASE WHEN artifacts.expires_ms <= excluded.created_ms THEN excluded.name ELSE artifacts.name END,
               sender = CASE WHEN artifacts.expires_ms <= excluded.created_ms THEN excluded.sender ELSE artifacts.sender END,
               host = CASE WHEN artifacts.expires_ms <= excluded.created_ms THEN excluded.host ELSE artifacts.host END,
               raw_bytes = CASE WHEN artifacts.expires_ms <= excluded.created_ms THEN excluded.raw_bytes ELSE artifacts.raw_bytes END,
               br_bytes = excluded.br_bytes,
               created_ms = CASE WHEN artifacts.expires_ms <= excluded.created_ms THEN excluded.created_ms ELSE artifacts.created_ms END,
               expires_ms = MAX(artifacts.expires_ms, excluded.expires_ms)",
            params![
                &info.sha256,
                &sha384,
                &info.name,
                &info.sender,
                host,
                info.raw_bytes as i64,
                info.br_bytes as i64,
                info.created_ms,
                info.expires_ms,
            ],
        )?;
        tx.execute(
            "INSERT INTO artifact_owners(sha256, host, expires_ms)
             VALUES(?1, ?2, ?3)
             ON CONFLICT(sha256, host) DO UPDATE SET
               expires_ms = MAX(artifact_owners.expires_ms, excluded.expires_ms)",
            params![&info.sha256, host, info.expires_ms],
        )?;

        let blob_path = self.artifacts_dir.join(format!("{sha256}.br"));
        promote_staging_file(&staging_path, &blob_path)?;
        staging_guard.0 = None;
        tx.commit()?;

        Ok(info)
    }

    pub fn get_artifact(
        &self,
        caller_host: &str,
        sha256: &str,
        as_br: bool,
    ) -> Result<(String, Vec<u8>), StoreError> {
        let (name, _sha384, data) = self.get_artifact_with_digest(caller_host, sha256, as_br)?;
        Ok((name, data))
    }

    pub fn get_artifact_with_digest(
        &self,
        caller_host: &str,
        sha256: &str,
        as_br: bool,
    ) -> Result<(String, Option<String>, Vec<u8>), StoreError> {
        check_sha256(sha256).map_err(StoreError::BadRequest)?;
        let now = now_ms();
        let db = self.read_pool.acquire()?;

        let row: Option<(String, Option<String>)> = db
            .query_row(
                "SELECT name, sha384 FROM artifacts WHERE sha256=?1 AND expires_ms > ?2",
                params![sha256, now],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let Some((name, stored_sha384)) = row else {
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
            let authz = self.authz();
            let mut is_authorized = false;
            let mut visibility = HostVisibility::new_with_authz(&db, caller_host, &authz);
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
        let (raw, computed_sha384) =
            decompress_verified_with_sha384(&br_bytes, sha256, stored_sha384.as_deref())
                .map_err(StoreError::Internal)?;
        if as_br {
            Ok((name, Some(computed_sha384), br_bytes))
        } else {
            Ok((name, Some(computed_sha384), raw))
        }
    }
}

#[cfg(test)]
mod artifact_share_tests {
    use super::super::schema::migrate_artifact_shares;
    use super::super::*;
    use rusqlite::{params, Connection};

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
