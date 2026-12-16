use aim_proto::address::AgentId;
use aim_proto::wire::{paths_overlap, ClaimInfo, ClaimRequest, ClaimResponse, ReleaseRequest};
use aim_proto::UNTRUSTED_NOTICE;
use rusqlite::{params, OptionalExtension};

use super::{now_ms, Store, StoreError};

fn normalize_path(path: &str) -> String {
    aim_proto::wire::normalize_claim_path(path)
}

impl Store {
    pub fn claim(&self, host: &str, mut req: ClaimRequest) -> Result<ClaimResponse, StoreError> {
        req.validate().map_err(StoreError::BadRequest)?;
        let agent_id = AgentId::from_local(host, &req.agent).map_err(StoreError::BadRequest)?;
        self.authz()
            .check_agent_identity(&agent_id)
            .map_err(StoreError::Forbidden)?;
        let agent_str = agent_id.to_string();
        let authz = self.authz();
        if !authz.host_allows_repo(host, &req.repo) {
            return Err(StoreError::Forbidden(format!(
                "host '{host}' is not allowed to claim in repo '{}'",
                req.repo
            )));
        }
        let ttl_ms = req
            .ttl_secs
            .map(|s| (s as i64).saturating_mul(1000))
            .unwrap_or(self.cfg.default_claim_ttl_ms);

        // Normalize and deduplicate paths (the request is validated to at most
        // MAX_CLAIM_PATHS entries, so no capacity is taken from request data).
        let mut unique_paths = Vec::new();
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

        tx.execute("DELETE FROM wake_owners WHERE agent=?1", [&agent_str])?;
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
                let claim_agent: String = row.get(1)?;
                let claim_host = claim_agent.split(':').next().unwrap_or("");
                if !authz.can_view_status_from(host, claim_host) {
                    continue;
                }
                other_claims.push(ClaimInfo {
                    id: row.get(0)?,
                    agent: claim_agent,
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
        self.authz()
            .check_agent_identity(&agent_id)
            .map_err(StoreError::Forbidden)?;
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
}
