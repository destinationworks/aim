use aim_proto::address::AgentId;
use aim_proto::wire::{
    paths_overlap, ClaimHeartbeatRequest, ClaimHeartbeatResponse, ClaimInfo, ClaimRequest,
    ClaimResponse, ReleaseRequest,
};
use aim_proto::UNTRUSTED_NOTICE;
use rusqlite::{params, Connection, OptionalExtension};
use std::sync::atomic::Ordering;

use super::{now_ms, HostAuthzPolicy, Store, StoreError};

fn normalize_path(path: &str) -> String {
    aim_proto::wire::normalize_claim_path(path)
}

impl Store {
    pub(super) fn live_agent_cutoff(&self, now: i64) -> i64 {
        now.saturating_sub(self.cfg.agent_ttl_ms)
    }

    pub(super) fn stale_claim_cutoff(&self, now: i64) -> i64 {
        let grace = self.cfg.claim_stale_grace_ms.max(0);
        now.saturating_sub(self.cfg.agent_ttl_ms.saturating_add(grace))
    }

    /// Called when the hub starts. No owner could heartbeat while it was down,
    /// so nobody counts as silent until a full window has passed again. This
    /// also covers `active_ms` values left behind by an upgrade or a rollback.
    pub fn distrust_owner_silence_before_start(&self) {
        let window = self
            .cfg
            .agent_ttl_ms
            .saturating_add(self.cfg.claim_stale_grace_ms.max(0));
        self.silence_trusted_from_ms
            .store(now_ms().saturating_add(window), Ordering::Relaxed);
    }

    pub(super) fn owner_silence_is_known(&self, now: i64) -> bool {
        now >= self.silence_trusted_from_ms.load(Ordering::Relaxed)
    }

    /// Removes TTL-expired claims and claims whose retained owner has been
    /// interactively inactive past `agent_ttl_ms + claim_stale_grace_ms`.
    /// Uses `active_ms` (never wakeable `seen_ms`) so background wake pollers
    /// cannot keep abandoned claims alive. Claims whose owner row is absent
    /// (e.g., explicit `deregister(release_claims: false)`) stay until
    /// `expires_ms` unless reclaimed under host quota pressure.
    pub(super) fn reap_stale_claims(&self, db: &Connection, now: i64) -> Result<usize, StoreError> {
        let stale_cutoff = if self.owner_silence_is_known(now) {
            self.stale_claim_cutoff(now)
        } else {
            i64::MIN
        };
        let removed = db.execute(
            "DELETE FROM claims
             WHERE expires_ms <= ?1
                OR EXISTS (
                    SELECT 1 FROM agents a
                    WHERE a.id = claims.agent
                      AND a.active_ms IS NOT NULL
                      AND a.active_ms < ?2
                )",
            params![now, stale_cutoff],
        )?;
        Ok(removed)
    }

    /// Reclaims up to `needed` non-live or orphaned claims owned by `host_prefix`
    /// (excluding `exclude_agent`) when host claim quota pressure hits. Live
    /// owners (`active_ms >= live_cutoff`) are never evicted.
    fn reclaim_stale_host_claims(
        &self,
        tx: &rusqlite::Transaction<'_>,
        host_prefix: &str,
        exclude_agent: &str,
        now: i64,
        needed: usize,
    ) -> Result<usize, StoreError> {
        if needed == 0 || !self.owner_silence_is_known(now) {
            return Ok(0);
        }
        let live_cutoff = self.live_agent_cutoff(now);
        let removed = tx.execute(
            "DELETE FROM claims
             WHERE id IN (
                 SELECT c.id FROM claims c
                 LEFT JOIN agents a ON a.id = c.agent
                 WHERE SUBSTR(c.agent, 1, ?1) = ?2
                   AND c.agent != ?3
                   AND c.expires_ms > ?4
                   AND (a.id IS NULL OR a.active_ms IS NULL OR a.active_ms < ?5)
                 ORDER BY
                   CASE WHEN a.id IS NULL OR a.active_ms IS NULL THEN 1 ELSE 0 END ASC,
                   COALESCE(a.active_ms, 0) ASC,
                   c.created_ms ASC,
                   c.id ASC
                 LIMIT ?6
             )",
            params![
                host_prefix.len() as i64,
                host_prefix,
                exclude_agent,
                now,
                live_cutoff,
                needed as i64,
            ],
        )?;
        Ok(removed)
    }

    /// Loads active claims in `repo` held by agents other than `exclude_agent`,
    /// annotated with owner interactive liveness (`active_ms`) and ordered
    /// live-first then `id ASC`.
    pub(super) fn load_repo_claim_conflicts(
        &self,
        tx: &rusqlite::Transaction<'_>,
        caller_host: &str,
        exclude_agent: &str,
        repo: &str,
        now: i64,
        authz: &HostAuthzPolicy,
    ) -> Result<Vec<ClaimInfo>, StoreError> {
        let live_cutoff = self.live_agent_cutoff(now);
        let mut stmt = tx.prepare(
            "SELECT c.id, c.agent, c.repo, c.path, c.note, c.expires_ms, a.active_ms
             FROM claims c
             LEFT JOIN agents a ON a.id = c.agent
             WHERE c.repo=?1 AND c.agent != ?2 AND c.expires_ms > ?3
             ORDER BY CASE WHEN a.active_ms IS NOT NULL AND a.active_ms >= ?4 THEN 0 ELSE 1 END ASC, c.id ASC",
        )?;
        let mut rows = stmt.query(params![repo, exclude_agent, now, live_cutoff])?;
        let mut other_claims = Vec::new();
        while let Some(row) = rows.next()? {
            let claim_agent: String = row.get(1)?;
            let claim_host = claim_agent.split(':').next().unwrap_or("");
            if !authz.can_view_status_from(caller_host, claim_host) {
                continue;
            }
            let owner_active_ms: Option<i64> = row.get(6)?;
            let agent_live = owner_active_ms.is_some_and(|active| active >= live_cutoff);
            other_claims.push(ClaimInfo {
                id: row.get(0)?,
                agent: claim_agent,
                repo: row.get(2)?,
                path: row.get(3)?,
                note: row.get(4)?,
                expires_ms: row.get(5)?,
                agent_live: Some(agent_live),
                owner_seen_ms: owner_active_ms,
            });
        }
        Ok(other_claims)
    }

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
        self.reap_stale_claims(&tx, now)?;

        // Determine which paths are new vs renewals before checking quotas or
        // reclaiming grace-window claims from other offline sessions.
        let mut path_targets: Vec<(&str, Option<i64>)> = Vec::with_capacity(req.paths.len());
        let mut new_paths_needed = 0usize;
        for path in &req.paths {
            let existing_id: Option<i64> = tx
                .query_row(
                    "SELECT id FROM claims WHERE agent=?1 AND repo=?2 AND path=?3",
                    params![&agent_str, &req.repo, path],
                    |r| r.get(0),
                )
                .optional()?;
            if existing_id.is_none() {
                new_paths_needed += 1;
            }
            path_targets.push((path.as_str(), existing_id));
        }

        // Enforce per-agent cap first so one noisy session can never trigger
        // eviction of another offline session's grace-window claims.
        let current_agent_claims: i64 = tx.query_row(
            "SELECT COUNT(*) FROM claims WHERE agent = ?1 AND expires_ms > ?2",
            params![&agent_str, now],
            |r| r.get(0),
        )?;
        let agent_available = self
            .cfg
            .max_claims_per_agent
            .saturating_sub(current_agent_claims as usize);
        if new_paths_needed > agent_available {
            return Err(StoreError::QuotaExceeded(format!(
                "claim quota exceeded for agent '{agent_str}' (max {}); release unused claims or claim directory/glob patterns such as 'src/dir/*' instead of individual files",
                self.cfg.max_claims_per_agent
            )));
        }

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
        if new_paths_needed > available_slots {
            let reclaimed = self.reclaim_stale_host_claims(
                &tx,
                &host_prefix,
                &agent_str,
                now,
                new_paths_needed - available_slots,
            )?;
            available_slots = available_slots.saturating_add(reclaimed);
            if new_paths_needed > available_slots {
                return Err(StoreError::QuotaExceeded(format!(
                    "claim quota exceeded for host '{host}' (max {}); release unused claims or claim directory/glob patterns such as 'src/dir/*' instead of individual files",
                    self.cfg.max_claims_per_host
                )));
            }
        }

        tx.execute("DELETE FROM wake_owners WHERE agent=?1", [&agent_str])?;
        // Keep agent last-seen fresh
        self.check_agent_quota(&tx, &agent_str)?;
        tx.execute(
            "INSERT INTO agents(id, host, harness, session, caps_json, seen_ms, active_ms, read_position)
             VALUES(?1, ?2, ?3, ?4, '[]', ?5, ?5, 0)
             ON CONFLICT(id) DO UPDATE SET seen_ms=excluded.seen_ms, active_ms=excluded.active_ms",
            params![
                agent_str,
                agent_id.host,
                agent_id.harness,
                agent_id.session,
                now
            ],
        )?;

        let mut claims = Vec::with_capacity(path_targets.len());
        for (path, existing_id) in path_targets {
            let id = if let Some(id) = existing_id {
                tx.execute(
                    "UPDATE claims SET note=?1, created_ms=?2, expires_ms=?3 WHERE id=?4",
                    params![&req.note, now, expires_ms, id],
                )?;
                id
            } else {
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
                path: path.to_string(),
                note: req.note.clone(),
                expires_ms,
                agent_live: Some(true),
                owner_seen_ms: Some(now),
            });
        }

        // Compute conflicts after reaping and any quota-pressure reclamation so
        // reclaimed stale claims are not falsely reported as conflicts.
        let other_claims =
            self.load_repo_claim_conflicts(&tx, host, &agent_str, &req.repo, now, &authz)?;
        let conflicts = other_claims
            .into_iter()
            .filter(|existing| req.paths.iter().any(|p| paths_overlap(&existing.path, p)))
            .collect();

        tx.commit()?;
        Ok(ClaimResponse {
            notice: UNTRUSTED_NOTICE.to_string(),
            claims,
            conflicts,
        })
    }

    pub fn release(&self, host: &str, req: ReleaseRequest) -> Result<(usize, usize), StoreError> {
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
                "DELETE FROM claims WHERE agent=?1 AND id=?2 AND repo=?3 AND (?4 IS NULL OR created_ms <= ?4)",
                params![&agent_str, cid, repo, req.max_created_ms],
            )?,
            (Some(cid), None) => tx.execute(
                "DELETE FROM claims WHERE agent=?1 AND id=?2 AND (?3 IS NULL OR created_ms <= ?3)",
                params![&agent_str, cid, req.max_created_ms],
            )?,
            (None, Some(repo)) => tx.execute(
                "DELETE FROM claims WHERE agent=?1 AND repo=?2 AND (?3 IS NULL OR created_ms <= ?3)",
                params![&agent_str, repo, req.max_created_ms],
            )?,
            (None, None) => tx.execute(
                "DELETE FROM claims WHERE agent=?1 AND (?2 IS NULL OR created_ms <= ?2)",
                params![&agent_str, req.max_created_ms],
            )?,
        };
        let now = now_ms();
        let remaining: i64 = tx.query_row(
            "SELECT COUNT(*) FROM claims WHERE agent=?1 AND expires_ms > ?2",
            params![&agent_str, now],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok((removed, remaining.max(0) as usize))
    }

    pub fn claim_heartbeat(
        &self,
        host: &str,
        req: ClaimHeartbeatRequest,
    ) -> Result<ClaimHeartbeatResponse, StoreError> {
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
        let now = now_ms();
        tx.execute("DELETE FROM claims WHERE expires_ms <= ?1", [now])?;

        // Refresh only an existing agent row so heartbeats cannot bypass agent quotas
        // or overwrite repo/branch/worktree/caps/note metadata.
        tx.execute(
            "UPDATE agents SET seen_ms=?2, active_ms=?2 WHERE id=?1",
            params![&agent_str, now],
        )?;

        let (count, mut min_expires_ms, mut max_expires_ms): (i64, Option<i64>, Option<i64>) = tx
            .query_row(
                "SELECT COUNT(*), MIN(expires_ms), MAX(expires_ms) FROM claims WHERE agent=?1 AND expires_ms > ?2",
                params![&agent_str, now],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
        let active_claims = count.max(0) as usize;
        if active_claims > 0 {
            if let Some(extend_secs) = req.extend_ttl_secs {
                let extended_exp = now.saturating_add((extend_secs as i64).saturating_mul(1000));
                tx.execute(
                    "UPDATE claims SET expires_ms = MAX(expires_ms, ?1) WHERE agent=?2 AND expires_ms > ?3",
                    params![extended_exp, &agent_str, now],
                )?;
                (min_expires_ms, max_expires_ms) = tx.query_row(
                    "SELECT MIN(expires_ms), MAX(expires_ms) FROM claims WHERE agent=?1 AND expires_ms > ?2",
                    params![&agent_str, now],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
            }
        }
        tx.commit()?;
        Ok(ClaimHeartbeatResponse {
            agent: agent_str,
            active_claims,
            active_ms: now,
            min_expires_ms,
            max_expires_ms,
        })
    }
}
