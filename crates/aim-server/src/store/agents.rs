use std::collections::HashSet;

use aim_proto::address::AgentId;
use aim_proto::wire::{
    AgentInfo, ClaimInfo, DeregisterRequest, DeregisterResponse, OpenRequest, RegisterRequest,
    RegisterResponse, StatusResponse,
};
use aim_proto::{Performative, UNTRUSTED_NOTICE};
use rusqlite::{params, Connection, OptionalExtension};

use super::{now_ms, CachedAgentMeta, HostVisibility, Store, StoreError, VISIBLE_MESSAGE_LIMIT};

impl Store {
    pub(super) fn check_agent_quota(&self, db: &Connection, agent: &str) -> Result<(), StoreError> {
        let exists: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM agents WHERE id=?1)",
            [agent],
            |r| r.get(0),
        )?;
        if !exists {
            if let Some((host, _)) = agent.split_once(':') {
                let host_count: i64 =
                    db.query_row("SELECT COUNT(*) FROM agents WHERE host=?1", [host], |r| {
                        r.get(0)
                    })?;
                if host_count as usize >= self.cfg.max_agents_per_host {
                    return Err(StoreError::QuotaExceeded(format!(
                        "maximum retained agents for host '{host}' ({}) reached",
                        self.cfg.max_agents_per_host
                    )));
                }
            }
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

    pub fn register(
        &self,
        host: &str,
        req: RegisterRequest,
    ) -> Result<RegisterResponse, StoreError> {
        req.validate().map_err(StoreError::BadRequest)?;
        let agent_id = AgentId::from_local(host, &req.agent).map_err(StoreError::BadRequest)?;
        let authz = self.authz();
        authz
            .check_agent_registration(&agent_id, req.repo.as_deref(), &req.caps)
            .map_err(StoreError::Forbidden)?;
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
                let claim_agent: String = row.get(1)?;
                let claim_host = claim_agent.split(':').next().unwrap_or("");
                if !authz.can_view_status_from(host, claim_host) {
                    continue;
                }
                conflicts.push(ClaimInfo {
                    id: row.get(0)?,
                    agent: claim_agent,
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

    pub fn deregister(
        &self,
        caller_host: &str,
        req: DeregisterRequest,
    ) -> Result<DeregisterResponse, StoreError> {
        req.validate().map_err(StoreError::BadRequest)?;
        if req.agent.matches(':').count() == 2 {
            let full = AgentId::parse_full(&req.agent).map_err(StoreError::BadRequest)?;
            if full.host != caller_host {
                return Err(StoreError::Forbidden(
                    "agent host does not match authenticated host".into(),
                ));
            }
        }
        let agent_id =
            AgentId::from_local(caller_host, &req.agent).map_err(StoreError::BadRequest)?;
        let agent_str = agent_id.to_string();

        let mut db = self
            .conn
            .lock()
            .map_err(|_| StoreError::Internal("db lock poisoned".into()))?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let removed = tx.execute("DELETE FROM agents WHERE id=?1", [&agent_str])? > 0;
        let released_claims = if req.release_claims {
            tx.execute("DELETE FROM claims WHERE agent=?1", [&agent_str])?
        } else {
            0
        };
        tx.commit()?;

        Ok(DeregisterResponse {
            agent: agent_str,
            removed,
            released_claims,
        })
    }

    pub(super) fn lookup_agent_meta(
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

    pub(super) fn refresh_stale_agents(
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

        let authz = self.authz();

        let mut agents = Vec::new();
        {
            let sql = if live_only {
                "SELECT id, host, harness, session, repo, worktree, branch, head, caps_json, note, seen_ms
                 FROM agents WHERE seen_ms >= ?1 ORDER BY seen_ms DESC"
            } else {
                "SELECT id, host, harness, session, repo, worktree, branch, head, caps_json, note, seen_ms
                 FROM agents ORDER BY seen_ms DESC"
            };
            let mut stmt = db.prepare(sql)?;
            let mut rows = if live_only {
                stmt.query([cutoff])?
            } else {
                stmt.query([])?
            };
            while let Some(row) = rows.next()? {
                let agent_host: String = row.get(1)?;
                if !authz.can_view_status_from(caller_host, &agent_host) {
                    continue;
                }
                let caps_json: String = row.get(8)?;
                let caps: Vec<String> = serde_json::from_str(&caps_json).unwrap_or_default();
                let seen_ms: i64 = row.get(10)?;
                let worktree: Option<String> = if authz.can_view_worktree(caller_host, &agent_host)
                {
                    row.get(5)?
                } else {
                    None
                };
                agents.push(AgentInfo {
                    id: row.get(0)?,
                    host: agent_host,
                    harness: row.get(2)?,
                    session: row.get(3)?,
                    repo: row.get(4)?,
                    worktree,
                    branch: row.get(6)?,
                    head: row.get(7)?,
                    caps,
                    note: row.get(9)?,
                    seen_ms,
                    live: seen_ms >= cutoff,
                });
                if agents.len() == 200 {
                    break;
                }
            }
        }

        let mut claims = Vec::new();
        {
            let mut stmt = db.prepare(
                "SELECT id, agent, repo, path, note, expires_ms FROM claims
                 WHERE expires_ms > ?1 ORDER BY id ASC",
            )?;
            let mut rows = stmt.query([now])?;
            while let Some(row) = rows.next()? {
                let claim_agent: String = row.get(1)?;
                let claim_host = claim_agent.split(':').next().unwrap_or("");
                if !authz.can_view_status_from(caller_host, claim_host) {
                    continue;
                }
                claims.push(ClaimInfo {
                    id: row.get(0)?,
                    agent: claim_agent,
                    repo: row.get(2)?,
                    path: row.get(3)?,
                    note: row.get(4)?,
                    expires_ms: row.get(5)?,
                });
                if claims.len() == 200 {
                    break;
                }
            }
        }

        let mut open_requests = Vec::new();
        {
            let mut visibility = HostVisibility::new_with_authz(&db, caller_host, &authz);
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
}
