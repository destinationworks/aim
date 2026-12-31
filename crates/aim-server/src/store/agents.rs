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
    /// Reaps oldest offline (`live=0`, `seen_ms < now - agent_ttl_ms`) agents for
    /// `host` once retained rows approach `max_agents_per_host`. Never evicts live
    /// (`live=1`, `seen_ms >= cutoff`) agents or `exclude_agent`.
    pub(super) fn reap_stale_agents_for_host(
        &self,
        db: &Connection,
        host: &str,
        now: i64,
        exclude_agent: Option<&str>,
    ) -> Result<usize, StoreError> {
        let max_per_host = self.cfg.max_agents_per_host;
        if max_per_host == 0 {
            return Ok(0);
        }
        let host_count: i64 =
            db.query_row("SELECT COUNT(*) FROM agents WHERE host=?1", [host], |r| {
                r.get(0)
            })?;
        let high_water = if max_per_host <= 4 {
            max_per_host
        } else {
            (max_per_host * 4 / 5).max(1)
        };
        if (host_count as usize) < high_water {
            return Ok(0);
        }
        let target = (max_per_host * 3 / 4).min(max_per_host.saturating_sub(1));
        let excess = (host_count as usize).saturating_sub(target);
        if excess == 0 {
            return Ok(0);
        }
        // Reap expired and past-grace stale claims before dropping offline
        // agent rows so grace-window claim owners keep their seen_ms intact.
        self.reap_stale_claims(db, now)?;
        let cutoff = now.saturating_sub(self.cfg.agent_ttl_ms);
        let deleted = db.execute(
            "DELETE FROM agents
             WHERE id IN (
                 SELECT id FROM agents
                 WHERE host=?1
                   AND seen_ms < ?2
                   AND (?3 IS NULL OR id != ?3)
                   AND NOT EXISTS (
                       SELECT 1 FROM claims c
                       WHERE c.agent = agents.id AND c.expires_ms > ?4
                   )
                 ORDER BY seen_ms ASC, id ASC
                 LIMIT ?5
             )",
            params![host, cutoff, exclude_agent, now, excess as i64],
        )?;
        Ok(deleted)
    }

    /// Frees up to `needed` retained agent rows of `host` when an agent quota is
    /// full. Claim-free passive rows go first (never one that a running wake
    /// daemon owns), then offline rows with their stale claims. Live interactive
    /// owners, `exclude_agent` and the rows of other hosts are never evicted.
    fn reclaim_agent_slots_under_pressure(
        &self,
        db: &Connection,
        host: &str,
        now: i64,
        exclude_agent: &str,
        needed: usize,
    ) -> Result<(), StoreError> {
        let live_cutoff = self.live_agent_cutoff(now);
        let reclaimed = db.execute(
            "DELETE FROM agents
             WHERE id IN (
                 SELECT id FROM agents
                 WHERE host=?1
                   AND active_ms IS NULL
                   AND id != ?2
                   AND (seen_ms < ?3 OR NOT EXISTS (
                       SELECT 1 FROM wake_owners w WHERE w.agent = agents.id
                   ))
                   AND NOT EXISTS (
                       SELECT 1 FROM claims c
                       WHERE c.agent = agents.id AND c.expires_ms > ?4
                   )
                 ORDER BY seen_ms ASC, id ASC
                 LIMIT ?5
             )",
            params![host, exclude_agent, live_cutoff, now, needed as i64],
        )?;
        if reclaimed >= needed || !self.owner_silence_is_known(now) {
            return Ok(());
        }
        let victims = {
            let mut stmt = db.prepare(
                "SELECT id FROM agents
                 WHERE host=?1
                   AND seen_ms < ?2
                   AND (active_ms IS NULL OR active_ms < ?2)
                   AND id != ?3
                 ORDER BY COALESCE(active_ms, seen_ms) ASC, id ASC
                 LIMIT ?4",
            )?;
            let rows = stmt.query_map(
                params![
                    host,
                    live_cutoff,
                    exclude_agent,
                    (needed - reclaimed) as i64
                ],
                |r| r.get::<_, String>(0),
            )?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for victim in victims {
            db.execute("DELETE FROM claims WHERE agent=?1", [&victim])?;
            db.execute("DELETE FROM agents WHERE id=?1", [&victim])?;
        }
        Ok(())
    }

    pub(super) fn check_agent_quota(&self, db: &Connection, agent: &str) -> Result<(), StoreError> {
        let exists: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM agents WHERE id=?1)",
            [agent],
            |r| r.get(0),
        )?;
        if !exists {
            let now = now_ms();
            if let Some((host, _)) = agent.split_once(':') {
                self.reap_stale_agents_for_host(db, host, now, Some(agent))?;
                let mut host_count: i64 =
                    db.query_row("SELECT COUNT(*) FROM agents WHERE host=?1", [host], |r| {
                        r.get(0)
                    })?;
                if host_count as usize >= self.cfg.max_agents_per_host {
                    let needed = (host_count as usize)
                        .saturating_sub(self.cfg.max_agents_per_host)
                        .saturating_add(1);
                    self.reclaim_agent_slots_under_pressure(db, host, now, agent, needed)?;
                    host_count =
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
            }
            let mut count: i64 = db.query_row("SELECT COUNT(*) FROM agents", [], |r| r.get(0))?;
            if count as usize >= self.cfg.max_agents {
                let needed = (count as usize)
                    .saturating_sub(self.cfg.max_agents)
                    .saturating_add(1);
                if let Some((host, _)) = agent.split_once(':') {
                    self.reclaim_agent_slots_under_pressure(db, host, now, agent, needed)?;
                }
                count = db.query_row("SELECT COUNT(*) FROM agents", [], |r| r.get(0))?;
                if count as usize >= self.cfg.max_agents {
                    return Err(StoreError::QuotaExceeded(format!(
                        "maximum retained agents ({}) reached",
                        self.cfg.max_agents
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn register(
        &self,
        host: &str,
        req: RegisterRequest,
    ) -> Result<RegisterResponse, StoreError> {
        self.register_inner(host, req, None)
            .map(|(response, _)| response)
    }

    pub fn wake_presence(
        &self,
        host: &str,
        req: aim_proto::wire::WakePresence,
    ) -> Result<aim_proto::wire::WakePresenceResponse, StoreError> {
        req.validate().map_err(StoreError::BadRequest)?;
        if !req.retire {
            let (_, owned) = self.register_inner(host, req.registration, Some(&req.owner))?;
            return Ok(aim_proto::wire::WakePresenceResponse {
                host: host.into(),
                owned,
            });
        }
        let id =
            AgentId::from_local(host, &req.registration.agent).map_err(StoreError::BadRequest)?;
        self.authz()
            .check_agent_identity(&id)
            .map_err(StoreError::Forbidden)?;
        let agent = id.to_string();
        let db = self
            .conn
            .lock()
            .map_err(|_| StoreError::Internal("db lock poisoned".into()))?;
        // Compare and delete in one statement, including after a concurrent interactive takeover.
        db.execute(
            "DELETE FROM agents WHERE id=?1
            AND EXISTS (SELECT 1 FROM wake_owners WHERE agent=?1 AND owner=?2)
            AND NOT EXISTS (SELECT 1 FROM claims WHERE agent=?1 AND expires_ms>?3)",
            params![agent, req.owner, now_ms()],
        )?;
        Ok(aim_proto::wire::WakePresenceResponse {
            host: host.into(),
            owned: false,
        })
    }

    fn register_inner(
        &self,
        host: &str,
        req: RegisterRequest,
        owner: Option<&str>,
    ) -> Result<(RegisterResponse, bool), StoreError> {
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
        self.reap_stale_claims(&tx, now)?;

        let cutoff = now.saturating_sub(self.cfg.agent_ttl_ms);
        self.reap_stale_agents_for_host(&tx, &agent_id.host, now, Some(&agent_str))?;
        self.check_agent_quota(&tx, &agent_str)?;

        if let Some(token) = owner {
            let inserted = tx.execute(
                "INSERT INTO agents(id, host, harness, session, caps_json, note, seen_ms, active_ms, read_position)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,NULL,0) ON CONFLICT(id) DO NOTHING",
                params![agent_str,agent_id.host,agent_id.harness,agent_id.session,caps_json,req.note,now])?;
            if inserted == 1 {
                tx.execute(
                    "INSERT INTO wake_owners(agent,owner) VALUES(?1,?2)",
                    params![agent_str, token],
                )?;
            } else {
                // Another wake state sharing the identity makes exclusive ownership ambiguous.
                tx.execute(
                    "DELETE FROM wake_owners WHERE agent=?1 AND owner!=?2",
                    params![agent_str, token],
                )?;
                tx.execute(
                    "UPDATE agents SET seen_ms=?2,
                    note=CASE WHEN EXISTS(SELECT 1 FROM wake_owners WHERE agent=?1 AND owner=?3)
                        THEN ?4 ELSE note END WHERE id=?1",
                    params![agent_str, now, token, req.note],
                )?;
            }
        } else if req.passive {
            tx.execute(
                "INSERT INTO agents(id, host, harness, session, repo, worktree, branch, head, caps_json, note, seen_ms, active_ms, read_position)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, 0)
                 ON CONFLICT(id) DO UPDATE SET
                   repo = COALESCE(agents.repo, excluded.repo),
                   worktree = COALESCE(agents.worktree, excluded.worktree),
                   branch = COALESCE(agents.branch, excluded.branch),
                   head = COALESCE(agents.head, excluded.head),
                   caps_json = CASE WHEN agents.caps_json = '[]' THEN excluded.caps_json ELSE agents.caps_json END,
                   note = COALESCE(agents.note, excluded.note),
                   seen_ms = excluded.seen_ms",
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
        } else {
            tx.execute("DELETE FROM wake_owners WHERE agent=?1", [&agent_str])?;
            tx.execute(
                "INSERT INTO agents(id, host, harness, session, repo, worktree, branch, head, caps_json, note, seen_ms, active_ms, read_position)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11, 0)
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
                   seen_ms=excluded.seen_ms,
                   active_ms=excluded.active_ms",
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
        }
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

        let conflicts = if let Some(ref repo) = req.repo {
            self.load_repo_claim_conflicts(&tx, host, &agent_str, repo, now, &authz)?
        } else {
            Vec::new()
        };

        let owned = if let Some(token) = owner {
            tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM wake_owners WHERE agent=?1 AND owner=?2)",
                params![agent_str, token],
                |r| r.get(0),
            )?
        } else {
            false
        };
        tx.commit()?;
        Ok((
            RegisterResponse {
                notice: UNTRUSTED_NOTICE.to_string(),
                agent: agent_str,
                host: host.to_string(),
                seq_head: seq_head.max(0) as u64,
                read_position: read_position.max(0) as u64,
                live_agents: live_agents.max(0) as usize,
                conflicts,
            },
            owned,
        ))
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
        self.authz()
            .check_agent_identity(&agent_id)
            .map_err(StoreError::Forbidden)?;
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
        let row: Option<CachedAgentMeta> = tx
            .query_row(
                "SELECT repo, caps_json, read_position, seen_ms, active_ms FROM agents WHERE id=?1",
                [agent_str],
                |r| {
                    let caps_json: String = r.get(1)?;
                    let rp: i64 = r.get(2)?;
                    Ok(CachedAgentMeta {
                        repo: r.get(0)?,
                        caps: serde_json::from_str(&caps_json).unwrap_or_default(),
                        read_position: rp.max(0) as u64,
                        seen_ms: Some(r.get(3)?),
                        active_ms: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row.unwrap_or(CachedAgentMeta {
            repo: None,
            caps: Vec::new(),
            read_position: 0,
            seen_ms: None,
            active_ms: None,
        }))
    }

    pub(super) fn refresh_stale_agents(
        &self,
        candidates: Vec<(String, Option<i64>, Option<i64>)>,
        now: i64,
        touch_active: bool,
    ) -> Result<(), StoreError> {
        // Refresh presence after read snapshots close. Authenticated inbox reads
        // act as listener heartbeats, throttled to a fraction of the TTL.
        // Passive polls refresh only wakeable `seen_ms`, never claim-owning `active_ms`.
        let heartbeat_cutoff = now.saturating_sub((self.cfg.agent_ttl_ms / 3).clamp(1, 60_000));
        let mut due_ids = HashSet::new();
        for (id, seen_ms, active_ms) in candidates {
            let needs_seen = seen_ms.is_some_and(|seen| seen <= heartbeat_cutoff);
            let needs_active = touch_active
                && seen_ms.is_some()
                && active_ms.is_none_or(|a| a <= heartbeat_cutoff);
            if needs_seen || needs_active {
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
        let mut hosts = HashSet::new();
        for id in due_ids {
            if let Some((host, _)) = id.split_once(':') {
                hosts.insert(host.to_string());
            }
            if touch_active {
                tx.execute("DELETE FROM wake_owners WHERE agent=?1", [&id])?;
                tx.execute(
                    "UPDATE agents SET seen_ms=?2, active_ms=?2
                     WHERE id=?1 AND (seen_ms<=?3 OR active_ms IS NULL OR active_ms<=?3)",
                    params![id, now, heartbeat_cutoff],
                )?;
            } else {
                tx.execute(
                    "UPDATE agents SET seen_ms=?2 WHERE id=?1 AND seen_ms<=?3",
                    params![id, now, heartbeat_cutoff],
                )?;
            }
        }
        for host in hosts {
            self.reap_stale_agents_for_host(&tx, &host, now, None)?;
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
            let sql = if live_only {
                "SELECT c.id, c.agent, c.repo, c.path, c.note, c.expires_ms, a.active_ms
                 FROM claims c
                 INNER JOIN agents a ON a.id = c.agent
                 WHERE c.expires_ms > ?1 AND a.active_ms IS NOT NULL AND a.active_ms >= ?2
                 ORDER BY c.id ASC"
            } else {
                "SELECT c.id, c.agent, c.repo, c.path, c.note, c.expires_ms, a.active_ms
                 FROM claims c
                 LEFT JOIN agents a ON a.id = c.agent
                 WHERE c.expires_ms > ?1
                 ORDER BY CASE WHEN a.active_ms IS NOT NULL AND a.active_ms >= ?2 THEN 0 ELSE 1 END ASC, c.id ASC"
            };
            let mut stmt = db.prepare(sql)?;
            let mut rows = stmt.query(params![now, cutoff])?;
            while let Some(row) = rows.next()? {
                let claim_agent: String = row.get(1)?;
                let claim_host = claim_agent.split(':').next().unwrap_or("");
                if !authz.can_view_status_from(caller_host, claim_host) {
                    continue;
                }
                let owner_active_ms: Option<i64> = row.get(6)?;
                let agent_live = owner_active_ms.is_some_and(|active| active >= cutoff);
                claims.push(ClaimInfo {
                    id: row.get(0)?,
                    agent: claim_agent,
                    repo: row.get(2)?,
                    path: row.get(3)?,
                    note: row.get(4)?,
                    expires_ms: row.get(5)?,
                    agent_live: Some(agent_live),
                    owner_seen_ms: owner_active_ms,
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

#[cfg(test)]
mod tests {
    use super::super::StoreConfig;
    use super::*;

    #[test]
    fn stale_offline_agents_are_reaped_on_register_and_heartbeat_without_evicting_live_agents() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let now = now_ms();
        let stale_seen = now.saturating_sub(store.cfg.agent_ttl_ms + 60_000);

        // Simulate a long-lived host like `mac` with 359 stale offline (`live=0`) rows
        // plus 1 currently live (`live=1`) agent vs max_agents_per_host = 256.
        {
            let db = store.conn.lock().unwrap();
            for idx in 0..359 {
                let id = format!("mac:codex:hist-{idx:04}");
                db.execute(
                    "INSERT INTO agents(id, host, harness, session, caps_json, seen_ms, read_position)
                     VALUES(?1, 'mac', 'codex', ?2, '[]', ?3, 0)",
                    params![id, format!("hist-{idx:04}"), stale_seen + idx as i64],
                )
                .unwrap();
            }
            db.execute(
                "INSERT INTO agents(id, host, harness, session, caps_json, seen_ms, read_position)
                 VALUES('mac:codex:live-1', 'mac', 'codex', 'live-1', '[]', ?1, 0)",
                [now],
            )
            .unwrap();
        }

        // Registration must reap stale offline rows and succeed without evicting `live-1`.
        let reg = store
            .register(
                "mac",
                RegisterRequest {
                    agent: "codex:fresh-1".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(reg.agent, "mac:codex:fresh-1");

        let (total_mac, live_1_exists, oldest_kept): (i64, bool, i64) = {
            let db = store.conn.lock().unwrap();
            let total: i64 = db
                .query_row("SELECT COUNT(*) FROM agents WHERE host='mac'", [], |r| {
                    r.get(0)
                })
                .unwrap();
            let live_1: bool = db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM agents WHERE id='mac:codex:live-1')",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let oldest: i64 = db
                .query_row(
                    "SELECT MIN(seen_ms) FROM agents WHERE host='mac'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            (total, live_1, oldest)
        };
        assert!(total_mac < 256, "expected GC below 256, got {total_mac}");
        assert!(live_1_exists, "live=1 agent must never be evicted");
        assert!(oldest_kept >= stale_seen + 160);

        // Heartbeat (`inbox` triggering `refresh_stale_agents`) also reaps stale rows when
        // `max_agents_per_host` is approached without evicting live agents.
        let dir2 = tempfile::tempdir().unwrap();
        let store2 = Store::open(dir2.path(), StoreConfig::default()).unwrap();
        let now2 = now_ms();
        let stale2 = now2.saturating_sub(store2.cfg.agent_ttl_ms + 60_000);
        let poller_seen = now2.saturating_sub((store2.cfg.agent_ttl_ms / 3) + 10_000);
        {
            let db = store2.conn.lock().unwrap();
            for idx in 0..210 {
                db.execute(
                    "INSERT INTO agents(id, host, harness, session, caps_json, seen_ms, read_position)
                     VALUES(?1, 'mac', 'claude', ?2, '[]', ?3, 0)",
                    params![
                        format!("mac:claude:old-{idx:04}"),
                        format!("old-{idx:04}"),
                        stale2 + idx as i64
                    ],
                )
                .unwrap();
            }
            db.execute(
                "INSERT INTO agents(id, host, harness, session, caps_json, seen_ms, read_position)
                 VALUES('mac:agy:poller', 'mac', 'agy', 'poller', '[]', ?1, 0)",
                [poller_seen],
            )
            .unwrap();
        }
        store2
            .inbox("mac", "agy:poller", Some(0), Some(10), None, false)
            .unwrap();
        let (after_hb_count, poller_seen_after): (i64, i64) = {
            let db = store2.conn.lock().unwrap();
            let c = db
                .query_row("SELECT COUNT(*) FROM agents WHERE host='mac'", [], |r| {
                    r.get(0)
                })
                .unwrap();
            let s = db
                .query_row(
                    "SELECT seen_ms FROM agents WHERE id='mac:agy:poller'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            (c, s)
        };
        assert!(
            after_hb_count <= 192,
            "expected heartbeat GC to reap stale rows to <= 192, got {after_hb_count}"
        );
        assert!(poller_seen_after >= now2);

        // Full quota of live (`live=1`) agents must NEVER evict any live agent.
        let dir3 = tempfile::tempdir().unwrap();
        let store3 = Store::open(
            dir3.path(),
            StoreConfig {
                max_agents_per_host: 3,
                ..Default::default()
            },
        )
        .unwrap();
        for s in ["l1", "l2", "l3"] {
            store3
                .register(
                    "mac",
                    RegisterRequest {
                        agent: format!("codex:{s}"),
                        ..Default::default()
                    },
                )
                .unwrap();
        }
        let err = store3
            .register(
                "mac",
                RegisterRequest {
                    agent: "codex:l4".into(),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(matches!(err, StoreError::QuotaExceeded(_)));
        let live_count: i64 = store3
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM agents WHERE host='mac'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(live_count, 3);
    }
}
