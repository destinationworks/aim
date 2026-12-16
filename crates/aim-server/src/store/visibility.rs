use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use aim_proto::address::{AgentId, Selector};
use arc_swap::{ArcSwap, Guard};
use rusqlite::Connection;

use crate::config::{ServerConfig, VisibilityMode};

#[derive(Clone, Debug, Default)]
struct HostAcl {
    allowed_repos: HashSet<String>,
    allowed_caps: HashSet<String>,
    allowed_harnesses: Option<HashSet<String>>,
    allowed_sessions: Option<HashSet<String>>,
    allow_broadcast: Option<bool>,
}

#[derive(Clone, Debug)]
struct CompiledCluster {
    hosts: HashSet<String>,
    allowed_repos: HashSet<String>,
    allowed_caps: HashSet<String>,
    allowed_harnesses: HashSet<String>,
    share_status: bool,
    allow_broadcast: bool,
}

#[derive(Clone, Debug, Default)]
pub struct HostAuthzPolicy {
    enforced: bool,
    allow_broadcast_by_default: bool,
    share_worktree_in_status: bool,
    hosts: HashMap<String, HostAcl>,
    clusters: Vec<CompiledCluster>,
}

impl HostAuthzPolicy {
    pub fn legacy_compat() -> Self {
        Self::default()
    }

    pub fn enforced_empty() -> Self {
        Self {
            enforced: true,
            ..Self::default()
        }
    }

    pub fn from_server_config(cfg: &ServerConfig) -> Self {
        let any_host_acl = cfg.keys.iter().any(|k| {
            k.allowed_repos.is_some()
                || k.allowed_caps.is_some()
                || k.allowed_harnesses.is_some()
                || k.allowed_sessions.is_some()
                || k.allow_broadcast.is_some()
        });
        let enforced = cfg.visibility_acl.mode == VisibilityMode::Enforced
            || !cfg.visibility_acl.clusters.is_empty()
            || any_host_acl;

        let mut hosts: HashMap<String, HostAcl> = HashMap::new();
        for key in &cfg.keys {
            if !key.enabled {
                continue;
            }
            let entry = hosts.entry(key.host.clone()).or_default();
            if let Some(repos) = &key.allowed_repos {
                entry.allowed_repos.extend(repos.iter().cloned());
            }
            if let Some(caps) = &key.allowed_caps {
                entry.allowed_caps.extend(caps.iter().cloned());
            }
            if let Some(harnesses) = &key.allowed_harnesses {
                entry
                    .allowed_harnesses
                    .get_or_insert_with(HashSet::new)
                    .extend(harnesses.iter().cloned());
            }
            if let Some(sessions) = &key.allowed_sessions {
                entry
                    .allowed_sessions
                    .get_or_insert_with(HashSet::new)
                    .extend(sessions.iter().cloned());
            }
            if let Some(allow_bcast) = key.allow_broadcast {
                entry.allow_broadcast = Some(entry.allow_broadcast.unwrap_or(false) || allow_bcast);
            }
        }

        let mut clusters = Vec::with_capacity(cfg.visibility_acl.clusters.len());
        for cluster in &cfg.visibility_acl.clusters {
            clusters.push(CompiledCluster {
                hosts: cluster.hosts.iter().cloned().collect(),
                allowed_repos: cluster.allowed_repos.iter().cloned().collect(),
                allowed_caps: cluster.allowed_caps.iter().cloned().collect(),
                allowed_harnesses: cluster.allowed_harnesses.iter().cloned().collect(),
                share_status: cluster.share_status,
                allow_broadcast: cluster.allow_broadcast,
            });
        }

        Self {
            enforced,
            allow_broadcast_by_default: cfg.visibility_acl.allow_broadcast_by_default,
            share_worktree_in_status: cfg.visibility_acl.share_worktree_in_status,
            hosts,
            clusters,
        }
    }

    pub fn is_enforced(&self) -> bool {
        self.enforced
    }

    pub fn host_allows_repo(&self, host: &str, repo: &str) -> bool {
        if !self.enforced {
            return true;
        }
        let host_ok = self
            .hosts
            .get(host)
            .is_some_and(|acl| acl.allowed_repos.contains(repo));
        host_ok
            || self.clusters.iter().any(|c| {
                c.hosts.contains(host)
                    && (c.allowed_repos.contains(repo) || c.allowed_repos.contains("*"))
            })
    }

    pub fn host_allows_cap(&self, host: &str, cap: &str) -> bool {
        if !self.enforced {
            return true;
        }
        let host_ok = self
            .hosts
            .get(host)
            .is_some_and(|acl| acl.allowed_caps.contains(cap));
        host_ok
            || self.clusters.iter().any(|c| {
                c.hosts.contains(host)
                    && (c.allowed_caps.contains(cap) || c.allowed_caps.contains("*"))
            })
    }

    pub fn check_agent_identity(&self, agent_id: &AgentId) -> Result<(), String> {
        if !self.enforced {
            return Ok(());
        }
        let host_acl = self.hosts.get(&agent_id.host);
        let cluster_harnesses: Vec<&HashSet<String>> = self
            .clusters
            .iter()
            .filter(|c| c.hosts.contains(&agent_id.host) && !c.allowed_harnesses.is_empty())
            .map(|c| &c.allowed_harnesses)
            .collect();
        let host_harnesses = host_acl.and_then(|acl| acl.allowed_harnesses.as_ref());
        if host_harnesses.is_some() || !cluster_harnesses.is_empty() {
            let allowed = host_harnesses.is_some_and(|s| s.contains(&agent_id.harness))
                || cluster_harnesses
                    .iter()
                    .any(|s| s.contains(&agent_id.harness));
            if !allowed {
                return Err(format!(
                    "host '{}' is not authorized for harness '{}'",
                    agent_id.host, agent_id.harness
                ));
            }
        }
        if let Some(allowed_sessions) = host_acl.and_then(|acl| acl.allowed_sessions.as_ref()) {
            if !allowed_sessions.contains(&agent_id.session) {
                return Err(format!(
                    "host '{}' is not authorized for session '{}'",
                    agent_id.host, agent_id.session
                ));
            }
        }
        Ok(())
    }

    pub fn check_agent_registration(
        &self,
        agent_id: &AgentId,
        repo: Option<&str>,
        caps: &[String],
    ) -> Result<(), String> {
        if !self.enforced {
            return Ok(());
        }
        self.check_agent_identity(agent_id)?;
        if let Some(repo) = repo {
            if !self.host_allows_repo(&agent_id.host, repo) {
                return Err(format!(
                    "host '{}' is not authorized to register repo '{repo}'",
                    agent_id.host
                ));
            }
        }
        for cap in caps {
            if !self.host_allows_cap(&agent_id.host, cap) {
                return Err(format!(
                    "host '{}' is not authorized to register cap '{cap}'",
                    agent_id.host
                ));
            }
        }
        Ok(())
    }

    pub fn can_view_status_from(&self, caller_host: &str, target_host: &str) -> bool {
        if !self.enforced || caller_host == target_host {
            return true;
        }
        self.clusters.iter().any(|c| {
            c.share_status && c.hosts.contains(caller_host) && c.hosts.contains(target_host)
        })
    }

    pub fn can_view_worktree(&self, caller_host: &str, target_host: &str) -> bool {
        if !self.enforced || caller_host == target_host {
            return true;
        }
        self.share_worktree_in_status && self.can_view_status_from(caller_host, target_host)
    }

    fn shared_clusters<'a>(
        &'a self,
        sender_host: &'a str,
        caller_host: &'a str,
    ) -> impl Iterator<Item = &'a CompiledCluster> {
        self.clusters
            .iter()
            .filter(move |c| c.hosts.contains(sender_host) && c.hosts.contains(caller_host))
    }

    pub fn selector_visible_to_host(
        &self,
        selector: &Selector,
        sender_host: &str,
        caller_host: &str,
    ) -> bool {
        if !self.enforced {
            return true;
        }
        // Group selectors never match a recipient directly (a group resolves to
        // one assigned member, which is then an `Agent` selector).
        if matches!(selector, Selector::Group(_)) {
            return false;
        }
        let direct_target_is_caller = match selector {
            Selector::Host(host) => Some(host == caller_host),
            Selector::Agent(id) => Some(id.host == caller_host),
            _ => None,
        };
        if direct_target_is_caller == Some(false) {
            return false;
        }
        if sender_host == caller_host {
            return match selector {
                Selector::Repo(repo) => self.host_allows_repo(caller_host, repo),
                Selector::Cap(cap) => self.host_allows_cap(caller_host, cap),
                _ => true,
            };
        }

        // Cross-host delivery, including explicit `host:`/`agent` addressing,
        // requires a shared cluster whenever clusters are configured.
        let has_clusters = !self.clusters.is_empty();
        if has_clusters
            && self
                .shared_clusters(sender_host, caller_host)
                .next()
                .is_none()
        {
            return false;
        }
        if direct_target_is_caller == Some(true) {
            return true;
        }

        let host_acl = self.hosts.get(caller_host);
        match selector {
            Selector::All => {
                if let Some(explicit) = host_acl.and_then(|acl| acl.allow_broadcast) {
                    return explicit;
                }
                if has_clusters {
                    return self
                        .shared_clusters(sender_host, caller_host)
                        .any(|c| c.allow_broadcast)
                        || self.allow_broadcast_by_default;
                }
                self.allow_broadcast_by_default
            }
            Selector::Repo(repo) => {
                let host_ok = host_acl.is_some_and(|acl| acl.allowed_repos.contains(repo.as_str()));
                if has_clusters {
                    host_ok
                        || self.shared_clusters(sender_host, caller_host).any(|c| {
                            c.allowed_repos.contains(repo.as_str()) || c.allowed_repos.contains("*")
                        })
                } else {
                    host_ok
                }
            }
            Selector::Cap(cap) => {
                let host_ok = host_acl.is_some_and(|acl| acl.allowed_caps.contains(cap.as_str()));
                if has_clusters {
                    host_ok
                        || self.shared_clusters(sender_host, caller_host).any(|c| {
                            c.allowed_caps.contains(cap.as_str()) || c.allowed_caps.contains("*")
                        })
                } else {
                    host_ok
                }
            }
            Selector::Harness(harness) => {
                let host_ok = host_acl
                    .and_then(|acl| acl.allowed_harnesses.as_ref())
                    .is_some_and(|s| s.contains(harness.as_str()));
                if has_clusters {
                    host_ok
                        || self
                            .shared_clusters(sender_host, caller_host)
                            .any(|c| c.allowed_harnesses.contains(harness.as_str()))
                } else {
                    host_ok
                }
            }
            Selector::Session(session) => host_acl
                .and_then(|acl| acl.allowed_sessions.as_ref())
                .is_some_and(|s| s.contains(session.as_str())),
            Selector::Host(_) | Selector::Agent(_) | Selector::Group(_) => unreachable!(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct SharedHostAuthz {
    inner: Arc<ArcSwap<HostAuthzPolicy>>,
}

impl Default for SharedHostAuthz {
    fn default() -> Self {
        Self::new(HostAuthzPolicy::legacy_compat())
    }
}

impl SharedHostAuthz {
    pub fn new(policy: HostAuthzPolicy) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(policy)),
        }
    }

    pub fn load(&self) -> Guard<Arc<HostAuthzPolicy>> {
        self.inner.load()
    }

    pub fn store(&self, policy: HostAuthzPolicy) {
        self.inner.store(Arc::new(policy));
    }
}

fn legacy_compat_ref() -> &'static HostAuthzPolicy {
    static LEGACY: OnceLock<HostAuthzPolicy> = OnceLock::new();
    LEGACY.get_or_init(HostAuthzPolicy::legacy_compat)
}

/// Reuse the host's registered selectors across a scan of the same SQLite snapshot.
pub(crate) struct HostVisibility<'a> {
    db: &'a Connection,
    host: &'a str,
    authz: &'a HostAuthzPolicy,
    registered_selectors: Option<HashSet<Selector>>,
}

impl<'a> HostVisibility<'a> {
    pub(crate) fn new(db: &'a Connection, host: &'a str) -> Self {
        Self::new_with_authz(db, host, legacy_compat_ref())
    }

    pub(crate) fn new_with_authz(
        db: &'a Connection,
        host: &'a str,
        authz: &'a HostAuthzPolicy,
    ) -> Self {
        Self {
            db,
            host,
            authz,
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
            if let Some(repo) = row.get::<_, Option<String>>(2)? {
                if self.authz.host_allows_repo(self.host, &repo) {
                    selectors.insert(Selector::Repo(repo));
                }
            }
            let caps: String = row.get(3)?;
            let caps: Vec<String> = serde_json::from_str(&caps).unwrap_or_default();
            selectors.extend(
                caps.into_iter()
                    .filter(|cap| self.authz.host_allows_cap(self.host, cap))
                    .map(Selector::Cap),
            );
        }
        Ok(selectors)
    }

    pub(crate) fn can_view(&mut self, sender: &str, to_json: &str) -> rusqlite::Result<bool> {
        let sender_host = sender.split_once(':').map(|(h, _)| h).unwrap_or("");
        if sender_host == self.host {
            return Ok(true);
        }
        let recipients: Vec<String> = serde_json::from_str(to_json).unwrap_or_default();
        for recipient in recipients {
            let Ok(selector) = Selector::parse(&recipient) else {
                continue;
            };
            if !self
                .authz
                .selector_visible_to_host(&selector, sender_host, self.host)
            {
                continue;
            }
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

pub fn host_can_view_message_with_authz(
    conn: &Connection,
    caller_host: &str,
    sender_str: &str,
    to_json: &str,
    authz: &HostAuthzPolicy,
) -> rusqlite::Result<bool> {
    HostVisibility::new_with_authz(conn, caller_host, authz).can_view(sender_str, to_json)
}

#[cfg(test)]
mod visibility_tests {
    use super::*;

    #[test]
    fn visibility_scopes_by_sender_host_explicit_target_and_registered_selectors() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agents (
                id TEXT PRIMARY KEY,
                host TEXT NOT NULL,
                harness TEXT NOT NULL,
                session TEXT NOT NULL,
                repo TEXT,
                caps_json TEXT NOT NULL
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO agents(id, host, harness, session, repo, caps_json)
             VALUES('mac:codex:s1', 'mac', 'codex', 's1', 'aim', '[\"rust\"]')",
            [],
        )
        .unwrap();

        assert!(
            host_can_view_message(&conn, "mac", "mac:codex:s1", "[\"win:claude:w1\"]").unwrap()
        );
        assert!(host_can_view_message(&conn, "win", "mac:codex:s1", "[\"*\"]").unwrap());
        assert!(host_can_view_message(&conn, "mac", "win:claude:w1", "[\"host:mac\"]").unwrap());
        assert!(!host_can_view_message(&conn, "linux", "win:claude:w1", "[\"host:mac\"]").unwrap());
        assert!(host_can_view_message(&conn, "mac", "win:claude:w1", "[\"repo:aim\"]").unwrap());
        assert!(host_can_view_message(&conn, "mac", "win:claude:w1", "[\"cap:rust\"]").unwrap());
        assert!(!host_can_view_message(&conn, "mac", "win:claude:w1", "[\"cap:python\"]").unwrap());
    }
}
