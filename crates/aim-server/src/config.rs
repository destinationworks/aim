use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use aim_proto::crypto::{check_sha384, CryptoPolicy};
use aim_proto::names::{check_name, valid_name};
use aim_proto::wire::{
    check_sha256, CLAIM_IDLE_GRACE_SECS, MAX_CLAIM_TTL_SECS, MAX_EXPIRY_SECS, MAX_LEASE_SECS,
};
use aim_proto::AgentId;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyEntry {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha384: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_repos: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_caps: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_harnesses: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_sessions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_broadcast: Option<bool>,
}

impl KeyEntry {
    pub fn with_sha384(host: impl Into<String>, sha384: impl Into<String>, enabled: bool) -> Self {
        Self {
            host: host.into(),
            sha256: None,
            sha384: Some(sha384.into()),
            enabled,
            allowed_repos: None,
            allowed_caps: None,
            allowed_harnesses: None,
            allowed_sessions: None,
            allow_broadcast: None,
        }
    }

    pub fn with_sha256(host: impl Into<String>, sha256: impl Into<String>, enabled: bool) -> Self {
        Self {
            host: host.into(),
            sha256: Some(sha256.into()),
            sha384: None,
            enabled,
            allowed_repos: None,
            allowed_caps: None,
            allowed_harnesses: None,
            allowed_sessions: None,
            allow_broadcast: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VisibilityMode {
    /// Legacy compatibility: all authenticated hosts share /v1/status and may
    /// self-assert any repo, cap, harness, or session selector.
    #[default]
    LegacyCompat,
    /// Fail-closed host/cluster isolation: hosts only see their own /v1/status
    /// entries (plus explicit cluster peers) and can only register/receive
    /// selectors explicitly permitted by server policy.
    Enforced,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VisibilityAclConfig {
    #[serde(default)]
    pub mode: VisibilityMode,
    /// Whether hosts in enforced mode may receive `*` broadcasts unless
    /// explicitly opted in via host/cluster `allow_broadcast`.
    #[serde(default)]
    pub allow_broadcast_by_default: bool,
    /// Whether cluster peers with `share_status = true` also see foreign
    /// `worktree` filesystem paths in `/v1/status` (default: false).
    #[serde(default)]
    pub share_worktree_in_status: bool,
    #[serde(default)]
    pub clusters: Vec<ClusterConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    pub name: String,
    pub hosts: Vec<String>,
    #[serde(default)]
    pub allowed_repos: Vec<String>,
    #[serde(default)]
    pub allowed_caps: Vec<String>,
    #[serde(default)]
    pub allowed_harnesses: Vec<String>,
    #[serde(default)]
    pub share_status: bool,
    #[serde(default)]
    pub allow_broadcast: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupConfig {
    pub name: String,
    pub members: Vec<GroupMemberConfig>,
    pub posting_permissions: Vec<GroupPostingPermission>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupMemberConfig {
    pub agent: String,
    pub role: GroupRole,
    pub responsibilities: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupRole {
    Owner,
    Admin,
    Coordinator,
    Specialist,
    Reviewer,
    Observer,
}

impl GroupRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Coordinator => "coordinator",
            Self::Specialist => "specialist",
            Self::Reviewer => "reviewer",
            Self::Observer => "observer",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupPostingPermission {
    pub host: String,
    pub task_categories: Vec<String>,
    pub max_expires_in_secs: u64,
    pub max_schedule_delay_secs: u64,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_base_path")]
    pub base_path: String,
    pub data_dir: PathBuf,
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ca_cert: Option<PathBuf>,
    #[serde(default)]
    pub crypto_policy: CryptoPolicy,
    #[serde(default = "default_agent_ttl")]
    pub agent_ttl_secs: u64,
    #[serde(default = "default_message_ttl")]
    pub default_message_ttl_secs: u64,
    #[serde(default = "default_claim_ttl")]
    pub default_claim_ttl_secs: u64,
    #[serde(default = "default_claim_stale_grace")]
    pub claim_stale_grace_secs: u64,
    #[serde(default = "default_accept_lease")]
    pub default_accept_lease_secs: u64,
    #[serde(default = "default_max_messages")]
    pub max_messages: usize,
    #[serde(default = "default_max_messages_per_host")]
    pub max_messages_per_host: usize,
    #[serde(default = "default_max_agents")]
    pub max_agents: usize,
    #[serde(default = "default_max_agents_per_host")]
    pub max_agents_per_host: usize,
    #[serde(default = "default_max_claims_per_host")]
    pub max_claims_per_host: usize,
    #[serde(default = "default_max_claims_per_agent")]
    pub max_claims_per_agent: usize,
    #[serde(default = "default_max_artifacts_total_bytes")]
    pub max_artifacts_total_bytes: u64,
    #[serde(default = "default_max_artifacts_bytes_per_host")]
    pub max_artifacts_bytes_per_host: u64,
    #[serde(default = "default_max_concurrent_connections")]
    pub max_concurrent_connections: usize,
    #[serde(default = "default_max_concurrent_connections_per_ip")]
    pub max_concurrent_connections_per_ip: usize,
    #[serde(default = "default_max_concurrent_waiters")]
    pub max_concurrent_waiters: usize,
    #[serde(default = "default_max_waiters_per_host")]
    pub max_waiters_per_host: usize,
    #[serde(default = "default_auth_failures_per_minute")]
    pub auth_failures_per_minute: u32,
    #[serde(default = "default_health_requests_per_minute")]
    pub health_requests_per_minute: u32,
    #[serde(default = "default_writes_per_minute_per_host")]
    pub writes_per_minute_per_host: u32,
    #[serde(default = "default_reads_per_minute_per_host")]
    pub reads_per_minute_per_host: u32,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default = "default_agent_retention")]
    pub agent_retention_secs: u64,
    #[serde(default)]
    pub keys: Vec<KeyEntry>,
    #[serde(default)]
    pub groups: Vec<GroupConfig>,
    #[serde(default)]
    pub visibility_acl: VisibilityAclConfig,
}

/// Time for a watcher to notice the end of the idle grace, retry and release.
const CLAIM_RELEASE_MARGIN_SECS: u64 = 180;

fn default_listen() -> String {
    "0.0.0.0:11460".into()
}
fn default_base_path() -> String {
    "/aim".into()
}
fn default_agent_ttl() -> u64 {
    300
}
fn default_message_ttl() -> u64 {
    7 * 24 * 3600
}
fn default_claim_ttl() -> u64 {
    1800
}
/// With `agent_ttl_secs` this is 25 minutes of silence, longer than the
/// `CLAIM_IDLE_GRACE_SECS` after which the local watcher releases by itself.
fn default_claim_stale_grace() -> u64 {
    1200
}
fn default_accept_lease() -> u64 {
    900
}
fn default_max_messages() -> usize {
    50_000
}
fn default_max_messages_per_host() -> usize {
    10_000
}
fn default_max_agents() -> usize {
    2_000
}
fn default_max_agents_per_host() -> usize {
    256
}
fn default_max_claims_per_host() -> usize {
    256
}
fn default_max_claims_per_agent() -> usize {
    64
}
fn default_max_artifacts_total_bytes() -> u64 {
    512 * 1024 * 1024
}
fn default_max_artifacts_bytes_per_host() -> u64 {
    128 * 1024 * 1024
}
fn default_max_concurrent_connections() -> usize {
    512
}
fn default_max_concurrent_connections_per_ip() -> usize {
    64
}
fn default_max_concurrent_waiters() -> usize {
    64
}
fn default_max_waiters_per_host() -> usize {
    8
}
fn default_auth_failures_per_minute() -> u32 {
    30
}
fn default_health_requests_per_minute() -> u32 {
    120
}
fn default_writes_per_minute_per_host() -> u32 {
    600
}
fn default_reads_per_minute_per_host() -> u32 {
    1_200
}
fn default_agent_retention() -> u64 {
    30 * 24 * 3600
}

pub fn normalize_base_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return Ok(String::new());
    }
    if !trimmed.starts_with('/') {
        return Err("base_path must start with '/'".into());
    }
    let cleaned = trimmed.trim_end_matches('/');
    for seg in cleaned[1..].split('/') {
        if !valid_name(seg) || seg == "." || seg == ".." {
            return Err(format!(
                "base_path segment '{seg}' is invalid (use letters, digits, '.', '_' or '-')"
            ));
        }
    }
    Ok(cleaned.to_string())
}

impl ServerConfig {
    /// A configuration with every tunable at its secure default.
    pub fn defaults_for(data_dir: PathBuf, tls_cert: PathBuf, tls_key: PathBuf) -> Self {
        Self {
            listen: default_listen(),
            base_path: default_base_path(),
            data_dir,
            tls_cert,
            tls_key,
            client_ca_cert: None,
            crypto_policy: CryptoPolicy::default(),
            agent_ttl_secs: default_agent_ttl(),
            default_message_ttl_secs: default_message_ttl(),
            default_claim_ttl_secs: default_claim_ttl(),
            claim_stale_grace_secs: default_claim_stale_grace(),
            default_accept_lease_secs: default_accept_lease(),
            max_messages: default_max_messages(),
            max_messages_per_host: default_max_messages_per_host(),
            max_agents: default_max_agents(),
            max_agents_per_host: default_max_agents_per_host(),
            max_claims_per_host: default_max_claims_per_host(),
            max_claims_per_agent: default_max_claims_per_agent(),
            max_artifacts_total_bytes: default_max_artifacts_total_bytes(),
            max_artifacts_bytes_per_host: default_max_artifacts_bytes_per_host(),
            max_concurrent_connections: default_max_concurrent_connections(),
            max_concurrent_connections_per_ip: default_max_concurrent_connections_per_ip(),
            max_concurrent_waiters: default_max_concurrent_waiters(),
            max_waiters_per_host: default_max_waiters_per_host(),
            auth_failures_per_minute: default_auth_failures_per_minute(),
            health_requests_per_minute: default_health_requests_per_minute(),
            writes_per_minute_per_host: default_writes_per_minute_per_host(),
            reads_per_minute_per_host: default_reads_per_minute_per_host(),
            trusted_proxies: Vec::new(),
            agent_retention_secs: default_agent_retention(),
            keys: Vec::new(),
            groups: Vec::new(),
            visibility_acl: VisibilityAclConfig::default(),
        }
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        #[cfg(unix)]
        let text = {
            if is_service_readable_config(path) {
                let bytes = aim_fs::read_trusted_config_bytes(path, 256 * 1024)?;
                String::from_utf8(bytes)
                    .map_err(|_| format!("{} is not valid UTF-8", path.display()))?
            } else {
                aim_fs::read_private_string(path, 256 * 1024)?
            }
        };
        #[cfg(windows)]
        let text = aim_fs::read_private_string(path, 256 * 1024)?;
        let mut cfg: Self = toml::from_str(&text).map_err(|_| {
            format!(
                "invalid server config {} (contents withheld)",
                path.display()
            )
        })?;
        let base_dir = path.parent();
        cfg.data_dir = resolve_rel(base_dir, cfg.data_dir);
        cfg.tls_cert = resolve_rel(base_dir, cfg.tls_cert);
        cfg.tls_key = resolve_rel(base_dir, cfg.tls_key);
        cfg.client_ca_cert = cfg.client_ca_cert.map(|p| resolve_rel(base_dir, p));
        cfg.base_path = normalize_base_path(&cfg.base_path)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn save_atomic(&self, path: &Path, overwrite: bool) -> Result<(), String> {
        self.validate()?;
        let text = toml::to_string_pretty(self).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            let preserve_service_read = is_service_readable_config(path);
            if preserve_service_read {
                aim_fs::write_group_readable_atomic(path, text.as_bytes(), overwrite)
            } else {
                aim_fs::write_private_atomic(path, text.as_bytes(), overwrite)
            }
        }
        #[cfg(windows)]
        {
            aim_fs::write_private_atomic(path, text.as_bytes(), overwrite)
        }
    }

    /// A config file keeps the limit it was written with, also when the
    /// watcher's idle grace grows. Such a hub would delete claims too early.
    pub fn claim_silence_warning(&self) -> Option<String> {
        let limit = self
            .agent_ttl_secs
            .saturating_add(self.claim_stale_grace_secs);
        let needed = CLAIM_IDLE_GRACE_SECS + CLAIM_RELEASE_MARGIN_SECS;
        (limit < needed).then(|| {
            format!(
                "claims of owners silent for {limit} s are deleted, but local watchers keep \
                 idle ones for {CLAIM_IDLE_GRACE_SECS} s and may miss heartbeats; raise claim_stale_grace_secs so that it \
                 and agent_ttl_secs add up to at least {needed}"
            )
        })
    }

    pub fn validate(&self) -> Result<(), String> {
        self.listen_addr()?;
        normalize_base_path(&self.base_path)?;
        let ranged = [
            ("agent_ttl_secs", self.agent_ttl_secs, 86_400),
            (
                "default_message_ttl_secs",
                self.default_message_ttl_secs,
                MAX_EXPIRY_SECS,
            ),
            (
                "default_claim_ttl_secs",
                self.default_claim_ttl_secs,
                MAX_CLAIM_TTL_SECS,
            ),
            (
                "default_accept_lease_secs",
                self.default_accept_lease_secs,
                MAX_LEASE_SECS,
            ),
            (
                "agent_retention_secs",
                self.agent_retention_secs,
                365 * 24 * 3600,
            ),
        ];
        for (name, value, max) in ranged {
            if value == 0 || value > max {
                return Err(format!("{name} must be between 1 and {max}"));
            }
        }
        if self.claim_stale_grace_secs > MAX_CLAIM_TTL_SECS {
            return Err(format!(
                "claim_stale_grace_secs must be between 0 and {MAX_CLAIM_TTL_SECS}"
            ));
        }
        let positive = [
            ("max_messages", self.max_messages as u64),
            ("max_messages_per_host", self.max_messages_per_host as u64),
            ("max_agents", self.max_agents as u64),
            ("max_agents_per_host", self.max_agents_per_host as u64),
            ("max_claims_per_host", self.max_claims_per_host as u64),
            ("max_claims_per_agent", self.max_claims_per_agent as u64),
            ("max_artifacts_total_bytes", self.max_artifacts_total_bytes),
            (
                "max_artifacts_bytes_per_host",
                self.max_artifacts_bytes_per_host,
            ),
            (
                "max_concurrent_connections",
                self.max_concurrent_connections as u64,
            ),
            (
                "max_concurrent_connections_per_ip",
                self.max_concurrent_connections_per_ip as u64,
            ),
            ("max_concurrent_waiters", self.max_concurrent_waiters as u64),
            ("max_waiters_per_host", self.max_waiters_per_host as u64),
            (
                "auth_failures_per_minute",
                u64::from(self.auth_failures_per_minute),
            ),
            (
                "health_requests_per_minute",
                u64::from(self.health_requests_per_minute),
            ),
            (
                "writes_per_minute_per_host",
                u64::from(self.writes_per_minute_per_host),
            ),
            (
                "reads_per_minute_per_host",
                u64::from(self.reads_per_minute_per_host),
            ),
        ];
        for (name, value) in positive {
            if value == 0 {
                return Err(format!("{name} must be > 0"));
            }
        }
        if self.trusted_proxies.len() > 64 {
            return Err("at most 64 trusted_proxies entries may be configured".into());
        }
        for proxy in &self.trusted_proxies {
            IpCidr::parse(proxy)?;
        }
        let mut seen_256 = HashSet::new();
        let mut seen_384 = HashSet::new();
        let known_hosts: HashSet<&str> = self.keys.iter().map(|key| key.host.as_str()).collect();
        for key in &self.keys {
            check_name("key host", &key.host)?;
            if key.sha256.is_none() && key.sha384.is_none() {
                return Err(format!(
                    "key entry for host '{}' must specify sha384 or sha256",
                    key.host
                ));
            }
            if let Some(sha384) = &key.sha384 {
                check_sha384(sha384)?;
                if !seen_384.insert(sha384.to_ascii_lowercase()) {
                    return Err(format!(
                        "duplicate key sha384 in keys (host '{}'); every key must be unique",
                        key.host
                    ));
                }
            }
            if let Some(sha256) = &key.sha256 {
                check_sha256(sha256)?;
                if !seen_256.insert(sha256.to_ascii_lowercase()) {
                    return Err(format!(
                        "duplicate key sha256 in keys (host '{}'); every key must be unique",
                        key.host
                    ));
                }
            }
            if key.enabled && self.crypto_policy.requires_sha384_keys() && key.sha384.is_none() {
                return Err(format!(
                    "key for host '{}' uses legacy sha256 only, which is refused under crypto_policy = 'cnsa2-strict'",
                    key.host
                ));
            }
            for (kind, maybe_list) in [
                ("allowed_repos", key.allowed_repos.as_deref()),
                ("allowed_caps", key.allowed_caps.as_deref()),
                ("allowed_harnesses", key.allowed_harnesses.as_deref()),
                ("allowed_sessions", key.allowed_sessions.as_deref()),
            ] {
                if let Some(list) = maybe_list {
                    validate_acl_names(&format!("key '{}' {kind}", key.host), list)?;
                }
            }
        }
        if self.visibility_acl.clusters.len() > 256 {
            return Err("at most 256 visibility clusters may be configured".into());
        }
        let mut cluster_names = HashSet::new();
        for cluster in &self.visibility_acl.clusters {
            check_name("cluster", &cluster.name)?;
            if !cluster_names.insert(&cluster.name) {
                return Err(format!("duplicate cluster name '{}'", cluster.name));
            }
            if cluster.hosts.is_empty() || cluster.hosts.len() > 256 {
                return Err(format!("cluster '{}' must have 1-256 hosts", cluster.name));
            }
            let mut cluster_hosts = HashSet::new();
            for host in &cluster.hosts {
                check_name("cluster host", host)?;
                if !cluster_hosts.insert(host) {
                    return Err(format!(
                        "cluster '{}' contains duplicate host '{host}'",
                        cluster.name
                    ));
                }
                if !known_hosts.contains(host.as_str()) {
                    return Err(format!(
                        "cluster '{}' references unconfigured host '{host}'",
                        cluster.name
                    ));
                }
            }
            validate_acl_names_or_wildcard(
                &format!("cluster '{}' allowed_repos", cluster.name),
                &cluster.allowed_repos,
            )?;
            validate_acl_names_or_wildcard(
                &format!("cluster '{}' allowed_caps", cluster.name),
                &cluster.allowed_caps,
            )?;
            validate_acl_names(
                &format!("cluster '{}' allowed_harnesses", cluster.name),
                &cluster.allowed_harnesses,
            )?;
        }
        if self.groups.len() > 256 {
            return Err("at most 256 groups may be configured".into());
        }
        let mut group_names = HashSet::new();
        for group in &self.groups {
            check_name("group", &group.name)?;
            if !group_names.insert(&group.name) {
                return Err(format!("duplicate group name '{}'", group.name));
            }
            if group.members.is_empty() || group.members.len() > 128 {
                return Err(format!("group '{}' must have 1-128 members", group.name));
            }
            if group.posting_permissions.is_empty() || group.posting_permissions.len() > 128 {
                return Err(format!(
                    "group '{}' must have 1-128 posting_permissions",
                    group.name
                ));
            }
            let mut members = HashSet::new();
            for member in &group.members {
                let parsed = AgentId::parse_full(&member.agent)?;
                if parsed.to_string() != member.agent {
                    return Err(format!(
                        "group '{}' member '{}' is not a canonical agent ID",
                        group.name, member.agent
                    ));
                }
                if !members.insert(&member.agent) {
                    return Err(format!(
                        "group '{}' contains duplicate member '{}'",
                        group.name, member.agent
                    ));
                }
                if !known_hosts.contains(parsed.host.as_str()) {
                    return Err(format!(
                        "group '{}' member '{}' uses unconfigured host '{}'",
                        group.name, member.agent, parsed.host
                    ));
                }
                let worker_role =
                    matches!(member.role, GroupRole::Specialist | GroupRole::Reviewer);
                if member.responsibilities.len() > 32
                    || (worker_role && member.responsibilities.is_empty())
                {
                    return Err(format!(
                        "group '{}' member '{}' has invalid responsibilities for its role",
                        group.name, member.agent
                    ));
                }
                let mut responsibilities = HashSet::new();
                for category in &member.responsibilities {
                    check_name("task category", category)?;
                    if !responsibilities.insert(category) {
                        return Err(format!(
                            "group '{}' member '{}' repeats responsibility '{category}'",
                            group.name, member.agent
                        ));
                    }
                }
            }
            let mut posting_grants = HashSet::new();
            for permission in &group.posting_permissions {
                check_name("group posting host", &permission.host)?;
                if !known_hosts.contains(permission.host.as_str()) {
                    return Err(format!(
                        "group '{}' posting host '{}' has no configured key",
                        group.name, permission.host
                    ));
                }
                if permission.task_categories.is_empty() || permission.task_categories.len() > 32 {
                    return Err(format!(
                        "group '{}' posting permission for '{}' must have 1-32 task_categories",
                        group.name, permission.host
                    ));
                }
                if permission.max_expires_in_secs == 0
                    || permission.max_expires_in_secs > MAX_EXPIRY_SECS
                {
                    return Err(format!(
                        "group '{}' posting permission for '{}' max_expires_in_secs must be between 1 and {MAX_EXPIRY_SECS}",
                        group.name, permission.host
                    ));
                }
                if permission.max_schedule_delay_secs > MAX_EXPIRY_SECS {
                    return Err(format!(
                        "group '{}' posting permission for '{}' max_schedule_delay_secs must be between 0 and {MAX_EXPIRY_SECS}",
                        group.name, permission.host
                    ));
                }
                let mut categories = HashSet::new();
                for category in &permission.task_categories {
                    check_name("task category", category)?;
                    if !categories.insert(category)
                        || !posting_grants.insert((permission.host.as_str(), category.as_str()))
                    {
                        return Err(format!(
                            "group '{}' has a duplicate posting grant for '{}' category '{category}'",
                            group.name, permission.host
                        ));
                    }
                }
            }

            let member_categories: HashSet<&str> = group
                .members
                .iter()
                .filter(|member| matches!(member.role, GroupRole::Specialist | GroupRole::Reviewer))
                .flat_map(|member| member.responsibilities.iter().map(String::as_str))
                .collect();
            let posting_categories: HashSet<&str> = posting_grants
                .iter()
                .map(|(_, category)| *category)
                .collect();
            if member_categories != posting_categories {
                return Err(format!(
                    "group '{}' categories must have both a specialist/reviewer member and a posting permission",
                    group.name
                ));
            }
        }
        Ok(())
    }

    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        self.listen
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid listen address '{}': {e}", self.listen))
    }
}

/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to IPv4 so
/// dual-stack listeners match IPv4 rules and rate-limit buckets consistently.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpCidr {
    pub fn parse(raw: &str) -> Result<Self, String> {
        if let Some((ip_part, prefix_part)) = raw.split_once('/') {
            let ip: IpAddr = ip_part
                .parse()
                .map_err(|e| format!("invalid trusted_proxies entry '{raw}': {e}"))?;
            let prefix: u32 = prefix_part
                .parse()
                .map_err(|e| format!("invalid trusted_proxies prefix in '{raw}': {e}"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return Err(format!("invalid IPv4 prefix in trusted_proxies '{raw}'"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    Ok(Self::V4 {
                        network: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return Err(format!("invalid IPv6 prefix in trusted_proxies '{raw}'"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    Ok(Self::V6 {
                        network: u128::from(v6) & mask,
                        mask,
                    })
                }
            }
        } else {
            let ip: IpAddr = raw
                .parse()
                .map_err(|e| format!("invalid trusted_proxies entry '{raw}': {e}"))?;
            match canonical_ip(ip) {
                IpAddr::V4(v4) => Ok(Self::V4 {
                    network: u32::from(v4),
                    mask: u32::MAX,
                }),
                IpAddr::V6(v6) => Ok(Self::V6 {
                    network: u128::from(v6),
                    mask: u128::MAX,
                }),
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        match (*self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            _ => false,
        }
    }
}

fn validate_acl_names(label: &str, values: &[String]) -> Result<(), String> {
    if values.len() > 256 {
        return Err(format!("{label} may contain at most 256 entries"));
    }
    let mut seen = HashSet::new();
    for val in values {
        check_name(label, val)?;
        if !seen.insert(val.as_str()) {
            return Err(format!("{label} contains duplicate entry '{val}'"));
        }
    }
    Ok(())
}

fn validate_acl_names_or_wildcard(label: &str, values: &[String]) -> Result<(), String> {
    if values.len() > 256 {
        return Err(format!("{label} may contain at most 256 entries"));
    }
    let mut seen = HashSet::new();
    for val in values {
        if val != "*" {
            check_name(label, val)?;
        }
        if !seen.insert(val.as_str()) {
            return Err(format!("{label} contains duplicate entry '{val}'"));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn is_service_readable_config(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Ok(file) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let parent_path = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Ok(parent) = std::fs::metadata(parent_path) else {
        return false;
    };

    file.is_file()
        && file.mode() & 0o777 == 0o640
        && parent.is_dir()
        && parent.mode() & 0o2000 != 0
        && parent.mode() & 0o022 == 0
        && file.gid() == parent.gid()
}

fn resolve_rel(base: Option<&Path>, p: PathBuf) -> PathBuf {
    if p.is_absolute() {
        return p;
    }
    match base {
        Some(dir) => dir.join(p),
        None => p,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_base_paths() {
        assert_eq!(normalize_base_path("/aim").unwrap(), "/aim");
        assert_eq!(normalize_base_path("/aim/").unwrap(), "/aim");
        assert_eq!(normalize_base_path("/a/b").unwrap(), "/a/b");
        assert_eq!(normalize_base_path("/").unwrap(), "");
        assert_eq!(normalize_base_path("").unwrap(), "");
        assert!(normalize_base_path("aim").is_err());
        assert!(normalize_base_path("/aim?x=1").is_err());
        assert!(normalize_base_path("/a//b").is_err());
        assert!(normalize_base_path("/../x").is_err());
        assert!(normalize_base_path("/{x}").is_err());
    }

    #[test]
    fn validates_bounds_and_duplicates() {
        let mut cfg = ServerConfig::defaults_for("d".into(), "c".into(), "k".into());
        cfg.validate().unwrap();
        cfg.agent_ttl_secs = 86_401;
        assert!(cfg.validate().is_err());
        cfg.agent_ttl_secs = 300;
        cfg.max_messages = 0;
        assert!(cfg.validate().is_err());
        cfg.max_messages = 10;
        let sha = "ab".repeat(32);
        cfg.keys = vec![
            KeyEntry::with_sha256("host-a", sha.clone(), true),
            KeyEntry::with_sha256("host-b", sha.clone(), true),
        ];
        assert!(cfg.validate().unwrap_err().contains("duplicate"));

        // cnsa2-strict refuses sha256-only keys fail-closed.
        cfg.keys = vec![KeyEntry::with_sha256("host-a", sha, true)];
        cfg.crypto_policy = CryptoPolicy::Cnsa2Strict;
        assert!(cfg.validate().unwrap_err().contains("cnsa2-strict"));

        cfg.keys = vec![KeyEntry::with_sha384("host-a", "cd".repeat(48), true)];
        cfg.validate().unwrap();
    }

    #[test]
    fn validates_group_roles_responsibilities_and_posting_grants() {
        let mut cfg = ServerConfig::defaults_for("d".into(), "c".into(), "k".into());
        cfg.groups = vec![GroupConfig {
            name: "reviewers".into(),
            members: vec![GroupMemberConfig {
                agent: "macbook:codex:reviewer".into(),
                role: GroupRole::Reviewer,
                responsibilities: vec!["platform-verification".into()],
            }],
            posting_permissions: vec![GroupPostingPermission {
                host: "workstation".into(),
                task_categories: vec!["platform-verification".into()],
                max_expires_in_secs: 3600,
                max_schedule_delay_secs: 900,
            }],
        }];
        cfg.keys = vec![
            KeyEntry::with_sha384("macbook", "ab".repeat(48), true),
            KeyEntry::with_sha384("workstation", "cd".repeat(48), true),
            KeyEntry::with_sha384("win-dev", "ef".repeat(48), true),
        ];
        cfg.validate().unwrap();

        let duplicate_member = cfg.groups[0].members[0].clone();
        cfg.groups[0].members.push(duplicate_member);
        assert!(cfg.validate().unwrap_err().contains("duplicate member"));

        cfg.groups[0].members[0].agent = "not-a-full-agent-id".into();
        assert!(cfg.validate().unwrap_err().contains("HOST:HARNESS:SESSION"));

        cfg.groups[0].members[0].agent = "macbook:codex:reviewer".into();
        cfg.groups[0].posting_permissions.clear();
        assert!(cfg.validate().unwrap_err().contains("posting_permissions"));
    }

    #[test]
    fn rejects_group_categories_without_a_matching_worker_responsibility() {
        let mut cfg = ServerConfig::defaults_for("d".into(), "c".into(), "k".into());
        cfg.keys = vec![
            KeyEntry::with_sha384("macbook", "ab".repeat(48), true),
            KeyEntry::with_sha384("workstation", "cd".repeat(48), true),
        ];
        cfg.groups = vec![GroupConfig {
            name: "reviewers".into(),
            members: vec![GroupMemberConfig {
                agent: "macbook:codex:reviewer".into(),
                role: GroupRole::Observer,
                responsibilities: vec![],
            }],
            posting_permissions: vec![GroupPostingPermission {
                host: "workstation".into(),
                task_categories: vec!["platform-verification".into()],
                max_expires_in_secs: 3600,
                max_schedule_delay_secs: 900,
            }],
        }];
        assert!(cfg
            .validate()
            .unwrap_err()
            .contains("specialist/reviewer member"));
    }

    #[test]
    fn parses_role_and_category_grants_from_toml() {
        let raw = r#"
name = "mac-reviewers"
members = [
  { agent = "mac:codex:reviewer", role = "reviewer", responsibilities = ["platform-verification"] },
]
posting_permissions = [
  { host = "pc2", task_categories = ["platform-verification"], max_expires_in_secs = 3600, max_schedule_delay_secs = 900 },
]
"#;

        let group: GroupConfig = toml::from_str(raw).unwrap();
        assert_eq!(group.members[0].role, GroupRole::Reviewer);
        assert_eq!(group.members[0].responsibilities, ["platform-verification"]);
        assert_eq!(group.posting_permissions[0].max_expires_in_secs, 3600);
        assert_eq!(group.posting_permissions[0].max_schedule_delay_secs, 900);
    }

    #[test]
    fn rejects_unknown_fields() {
        let raw = "data_dir = \"d\"\ntls_cert = \"c\"\ntls_key = \"k\"\nbogus = 1\n";
        assert!(toml::from_str::<ServerConfig>(raw).is_err());
    }

    #[test]
    fn validates_trusted_proxies_and_per_host_limits() {
        let mut cfg = ServerConfig::defaults_for("d".into(), "c".into(), "k".into());
        cfg.trusted_proxies = vec!["127.0.0.1".into(), "10.0.0.0/8".into(), "::1".into()];
        cfg.validate().unwrap();

        cfg.trusted_proxies = vec!["10.0.0.0/33".into()];
        assert!(cfg.validate().is_err());

        cfg.trusted_proxies = vec!["not-an-ip".into()];
        assert!(cfg.validate().is_err());

        cfg.trusted_proxies.clear();
        cfg.max_agents_per_host = 0;
        assert!(cfg.validate().is_err());
        cfg.max_agents_per_host = 256;
        cfg.max_messages_per_host = 0;
        assert!(cfg.validate().is_err());
        cfg.max_messages_per_host = 10_000;
        cfg.max_artifacts_bytes_per_host = 0;
        assert!(cfg.validate().is_err());
        cfg.max_artifacts_bytes_per_host = 1024;
        assert_eq!(cfg.default_claim_ttl_secs, 1800);
        assert_eq!(cfg.claim_stale_grace_secs, 1200);
        assert_eq!(cfg.max_claims_per_agent, 64);
        cfg.claim_stale_grace_secs = 0;
        cfg.validate().unwrap();
        cfg.claim_stale_grace_secs = MAX_CLAIM_TTL_SECS + 1;
        assert!(cfg.validate().is_err());
        cfg.claim_stale_grace_secs = 1200;
        cfg.max_claims_per_agent = 0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn legacy_server_config_defaults_claim_liveness_and_per_agent_cap() {
        let raw = "data_dir = \"d\"\ntls_cert = \"c\"\ntls_key = \"k\"\n";
        let cfg: ServerConfig = toml::from_str(raw).unwrap();
        assert_eq!(cfg.default_claim_ttl_secs, 1800);
        assert_eq!(cfg.claim_stale_grace_secs, 1200);
        assert_eq!(cfg.max_claims_per_agent, 64);
        cfg.validate().unwrap();
    }

    #[test]
    fn default_hub_silence_limit_outlasts_the_idle_grace_of_the_watcher() {
        let cfg = ServerConfig::defaults_for("d".into(), "c".into(), "k".into());
        assert_eq!(cfg.claim_silence_warning(), None);
        // A file written before the defaults grew keeps its own value.
        let mut old = cfg.clone();
        old.claim_stale_grace_secs = 600;
        old.validate().unwrap();
        let warning = old.claim_silence_warning().unwrap();
        assert!(warning.contains("claim_stale_grace_secs"), "{warning}");
        old.claim_stale_grace_secs = CLAIM_IDLE_GRACE_SECS + CLAIM_RELEASE_MARGIN_SECS - 300;
        assert_eq!(old.claim_silence_warning(), None);
        old.claim_stale_grace_secs -= 1;
        assert!(old.claim_silence_warning().is_some());

        let store = crate::store::StoreConfig::default();
        assert_eq!(store.agent_ttl_ms, cfg.agent_ttl_secs as i64 * 1000);
        assert_eq!(
            store.claim_stale_grace_ms,
            cfg.claim_stale_grace_secs as i64 * 1000
        );
    }

    #[test]
    fn validates_visibility_acl_and_clusters() {
        let mut cfg = ServerConfig::defaults_for("d".into(), "c".into(), "k".into());
        let mut mac_key = KeyEntry::with_sha384("macbook", "ab".repeat(48), true);
        mac_key.allowed_repos = Some(vec!["aim".into()]);
        mac_key.allowed_caps = Some(vec!["macos-gui".into()]);
        let wks_key = KeyEntry::with_sha384("workstation", "cd".repeat(48), true);
        cfg.keys = vec![mac_key, wks_key];
        cfg.visibility_acl = VisibilityAclConfig {
            mode: VisibilityMode::Enforced,
            allow_broadcast_by_default: false,
            share_worktree_in_status: false,
            clusters: vec![ClusterConfig {
                name: "dev".into(),
                hosts: vec!["macbook".into(), "workstation".into()],
                allowed_repos: vec!["aim".into()],
                allowed_caps: vec!["linux".into()],
                allowed_harnesses: vec!["codex".into()],
                share_status: true,
                allow_broadcast: false,
            }],
        };
        cfg.validate().unwrap();

        cfg.visibility_acl.clusters[0].hosts.push("unknown".into());
        assert!(cfg.validate().unwrap_err().contains("unconfigured host"));
    }
}
