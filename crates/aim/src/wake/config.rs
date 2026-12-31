use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use aim_proto::guard::find_secret;
use aim_proto::names::{check_name, valid_name};
use aim_proto::{AgentId, Performative, MAX_MULTI_INBOX_AGENTS, MAX_WAIT_SECS};
use serde::{Deserialize, Serialize};

use crate::config::default_config_path;

pub const MAX_POLICY_BYTES: usize = 128 * 1024;
pub const MAX_SESSIONS: usize = MAX_MULTI_INBOX_AGENTS;
pub const MAX_CONCURRENT_SPAWNS: u32 = 8;
pub const MAX_SCHEDULE_DELAY_SECS: u64 = 7 * 24 * 3600;
pub const DEFAULT_WAIT_SECS: u64 = 25;
pub const DEFAULT_HEARTBEAT_SECS: u64 = 300;
pub const MIN_HEARTBEAT_SECS: u64 = 10;
pub const MAX_HEARTBEAT_SECS: u64 = 3600;
pub const DEFAULT_SESSION_TIMEOUT_SECS: u64 = 120;
pub const DEFAULT_SPAWN_TIMEOUT_SECS: u64 = 600;
pub const MAX_DISPATCH_TIMEOUT_SECS: u64 = 3600;
pub const DEFAULT_DISCOVERY_REFRESH_SECS: u64 = 30;
pub const MIN_DISCOVERY_REFRESH_SECS: u64 = 5;
pub const MAX_DISCOVERY_REFRESH_SECS: u64 = 3600;
pub const DEFAULT_AGY_DISCOVERY_MAX_SESSIONS: usize = 16;
pub const DEFAULT_AGY_DISCOVERY_MAX_AGE_SECS: u64 = 86_400;
pub const MAX_DISCOVERY_AGE_SECS: u64 = 30 * 86_400;
pub const DEFAULT_CLAUDE_DISCOVERY_MAX_SESSIONS: usize = 24;
pub const DEFAULT_CODEX_DISCOVERY_MAX_SESSIONS: usize = 64;
pub const DEFAULT_CODEX_QUEUE_TIMEOUT_SECS: u64 = 30;

const FORBIDDEN_POLICY_KEYS: &[&str] = &[
    "key",
    "token",
    "bearer",
    "secret",
    "api_key",
    "apikey",
    "auth_token",
    "password",
    "private_key",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AllowedPerformative {
    Announce,
    Query,
    Reply,
    Request,
    RequestVerify,
    Accept,
    Reject,
    Progress,
    Result,
    Cancel,
    Alert,
    Blocker,
    Conflict,
}

impl AllowedPerformative {
    pub fn matches(self, perf: Performative) -> bool {
        matches!(
            (self, perf),
            (Self::Announce, Performative::Announce)
                | (Self::Query, Performative::Query)
                | (Self::Reply, Performative::Reply)
                | (Self::Request, Performative::Request)
                | (Self::RequestVerify, Performative::RequestVerify)
                | (Self::Accept, Performative::Accept)
                | (Self::Reject, Performative::Reject)
                | (Self::Progress, Performative::Progress)
                | (Self::Result, Performative::Result)
                | (Self::Cancel, Performative::Cancel)
                | (Self::Alert, Performative::Alert)
                | (Self::Blocker, Performative::Blocker)
                | (Self::Conflict, Performative::Conflict)
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    Agentapi,
    AgyCli,
    ClaudeCli,
    CodexCli,
    CodexQueue,
}

impl BackendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agentapi => "agentapi",
            Self::AgyCli => "agy_cli",
            Self::ClaudeCli => "claude_cli",
            Self::CodexCli => "codex_cli",
            Self::CodexQueue => "codex_queue",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WakePolicyFile {
    /// Fail-closed global enable flag: must be explicitly `true` before polling or dispatching.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_wait_secs")]
    pub wait_secs: u64,
    #[serde(default = "default_heartbeat_secs")]
    pub heartbeat_secs: u64,
    #[serde(default)]
    pub agentapi_bin: Option<PathBuf>,
    #[serde(default)]
    pub agy_bin: Option<PathBuf>,
    #[serde(default)]
    pub claude_bin: Option<PathBuf>,
    #[serde(default)]
    pub codex_bin: Option<PathBuf>,
    #[serde(default)]
    pub pass_env: Vec<String>,
    #[serde(default)]
    pub require_trusted_agent_auth: bool,
    #[serde(default)]
    pub trusted_agent_keys: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub discovery: DiscoveryPolicy,
    #[serde(default)]
    pub sessions: BTreeMap<String, SessionPolicy>,
    #[serde(default)]
    pub spawners: BTreeMap<String, SpawnerPolicy>,
}

fn default_discovery_refresh_secs() -> u64 {
    DEFAULT_DISCOVERY_REFRESH_SECS
}

fn default_agy_discovery_max_sessions() -> usize {
    DEFAULT_AGY_DISCOVERY_MAX_SESSIONS
}

fn default_agy_discovery_max_age_secs() -> u64 {
    DEFAULT_AGY_DISCOVERY_MAX_AGE_SECS
}

fn default_claude_discovery_max_sessions() -> usize {
    DEFAULT_CLAUDE_DISCOVERY_MAX_SESSIONS
}

fn default_codex_discovery_max_sessions() -> usize {
    DEFAULT_CODEX_DISCOVERY_MAX_SESSIONS
}

fn default_codex_originators() -> Vec<String> {
    vec!["Codex Desktop".to_string()]
}

fn default_codex_sources() -> Vec<String> {
    vec!["vscode".to_string()]
}

fn default_codex_thread_sources() -> Vec<String> {
    vec!["user".to_string(), "agent_created_thread".to_string()]
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryPolicy {
    /// On pre-presence hubs only, use live registrations already granted the wake capability.
    #[serde(default)]
    pub allow_legacy_registered_wake: bool,
    #[serde(default)]
    pub allow_broadcast: bool,
    /// Opt-in to allow direct root REQUEST/REQUEST_VERIFY messages without task_category.
    #[serde(default)]
    pub allow_uncategorized_direct_requests: bool,
    #[serde(default)]
    pub share_titles: bool,
    #[serde(default)]
    pub log_working_dirs: bool,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_discovery_refresh_secs")]
    pub refresh_secs: u64,
    #[serde(default)]
    pub trusted_sender_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_performatives: Vec<AllowedPerformative>,
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    #[serde(default)]
    pub require_group: bool,
    #[serde(default)]
    pub allowed_task_categories: Vec<String>,
    #[serde(default)]
    pub max_schedule_delay_secs: u64,
    #[serde(default)]
    pub ack_on_dispatch: bool,
    #[serde(default)]
    pub require_agent_auth: bool,
    #[serde(default)]
    pub pass_env: Vec<String>,
    #[serde(default)]
    pub agy: AgyDiscoveryPolicy,
    #[serde(default)]
    pub claude: ClaudeDiscoveryPolicy,
    #[serde(default)]
    pub codex: CodexDiscoveryPolicy,
}

impl Default for DiscoveryPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            refresh_secs: default_discovery_refresh_secs(),
            allow_legacy_registered_wake: false,
            allow_broadcast: false,
            allow_uncategorized_direct_requests: false,
            share_titles: false,
            log_working_dirs: false,
            trusted_sender_hosts: Vec::new(),
            allowed_performatives: Vec::new(),
            allowed_groups: Vec::new(),
            require_group: false,
            allowed_task_categories: Vec::new(),
            max_schedule_delay_secs: 0,
            ack_on_dispatch: false,
            require_agent_auth: false,
            pass_env: Vec::new(),
            agy: AgyDiscoveryPolicy::default(),
            claude: ClaudeDiscoveryPolicy::default(),
            codex: CodexDiscoveryPolicy::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgyDiscoveryPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub backend: Option<BackendKind>,
    #[serde(default)]
    pub annotations_dir: Option<PathBuf>,
    #[serde(default)]
    pub conversations_dir: Option<PathBuf>,
    #[serde(default = "default_agy_discovery_max_sessions")]
    pub max_sessions: usize,
    #[serde(default = "default_agy_discovery_max_age_secs")]
    pub max_age_secs: u64,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub dangerously_skip_permissions: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub pass_env: Vec<String>,
}

impl Default for AgyDiscoveryPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            backend: None,
            annotations_dir: None,
            conversations_dir: None,
            max_sessions: default_agy_discovery_max_sessions(),
            max_age_secs: default_agy_discovery_max_age_secs(),
            model: None,
            mode: None,
            dangerously_skip_permissions: false,
            timeout_secs: None,
            pass_env: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaudeDiscoveryPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub sessions_dir: Option<PathBuf>,
    #[serde(default = "default_claude_discovery_max_sessions")]
    pub max_sessions: usize,
    #[serde(default = "default_true")]
    pub skip_busy: bool,
    #[serde(default)]
    pub entrypoints: Vec<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub dangerously_skip_permissions: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub pass_env: Vec<String>,
}

impl Default for ClaudeDiscoveryPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            sessions_dir: None,
            max_sessions: default_claude_discovery_max_sessions(),
            skip_busy: true,
            entrypoints: Vec::new(),
            model: None,
            mode: None,
            dangerously_skip_permissions: false,
            timeout_secs: None,
            pass_env: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodexDiscoveryPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub backend: Option<BackendKind>,
    #[serde(default)]
    pub state_db: Option<PathBuf>,
    #[serde(default = "default_codex_discovery_max_sessions")]
    pub max_sessions: usize,
    #[serde(default)]
    pub max_age_secs: Option<u64>,
    #[serde(default)]
    pub enabled_from_ms: Option<i64>,
    #[serde(default = "default_codex_originators")]
    pub originators: Vec<String>,
    #[serde(default = "default_codex_sources")]
    pub sources: Vec<String>,
    #[serde(default = "default_codex_thread_sources")]
    pub thread_sources: Vec<String>,
    #[serde(default)]
    pub allow_uncategorized_direct_requests: Option<bool>,
    #[serde(default)]
    pub allowed_performatives: Vec<AllowedPerformative>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub pass_env: Vec<String>,
}

impl Default for CodexDiscoveryPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            backend: None,
            state_db: None,
            max_sessions: default_codex_discovery_max_sessions(),
            max_age_secs: None,
            enabled_from_ms: None,
            originators: default_codex_originators(),
            sources: default_codex_sources(),
            thread_sources: default_codex_thread_sources(),
            allow_uncategorized_direct_requests: None,
            allowed_performatives: Vec::new(),
            profile: None,
            timeout_secs: None,
            pass_env: Vec::new(),
        }
    }
}

impl DiscoveryPolicy {
    pub fn is_active(&self) -> bool {
        self.enabled && (self.agy.enabled || self.claude.enabled || self.codex.enabled)
    }

    pub fn to_agy_session_policy(&self, cwd: Option<PathBuf>) -> SessionPolicy {
        SessionPolicy {
            enabled: true,
            allow_broadcast: self.allow_broadcast,
            allow_uncategorized_direct_requests: self.allow_uncategorized_direct_requests,
            harness: "agy".to_string(),
            backend: Some(self.agy.backend.unwrap_or(BackendKind::Agentapi)),
            target_id: None,
            cwd,
            model: self.agy.model.clone(),
            mode: self.agy.mode.clone(),
            profile: None,
            dangerously_skip_permissions: self.agy.dangerously_skip_permissions,
            project: None,
            trusted_sender_hosts: self.trusted_sender_hosts.clone(),
            allowed_performatives: self.allowed_performatives.clone(),
            allowed_groups: self.allowed_groups.clone(),
            require_group: self.require_group,
            allowed_task_categories: self.allowed_task_categories.clone(),
            max_schedule_delay_secs: self.max_schedule_delay_secs,
            ack_on_dispatch: self.ack_on_dispatch,
            timeout_secs: self.agy.timeout_secs,
            pass_env: merge_unique_strings(&self.pass_env, &self.agy.pass_env),
            require_agent_auth: self.require_agent_auth,
        }
    }

    pub fn to_claude_session_policy(&self, cwd: Option<PathBuf>) -> SessionPolicy {
        SessionPolicy {
            enabled: true,
            allow_broadcast: self.allow_broadcast,
            allow_uncategorized_direct_requests: self.allow_uncategorized_direct_requests,
            harness: "claude".to_string(),
            backend: Some(BackendKind::ClaudeCli),
            target_id: None,
            cwd,
            model: self.claude.model.clone(),
            mode: self.claude.mode.clone(),
            profile: None,
            dangerously_skip_permissions: self.claude.dangerously_skip_permissions,
            project: None,
            trusted_sender_hosts: self.trusted_sender_hosts.clone(),
            allowed_performatives: self.allowed_performatives.clone(),
            allowed_groups: self.allowed_groups.clone(),
            require_group: self.require_group,
            allowed_task_categories: self.allowed_task_categories.clone(),
            max_schedule_delay_secs: self.max_schedule_delay_secs,
            ack_on_dispatch: self.ack_on_dispatch,
            timeout_secs: self.claude.timeout_secs,
            pass_env: merge_unique_strings(&self.pass_env, &self.claude.pass_env),
            require_agent_auth: self.require_agent_auth,
        }
    }

    pub fn to_codex_session_policy(&self, cwd: Option<PathBuf>) -> SessionPolicy {
        let backend = self.codex.backend.unwrap_or(BackendKind::CodexQueue);
        let allowed_performatives = if self.codex.allowed_performatives.is_empty() {
            self.allowed_performatives.clone()
        } else {
            self.codex.allowed_performatives.clone()
        };
        let timeout_secs = if backend == BackendKind::CodexQueue {
            self.codex
                .timeout_secs
                .or(Some(DEFAULT_CODEX_QUEUE_TIMEOUT_SECS))
        } else {
            self.codex.timeout_secs
        };
        SessionPolicy {
            enabled: true,
            allow_broadcast: self.allow_broadcast,
            allow_uncategorized_direct_requests: self
                .codex
                .allow_uncategorized_direct_requests
                .unwrap_or(self.allow_uncategorized_direct_requests),
            harness: "codex".to_string(),
            backend: Some(backend),
            target_id: None,
            cwd,
            model: None,
            mode: None,
            profile: self.codex.profile.clone(),
            dangerously_skip_permissions: false,
            project: None,
            trusted_sender_hosts: self.trusted_sender_hosts.clone(),
            allowed_performatives,
            allowed_groups: self.allowed_groups.clone(),
            require_group: self.require_group,
            allowed_task_categories: self.allowed_task_categories.clone(),
            max_schedule_delay_secs: self.max_schedule_delay_secs,
            ack_on_dispatch: self.ack_on_dispatch,
            timeout_secs,
            pass_env: merge_unique_strings(&self.pass_env, &self.codex.pass_env),
            require_agent_auth: self.require_agent_auth,
        }
    }
}

fn merge_unique_strings(a: &[String], b: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in a.iter().chain(b.iter()) {
        if !out.contains(item) {
            out.push(item.clone());
        }
    }
    out
}

fn default_wait_secs() -> u64 {
    DEFAULT_WAIT_SECS
}

fn default_heartbeat_secs() -> u64 {
    DEFAULT_HEARTBEAT_SECS
}

fn default_harness() -> String {
    "agy".to_string()
}

fn default_true() -> bool {
    true
}

fn default_max_concurrent() -> u32 {
    1
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPolicy {
    #[serde(default)]
    pub enabled: bool,
    /// Exact recipients only unless the owner explicitly enables broad selectors.
    #[serde(default)]
    pub allow_broadcast: bool,
    /// Opt-in to allow direct root REQUEST/REQUEST_VERIFY messages without task_category.
    #[serde(default)]
    pub allow_uncategorized_direct_requests: bool,
    #[serde(default = "default_harness")]
    pub harness: String,
    #[serde(default)]
    pub backend: Option<BackendKind>,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub dangerously_skip_permissions: bool,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub trusted_sender_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_performatives: Vec<AllowedPerformative>,
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    #[serde(default)]
    pub require_group: bool,
    #[serde(default)]
    pub allowed_task_categories: Vec<String>,
    #[serde(default)]
    pub max_schedule_delay_secs: u64,
    #[serde(default)]
    pub ack_on_dispatch: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub pass_env: Vec<String>,
    #[serde(default)]
    pub require_agent_auth: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnerPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_harness")]
    pub harness: String,
    #[serde(default)]
    pub backend: Option<BackendKind>,
    pub cwd: PathBuf,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub dangerously_skip_permissions: bool,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub title_prefix: Option<String>,
    #[serde(default)]
    pub trusted_sender_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_performatives: Vec<AllowedPerformative>,
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    #[serde(default = "default_true")]
    pub require_group: bool,
    #[serde(default)]
    pub allow_broadcast: bool,
    #[serde(default)]
    pub allowed_task_categories: Vec<String>,
    #[serde(default)]
    pub max_schedule_delay_secs: u64,
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent: u32,
    #[serde(default = "default_true")]
    pub ack_on_dispatch: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub pass_env: Vec<String>,
    #[serde(default)]
    pub require_agent_auth: bool,
}

#[derive(Clone, Debug)]
pub struct MessageRule<'a> {
    pub is_spawner: bool,
    pub allow_broadcast: bool,
    pub allow_uncategorized_direct_requests: bool,
    pub min_created_ms: Option<i64>,
    pub harness: &'a str,
    pub target_session: &'a str,
    pub local_host: Option<&'a str>,
    pub trusted_sender_hosts: &'a [String],
    pub allowed_performatives: &'a [AllowedPerformative],
    pub allowed_groups: &'a [String],
    pub require_group: bool,
    pub allowed_task_categories: &'a [String],
    pub max_schedule_delay_secs: u64,
}

impl SessionPolicy {
    pub fn resolve_backend(&self) -> Result<BackendKind, String> {
        resolve_backend(&self.harness, self.backend)
    }

    pub fn effective_timeout_secs(&self) -> u64 {
        self.timeout_secs.unwrap_or_else(|| {
            if self.backend == Some(BackendKind::CodexQueue) {
                DEFAULT_CODEX_QUEUE_TIMEOUT_SECS
            } else {
                DEFAULT_SESSION_TIMEOUT_SECS
            }
        })
    }

    pub fn as_rule<'a>(
        &'a self,
        target_session: &'a str,
        local_host: Option<&'a str>,
    ) -> MessageRule<'a> {
        MessageRule {
            is_spawner: false,
            allow_broadcast: self.allow_broadcast,
            allow_uncategorized_direct_requests: self.allow_uncategorized_direct_requests,
            min_created_ms: None,
            harness: &self.harness,
            target_session,
            local_host,
            trusted_sender_hosts: &self.trusted_sender_hosts,
            allowed_performatives: &self.allowed_performatives,
            allowed_groups: &self.allowed_groups,
            require_group: self.require_group,
            allowed_task_categories: &self.allowed_task_categories,
            max_schedule_delay_secs: self.max_schedule_delay_secs,
        }
    }
}

impl SpawnerPolicy {
    pub fn resolve_backend(&self) -> Result<BackendKind, String> {
        resolve_backend(&self.harness, self.backend)
    }

    pub fn effective_timeout_secs(&self) -> u64 {
        self.timeout_secs.unwrap_or(DEFAULT_SPAWN_TIMEOUT_SECS)
    }

    pub fn as_rule<'a>(
        &'a self,
        target_session: &'a str,
        local_host: Option<&'a str>,
    ) -> MessageRule<'a> {
        MessageRule {
            is_spawner: true,
            allow_broadcast: self.allow_broadcast,
            allow_uncategorized_direct_requests: false,
            min_created_ms: None,
            harness: &self.harness,
            target_session,
            local_host,
            trusted_sender_hosts: &self.trusted_sender_hosts,
            allowed_performatives: &self.allowed_performatives,
            allowed_groups: &self.allowed_groups,
            require_group: self.require_group,
            allowed_task_categories: &self.allowed_task_categories,
            max_schedule_delay_secs: self.max_schedule_delay_secs,
        }
    }
}

pub fn default_policy_path(config_override: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(explicit) = config_override {
        return Ok(explicit.to_path_buf());
    }
    if let Ok(env_path) = std::env::var("AIM_WAKE_CONFIG") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let cfg_path = default_config_path()?;
    let parent = cfg_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or("cannot determine parent directory for aim wake policy")?;
    Ok(parent.join("wake.toml"))
}

pub fn default_state_path(state_override: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(explicit) = state_override {
        return Ok(explicit.to_path_buf());
    }
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.trim().is_empty() {
                return Ok(PathBuf::from(local).join("aim").join("wake-state.json"));
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            return Ok(PathBuf::from(profile)
                .join(".local")
                .join("state")
                .join("aim")
                .join("wake-state.json"));
        }
        Err("cannot locate %LOCALAPPDATA% or %USERPROFILE% for aim wake state".into())
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
            if !xdg.trim().is_empty() {
                return Ok(PathBuf::from(xdg).join("aim").join("wake-state.json"));
            }
        }
        let home = std::env::var("HOME").map_err(|_| "HOME is not set".to_string())?;
        #[cfg(target_os = "macos")]
        {
            Ok(PathBuf::from(&home)
                .join("Library")
                .join("Application Support")
                .join("aim")
                .join("wake-state.json"))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(PathBuf::from(&home)
                .join(".local")
                .join("state")
                .join("aim")
                .join("wake-state.json"))
        }
    }
}

/// Loads `wake.toml`, returning a disabled default policy when the file does not exist.
pub fn load_policy_file(path: &Path) -> Result<WakePolicyFile, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlink policy file {}", path.display()));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(WakePolicyFile::default());
        }
        Err(e) => return Err(format!("cannot inspect {}: {e}", path.display())),
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    aim_fs::verify_dir_not_writable_by_others(parent).map_err(|e| {
        format!(
            "parent directory of {} is not safely protected ({e})",
            path.display()
        )
    })?;
    let raw = aim_fs::read_private_string(path, MAX_POLICY_BYTES)?;
    let mut policy = parse_policy_toml(&raw)?;
    for key_path in policy.trusted_agent_keys.values_mut() {
        if !key_path.is_absolute() {
            *key_path = parent.join(&*key_path);
        }
    }
    Ok(policy)
}

pub fn parse_policy_toml(raw: &str) -> Result<WakePolicyFile, String> {
    if let Some(rule) = find_secret(raw) {
        return Err(format!(
            "wake.toml looks like it contains a secret ({rule}); wake policy must not embed credentials"
        ));
    }
    let val: toml::Value =
        toml::from_str(raw).map_err(|e| format!("invalid wake policy TOML: {e}"))?;
    check_toml_value(&val)?;
    let policy: WakePolicyFile =
        toml::from_str(raw).map_err(|e| format!("invalid wake policy schema: {e}"))?;
    validate_policy(&policy)?;
    Ok(policy)
}

fn check_toml_value(val: &toml::Value) -> Result<(), String> {
    match val {
        toml::Value::String(s) => {
            if let Some(rule) = find_secret(s) {
                return Err(format!(
                    "wake.toml looks like it contains a secret ({rule}); store keys only in key_file"
                ));
            }
            Ok(())
        }
        toml::Value::Array(items) => {
            for item in items {
                check_toml_value(item)?;
            }
            Ok(())
        }
        toml::Value::Table(table) => {
            for (k, v) in table {
                let lower = k.to_ascii_lowercase();
                if FORBIDDEN_POLICY_KEYS.contains(&lower.as_str()) {
                    return Err(format!(
                        "wake.toml must not contain `{k}`; credentials belong only in key_file"
                    ));
                }
                check_toml_value(v)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub fn validate_policy(policy: &WakePolicyFile) -> Result<(), String> {
    if policy.wait_secs > MAX_WAIT_SECS {
        return Err(format!("wait_secs must be 0-{MAX_WAIT_SECS}"));
    }
    if policy.heartbeat_secs < MIN_HEARTBEAT_SECS || policy.heartbeat_secs > MAX_HEARTBEAT_SECS {
        return Err(format!(
            "heartbeat_secs must be {MIN_HEARTBEAT_SECS}-{MAX_HEARTBEAT_SECS}"
        ));
    }
    if policy.sessions.len() + policy.spawners.len() > MAX_SESSIONS {
        return Err(format!(
            "total configured sessions + spawners cannot exceed {MAX_SESSIONS}"
        ));
    }
    for (field, bin_path) in [
        ("agentapi_bin", policy.agentapi_bin.as_deref()),
        ("agy_bin", policy.agy_bin.as_deref()),
        ("claude_bin", policy.claude_bin.as_deref()),
        ("codex_bin", policy.codex_bin.as_deref()),
    ] {
        if let Some(path) = bin_path {
            validate_bin_path(field, path)?;
        }
    }
    validate_pass_env_list("wake.pass_env", &policy.pass_env)?;
    for (agent, key_path) in &policy.trusted_agent_keys {
        let parsed = AgentId::parse_full(agent)
            .map_err(|e| format!("invalid trusted_agent_keys entry '{agent}': {e}"))?;
        if parsed.to_string() != *agent {
            return Err(format!(
                "invalid trusted_agent_keys entry '{agent}': must be canonical HOST:HARNESS:SESSION"
            ));
        }
        validate_key_file_path(&format!("trusted_agent_keys.{agent}"), key_path)?;
    }

    let mut seen_agents = BTreeSet::new();
    for (id, sess) in &policy.sessions {
        check_name("session ID", id)?;
        let agent_id = format!("{}:{id}", sess.harness);
        AgentId::validate_identity(&agent_id)?;
        if !seen_agents.insert(agent_id.clone()) {
            return Err(format!("duplicate wake target '{agent_id}'"));
        }
        if !matches!(sess.harness.as_str(), "agy" | "claude" | "codex" | "orust") {
            return Err(format!(
                "session '{id}' has unsupported harness '{}' (expected `agy`, `claude`, `codex`, or `orust`)",
                sess.harness
            ));
        }
        let backend = sess.resolve_backend()?;
        if let Some(target_id) = &sess.target_id {
            validate_safe_arg("target_id", target_id, 128)?;
        }
        validate_common_options(
            id,
            sess.model.as_deref(),
            sess.mode.as_deref(),
            sess.project.as_deref(),
            sess.dangerously_skip_permissions,
            sess.timeout_secs,
        )?;
        validate_backend_options(
            id,
            true,
            backend,
            sess.model.as_deref(),
            sess.mode.as_deref(),
            sess.project.as_deref(),
            sess.profile.as_deref(),
            None,
            sess.dangerously_skip_permissions,
        )?;
        if let Some(profile) = &sess.profile {
            check_name("profile", profile)?;
        }
        if let Some(cwd) = &sess.cwd {
            validate_safe_cwd(&format!("session '{id}' cwd"), cwd)?;
        }
        validate_pass_env_list(&format!("session '{id}'.pass_env"), &sess.pass_env)?;
        if sess.enabled {
            validate_rule(id, &sess.as_rule(id, None), false)?;
            if let Some(cwd) = &sess.cwd {
                if aim_fs::open_local_dir(cwd).is_err() {
                    return Err(format!(
                        "session '{id}' cwd {} does not exist or is not a directory",
                        cwd.display()
                    ));
                }
            }
        }
    }

    for (id, spawner) in &policy.spawners {
        check_name("spawner ID", id)?;
        let agent_id = format!("{}:{id}", spawner.harness);
        AgentId::validate_identity(&agent_id)?;
        if !seen_agents.insert(agent_id.clone()) {
            return Err(format!(
                "spawner '{agent_id}' conflicts with an existing session ID on the same harness"
            ));
        }
        if !matches!(
            spawner.harness.as_str(),
            "agy" | "claude" | "codex" | "orust"
        ) {
            return Err(format!(
                "spawner '{id}' has unsupported harness '{}' (expected `agy`, `claude`, `codex`, or `orust`)",
                spawner.harness
            ));
        }
        let backend = spawner.resolve_backend()?;
        if spawner.max_concurrent == 0 || spawner.max_concurrent > MAX_CONCURRENT_SPAWNS {
            return Err(format!(
                "spawner '{id}' max_concurrent must be 1-{MAX_CONCURRENT_SPAWNS}"
            ));
        }
        validate_common_options(
            id,
            spawner.model.as_deref(),
            spawner.mode.as_deref(),
            spawner.project.as_deref(),
            spawner.dangerously_skip_permissions,
            spawner.timeout_secs,
        )?;
        validate_backend_options(
            id,
            false,
            backend,
            spawner.model.as_deref(),
            spawner.mode.as_deref(),
            spawner.project.as_deref(),
            spawner.profile.as_deref(),
            spawner.title_prefix.as_deref(),
            spawner.dangerously_skip_permissions,
        )?;
        if let Some(profile) = &spawner.profile {
            check_name("profile", profile)?;
        }
        if let Some(prefix) = &spawner.title_prefix {
            validate_title_prefix(id, prefix)?;
        }
        validate_safe_cwd(&format!("spawner '{id}' cwd"), &spawner.cwd)?;
        validate_pass_env_list(&format!("spawner '{id}'.pass_env"), &spawner.pass_env)?;
        if spawner
            .allowed_performatives
            .contains(&AllowedPerformative::Announce)
        {
            return Err(format!(
                "spawner '{id}' must not allow ANNOUNCE broadcasts to trigger auto-spawn"
            ));
        }
        if spawner.enabled {
            validate_rule(id, &spawner.as_rule(id, None), true)?;
            if aim_fs::open_local_dir(&spawner.cwd).is_err() {
                return Err(format!(
                    "spawner '{id}' cwd {} does not exist or is not a directory",
                    spawner.cwd.display()
                ));
            }
        }
    }

    validate_discovery_policy(&policy.discovery)?;

    Ok(())
}

fn validate_discovery_policy(disc: &DiscoveryPolicy) -> Result<(), String> {
    if disc.refresh_secs < MIN_DISCOVERY_REFRESH_SECS
        || disc.refresh_secs > MAX_DISCOVERY_REFRESH_SECS
    {
        return Err(format!(
            "discovery.refresh_secs must be {MIN_DISCOVERY_REFRESH_SECS}-{MAX_DISCOVERY_REFRESH_SECS}"
        ));
    }
    validate_pass_env_list("discovery.pass_env", &disc.pass_env)?;
    validate_pass_env_list("discovery.agy.pass_env", &disc.agy.pass_env)?;
    validate_pass_env_list("discovery.claude.pass_env", &disc.claude.pass_env)?;
    validate_pass_env_list("discovery.codex.pass_env", &disc.codex.pass_env)?;

    if let Some(dir) = &disc.agy.annotations_dir {
        validate_key_file_path("discovery.agy.annotations_dir", dir)?;
    }
    if let Some(dir) = &disc.agy.conversations_dir {
        validate_key_file_path("discovery.agy.conversations_dir", dir)?;
    }
    if let Some(dir) = &disc.claude.sessions_dir {
        validate_key_file_path("discovery.claude.sessions_dir", dir)?;
    }
    if let Some(db) = &disc.codex.state_db {
        validate_key_file_path("discovery.codex.state_db", db)?;
    }

    if disc.agy.max_sessions == 0 || disc.agy.max_sessions > MAX_SESSIONS {
        return Err(format!(
            "discovery.agy.max_sessions must be 1-{MAX_SESSIONS}"
        ));
    }
    if disc.agy.max_age_secs == 0 || disc.agy.max_age_secs > MAX_DISCOVERY_AGE_SECS {
        return Err(format!(
            "discovery.agy.max_age_secs must be 1-{MAX_DISCOVERY_AGE_SECS}"
        ));
    }
    if disc.claude.max_sessions == 0 || disc.claude.max_sessions > MAX_SESSIONS {
        return Err(format!(
            "discovery.claude.max_sessions must be 1-{MAX_SESSIONS}"
        ));
    }
    validate_filter_strings("discovery.claude.entrypoints", &disc.claude.entrypoints, 64)?;
    if disc.codex.max_sessions == 0 || disc.codex.max_sessions > MAX_SESSIONS {
        return Err(format!(
            "discovery.codex.max_sessions must be 1-{MAX_SESSIONS}"
        ));
    }
    if let Some(max_age) = disc.codex.max_age_secs {
        if max_age == 0 || max_age > MAX_DISCOVERY_AGE_SECS {
            return Err(format!(
                "discovery.codex.max_age_secs must be 1-{MAX_DISCOVERY_AGE_SECS}"
            ));
        }
    }
    if let Some(floor) = disc.codex.enabled_from_ms {
        if floor < 0 {
            return Err("discovery.codex.enabled_from_ms must be >= 0".into());
        }
    }
    validate_filter_strings("discovery.codex.originators", &disc.codex.originators, 128)?;
    validate_filter_strings("discovery.codex.sources", &disc.codex.sources, 128)?;
    validate_filter_strings(
        "discovery.codex.thread_sources",
        &disc.codex.thread_sources,
        128,
    )?;

    let agy_backend = resolve_backend("agy", disc.agy.backend)?;
    validate_common_options(
        "discovery.agy",
        disc.agy.model.as_deref(),
        disc.agy.mode.as_deref(),
        None,
        disc.agy.dangerously_skip_permissions,
        disc.agy.timeout_secs,
    )?;
    validate_backend_options(
        "discovery.agy",
        true,
        agy_backend,
        disc.agy.model.as_deref(),
        disc.agy.mode.as_deref(),
        None,
        None,
        None,
        disc.agy.dangerously_skip_permissions,
    )?;

    validate_common_options(
        "discovery.claude",
        disc.claude.model.as_deref(),
        disc.claude.mode.as_deref(),
        None,
        disc.claude.dangerously_skip_permissions,
        disc.claude.timeout_secs,
    )?;
    validate_backend_options(
        "discovery.claude",
        true,
        BackendKind::ClaudeCli,
        disc.claude.model.as_deref(),
        disc.claude.mode.as_deref(),
        None,
        None,
        None,
        disc.claude.dangerously_skip_permissions,
    )?;

    let codex_backend = resolve_backend(
        "codex",
        Some(disc.codex.backend.unwrap_or(BackendKind::CodexQueue)),
    )?;
    validate_common_options(
        "discovery.codex",
        None,
        None,
        None,
        false,
        disc.codex.timeout_secs,
    )?;
    validate_backend_options(
        "discovery.codex",
        true,
        codex_backend,
        None,
        None,
        None,
        disc.codex.profile.as_deref(),
        None,
        false,
    )?;
    if let Some(profile) = &disc.codex.profile {
        check_name("profile", profile)?;
    }

    if disc.enabled && !disc.agy.enabled && !disc.claude.enabled && !disc.codex.enabled {
        return Err(
            "discovery.enabled = true requires at least one enabled harness (discovery.agy, discovery.claude, or discovery.codex)"
                .into(),
        );
    }

    if disc.is_active() {
        if disc.agy.enabled {
            let sample = disc.to_agy_session_policy(None);
            validate_rule("discovery.agy", &sample.as_rule("discovery", None), false)?;
        }
        if disc.claude.enabled {
            let sample = disc.to_claude_session_policy(None);
            validate_rule(
                "discovery.claude",
                &sample.as_rule("discovery", None),
                false,
            )?;
        }
        if disc.codex.enabled {
            let sample = disc.to_codex_session_policy(None);
            validate_rule("discovery.codex", &sample.as_rule("discovery", None), false)?;
        }
    }

    Ok(())
}

fn validate_filter_strings(label: &str, values: &[String], max_len: usize) -> Result<(), String> {
    if values.len() > 16 {
        return Err(format!("{label} cannot contain more than 16 entries"));
    }
    for v in values {
        if v.is_empty() || v.len() > max_len || v.trim() != v {
            return Err(format!(
                "{label} entries must be 1-{max_len} characters without padding whitespace"
            ));
        }
        if v.chars()
            .any(|c| c.is_control() || aim_proto::names::is_forbidden_unicode(c))
        {
            return Err(format!("{label} contains unsupported control characters"));
        }
    }
    Ok(())
}

fn resolve_backend(harness: &str, explicit: Option<BackendKind>) -> Result<BackendKind, String> {
    match (harness, explicit) {
        ("agy", None) | ("agy", Some(BackendKind::Agentapi)) => Ok(BackendKind::Agentapi),
        ("agy", Some(BackendKind::AgyCli)) => Ok(BackendKind::AgyCli),
        ("agy", Some(other)) => Err(format!(
            "harness `agy` does not support backend `{}`",
            other.as_str()
        )),
        ("claude", None) | ("claude", Some(BackendKind::ClaudeCli)) => Ok(BackendKind::ClaudeCli),
        ("claude", Some(other)) => Err(format!(
            "harness `claude` does not support backend `{}`",
            other.as_str()
        )),
        ("codex", None) | ("codex", Some(BackendKind::CodexCli)) => Ok(BackendKind::CodexCli),
        ("codex", Some(BackendKind::CodexQueue)) => Ok(BackendKind::CodexQueue),
        ("codex", Some(other)) => Err(format!(
            "harness `codex` does not support backend `{}`",
            other.as_str()
        )),
        ("orust", None) | ("orust", Some(BackendKind::CodexCli)) => Ok(BackendKind::CodexCli),
        ("orust", Some(BackendKind::CodexQueue)) => Ok(BackendKind::CodexQueue),
        ("orust", Some(other)) => Err(format!(
            "harness `orust` does not support backend `{}`",
            other.as_str()
        )),
        (other, _) => Err(format!("unsupported harness `{other}`")),
    }
}

fn validate_common_options(
    label: &str,
    model: Option<&str>,
    mode: Option<&str>,
    project: Option<&str>,
    dangerously_skip_permissions: bool,
    timeout_secs: Option<u64>,
) -> Result<(), String> {
    if let Some(model) = model {
        validate_safe_arg(&format!("{label}.model"), model, 128)?;
    }
    if let Some(mode) = mode {
        if !matches!(mode, "accept-edits" | "auto" | "plan") {
            return Err(format!(
                "{label}.mode must be `accept-edits`, `auto`, or `plan`"
            ));
        }
        if mode == "plan" && dangerously_skip_permissions {
            return Err(format!(
                "{label}: `mode = \"plan\"` cannot be combined with `dangerously_skip_permissions = true`"
            ));
        }
    }
    if let Some(project) = project {
        validate_safe_arg(&format!("{label}.project"), project, 128)?;
    }
    if let Some(t) = timeout_secs {
        if t == 0 || t > MAX_DISPATCH_TIMEOUT_SECS {
            return Err(format!(
                "{label}.timeout_secs must be 1-{MAX_DISPATCH_TIMEOUT_SECS}"
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_backend_options(
    label: &str,
    is_session: bool,
    backend: BackendKind,
    model: Option<&str>,
    mode: Option<&str>,
    project: Option<&str>,
    profile: Option<&str>,
    title_prefix: Option<&str>,
    dangerously_skip_permissions: bool,
) -> Result<(), String> {
    if backend != BackendKind::Agentapi && title_prefix.is_some() {
        return Err(format!(
            "{label}: `title_prefix` is only supported with `agentapi` backend"
        ));
    }
    match backend {
        BackendKind::Agentapi => {
            if mode.is_some() {
                return Err(format!(
                    "{label}: backend `agentapi` does not enforce `mode` (use `agy_cli`)"
                ));
            }
            if project.is_some() {
                return Err(format!(
                    "{label}: backend `agentapi` does not support `project`"
                ));
            }
            if dangerously_skip_permissions {
                return Err(format!(
                    "{label}: backend `agentapi` does not support `dangerously_skip_permissions`"
                ));
            }
            if is_session && model.is_some() {
                return Err(format!(
                    "{label}: `agentapi` session wake does not support `model`"
                ));
            }
        }
        BackendKind::AgyCli => {
            if profile.is_some() {
                return Err(format!(
                    "{label}: backend `agy_cli` does not support `profile`"
                ));
            }
        }
        BackendKind::ClaudeCli => {
            if project.is_some() {
                return Err(format!(
                    "{label}: backend `claude_cli` does not support `project`"
                ));
            }
            if profile.is_some() {
                return Err(format!(
                    "{label}: backend `claude_cli` does not support `profile`"
                ));
            }
        }
        BackendKind::CodexCli => {
            if project.is_some() {
                return Err(format!(
                    "{label}: backend `codex_cli` does not support `project`"
                ));
            }
            if is_session && mode.is_some() {
                return Err(format!(
                    "{label}: `codex_cli` session resume (`codex exec resume`) does not enforce `mode`"
                ));
            }
            if is_session && profile.is_some() {
                return Err(format!(
                    "{label}: `codex_cli` session resume (`codex exec resume`) does not support `profile`"
                ));
            }
        }
        BackendKind::CodexQueue => {
            if !is_session {
                return Err(format!(
                    "{label}: backend `codex_queue` is only supported for sessions, not spawners"
                ));
            }
            if project.is_some() {
                return Err(format!(
                    "{label}: backend `codex_queue` does not support `project`"
                ));
            }
            if mode.is_some() {
                return Err(format!(
                    "{label}: backend `codex_queue` does not support `mode`"
                ));
            }
            if model.is_some() {
                return Err(format!(
                    "{label}: backend `codex_queue` does not support `model`"
                ));
            }
            if dangerously_skip_permissions {
                return Err(format!(
                    "{label}: backend `codex_queue` does not support `dangerously_skip_permissions`"
                ));
            }
        }
    }
    Ok(())
}

fn validate_title_prefix(label: &str, prefix: &str) -> Result<(), String> {
    if prefix != prefix.trim() {
        return Err(format!(
            "{label}.title_prefix must not have leading or trailing whitespace"
        ));
    }
    let trimmed = prefix.trim();
    if trimmed.is_empty() || trimmed.len() > 120 {
        return Err(format!("{label}.title_prefix must be 1-120 characters"));
    }
    if trimmed.starts_with('-') {
        return Err(format!("{label}.title_prefix must not start with '-'"));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || aim_proto::names::is_forbidden_unicode(c))
    {
        return Err(format!(
            "{label}.title_prefix contains unsupported control characters"
        ));
    }
    Ok(())
}

pub fn is_allowed_pass_env_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 {
        return false;
    }
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("LD_") || upper.starts_with("DYLD_") {
        return false;
    }
    !matches!(
        upper.as_str(),
        "ANTIGRAVITY_CSRF_TOKEN"
            | "ANTIGRAVITY_LS_ADDRESS"
            | "AIM_KEY_FILE"
            | "AIM_KEY_PASSPHRASE"
            | "AIM_WAKE_CONFIG"
            | "AIM_AGENT_SIGNING_KEY_FILE"
            | "BASH_ENV"
            | "ENV"
            | "ZDOTDIR"
            | "CDPATH"
            | "IFS"
    )
}

fn validate_pass_env_list(label: &str, vars: &[String]) -> Result<(), String> {
    if vars.len() > 64 {
        return Err(format!("{label} cannot list more than 64 variables"));
    }
    for var in vars {
        if !is_allowed_pass_env_name(var) {
            return Err(format!(
                "{label} contains invalid or disallowed environment variable `{var}`"
            ));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn validate_local_path(field: &str, path: &Path) -> Result<(), String> {
    use std::path::{Component, Prefix};
    if path.components().any(|part| match part {
        Component::Prefix(p) => !matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)),
        Component::Normal(name) => name.to_string_lossy().contains(':'),
        _ => false,
    }) {
        return Err(format!(
            "{field} must be a local path without alternate streams"
        ));
    }
    Ok(())
}

fn validate_key_file_path(field: &str, path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    validate_local_path(field, path)?;
    let raw = path
        .to_str()
        .ok_or_else(|| format!("{field} must be valid UTF-8"))?;
    if raw.trim().is_empty() || raw != raw.trim() {
        return Err(format!(
            "{field} must not be empty or have whitespace padding"
        ));
    }
    if raw
        .chars()
        .any(|c| c == '\0' || c.is_control() || aim_proto::names::is_forbidden_unicode(c))
    {
        return Err(format!("{field} contains forbidden characters"));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("{field} must not contain '..' path segments"));
    }
    Ok(())
}

fn validate_bin_path(field: &str, path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    validate_local_path(field, path)?;
    let raw = path
        .to_str()
        .ok_or_else(|| format!("{field} must be valid UTF-8"))?;
    if raw.trim().is_empty() || raw != raw.trim() {
        return Err(format!(
            "{field} must be a non-empty absolute path without leading/trailing whitespace"
        ));
    }
    if raw
        .chars()
        .any(|c| c.is_control() || aim_proto::names::is_forbidden_unicode(c))
    {
        return Err(format!("{field} contains forbidden characters"));
    }
    if !path.is_absolute() {
        return Err(format!("{field} must be an absolute path"));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("{field} must not contain '..' path segments"));
    }
    Ok(())
}

fn validate_safe_cwd(label: &str, cwd: &Path) -> Result<(), String> {
    let text = cwd.to_string_lossy();
    if text.trim().is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if text.trim_start().starts_with('-') {
        return Err(format!("{label} must not start with '-'"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || aim_proto::names::is_forbidden_unicode(c))
    {
        return Err(format!("{label} contains unsupported control characters"));
    }
    Ok(())
}

fn validate_rule(id: &str, rule: &MessageRule<'_>, is_spawner: bool) -> Result<(), String> {
    if rule.trusted_sender_hosts.is_empty() {
        return Err(format!(
            "{id}: enabled wake target must list at least one trusted_sender_hosts entry"
        ));
    }
    for host in rule.trusted_sender_hosts {
        if !valid_name(host) {
            return Err(format!("{id}: invalid trusted sender host `{host}`"));
        }
    }
    if rule.allowed_performatives.is_empty() {
        return Err(format!(
            "{id}: enabled wake target must list allowed_performatives explicitly"
        ));
    }
    if rule.require_group && rule.allowed_groups.is_empty() {
        return Err(format!(
            "{id}: require_group=true requires non-empty allowed_groups"
        ));
    }
    if is_spawner
        && rule.allowed_performatives.iter().any(|p| {
            !matches!(
                p,
                AllowedPerformative::Request
                    | AllowedPerformative::RequestVerify
                    | AllowedPerformative::Query
            )
        })
    {
        return Err(format!(
            "{id}: spawner allowed_performatives may only include REQUEST, REQUEST_VERIFY, or QUERY"
        ));
    }
    for group in rule.allowed_groups {
        check_name("allowed_groups entry", group)?;
    }
    for cat in rule.allowed_task_categories {
        check_name("allowed_task_categories entry", cat)?;
    }
    if rule.max_schedule_delay_secs > MAX_SCHEDULE_DELAY_SECS {
        return Err(format!(
            "{id}: max_schedule_delay_secs cannot exceed {MAX_SCHEDULE_DELAY_SECS}"
        ));
    }
    Ok(())
}

pub fn validate_safe_arg(field: &str, value: &str, max_len: usize) -> Result<(), String> {
    if value != value.trim() {
        return Err(format!(
            "{field} must not have leading or trailing whitespace"
        ));
    }
    if value.is_empty() || value.len() > max_len {
        return Err(format!("{field} must be 1-{max_len} characters"));
    }
    if value.starts_with('-') {
        return Err(format!("{field} must not start with '-'"));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
    {
        return Err(format!("{field} contains unsupported characters"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilterDecision {
    DeliverNow,
    DeferUntil(i64),
    Skip(String),
}

pub fn evaluate_message(
    rule: &MessageRule<'_>,
    msg: &aim_proto::wire::Message,
    now_ms: i64,
) -> FilterDecision {
    let Ok(sender) = AgentId::parse_full(&msg.sender) else {
        return FilterDecision::Skip("invalid sender ID".into());
    };
    if !rule.trusted_sender_hosts.iter().any(|h| h == &sender.host) {
        return FilterDecision::Skip(format!("untrusted sender host `{}`", sender.host));
    }
    if !rule
        .allowed_performatives
        .iter()
        .any(|p| p.matches(msg.performative))
    {
        return FilterDecision::Skip(format!(
            "performative {} not permitted",
            msg.performative.as_str()
        ));
    }
    if rule.require_group && msg.assigned_group.is_none() {
        return FilterDecision::Skip("message lacks required server-assigned group".into());
    }
    if rule
        .min_created_ms
        .is_some_and(|min_ms| msg.created_ms < min_ms)
    {
        return FilterDecision::Skip("message predates session creation".into());
    }
    let has_targeted_recipient = msg.to.len() == 1
        && msg.to.iter().any(|sel| {
            matches!(
                aim_proto::Selector::parse(sel),
                Ok(aim_proto::Selector::Agent(id))
                    if id.harness == rule.harness
                        && id.session == rule.target_session
                        && rule.local_host == Some(id.host.as_str())
            )
        });
    if msg.performative.is_request()
        && msg.reply_to.is_none()
        && !(rule.allow_uncategorized_direct_requests
            && msg.assigned_group.is_none()
            && has_targeted_recipient)
        && msg
            .task_category
            .as_deref()
            .is_none_or(|cat| check_name("task category", cat).is_err())
    {
        return FilterDecision::Skip("automatic request requires task_category".into());
    }
    if !rule.allow_broadcast && msg.assigned_group.is_none() && !has_targeted_recipient {
        return FilterDecision::Skip(
            "broadcast or indirect selector cannot trigger wake without assigned_group or allow_broadcast = true"
                .into(),
        );
    }
    if !rule.allowed_groups.is_empty() {
        let Some(group) = msg.assigned_group.as_deref() else {
            return FilterDecision::Skip(
                "message missing assigned_group required by policy".into(),
            );
        };
        if !rule.allowed_groups.iter().any(|g| g == group) {
            return FilterDecision::Skip(format!("group `{group}` not permitted"));
        }
    }
    if !rule.allowed_task_categories.is_empty() {
        let Some(cat) = msg.task_category.as_deref() else {
            return FilterDecision::Skip("message missing task_category required by policy".into());
        };
        if !rule.allowed_task_categories.iter().any(|c| c == cat) {
            return FilterDecision::Skip(format!("task_category `{cat}` not permitted"));
        }
    }
    if msg.expires_ms <= now_ms {
        return FilterDecision::Skip("message already expired".into());
    }
    if let Some(not_before) = msg.not_before_ms {
        let max_horizon = msg
            .created_ms
            .saturating_add((rule.max_schedule_delay_secs as i64).saturating_mul(1000));
        if rule.max_schedule_delay_secs == 0 || not_before > max_horizon {
            return FilterDecision::Skip(
                "not_before_ms exceeds policy max_schedule_delay_secs".into(),
            );
        }
        if not_before > now_ms {
            return FilterDecision::DeferUntil(not_before);
        }
    }
    FilterDecision::DeliverNow
}
