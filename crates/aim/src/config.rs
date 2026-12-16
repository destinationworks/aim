use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

use aim_proto::crypto::{
    ct_eq as constant_time_eq, decode_hex_48, hmac_sha384, open_with_passphrase, sha384_hex,
    CryptoPolicy, SealedBlob,
};
use aim_proto::guard::find_secret;
use aim_proto::names::{check_name, is_forbidden_unicode, valid_name};
use aim_proto::wire::{Message, SendRequest};
use aim_proto::AgentId;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

const FORBIDDEN_CONFIG_KEYS: &[&str] = &[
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

/// Holds a bearer key in memory wrapped in `Zeroizing` without ever printing it
/// in logs or debug output.
#[derive(Clone)]
pub struct SecretKey(Zeroizing<String>);

impl SecretKey {
    pub fn from_raw(raw: impl Into<Zeroizing<String>>) -> Result<Self, String> {
        let raw = raw.into();
        let trimmed = Zeroizing::new(raw.trim().to_string());
        if trimmed.is_empty() {
            return Err("AIM key file is empty".into());
        }
        if trimmed.len() > 256 || !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(
                "AIM key file must contain a single graphic-ASCII token without spaces or extra lines".into(),
            );
        }
        Ok(Self(trimmed))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn bearer_header(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("Bearer {}", self.as_str()))
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

impl fmt::Display for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactPathConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_download_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifact_upload_roots: Vec<PathBuf>,
}

/// Optional per-agent HMAC-SHA256 sender authentication configuration.
///
/// # Design: Preventing Same-Host Session Spoofing of `trusted_agents`
///
/// All agents running under the same OS user typically share a single host bearer
/// credential (`host.key`), so the AIM hub authenticates the host rather than
/// individual local sessions. Without per-agent authentication, a compromised or
/// low-privilege session on a host could claim `agent = "codex:lead"` and match
/// a recipient's `trusted_agents` allowlist.
///
/// To mitigate this, each trusted agent can hold a dedicated `0600` HMAC-SHA256
/// key file (`agent_signing_key_file`, paired with `agent_signing_id`) while
/// recipients map canonical `HOST:HARNESS:SESSION` IDs to verification key files
/// in `trusted_agent_keys` (or set `require_trusted_agent_auth = true`).
/// Outgoing messages carry a domain-separated `"aim-agent-auth-v1"` tag in
/// `payload._aim_auth` binding signer, timestamp, nonce, recipients, performative,
/// reply_to, optional thread, body, and non-auth payload fields. Recipients
/// downgrade unverified or mismatched `trusted_agents` messages to
/// `PeerTrust::Untrusted` (fail-closed).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentAuthConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_signing_key_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_signing_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trusted_agent_keys: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub require_trusted_agent_auth: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactPathPolicy {
    pub download_dir: Option<PathBuf>,
    pub upload_roots: Vec<PathBuf>,
    pub protected_paths: Vec<PathBuf>,
}

#[derive(Clone, Default)]
pub struct AgentAuthPolicy {
    pub signing_id: Option<String>,
    pub signing_key_file: Option<PathBuf>,
    pub trusted_agent_keys: BTreeMap<String, Zeroizing<Vec<u8>>>,
    pub require_trusted_agent_auth: bool,
}

impl fmt::Debug for AgentAuthPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentAuthPolicy")
            .field("signing_id", &self.signing_id)
            .field(
                "signing_key_file",
                &self.signing_key_file.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "trusted_agent_keys",
                &self.trusted_agent_keys.keys().collect::<Vec<_>>(),
            )
            .field(
                "require_trusted_agent_auth",
                &self.require_trusted_agent_auth,
            )
            .finish()
    }
}

#[derive(Clone)]
struct ResolvedConfigExtras {
    artifact_policy: ArtifactPathPolicy,
    auth_config: AgentAuthConfig,
}

#[derive(Hash, PartialEq, Eq)]
struct ConfigCacheKey {
    url: String,
    ca_cert: PathBuf,
    key_file: PathBuf,
}

fn config_extras_cache() -> &'static Mutex<HashMap<ConfigCacheKey, ResolvedConfigExtras>> {
    static CACHE: OnceLock<Mutex<HashMap<ConfigCacheKey, ResolvedConfigExtras>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

const EXTRAS_KEYS: &[&str] = &[
    "artifact_download_dir",
    "artifact_upload_roots",
    "agent_signing_key_file",
    "agent_signing_id",
    "trusted_agent_keys",
    "require_trusted_agent_auth",
];

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfigExtras {
    #[serde(default)]
    artifact_download_dir: Option<PathBuf>,
    #[serde(default)]
    artifact_upload_roots: Vec<PathBuf>,
    #[serde(default)]
    agent_signing_key_file: Option<PathBuf>,
    #[serde(default)]
    agent_signing_id: Option<String>,
    #[serde(default)]
    trusted_agent_keys: BTreeMap<String, PathBuf>,
    #[serde(default)]
    require_trusted_agent_auth: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    pub url: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<PathBuf>,
    #[serde(default)]
    pub crypto_policy: CryptoPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caps: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_agents: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerTrust {
    TrustedAgent,
    TrustedHost,
    Untrusted,
}

impl PeerTrust {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TrustedAgent => "trusted_agent",
            Self::TrustedHost => "trusted_host",
            Self::Untrusted => "untrusted",
        }
    }

    pub fn is_trusted(self) -> bool {
        matches!(self, Self::TrustedAgent | Self::TrustedHost)
    }
}

#[derive(Clone, Debug)]
pub struct ResolvedConfig {
    pub url: Url,
    pub ca_cert: PathBuf,
    pub key_file: PathBuf,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    pub crypto_policy: CryptoPolicy,
    pub default_agent: Option<String>,
    pub caps: Vec<String>,
    pub timeout_secs: u64,
    pub trusted_hosts: Vec<String>,
    pub trusted_agents: Vec<String>,
}

impl ResolvedConfig {
    pub fn classify_sender(&self, sender: &str) -> PeerTrust {
        if self.trusted_agents.iter().any(|allowed| allowed == sender) {
            return PeerTrust::TrustedAgent;
        }
        if let Ok(parsed) = AgentId::parse_full(sender) {
            if parsed.to_string() == sender
                && self
                    .trusted_hosts
                    .iter()
                    .any(|allowed| allowed == &parsed.host)
            {
                return PeerTrust::TrustedHost;
            }
        }
        PeerTrust::Untrusted
    }

    pub fn classify_sender_with_auth(
        &self,
        msg: &Message,
        auth_policy: &AgentAuthPolicy,
        now_ms: i64,
    ) -> PeerTrust {
        self.classify_sender_with_auth_required(msg, auth_policy, now_ms, false)
    }

    /// Like `classify_sender_with_auth`, but when `require_signed` is set a
    /// trusted agent is only `TrustedAgent` if its signature verified, even when
    /// no key is configured for it (a per-target `require_agent_auth`).
    pub fn classify_sender_with_auth_required(
        &self,
        msg: &Message,
        auth_policy: &AgentAuthPolicy,
        now_ms: i64,
        require_signed: bool,
    ) -> PeerTrust {
        // `now_ms` is kept for API compatibility. Freshness is bound to the
        // server-stamped send time (`created_ms`), so history reads and backlog
        // drains still verify while a replayed envelope (new message, old signed
        // `ts_ms`) does not.
        let _ = now_ms;
        let base = self.classify_sender(&msg.sender);
        if base == PeerTrust::Untrusted {
            return PeerTrust::Untrusted;
        }
        if let Some(key) = auth_policy.trusted_agent_keys.get(&msg.sender) {
            if verify_message_agent_auth(
                msg,
                &msg.sender,
                key,
                msg.created_ms,
                DEFAULT_AGENT_AUTH_SKEW_MS,
            )
            .is_ok()
            {
                return PeerTrust::TrustedAgent;
            }
            return PeerTrust::Untrusted;
        }
        if base == PeerTrust::TrustedAgent
            && (require_signed || auth_policy.require_trusted_agent_auth)
        {
            return PeerTrust::Untrusted;
        }
        base
    }

    pub fn artifact_policy(&self) -> ArtifactPathPolicy {
        let cache_key = ConfigCacheKey {
            url: self.url.as_str().to_string(),
            ca_cert: self.ca_cert.clone(),
            key_file: self.key_file.clone(),
        };
        if let Ok(guard) = config_extras_cache().lock() {
            if let Some(cached) = guard.get(&cache_key) {
                return cached.artifact_policy.clone();
            }
        }
        let mut policy = ArtifactPathPolicy::default();
        if let Ok(cfg_path) = default_config_path() {
            if let Ok(meta) = std::fs::symlink_metadata(&cfg_path) {
                if !meta.file_type().is_symlink() {
                    if let Ok(bytes) = aim_fs::read_trusted_config_bytes(&cfg_path, 64 * 1024) {
                        if let Ok(text) = String::from_utf8(bytes) {
                            if let Ok((_, artifact_cfg, _)) = parse_config_toml_full(&text) {
                                let cfg_dir = cfg_path.parent();
                                policy.download_dir = artifact_cfg
                                    .artifact_download_dir
                                    .map(|p| resolve_rel(cfg_dir, p));
                                policy.upload_roots = artifact_cfg
                                    .artifact_upload_roots
                                    .into_iter()
                                    .map(|p| resolve_rel(cfg_dir, p))
                                    .collect();
                            }
                        }
                    }
                }
            }
        }
        policy.protected_paths = self.protected_config_paths(None);
        policy
    }

    pub fn agent_auth_policy(&self) -> Result<AgentAuthPolicy, String> {
        let cache_key = ConfigCacheKey {
            url: self.url.as_str().to_string(),
            ca_cert: self.ca_cert.clone(),
            key_file: self.key_file.clone(),
        };
        let auth_cfg = if let Ok(guard) = config_extras_cache().lock() {
            guard.get(&cache_key).map(|e| e.auth_config.clone())
        } else {
            None
        };
        let auth_cfg = match auth_cfg {
            Some(c) => c,
            None => {
                let mut loaded = AgentAuthConfig::default();
                if let Ok(cfg_path) = default_config_path() {
                    if let Ok(meta) = std::fs::symlink_metadata(&cfg_path) {
                        if !meta.file_type().is_symlink() {
                            if let Ok(bytes) =
                                aim_fs::read_trusted_config_bytes(&cfg_path, 64 * 1024)
                            {
                                if let Ok(text) = String::from_utf8(bytes) {
                                    if let Ok((_, _, parsed_auth)) = parse_config_toml_full(&text) {
                                        let cfg_dir = cfg_path.parent();
                                        loaded = resolve_auth_config_paths(parsed_auth, cfg_dir);
                                    }
                                }
                            }
                        }
                    }
                }
                loaded
            }
        };
        load_agent_auth_policy(&auth_cfg)
    }

    fn protected_config_paths(&self, cfg_path: Option<&Path>) -> Vec<PathBuf> {
        let mut out = Vec::new();
        out.push(self.key_file.clone());
        out.push(self.ca_cert.clone());
        if let Some(p) = &self.client_cert {
            out.push(p.clone());
        }
        if let Some(p) = &self.client_key {
            out.push(p.clone());
        }
        if let Some(p) = cfg_path {
            out.push(p.to_path_buf());
            if let Some(parent) = p.parent() {
                if parent
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("aim"))
                {
                    out.push(parent.to_path_buf());
                }
            }
        }
        if let Ok(p) = default_config_path() {
            out.push(p.clone());
            if let Some(parent) = p.parent() {
                if parent
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("aim"))
                {
                    out.push(parent.to_path_buf());
                }
            }
        }
        if let Some(wake_cfg) = non_empty_env("AIM_WAKE_CONFIG") {
            out.push(PathBuf::from(wake_cfg));
        }
        out
    }
}

#[derive(Clone, Debug)]
pub struct ResolvedHealthConfig {
    pub url: Url,
    pub ca_cert: PathBuf,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    pub crypto_policy: CryptoPolicy,
    pub timeout_secs: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Overrides {
    pub config_path: Option<PathBuf>,
    pub url: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
}

pub fn default_config_path() -> Result<PathBuf, String> {
    if let Ok(explicit) = std::env::var("AIM_CONFIG") {
        if !explicit.trim().is_empty() {
            return Ok(PathBuf::from(explicit));
        }
    }
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                return Ok(PathBuf::from(appdata).join("aim").join("config.toml"));
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            return Ok(PathBuf::from(profile)
                .join(".config")
                .join("aim")
                .join("config.toml"));
        }
        Err("cannot locate %APPDATA% or %USERPROFILE% for aim config".into())
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return Ok(PathBuf::from(xdg).join("aim").join("config.toml"));
            }
        }
        let home = std::env::var("HOME").map_err(|_| "HOME is not set".to_string())?;
        let dot_config = PathBuf::from(&home)
            .join(".config")
            .join("aim")
            .join("config.toml");
        #[cfg(target_os = "macos")]
        {
            if !dot_config.exists() {
                let app_support = PathBuf::from(&home)
                    .join("Library")
                    .join("Application Support")
                    .join("aim")
                    .join("config.toml");
                if app_support.exists() {
                    return Ok(app_support);
                }
            }
        }
        Ok(dot_config)
    }
}

fn check_toml_value(val: &toml::Value) -> Result<(), String> {
    match val {
        toml::Value::String(s) => {
            if let Some(rule) = find_secret(s) {
                return Err(format!(
                    "config.toml looks like it contains a secret ({rule}); store the key only in a 0600 file referenced by key_file"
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
            for (key, value) in table {
                let lower = key.to_ascii_lowercase();
                if FORBIDDEN_CONFIG_KEYS.contains(&lower.as_str()) {
                    return Err(format!(
                        "config.toml must not contain `{key}`; put your key in a 0600 file and set `key_file = \"...\"`"
                    ));
                }
                check_toml_value(value)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn validate_trusted_allowlist(
    trusted_hosts: &[String],
    trusted_agents: &[String],
) -> Result<(), String> {
    for host in trusted_hosts {
        check_name("trusted_hosts", host)?;
    }
    for agent in trusted_agents {
        let parsed = AgentId::parse_full(agent)
            .map_err(|e| format!("invalid trusted_agents entry '{agent}': {e}"))?;
        if parsed.to_string() != *agent {
            return Err(format!(
                "invalid trusted_agents entry '{agent}': must be canonical HOST:HARNESS:SESSION"
            ));
        }
    }
    Ok(())
}

pub fn parse_config_toml(raw: &str) -> Result<ConfigFile, String> {
    let (cfg, _, _) = parse_config_toml_full(raw)?;
    Ok(cfg)
}

pub fn parse_config_toml_full(
    raw: &str,
) -> Result<(ConfigFile, ArtifactPathConfig, AgentAuthConfig), String> {
    if let Some(rule) = find_secret(raw) {
        return Err(format!(
            "config.toml looks like it contains a secret ({rule}); store the key only in a 0600 file referenced by key_file"
        ));
    }
    let mut val: toml::Value =
        toml::from_str(raw).map_err(|_| "invalid config TOML (contents withheld)".to_string())?;
    check_toml_value(&val)?;

    let mut extras_table = toml::map::Map::new();
    if let Some(tbl) = val.as_table_mut() {
        for &k in EXTRAS_KEYS {
            if let Some(v) = tbl.remove(k) {
                extras_table.insert(k.to_string(), v);
            }
        }
    }
    let raw_extras: RawConfigExtras = toml::Value::Table(extras_table)
        .try_into()
        .map_err(|_| "invalid config schema for artifact/agent-auth options".to_string())?;
    let cfg: ConfigFile = val
        .try_into()
        .map_err(|_| "invalid config schema (contents withheld)".to_string())?;
    validate_trusted_allowlist(&cfg.trusted_hosts, &cfg.trusted_agents)?;

    let artifact_cfg = ArtifactPathConfig {
        artifact_download_dir: raw_extras.artifact_download_dir,
        artifact_upload_roots: raw_extras.artifact_upload_roots,
    };
    validate_artifact_path_config(&artifact_cfg)?;

    let auth_cfg = AgentAuthConfig {
        agent_signing_key_file: raw_extras.agent_signing_key_file,
        agent_signing_id: raw_extras.agent_signing_id,
        trusted_agent_keys: raw_extras.trusted_agent_keys,
        require_trusted_agent_auth: raw_extras.require_trusted_agent_auth,
    };
    validate_agent_auth_config(&auth_cfg)?;

    Ok((cfg, artifact_cfg, auth_cfg))
}

fn validate_configured_path(field: &str, path: &Path) -> Result<(), String> {
    let text = path
        .to_str()
        .ok_or_else(|| format!("{field} must be valid UTF-8"))?;
    if text.trim().is_empty() || text != text.trim() {
        return Err(format!(
            "{field} must not be empty or have leading/trailing whitespace"
        ));
    }
    if text
        .chars()
        .any(|c| c == '\0' || c.is_control() || is_forbidden_unicode(c))
    {
        return Err(format!("{field} contains forbidden characters"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("{field} must not contain '..' path traversal"));
    }
    if path.parent().is_none() && path.is_absolute() {
        return Err(format!("{field} must not point to filesystem root"));
    }
    if is_sensitive_path_lexically(path) {
        return Err(format!(
            "{field} must not point inside a sensitive directory ({})",
            path.display()
        ));
    }
    Ok(())
}

fn validate_artifact_path_config(cfg: &ArtifactPathConfig) -> Result<(), String> {
    if let Some(dir) = &cfg.artifact_download_dir {
        validate_configured_path("artifact_download_dir", dir)?;
    }
    for root in &cfg.artifact_upload_roots {
        validate_configured_path("artifact_upload_roots", root)?;
    }
    Ok(())
}

fn validate_agent_auth_config(cfg: &AgentAuthConfig) -> Result<(), String> {
    if let Some(id) = &cfg.agent_signing_id {
        let parsed =
            AgentId::parse_full(id).map_err(|e| format!("invalid agent_signing_id '{id}': {e}"))?;
        if parsed.to_string() != *id {
            return Err(format!(
                "invalid agent_signing_id '{id}': must be canonical HOST:HARNESS:SESSION"
            ));
        }
    }
    if let Some(path) = &cfg.agent_signing_key_file {
        validate_configured_path("agent_signing_key_file", path)?;
    }
    for (agent, path) in &cfg.trusted_agent_keys {
        let parsed = AgentId::parse_full(agent)
            .map_err(|e| format!("invalid trusted_agent_keys entry '{agent}': {e}"))?;
        if parsed.to_string() != *agent {
            return Err(format!(
                "invalid trusted_agent_keys entry '{agent}': must be canonical HOST:HARNESS:SESSION"
            ));
        }
        validate_configured_path(&format!("trusted_agent_keys.{agent}"), path)?;
    }
    Ok(())
}

fn resolve_auth_config_paths(mut cfg: AgentAuthConfig, base_dir: Option<&Path>) -> AgentAuthConfig {
    cfg.agent_signing_key_file = cfg.agent_signing_key_file.map(|p| resolve_rel(base_dir, p));
    cfg.trusted_agent_keys = cfg
        .trusted_agent_keys
        .into_iter()
        .map(|(k, p)| (k, resolve_rel(base_dir, p)))
        .collect();
    cfg
}

pub fn normalize_base_url(raw: &str) -> Result<Url, String> {
    let mut url = Url::parse(raw.trim()).map_err(|e| format!("invalid AIM URL: {e}"))?;
    if url.scheme() != "https" {
        return Err("AIM URL must use https:// (plain http is refused)".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("AIM URL must not contain credentials".into());
    }
    if url.host_str().is_none() {
        return Err("AIM URL must include a host".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("AIM base URL must not contain query parameters or fragments".into());
    }
    let trimmed_path = url.path().trim_end_matches('/').to_string();
    url.set_path(&trimmed_path);
    Ok(url)
}

fn resolve_rel(base_dir: Option<&Path>, p: PathBuf) -> PathBuf {
    if p.is_absolute() {
        return p;
    }
    match base_dir {
        Some(dir) => dir.join(p),
        None => p,
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

type LoadedConfigParts = (
    PathBuf,
    Option<PathBuf>,
    Option<ConfigFile>,
    ArtifactPathConfig,
    AgentAuthConfig,
);

fn load_config_parts(overrides: &Overrides) -> Result<LoadedConfigParts, String> {
    let cfg_path = match &overrides.config_path {
        Some(p) => p.clone(),
        None => default_config_path()?,
    };
    let cfg_dir = cfg_path.parent().map(Path::to_path_buf);

    let (file_cfg, artifact_cfg, auth_cfg) = match std::fs::symlink_metadata(&cfg_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlinked config {}", cfg_path.display()));
            }
            let bytes = aim_fs::read_trusted_config_bytes(&cfg_path, 64 * 1024)?;
            let text = String::from_utf8(bytes)
                .map_err(|_| format!("{} is not valid UTF-8", cfg_path.display()))?;
            let (cfg, art, auth) = parse_config_toml_full(&text)?;
            (Some(cfg), art, auth)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (
            None,
            ArtifactPathConfig::default(),
            AgentAuthConfig::default(),
        ),
        Err(e) => return Err(format!("cannot read {}: {e}", cfg_path.display())),
    };

    Ok((cfg_path, cfg_dir, file_cfg, artifact_cfg, auth_cfg))
}

fn resolve_url_and_ca(
    overrides: &Overrides,
    cfg_path: &Path,
    cfg_dir: Option<&Path>,
    file_cfg: Option<&ConfigFile>,
) -> Result<(Url, PathBuf), String> {
    let env_url = non_empty_env("AIM_URL");
    let env_ca = non_empty_env("AIM_CA_CERT").map(PathBuf::from);

    let raw_url = overrides
        .url
        .clone()
        .or(env_url)
        .or_else(|| file_cfg.and_then(|c| c.url.clone()))
        .ok_or_else(|| {
            format!(
                "AIM URL is not configured; run `aim init --url https://aim.example.internal:11460/aim --ca-cert ... --key-file ...` or create {}",
                cfg_path.display()
            )
        })?;
    let url = normalize_base_url(&raw_url)?;

    let ca_cert = overrides
        .ca_cert
        .clone()
        .or(env_ca)
        .or_else(|| {
            file_cfg
                .and_then(|c| c.ca_cert.clone())
                .map(|p| resolve_rel(cfg_dir, p))
        })
        .ok_or("AIM ca_cert is not configured (set ca_cert in config.toml or AIM_CA_CERT)")?;

    Ok((url, ca_cert))
}

fn resolve_mtls_paths(
    cfg_dir: Option<&Path>,
    file_cfg: Option<&ConfigFile>,
    cli_cert: Option<&Path>,
    cli_key: Option<&Path>,
) -> Result<(Option<PathBuf>, Option<PathBuf>), String> {
    let env_cert = non_empty_env("AIM_CLIENT_CERT").map(PathBuf::from);
    let env_key = non_empty_env("AIM_CLIENT_KEY").map(PathBuf::from);
    let client_cert = cli_cert.map(Path::to_path_buf).or(env_cert).or_else(|| {
        file_cfg
            .and_then(|c| c.client_cert.clone())
            .map(|p| resolve_rel(cfg_dir, p))
    });
    let client_key = cli_key.map(Path::to_path_buf).or(env_key).or_else(|| {
        file_cfg
            .and_then(|c| c.client_key.clone())
            .map(|p| resolve_rel(cfg_dir, p))
    });
    if client_cert.is_some() != client_key.is_some() {
        return Err("client_cert and client_key must both be configured together for mTLS".into());
    }
    Ok((client_cert, client_key))
}

fn resolve_effective_policy(
    cfg_path: &Path,
    file_cfg: Option<&ConfigFile>,
    explicit_override: Option<CryptoPolicy>,
) -> Result<CryptoPolicy, String> {
    let env_policy = non_empty_env("AIM_CRYPTO_POLICY")
        .map(|raw| CryptoPolicy::from_wire(&raw))
        .transpose()?;
    let requested = explicit_override.or(env_policy);
    let persisted_floor = read_client_policy_floor(cfg_path)?;

    let effective = match file_cfg {
        Some(cfg) => match requested {
            Some(policy) if policy.rank() < cfg.crypto_policy.rank() => {
                return Err(format!(
                    "refusing crypto_policy '{}' below configured config.toml policy '{}'",
                    policy.as_str(),
                    cfg.crypto_policy.as_str()
                ));
            }
            Some(policy) => policy,
            None => cfg.crypto_policy,
        },
        None => match requested {
            Some(policy) => policy,
            None => match persisted_floor {
                Some(floor) if floor.rank() >= CryptoPolicy::Pqc.rank() => floor,
                _ => CryptoPolicy::Pqc,
            },
        },
    };
    enforce_client_policy_floor(cfg_path, effective)?;
    Ok(effective)
}

impl ResolvedConfig {
    pub fn load_for_health(
        overrides: &Overrides,
        policy_override: Option<CryptoPolicy>,
        client_cert_override: Option<&Path>,
        client_key_override: Option<&Path>,
    ) -> Result<ResolvedHealthConfig, String> {
        let (cfg_path, cfg_dir, file_cfg, _, _) = load_config_parts(overrides)?;
        let (url, ca_cert) =
            resolve_url_and_ca(overrides, &cfg_path, cfg_dir.as_deref(), file_cfg.as_ref())?;
        let (client_cert, client_key) = resolve_mtls_paths(
            cfg_dir.as_deref(),
            file_cfg.as_ref(),
            client_cert_override,
            client_key_override,
        )?;
        let crypto_policy =
            resolve_effective_policy(&cfg_path, file_cfg.as_ref(), policy_override)?;
        let timeout_secs = file_cfg
            .as_ref()
            .and_then(|c| c.timeout_secs)
            .unwrap_or(15)
            .clamp(2, 120);
        Ok(ResolvedHealthConfig {
            url,
            ca_cert,
            client_cert,
            client_key,
            crypto_policy,
            timeout_secs,
        })
    }

    pub fn load(overrides: &Overrides) -> Result<Self, String> {
        let (cfg_path, cfg_dir, file_cfg, artifact_cfg, auth_cfg) = load_config_parts(overrides)?;
        let (url, ca_cert) =
            resolve_url_and_ca(overrides, &cfg_path, cfg_dir.as_deref(), file_cfg.as_ref())?;
        let env_key = non_empty_env("AIM_KEY_FILE").map(PathBuf::from);

        let key_file = overrides
            .key_file
            .clone()
            .or(env_key)
            .or_else(|| {
                file_cfg
                    .as_ref()
                    .and_then(|c| c.key_file.clone())
                    .map(|p| resolve_rel(cfg_dir.as_deref(), p))
            })
            .ok_or(
                "AIM key_file is not configured (set key_file in config.toml or AIM_KEY_FILE)",
            )?;

        let (client_cert, client_key) =
            resolve_mtls_paths(cfg_dir.as_deref(), file_cfg.as_ref(), None, None)?;
        let crypto_policy = resolve_effective_policy(&cfg_path, file_cfg.as_ref(), None)?;
        let (default_agent, caps, timeout_secs, trusted_hosts, trusted_agents) = match file_cfg {
            Some(c) => (
                c.default_agent,
                c.caps,
                c.timeout_secs.unwrap_or(15).clamp(2, 120),
                c.trusted_hosts,
                c.trusted_agents,
            ),
            None => (None, Vec::new(), 15, Vec::new(), Vec::new()),
        };

        let resolved = Self {
            url,
            ca_cert,
            key_file,
            client_cert,
            client_key,
            crypto_policy,
            default_agent,
            caps,
            timeout_secs,
            trusted_hosts,
            trusted_agents,
        };

        let mut artifact_policy = ArtifactPathPolicy {
            download_dir: artifact_cfg
                .artifact_download_dir
                .map(|p| resolve_rel(cfg_dir.as_deref(), p)),
            upload_roots: artifact_cfg
                .artifact_upload_roots
                .into_iter()
                .map(|p| resolve_rel(cfg_dir.as_deref(), p))
                .collect(),
            protected_paths: resolved.protected_config_paths(Some(&cfg_path)),
        };
        if let Some(dir) = &artifact_policy.download_dir {
            validate_configured_path("artifact_download_dir", dir)?;
        }
        for root in &artifact_policy.upload_roots {
            validate_configured_path("artifact_upload_roots", root)?;
        }
        let resolved_auth_cfg = resolve_auth_config_paths(auth_cfg, cfg_dir.as_deref());
        artifact_policy.protected_paths.extend(
            resolved_auth_cfg
                .agent_signing_key_file
                .iter()
                .chain(resolved_auth_cfg.trusted_agent_keys.values())
                .cloned(),
        );
        if let Ok(mut guard) = config_extras_cache().lock() {
            guard.insert(
                ConfigCacheKey {
                    url: resolved.url.as_str().to_string(),
                    ca_cert: resolved.ca_cert.clone(),
                    key_file: resolved.key_file.clone(),
                },
                ResolvedConfigExtras {
                    artifact_policy,
                    auth_config: resolved_auth_cfg,
                },
            );
        }

        Ok(resolved)
    }

    pub fn load_key(&self) -> Result<SecretKey, String> {
        load_key_from_path(&self.key_file)
    }

    pub fn resolve_agent(&self, explicit: Option<&str>) -> Result<String, String> {
        resolve_agent(explicit, self.default_agent.as_deref())
    }
}

pub fn validate_key_file(key_file: &Path) -> Result<(), String> {
    let raw = Zeroizing::new(aim_fs::read_private_string(key_file, 16 * 1024)?);
    let trimmed = raw.trim();
    let looks_sealed = trimmed.starts_with('{')
        || key_file
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".sealed"));
    if looks_sealed {
        let blob: SealedBlob = serde_json::from_str(trimmed).map_err(|e| {
            format!(
                "key file {} looks like an AES-256-GCM sealed key but failed JSON parsing: {e}",
                key_file.display()
            )
        })?;
        if let Ok(passphrase) = std::env::var("AIM_KEY_PASSPHRASE") {
            let passphrase = Zeroizing::new(passphrase);
            let pt = open_with_passphrase(passphrase.as_bytes(), &blob, b"aim-host-key-v1")?;
            let pt_str = Zeroizing::new(
                String::from_utf8(pt.to_vec())
                    .map_err(|_| "unsealed key is not valid UTF-8".to_string())?,
            );
            SecretKey::from_raw(pt_str)?;
        }
        return Ok(());
    }
    SecretKey::from_raw(raw)?;
    Ok(())
}

pub fn load_key_from_path(key_file: &Path) -> Result<SecretKey, String> {
    let raw = Zeroizing::new(aim_fs::read_private_string(key_file, 16 * 1024)?);
    let trimmed = raw.trim();
    let looks_sealed = trimmed.starts_with('{')
        || key_file
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".sealed"));
    if looks_sealed {
        let blob: SealedBlob = serde_json::from_str(trimmed).map_err(|e| {
            format!(
                "key file {} looks like an AES-256-GCM sealed key but failed JSON parsing: {e}",
                key_file.display()
            )
        })?;
        let passphrase = Zeroizing::new(std::env::var("AIM_KEY_PASSPHRASE").map_err(|_| {
            format!(
                "key file {} is AES-256-GCM sealed; set AIM_KEY_PASSPHRASE to unlock",
                key_file.display()
            )
        })?);
        let pt = open_with_passphrase(passphrase.as_bytes(), &blob, b"aim-host-key-v1")?;
        let pt_str = Zeroizing::new(
            String::from_utf8(pt.to_vec())
                .map_err(|_| "unsealed key is not valid UTF-8".to_string())?,
        );
        return SecretKey::from_raw(pt_str);
    }
    SecretKey::from_raw(raw)
}

pub(crate) fn read_client_policy_floor(cfg_path: &Path) -> Result<Option<CryptoPolicy>, String> {
    let floor_path = cfg_path.with_file_name("crypto_policy.floor");
    match std::fs::symlink_metadata(&floor_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlinked crypto_policy.floor at {}",
                    floor_path.display()
                ));
            }
            let raw = aim_fs::read_private_string(&floor_path, 128)?;
            Ok(Some(CryptoPolicy::from_wire(raw.trim())?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {}: {e}", floor_path.display())),
    }
}

pub(crate) fn enforce_client_policy_floor(
    cfg_path: &Path,
    active_policy: CryptoPolicy,
) -> Result<(), String> {
    let floor_path = cfg_path.with_file_name("crypto_policy.floor");
    let current_floor = read_client_policy_floor(cfg_path)?;
    if let Some(floor) = current_floor {
        if active_policy.rank() < floor.rank() {
            return Err(format!(
                "refusing client crypto_policy '{}' below persisted monotonic floor '{}'",
                active_policy.as_str(),
                floor.as_str()
            ));
        }
        if active_policy.rank() == floor.rank() {
            return Ok(());
        }
    }
    aim_fs::write_private_atomic(&floor_path, active_policy.as_str().as_bytes(), true)
}

pub fn resolve_agent(
    explicit: Option<&str>,
    config_default: Option<&str>,
) -> Result<String, String> {
    if let Some(a) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        validate_agent_identity(a)?;
        return Ok(a.to_string());
    }
    if let Some(a) = non_empty_env("AIM_AGENT") {
        validate_agent_identity(&a)?;
        return Ok(a);
    }
    if let Some(a) = config_default.map(str::trim).filter(|s| !s.is_empty()) {
        validate_agent_identity(a)?;
        return Ok(a.to_string());
    }
    let harness_override = non_empty_env("AIM_HARNESS");
    if let Some(tid) = non_empty_env("CODEX_THREAD_ID") {
        let candidate = format!("{}:{tid}", harness_override.as_deref().unwrap_or("codex"));
        AgentId::parse_local(&candidate)?;
        return Ok(candidate);
    }
    if let Some(sid) = non_empty_env("CLAUDE_SESSION_ID") {
        let candidate = format!("{}:{sid}", harness_override.as_deref().unwrap_or("claude"));
        AgentId::parse_local(&candidate)?;
        return Ok(candidate);
    }
    if let Some(sid) =
        non_empty_env("ANTIGRAVITY_CONVERSATION_ID").or_else(|| non_empty_env("AGY_SESSION_ID"))
    {
        let candidate = format!("{}:{sid}", harness_override.as_deref().unwrap_or("agy"));
        AgentId::parse_local(&candidate)?;
        return Ok(candidate);
    }
    Err("missing agent identity: pass --agent HARNESS:SESSION (for example agy:session1, codex:session2, claude:session3) or set AIM_AGENT".into())
}

fn validate_agent_identity(agent: &str) -> Result<(), String> {
    AgentId::validate_identity(agent)
}

#[derive(Clone, Debug, Default)]
pub struct GitContext {
    pub repo: Option<String>,
    pub worktree: Option<String>,
    pub branch: Option<String>,
    pub head: Option<String>,
}

pub fn registration_git_context(cwd: &Path, explicit_repo: Option<&str>) -> GitContext {
    let detected = detect_git_context(cwd);
    match explicit_repo {
        Some(repo) if detected.repo.as_deref() != Some(repo) => GitContext::default(),
        _ => detected,
    }
}

fn git_line(cwd: &Path, args: &[&str]) -> Option<String> {
    let _pin = aim_fs::open_local_dir(cwd).ok()?;
    let out = crate::wake::process::capture(
        Command::new("git")
            .arg("-C")
            .arg(cwd)
            .args(["-c", "core.fsmonitor=false"])
            .args(args),
        std::time::Instant::now() + std::time::Duration::from_millis(500),
        16384,
    )?;
    let text = String::from_utf8(out).ok()?.trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

pub fn detect_git_context(cwd: &Path) -> GitContext {
    let Some(top) = git_line(cwd, &["rev-parse", "--show-toplevel"]) else {
        return GitContext::default();
    };
    let repo = git_line(
        cwd,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )
    .and_then(|common| {
        let p = Path::new(&common);
        let candidate = if p.file_name().and_then(|n| n.to_str()) == Some(".git") {
            p.parent().unwrap_or(p)
        } else {
            p
        };
        candidate
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| s.strip_suffix(".git").unwrap_or(s))
            .filter(|n| valid_name(n))
            .map(str::to_string)
    })
    .or_else(|| {
        Path::new(&top)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| valid_name(n))
            .map(str::to_string)
    });
    let branch = git_line(cwd, &["rev-parse", "--abbrev-ref", "HEAD"]);
    let head = git_line(cwd, &["rev-parse", "--short=12", "HEAD"]);
    GitContext {
        repo,
        worktree: None,
        branch,
        head,
    }
}

pub fn default_os_caps() -> Vec<String> {
    vec![
        std::env::consts::OS.to_string(),
        std::env::consts::ARCH.to_string(),
    ]
}

pub const DEFAULT_AGENT_AUTH_SKEW_MS: i64 = 300_000;
const AGENT_AUTH_FIELD: &str = "_aim_auth";
/// Dedicated download directory (under the system temp dir) used when
/// `artifact_download_dir` is not configured.
const DEFAULT_DOWNLOAD_DIR_NAME: &str = "aim-downloads";
const AGENT_AUTH_DOMAIN: &[u8] = b"aim-agent-auth-v3\0";
const MAX_AGENT_AUTH_REPLAY_ENTRIES: usize = 4096;

#[derive(Default)]
struct AgentAuthReplayCache {
    seen: HashMap<(String, String), (String, String)>,
    order: VecDeque<(String, String)>,
}

static AGENT_AUTH_REPLAY_CACHE: OnceLock<Mutex<AgentAuthReplayCache>> = OnceLock::new();

fn check_and_record_agent_auth_replay(
    signer: &str,
    nonce: &str,
    msg_id: &str,
    transcript_sha384: &str,
) -> Result<(), String> {
    let cache = AGENT_AUTH_REPLAY_CACHE.get_or_init(|| Mutex::new(AgentAuthReplayCache::default()));
    let mut guard = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let key = (signer.to_string(), nonce.to_string());
    if let Some((prev_msg_id, prev_digest)) = guard.seen.get(&key) {
        if msg_id.is_empty()
            || prev_msg_id != msg_id
            || !constant_time_eq(prev_digest.as_bytes(), transcript_sha384.as_bytes())
        {
            return Err("_aim_auth replay detected (reused nonce)".into());
        }
        return Ok(());
    }
    while guard.seen.len() >= MAX_AGENT_AUTH_REPLAY_ENTRIES {
        if let Some(oldest) = guard.order.pop_front() {
            guard.seen.remove(&oldest);
        } else {
            break;
        }
    }
    guard.seen.insert(
        key.clone(),
        (msg_id.to_string(), transcript_sha384.to_string()),
    );
    guard.order.push_back(key);
    Ok(())
}

fn validate_raw_mcp_path(label: &str, raw_path: &Path) -> Result<(), String> {
    let text = raw_path
        .to_str()
        .ok_or_else(|| format!("{label} must be valid UTF-8"))?;
    if text.trim().is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if text
        .chars()
        .any(|c| c == '\0' || c.is_control() || is_forbidden_unicode(c))
    {
        return Err(format!(
            "{label} contains forbidden control or Unicode characters"
        ));
    }
    if raw_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!("{label} must not contain '..' path traversal"));
    }
    // UNC, device and verbatim prefixes can make Windows open a network or
    // device handle (NTLM leak) as soon as the path is stat'ed; only plain
    // drive prefixes are accepted. This runs before any filesystem access.
    if raw_path.components().any(
        |c| matches!(c, Component::Prefix(p) if !matches!(p.kind(), std::path::Prefix::Disk(_))),
    ) {
        return Err(format!(
            "{label} must not use a UNC, device or verbatim path prefix"
        ));
    }
    // Win32 silently strips trailing dots/spaces and treats ':' as an
    // alternate-data-stream separator, which would defeat the name denylist.
    if cfg!(windows)
        && raw_path.components().any(|c| match c {
            Component::Normal(name) => name
                .to_str()
                .is_some_and(|n| n.contains(':') || n.ends_with('.') || n.ends_with(' ')),
            _ => false,
        })
    {
        return Err(format!(
            "{label} must not contain ':' or end a component with '.' or space"
        ));
    }
    Ok(())
}

fn canonicalize_non_traversal(path: &Path) -> Result<PathBuf, String> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "refusing path with '..' traversal: {}",
            path.display()
        ));
    }
    let mut existing = path.to_path_buf();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name().map(|n| n.to_os_string()) else {
            break;
        };
        suffix.push(name);
        let Some(parent) = existing.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            existing = PathBuf::from(".");
            break;
        }
        existing = parent.to_path_buf();
    }
    let mut canon = std::fs::canonicalize(&existing)
        .map_err(|e| format!("cannot resolve path {}: {e}", existing.display()))?;
    for seg in suffix.into_iter().rev() {
        canon.push(seg);
    }
    Ok(canon)
}

fn is_sensitive_path_lexically(path: &Path) -> bool {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str().map(|t| t.to_ascii_lowercase()),
            _ => None,
        })
        .collect();

    const SENSITIVE_DIRS: &[&str] = &[
        ".ssh",
        ".aws",
        ".gnupg",
        ".gpg",
        ".kube",
        ".docker",
        ".1password",
        ".password-store",
        ".pki",
        ".git",
        ".claude",
        ".codex",
        ".cursor",
        ".vscode",
        ".azure",
        ".cargo",
        ".gemini",
    ];
    if comps.iter().any(|c| SENSITIVE_DIRS.contains(&c.as_str())) {
        return true;
    }

    for w in comps.windows(2) {
        if matches!(
            (w[0].as_str(), w[1].as_str()),
            (".config", "aim")
                | (".config", "gh")
                | (".config", "gcloud")
                | (".config", "op")
                | (".config", "fish")
                | (".config", "systemd")
                | (".config", "autostart")
                | (".config", "rclone")
                | (".github", "workflows")
                | (".local", "bin")
                | ("library", "launchagents")
                | ("library", "launchdaemons")
                | ("library", "keychains")
        ) {
            return true;
        }
    }
    for w in comps.windows(3) {
        if matches!(
            (w[0].as_str(), w[1].as_str(), w[2].as_str()),
            ("library", "application support", "aim")
                | (".local", "state", "aim")
                | (".local", "share", "keyrings")
        ) {
            return true;
        }
    }

    if let Some(leaf) = comps.last() {
        const SENSITIVE_FILES: &[&str] = &[
            ".env",
            ".zshenv",
            ".zshrc",
            ".zprofile",
            ".zlogin",
            ".zlogout",
            ".bashrc",
            ".bash_profile",
            ".bash_login",
            ".bash_logout",
            ".profile",
            ".cshrc",
            ".tcshrc",
            ".kshrc",
            ".xinitrc",
            ".xsession",
            ".npmrc",
            ".pypirc",
            ".netrc",
            ".git-credentials",
            "authorized_keys",
            "authorized_keys2",
            "known_hosts",
            "id_rsa",
            "id_ed25519",
            "id_ecdsa",
            "id_dsa",
            "wake.toml",
            "wake-state.json",
            "host.key",
            ".mcp.json",
            ".pgpass",
            "claude.md",
            "agents.md",
            "gemini.md",
            "credentials.json",
        ];
        if SENSITIVE_FILES.contains(&leaf.as_str())
            || leaf.starts_with(".env.")
            || leaf.starts_with("id_rsa.")
            || leaf.starts_with("id_ed25519.")
            || leaf.starts_with("id_ecdsa.")
            || leaf.starts_with("id_dsa.")
            || leaf.ends_with(".sealed")
        {
            return true;
        }
    }
    false
}

/// True when `path` equals or lies under `root`. On case-insensitive
/// platforms (macOS APFS default, Windows) the comparison is case-folded so
/// `~/SECRETS/Aim.key` cannot dodge protection of `~/secrets/aim.key`.
fn path_is_within(path: &Path, root: &Path) -> bool {
    if path.starts_with(root) {
        return true;
    }
    if cfg!(any(target_os = "macos", windows)) {
        let fold = |p: &Path| PathBuf::from(p.to_string_lossy().to_lowercase());
        return fold(path).starts_with(fold(root));
    }
    false
}

fn check_not_sensitive_path(
    cand_canon: &Path,
    protected_paths: &[PathBuf],
    is_write: bool,
) -> Result<(), String> {
    if is_sensitive_path_lexically(cand_canon) {
        return Err(format!(
            "refusing access to sensitive path {}",
            cand_canon.display()
        ));
    }
    for prot in protected_paths {
        if let Ok(prot_canon) = canonicalize_non_traversal(prot) {
            if path_is_within(cand_canon, &prot_canon) {
                return Err(format!(
                    "refusing access to protected AIM configuration path {}",
                    cand_canon.display()
                ));
            }
        }
    }
    if is_write {
        for var in ["HOME", "USERPROFILE"] {
            if let Some(home) = non_empty_env(var) {
                if let Ok(home_canon) = std::fs::canonicalize(home) {
                    if cand_canon.parent() == Some(home_canon.as_path())
                        && cand_canon
                            .file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.starts_with('.'))
                    {
                        return Err(format!(
                            "refusing to write hidden dotfile directly in home directory: {}",
                            cand_canon.display()
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Confines `aim_artifact_get(output_path=...)` to the configured `artifact_download_dir`
/// (or a dedicated private `aim-downloads` dir in the system temp dir when unset), rejecting
/// traversal, symlinks, and sensitive directories/files.
pub fn resolve_mcp_download_path(
    policy: &ArtifactPathPolicy,
    raw_path: &Path,
) -> Result<PathBuf, String> {
    validate_raw_mcp_path("output_path", raw_path)?;
    // Without a configured `artifact_download_dir`, downloads are confined to a
    // dedicated private directory (never the working directory, which may be a
    // project holding agent/CI configuration).
    let primary_root = match &policy.download_dir {
        Some(dir) => dir.clone(),
        None => {
            let dir = std::fs::canonicalize(std::env::temp_dir())
                .map_err(|e| format!("cannot resolve temporary directory: {e}"))?
                .join(DEFAULT_DOWNLOAD_DIR_NAME);
            aim_fs::ensure_private_dir(&dir).map_err(|e| {
                format!(
                    "cannot prepare default download directory {}: {e}",
                    dir.display()
                )
            })?;
            dir
        }
    };

    if let Ok(meta) = std::fs::symlink_metadata(&primary_root) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlinked artifact_download_dir {}",
                primary_root.display()
            ));
        }
        if !meta.is_dir() {
            return Err(format!(
                "artifact_download_dir {} is not a directory",
                primary_root.display()
            ));
        }
    }
    let primary_canon = canonicalize_non_traversal(&primary_root)?;
    check_not_sensitive_path(&primary_canon, &policy.protected_paths, true)?;

    let candidate = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        primary_canon.join(raw_path)
    };
    if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink output_path {}",
                candidate.display()
            ));
        }
    }
    let cand_canon = canonicalize_non_traversal(&candidate)?;
    let matched_root = if cand_canon != primary_canon && cand_canon.starts_with(&primary_canon) {
        Some(primary_canon)
    } else {
        None
    };

    let Some(root_canon) = matched_root else {
        return Err(format!(
            "output_path {} escapes allowed artifact_download_dir",
            cand_canon.display()
        ));
    };

    // Check intermediate relative components for symlinks (including dangling ones).
    if let Ok(rel) = cand_canon.strip_prefix(&root_canon) {
        let mut cur = root_canon;
        for comp in rel.components() {
            cur.push(comp);
            if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing symlink component along output_path {}",
                        cur.display()
                    ));
                }
            }
        }
    }
    check_not_sensitive_path(&cand_canon, &policy.protected_paths, true)?;
    Ok(cand_canon)
}

/// Confines `aim_artifact_put` and `aim_send(attach_paths=...)` to configured
/// `artifact_upload_roots` (or CWD / system temp dir when unset), rejecting traversal, symlinks, and sensitive paths.
pub fn resolve_mcp_upload_path(
    policy: &ArtifactPathPolicy,
    raw_path: &Path,
) -> Result<PathBuf, String> {
    validate_raw_mcp_path("path", raw_path)?;
    let cwd =
        std::env::current_dir().map_err(|e| format!("cannot determine current directory: {e}"))?;
    let raw_roots: Vec<PathBuf> = if policy.upload_roots.is_empty() {
        vec![cwd.clone(), std::env::temp_dir()]
    } else {
        policy.upload_roots.clone()
    };
    let mut canon_roots = Vec::new();
    for r in &raw_roots {
        if let Ok(c) = std::fs::canonicalize(r) {
            if c.is_dir() {
                canon_roots.push(c);
            }
        }
    }
    if canon_roots.is_empty() {
        return Err("no accessible artifact_upload_roots exist".into());
    }

    let candidate = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        cwd.join(raw_path)
    };
    if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink upload path {}",
                candidate.display()
            ));
        }
    }
    let cand_canon = std::fs::canonicalize(&candidate)
        .map_err(|e| format!("cannot resolve upload path {}: {e}", candidate.display()))?;
    if !cand_canon.is_file() {
        return Err(format!(
            "upload path {} is not a regular file",
            cand_canon.display()
        ));
    }
    if !canon_roots.iter().any(|root| cand_canon.starts_with(root)) {
        return Err(format!(
            "upload path {} is outside allowed artifact_upload_roots",
            cand_canon.display()
        ));
    }
    check_not_sensitive_path(&cand_canon, &policy.protected_paths, false)?;
    Ok(cand_canon)
}

pub fn load_agent_auth_key(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let raw = Zeroizing::new(aim_fs::read_private_string(path, 16 * 1024)?);
    let trimmed = raw.trim();
    if trimmed.len() < 16 {
        return Err(format!(
            "agent auth key file {} must contain at least 16 bytes",
            path.display()
        ));
    }
    Ok(Zeroizing::new(trimmed.as_bytes().to_vec()))
}

pub fn load_agent_auth_policy(cfg: &AgentAuthConfig) -> Result<AgentAuthPolicy, String> {
    let mut trusted_agent_keys = BTreeMap::new();
    for (agent, path) in &cfg.trusted_agent_keys {
        trusted_agent_keys.insert(agent.clone(), load_agent_auth_key(path)?);
    }
    let signing_id = cfg
        .agent_signing_id
        .clone()
        .or_else(|| non_empty_env("AIM_AGENT_SIGNING_ID"));
    if let Some(id) = &signing_id {
        let parsed =
            AgentId::parse_full(id).map_err(|e| format!("invalid agent signing ID '{id}': {e}"))?;
        if parsed.to_string() != *id {
            return Err(format!(
                "invalid agent signing ID '{id}': must be canonical HOST:HARNESS:SESSION"
            ));
        }
    }
    let signing_key_file = cfg
        .agent_signing_key_file
        .clone()
        .or_else(|| non_empty_env("AIM_AGENT_SIGNING_KEY_FILE").map(PathBuf::from));
    Ok(AgentAuthPolicy {
        signing_id,
        signing_key_file,
        trusted_agent_keys,
        require_trusted_agent_auth: cfg.require_trusted_agent_auth,
    })
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn canonicalize_json_value(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json_value).collect())
        }
        serde_json::Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json_value(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

fn canonical_payload_without_auth(payload: Option<&serde_json::Value>) -> Result<String, String> {
    let Some(val) = payload else {
        return Ok("{}".to_string());
    };
    let Some(obj) = val.as_object() else {
        return Err("payload must be a JSON object".into());
    };
    let mut stripped = obj.clone();
    stripped.remove(AGENT_AUTH_FIELD);
    let canon = canonicalize_json_value(&serde_json::Value::Object(stripped));
    serde_json::to_string(&canon).map_err(|e| format!("cannot canonicalize payload: {e}"))
}

#[allow(clippy::too_many_arguments)]
fn build_agent_auth_transcript(
    signer_id: &str,
    performative: &str,
    reply_to: Option<u64>,
    to: &[String],
    bound_thread: Option<&str>,
    ts_ms: i64,
    nonce: &str,
    body: &str,
    canonical_payload_json: &str,
    task_category: Option<&str>,
    not_before_ms: Option<i64>,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256 + body.len() + canonical_payload_json.len());
    let push_bytes = |dst: &mut Vec<u8>, bytes: &[u8]| {
        dst.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        dst.extend_from_slice(bytes);
    };
    buf.extend_from_slice(AGENT_AUTH_DOMAIN);
    push_bytes(&mut buf, signer_id.as_bytes());
    push_bytes(&mut buf, performative.as_bytes());
    match reply_to {
        Some(r) => {
            buf.push(1);
            buf.extend_from_slice(&r.to_be_bytes());
        }
        None => {
            buf.push(0);
            buf.extend_from_slice(&0u64.to_be_bytes());
        }
    }
    buf.extend_from_slice(&(to.len() as u32).to_be_bytes());
    for sel in to {
        push_bytes(&mut buf, sel.as_bytes());
    }
    match bound_thread {
        Some(th) => {
            buf.push(1);
            push_bytes(&mut buf, th.as_bytes());
        }
        None => buf.push(0),
    }
    buf.extend_from_slice(&ts_ms.to_be_bytes());
    push_bytes(&mut buf, nonce.as_bytes());
    push_bytes(&mut buf, body.as_bytes());
    push_bytes(&mut buf, canonical_payload_json.as_bytes());
    // Routing metadata that selects the wake spawner / delays delivery must be
    // covered too, or a captured envelope could be resent with other routing.
    match task_category {
        Some(c) => {
            buf.push(1);
            push_bytes(&mut buf, c.as_bytes());
        }
        None => buf.push(0),
    }
    match not_before_ms {
        Some(t) => {
            buf.push(1);
            buf.extend_from_slice(&t.to_be_bytes());
        }
        None => buf.push(0),
    }
    buf
}

fn next_auth_nonce() -> String {
    let mut raw = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    hex_encode(&raw)
}

/// Signs an outgoing `SendRequest` with a per-agent HMAC-SHA384 envelope (`v: 3`) in `payload._aim_auth`.
pub fn sign_send_request(
    req: &mut SendRequest,
    signer_id: &str,
    key: &[u8],
    ts_ms: i64,
) -> Result<(), String> {
    let parsed = AgentId::parse_full(signer_id)
        .map_err(|e| format!("invalid signer_id '{signer_id}': {e}"))?;
    if parsed.to_string() != signer_id {
        return Err(format!(
            "signer_id '{signer_id}' must be canonical HOST:HARNESS:SESSION"
        ));
    }
    let nonce = next_auth_nonce();
    let payload_json = canonical_payload_without_auth(req.payload.as_ref())?;
    let transcript = build_agent_auth_transcript(
        signer_id,
        req.performative.as_str(),
        req.reply_to,
        &req.to,
        req.thread.as_deref(),
        ts_ms,
        &nonce,
        &req.body,
        &payload_json,
        req.task_category.as_deref(),
        req.not_before_ms,
    );
    let mac = hmac_sha384(key, &transcript);
    let auth_obj = serde_json::json!({
        "v": 3,
        "signer": signer_id,
        "ts_ms": ts_ms,
        "bound_thread": req.thread.is_some(),
        "nonce": nonce,
        "mac": hex_encode(&mac),
    });
    let mut map = match req.payload.take() {
        Some(serde_json::Value::Object(m)) => m,
        Some(_) => return Err("SendRequest.payload must be a JSON object".into()),
        None => serde_json::Map::new(),
    };
    map.insert(AGENT_AUTH_FIELD.to_string(), auth_obj);
    req.payload = Some(serde_json::Value::Object(map));
    Ok(())
}

/// Verifies a received `Message`'s per-agent HMAC-SHA384 envelope (`v: 3`) against `expected_signer`
/// and `key`, supporting server-expanded `group:*` routing and bounded nonce replay detection.
pub fn verify_message_agent_auth(
    msg: &Message,
    expected_signer: &str,
    key: &[u8],
    now_ms: i64,
    max_skew_ms: i64,
) -> Result<(), String> {
    if msg.sender != expected_signer {
        return Err("message sender does not match expected signer".into());
    }
    let Some(payload_obj) = msg.payload.as_ref().and_then(|v| v.as_object()) else {
        return Err("message has no _aim_auth payload".into());
    };
    let Some(auth) = payload_obj
        .get(AGENT_AUTH_FIELD)
        .and_then(|v| v.as_object())
    else {
        return Err("message missing _aim_auth envelope".into());
    };
    if auth.get("v").and_then(|v| v.as_u64()) != Some(3) {
        return Err("unsupported _aim_auth version".into());
    }
    let Some(signer) = auth.get("signer").and_then(|v| v.as_str()) else {
        return Err("_aim_auth missing signer".into());
    };
    if signer != expected_signer {
        return Err("_aim_auth signer mismatch".into());
    }
    let Some(ts_ms) = auth.get("ts_ms").and_then(|v| v.as_i64()) else {
        return Err("_aim_auth missing ts_ms".into());
    };
    if max_skew_ms > 0 && now_ms.saturating_sub(ts_ms).abs() > max_skew_ms {
        return Err("_aim_auth timestamp outside allowed skew window".into());
    }
    let Some(bound_thread) = auth.get("bound_thread").and_then(|v| v.as_bool()) else {
        return Err("_aim_auth missing bound_thread".into());
    };
    let Some(nonce) = auth.get("nonce").and_then(|v| v.as_str()) else {
        return Err("_aim_auth missing nonce".into());
    };
    if nonce.is_empty() || nonce.len() > 128 {
        return Err("_aim_auth invalid nonce".into());
    }
    let Some(mac_hex) = auth.get("mac").and_then(|v| v.as_str()) else {
        return Err("_aim_auth missing mac".into());
    };
    let provided_mac =
        decode_hex_48(mac_hex).map_err(|_| "_aim_auth invalid mac hex".to_string())?;

    let payload_json = canonical_payload_without_auth(msg.payload.as_ref())?;
    let transcript = build_agent_auth_transcript(
        signer,
        msg.performative.as_str(),
        msg.reply_to,
        &msg.to,
        bound_thread.then_some(msg.thread.as_str()),
        ts_ms,
        nonce,
        &msg.body,
        &payload_json,
        msg.task_category.as_deref(),
        msg.not_before_ms,
    );
    let expected_mac = hmac_sha384(key, &transcript);
    let matched_transcript = if constant_time_eq(&provided_mac, &expected_mac) {
        transcript
    } else if let Some(group) = msg.assigned_group.as_deref().filter(|_| msg.to.len() == 1) {
        let group_to = [format!("group:{group}")];
        let group_transcript = build_agent_auth_transcript(
            signer,
            msg.performative.as_str(),
            msg.reply_to,
            &group_to,
            bound_thread.then_some(msg.thread.as_str()),
            ts_ms,
            nonce,
            &msg.body,
            &payload_json,
            msg.task_category.as_deref(),
            msg.not_before_ms,
        );
        let group_mac = hmac_sha384(key, &group_transcript);
        if !constant_time_eq(&provided_mac, &group_mac) {
            return Err("_aim_auth HMAC verification failed".into());
        }
        group_transcript
    } else {
        return Err("_aim_auth HMAC verification failed".into());
    };
    let transcript_digest = sha384_hex(&matched_transcript);
    check_and_record_agent_auth_replay(signer, nonce, &msg.msg_id, &transcript_digest)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation_enforces_https_and_no_secrets() {
        assert_eq!(
            normalize_base_url("https://aim.example.internal:11460/aim/")
                .unwrap()
                .as_str(),
            "https://aim.example.internal:11460/aim"
        );
        assert!(normalize_base_url("http://aim.example.internal:11460/aim").is_err());
        assert!(normalize_base_url("https://user:pass@aim.example.internal:11460/aim").is_err());
        assert!(normalize_base_url("https://aim.example.internal:11460/aim?token=abc").is_err());
        assert!(normalize_base_url("https://aim.example.internal:11460/aim#frag").is_err());
    }

    #[test]
    fn config_rejects_embedded_keys_and_unknown_fields() {
        let bad_field = r#"
url = "https://aim.example.internal:11460/aim"
key = "not-even-aim-format"
"#;
        assert!(parse_config_toml(bad_field)
            .unwrap_err()
            .contains("key_file"));

        let bad_token = r#"
url = "https://aim.example.internal:11460/aim"
default_agent = "agy:aim1_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"
"#;
        assert!(parse_config_toml(bad_token).unwrap_err().contains("secret"));

        let bad_unknown = r#"
url = "https://aim.example.internal:11460/aim"
ca_cert = "ca.crt"
key_file = "host.key"
unexpected_option = true
"#;
        assert!(parse_config_toml(bad_unknown).is_err());

        let good = r#"
url = "https://aim.example.internal:11460/aim"
ca_cert = "ca.crt"
key_file = "host.key"
"#;
        let parsed = parse_config_toml(good).unwrap();
        assert_eq!(
            parsed.url.as_deref(),
            Some("https://aim.example.internal:11460/aim")
        );
    }

    #[test]
    fn secret_key_never_prints() {
        let key =
            SecretKey::from_raw(String::from("  aim1_secret_value_1234567890abcdef  \n")).unwrap();
        assert_eq!(format!("{key}"), "[REDACTED]");
        assert_eq!(format!("{key:?}"), "SecretKey([REDACTED])");
        assert_eq!(
            key.bearer_header().as_str(),
            "Bearer aim1_secret_value_1234567890abcdef"
        );
        assert!(SecretKey::from_raw(String::from("   \n")).is_err());
        assert!(SecretKey::from_raw(String::from("a b")).is_err());
    }

    #[test]
    fn trusted_allowlist_validates_entries_and_defaults_fail_closed() {
        let minimal = parse_config_toml(
            r#"
url = "https://aim.example.internal:11460/aim"
"#,
        )
        .unwrap();
        assert!(minimal.trusted_hosts.is_empty());
        assert!(minimal.trusted_agents.is_empty());

        assert!(parse_config_toml(
            r#"
url = "https://aim.example.internal:11460/aim"
trusted_hosts = ["*"]
"#
        )
        .is_err());

        assert!(parse_config_toml(
            r#"
url = "https://aim.example.internal:11460/aim"
trusted_agents = ["macbook:*:worker"]
"#
        )
        .is_err());

        assert!(parse_config_toml(
            r#"
url = "https://aim.example.internal:11460/aim"
trusted_agents = ["codex:worker"]
"#
        )
        .is_err());

        let valid = parse_config_toml(
            r#"
url = "https://aim.example.internal:11460/aim"
trusted_hosts = ["macbook"]
trusted_agents = ["workstation:codex:lead"]
"#,
        )
        .unwrap();
        let resolved = ResolvedConfig {
            url: normalize_base_url(valid.url.as_deref().unwrap()).unwrap(),
            ca_cert: PathBuf::from("ca.crt"),
            key_file: PathBuf::from("host.key"),
            client_cert: None,
            client_key: None,
            crypto_policy: CryptoPolicy::default(),
            default_agent: None,
            caps: Vec::new(),
            timeout_secs: 15,
            trusted_hosts: valid.trusted_hosts,
            trusted_agents: valid.trusted_agents,
        };
        assert_eq!(
            resolved.classify_sender("macbook:codex:peer"),
            PeerTrust::TrustedHost
        );
        assert_eq!(
            resolved.classify_sender("workstation:codex:lead"),
            PeerTrust::TrustedAgent
        );
        assert_eq!(
            resolved.classify_sender("workstation:codex:stranger"),
            PeerTrust::Untrusted
        );
    }
}
