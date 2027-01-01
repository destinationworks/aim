use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime};

use aim_proto::names::{check_name, is_forbidden_unicode, sanitize_display};
use aim_proto::AgentId;
use serde::Deserialize;

use super::config::{BackendKind, DiscoveryPolicy, SessionPolicy};
use super::dispatch::{is_pid_alive, resolve_agentapi_hub_env, SAFE_BASELINE_ENV_VARS};

const MAX_SESSION_JSON_BYTES: usize = 64 * 1024;
const MAX_PBTXT_BYTES: usize = 32 * 1024;
const MAX_AGENTAPI_META_BYTES: usize = 64 * 1024;
const AGENTAPI_META_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_ENTRIES: usize = 1024;
const MAX_AGY_ENTRIES: usize = 16_384;
const MAX_SCAN_BYTES: usize = 4 * 1024 * 1024;
const SCAN_TIME: Duration = Duration::from_secs(25);
const CACHE_TTL: Duration = Duration::from_secs(300);
const UNKNOWN_CACHE_TTL: Duration = Duration::from_secs(20);
const FUTURE_MTIME_SKEW: Duration = Duration::from_secs(5);
const AGY_META_CONCURRENCY: usize = 4;

#[derive(Clone, Copy)]
pub enum Mode<'a> {
    Inspect,
    Live(Option<&'a Path>),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    VerifiedRoot,
    Subagent,
    #[default]
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Stamp {
    identity: (u64, u64),
    modified: SystemTime,
    len: u64,
}

impl Stamp {
    fn read(file: &std::fs::File) -> Option<Self> {
        let meta = file.metadata().ok()?;
        Some(Self {
            identity: aim_fs::identity(file).ok()?,
            modified: meta.modified().ok()?,
            len: meta.len(),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AgyOrigin {
    db_identity: (u64, u64),
    annotation: Stamp,
}

#[derive(Clone, Debug)]
enum Source {
    Claude {
        path: PathBuf,
        pid: u64,
    },
    Agy {
        db: PathBuf,
        annotation: PathBuf,
        origin: AgyOrigin,
        checked: Instant,
    },
    Codex {
        db: PathBuf,
        #[allow(dead_code)]
        id: String,
        #[allow(dead_code)]
        created_at_ms: i64,
    },
}

#[derive(Clone, Debug)]
pub struct DiscoveredSession {
    pub id: String,
    pub agent_id: String,
    pub harness: String,
    pub cwd: Option<PathBuf>,
    pub note: String,
    pub busy: bool,
    pub skip_busy: bool,
    pub policy: SessionPolicy,
    pub classification: Classification,
    pub directory_id: Option<(u64, u64)>,
    pub created_at_ms: Option<i64>,
    source: Source,
}

impl DiscoveredSession {
    pub fn dispatchable(&self) -> bool {
        if self.classification != Classification::VerifiedRoot {
            return false;
        }
        if let Some(path) = &self.cwd {
            if aim_fs::open_local_dir(path).and_then(|d| d.identity()).ok() != self.directory_id {
                return false;
            }
        }
        match &self.source {
            Source::Claude { path, pid } => {
                let Ok(raw) = read_bounded_utf8(path, MAX_SESSION_JSON_BYTES) else {
                    return false;
                };
                let Ok(session) = serde_json::from_str::<ClaudeSessionFile>(&raw) else {
                    return false;
                };
                session.pid == Some(*pid)
                    && is_pid_alive(*pid)
                    && session.kind.as_deref() == Some("interactive")
                    && session.session_id.as_deref() == Some(&self.id)
                    && session.cwd.as_deref().map(Path::new) == self.cwd.as_deref()
                    && (!self.skip_busy || session.status.as_deref() == Some("idle"))
            }
            Source::Agy {
                db,
                annotation,
                origin,
                checked,
            } => {
                checked.elapsed() < CACHE_TTL
                    && trusted_file(db).and_then(|f| aim_fs::identity(&f).ok())
                        == Some(origin.db_identity)
                    && trusted_file(annotation)
                        .and_then(|f| Stamp::read(&f))
                        .as_ref()
                        == Some(&origin.annotation)
            }
            Source::Codex { db, .. } => {
                // `codex queue --resume` safely queues onto busy threads.
                std::fs::symlink_metadata(db).is_ok_and(|m| m.is_file())
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
struct AgyMetadata {
    classification: Classification,
    cwd: Option<PathBuf>,
}

#[derive(Clone, Debug)]
struct Cached {
    origin: AgyOrigin,
    checked: Instant,
    metadata: AgyMetadata,
}

#[derive(Clone, Debug, Default)]
pub struct DiscoveryCache {
    agy_meta: BTreeMap<String, Cached>,
    agy_backend: Option<BackendKind>,
}

fn trusted_file(path: &Path) -> Option<std::fs::File> {
    aim_fs::open_trusted_local_file(path).ok()
}

fn note(harness: &str, title: Option<&str>, share: bool) -> String {
    let generic = format!("aim-wake discovered {harness} session");
    if let Some(title) = title.filter(|s| share && aim_proto::guard::find_secret(s).is_none()) {
        return sanitize_display(&format!("{generic}: {title}"), 240);
    }
    generic
}

#[derive(Debug, Deserialize)]
struct ClaudeSessionFile {
    pid: Option<u64>,
    #[serde(rename = "sessionId")]
    session_id: Option<String>,
    cwd: Option<String>,
    kind: Option<String>,
    entrypoint: Option<String>,
    status: Option<String>,
    name: Option<String>,
    #[serde(rename = "updatedAt")]
    updated_at: Option<i64>,
}

pub fn discover_all(
    policy: &DiscoveryPolicy,
    mode: Mode<'_>,
    reserved: &BTreeSet<String>,
    cache: &mut DiscoveryCache,
) -> Vec<DiscoveredSession> {
    let mut out = Vec::new();
    if !policy.enabled {
        return out;
    }
    let deadline = Instant::now() + SCAN_TIME;
    if policy.claude.enabled {
        out.extend(claude(policy, reserved, deadline));
    }
    if policy.codex.enabled {
        out.extend(codex(policy, reserved, deadline));
    }
    if policy.agy.enabled {
        out.extend(agy(policy, mode, reserved, cache, deadline));
    }
    out
}

pub fn discover_claude_sessions(policy: &DiscoveryPolicy) -> Vec<DiscoveredSession> {
    claude(policy, &BTreeSet::new(), Instant::now() + SCAN_TIME)
}

pub fn discover_codex_sessions(policy: &DiscoveryPolicy) -> Vec<DiscoveredSession> {
    codex(policy, &BTreeSet::new(), Instant::now() + SCAN_TIME)
}

fn claude(
    policy: &DiscoveryPolicy,
    reserved: &BTreeSet<String>,
    deadline: Instant,
) -> Vec<DiscoveredSession> {
    let Some(dir) = policy
        .claude
        .sessions_dir
        .clone()
        .or_else(default_claude_sessions_dir)
    else {
        return Vec::new();
    };
    let Ok(_pin) = aim_fs::open_local_dir(&dir) else {
        return Vec::new();
    };
    if aim_fs::verify_dir_not_writable_by_others(&dir).is_err() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };

    let mut rows: Vec<(i64, DiscoveredSession)> = Vec::new();
    let mut bytes = 0;
    for entry in entries.take(MAX_ENTRIES).flatten() {
        if super::shutdown_requested() || Instant::now() >= deadline || bytes >= MAX_SCAN_BYTES {
            break;
        }
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Some(file) = trusted_file(&path) else {
            continue;
        };
        let Some(raw) = bounded_utf8(file, MAX_SESSION_JSON_BYTES, &mut bytes) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<ClaudeSessionFile>(&raw) else {
            continue;
        };
        if parsed.kind.as_deref() != Some("interactive") {
            continue;
        }
        if !policy.claude.entrypoints.is_empty()
            && !parsed.entrypoint.as_deref().is_some_and(|ep| {
                policy
                    .claude
                    .entrypoints
                    .iter()
                    .any(|allowed| allowed == ep)
            })
        {
            continue;
        }
        let Some(sid) = parsed.session_id.as_deref().filter(|s| !s.is_empty()) else {
            continue;
        };
        if check_name("session ID", sid).is_err() {
            continue;
        }
        let agent_id = format!("claude:{sid}");
        if reserved.contains(&agent_id) || AgentId::validate_identity(&agent_id).is_err() {
            continue;
        }
        let Some(pid) = parsed.pid else {
            continue;
        };
        if !is_pid_alive(pid) {
            continue;
        }

        let Some(path_cwd) = parsed.cwd.as_deref().and_then(validate_existing_safe_dir) else {
            continue;
        };
        let Ok(identity) = aim_fs::open_local_dir(&path_cwd).and_then(|d| d.identity()) else {
            continue;
        };
        let cwd = Some(path_cwd);
        let note = note("claude", parsed.name.as_deref(), policy.share_titles);
        let busy = parsed.status.as_deref() != Some("idle");
        let updated_at = parsed.updated_at.unwrap_or(0);
        let session_policy = policy.to_claude_session_policy(cwd.clone());

        if let Some(i) = rows.iter().position(|(_, s)| s.id == sid) {
            if rows[i].0 >= updated_at {
                continue;
            }
            rows.swap_remove(i);
        }
        rows.push((
            updated_at,
            DiscoveredSession {
                id: sid.to_string(),
                agent_id,
                harness: "claude".to_string(),
                cwd,
                note,
                busy,
                skip_busy: policy.claude.skip_busy,
                policy: session_policy,
                source: Source::Claude { path, pid },
                classification: Classification::VerifiedRoot,
                directory_id: Some(identity),
                created_at_ms: None,
            },
        ));
        rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
        rows.truncate(policy.claude.max_sessions);
    }
    rows.into_iter().map(|(_, s)| s).collect()
}

fn agy(
    policy: &DiscoveryPolicy,
    mode: Mode<'_>,
    reserved: &BTreeSet<String>,
    cache: &mut DiscoveryCache,
    deadline: Instant,
) -> Vec<DiscoveredSession> {
    let Some(conv_dir) = policy
        .agy
        .conversations_dir
        .clone()
        .or_else(default_agy_conversations_dir)
    else {
        return Vec::new();
    };
    let Some(ann_dir) = policy
        .agy
        .annotations_dir
        .clone()
        .or_else(default_agy_annotations_dir)
    else {
        return Vec::new();
    };
    let (Ok(_db_pin), Ok(_ann_pin)) = (
        aim_fs::open_local_dir(&conv_dir),
        aim_fs::open_local_dir(&ann_dir),
    ) else {
        return Vec::new();
    };
    if aim_fs::verify_dir_not_writable_by_others(&conv_dir).is_err()
        || aim_fs::verify_dir_not_writable_by_others(&ann_dir).is_err()
    {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(&conv_dir) else {
        return Vec::new();
    };
    let mut candidates = Vec::new();
    let now = SystemTime::now();
    let limit = policy.agy.max_sessions.saturating_mul(4).min(128);
    let max_age = Duration::from_secs(policy.agy.max_age_secs);
    for entry in entries.take(MAX_AGY_ENTRIES).flatten() {
        if super::shutdown_requested() || Instant::now() >= deadline {
            break;
        }
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("db") {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let agent = format!("agy:{id}");
        if reserved.contains(&agent) || AgentId::validate_identity(&agent).is_err() {
            continue;
        }
        // Pre-filter cheaply via lstat before opening file descriptors across large stores.
        let Ok(db_meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !db_meta.is_file() {
            continue;
        }
        let Ok(raw_db_mod) = db_meta.modified() else {
            continue;
        };
        if is_future_mtime(raw_db_mod, now) {
            continue;
        }
        let wal_path = conv_dir.join(format!("{id}.db-wal"));
        let approx_mod = match std::fs::symlink_metadata(&wal_path) {
            Ok(wm) => {
                if !wm.is_file() {
                    continue;
                }
                let Ok(wmod) = wm.modified() else {
                    continue;
                };
                if is_future_mtime(wmod, now) {
                    continue;
                }
                raw_db_mod.max(wmod)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => raw_db_mod,
            Err(_) => continue,
        };
        let approx_age = now.duration_since(approx_mod).unwrap_or(Duration::ZERO);
        if approx_age > max_age {
            continue;
        }
        let Some(db) = trusted_file(&path).and_then(|f| Stamp::read(&f)) else {
            continue;
        };
        if is_future_mtime(db.modified, now) {
            continue;
        }
        let Some(activity) = effective_db_activity(&wal_path, db.modified, now) else {
            continue;
        };
        let age = now.duration_since(activity).unwrap_or(Duration::ZERO);
        if age > max_age {
            continue;
        }
        let annotation = ann_dir.join(format!("{id}.pbtxt"));
        let Some(ann) = trusted_file(&annotation).and_then(|f| Stamp::read(&f)) else {
            continue;
        };
        if ann.len > MAX_PBTXT_BYTES as u64 || is_future_mtime(ann.modified, now) {
            continue;
        }
        candidates.push((
            std::cmp::Reverse(activity),
            id.to_owned(),
            AgyOrigin {
                db_identity: db.identity,
                annotation: ann,
            },
        ));
        candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        candidates.truncate(limit);
    }

    struct CandidateItem {
        id: String,
        db: PathBuf,
        annotation: PathBuf,
        origin: AgyOrigin,
        raw: String,
        cached: Option<Cached>,
    }

    let mut bytes = 0;
    let backend = policy.agy.backend.unwrap_or(BackendKind::Agentapi);
    // CLI entries have validated working directories. ID-only entries don't.
    if cache
        .agy_backend
        .replace(backend)
        .is_some_and(|old| old != backend)
    {
        cache.agy_meta.clear();
    }
    let previous = std::mem::take(&mut cache.agy_meta);
    let mut items = Vec::with_capacity(candidates.len());
    let mut miss_indices = Vec::new();
    for (_, id, origin) in candidates {
        if super::shutdown_requested() || bytes >= MAX_SCAN_BYTES {
            break;
        }
        let db = conv_dir.join(format!("{id}.db"));
        let annotation = ann_dir.join(format!("{id}.pbtxt"));
        let Some(file) = trusted_file(&annotation) else {
            continue;
        };
        if Stamp::read(&file).as_ref() != Some(&origin.annotation) {
            continue;
        }
        let Some(raw) = bounded_utf8(file, MAX_PBTXT_BYTES, &mut bytes) else {
            continue;
        };
        let cached = match mode {
            Mode::Inspect => Some(Cached {
                origin: origin.clone(),
                checked: Instant::now(),
                metadata: AgyMetadata::default(),
            }),
            Mode::Live(bin) => {
                let hit = previous
                    .get(&id)
                    .filter(|v| v.origin == origin && cache_fresh(v))
                    .cloned();
                if hit.is_none() && bin.is_none() {
                    Some(Cached {
                        origin: origin.clone(),
                        checked: Instant::now(),
                        metadata: AgyMetadata::default(),
                    })
                } else {
                    hit
                }
            }
        };
        let item_idx = items.len();
        if cached.is_none() {
            miss_indices.push(item_idx);
        }
        items.push(CandidateItem {
            id,
            db,
            annotation,
            origin,
            raw,
            cached,
        });
    }

    if let Mode::Live(Some(bin)) = mode {
        if !miss_indices.is_empty() && !super::shutdown_requested() && Instant::now() < deadline {
            let hub = resolve_agentapi_hub_env(deadline);
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let results: Vec<std::sync::Mutex<Option<Cached>>> = (0..miss_indices.len())
                .map(|_| std::sync::Mutex::new(None))
                .collect();
            let workers = AGY_META_CONCURRENCY.min(miss_indices.len());
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| loop {
                        if super::shutdown_requested() || Instant::now() >= deadline {
                            break;
                        }
                        let pos = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if pos >= miss_indices.len() {
                            break;
                        }
                        let item_idx = miss_indices[pos];
                        let item = &items[item_idx];
                        let end = deadline.min(Instant::now() + AGENTAPI_META_TIMEOUT);
                        let metadata = query_agy_metadata(bin, &item.id, end, hub.clone(), backend);
                        if metadata.is_some() || Instant::now() < deadline {
                            let entry = Cached {
                                origin: item.origin.clone(),
                                checked: Instant::now(),
                                metadata: metadata.unwrap_or_default(),
                            };
                            if let Ok(mut slot) = results[pos].lock() {
                                *slot = Some(entry);
                            }
                        }
                    });
                }
            });
            for (pos, item_idx) in miss_indices.into_iter().enumerate() {
                if let Some(entry) = results[pos].lock().ok().and_then(|mut g| g.take()) {
                    items[item_idx].cached = Some(entry);
                }
            }
        }
    }

    let mut out = Vec::new();
    for item in items {
        let Some(cached) = item.cached else {
            continue;
        };
        cache.agy_meta.insert(item.id.clone(), cached.clone());
        let classification = cached.metadata.classification;
        if matches!(mode, Mode::Live(_)) && classification != Classification::VerifiedRoot {
            continue;
        }
        let cwd = cached.metadata.cwd;
        let directory_id = if let Some(path) = &cwd {
            let Ok(identity) = aim_fs::open_local_dir(path).and_then(|d| d.identity()) else {
                continue;
            };
            Some(identity)
        } else {
            None
        };
        let session = DiscoveredSession {
            agent_id: format!("agy:{}", item.id),
            id: item.id,
            harness: "agy".into(),
            note: note(
                "agy",
                parse_title(&item.raw).as_deref(),
                policy.share_titles,
            ),
            busy: false,
            skip_busy: false,
            policy: policy.to_agy_session_policy(cwd.clone()),
            cwd,
            classification,
            directory_id,
            created_at_ms: None,
            source: Source::Agy {
                db: item.db,
                annotation: item.annotation,
                origin: item.origin,
                checked: cached.checked,
            },
        };
        if matches!(mode, Mode::Inspect) || session.dispatchable() {
            out.push(session);
        }
        if out.len() >= policy.agy.max_sessions {
            break;
        }
    }
    out
}

fn cache_fresh(entry: &Cached) -> bool {
    let ttl = match entry.metadata.classification {
        Classification::Unknown => UNKNOWN_CACHE_TTL,
        Classification::VerifiedRoot | Classification::Subagent => CACHE_TTL,
    };
    entry.checked.elapsed() < ttl
}

fn is_future_mtime(modified: SystemTime, now: SystemTime) -> bool {
    modified > now + FUTURE_MTIME_SKEW
}

fn effective_db_activity(
    wal_path: &Path,
    db_modified: SystemTime,
    now: SystemTime,
) -> Option<SystemTime> {
    match std::fs::symlink_metadata(wal_path) {
        Ok(_) => {
            let wal_stamp = trusted_file(wal_path).and_then(|f| Stamp::read(&f))?;
            if is_future_mtime(wal_stamp.modified, now) {
                return None;
            }
            Some(db_modified.max(wal_stamp.modified))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(db_modified),
        Err(_) => None,
    }
}

fn query_agy_metadata(
    bin: &Path,
    id: &str,
    deadline: Instant,
    hub: Option<(String, String)>,
    backend: BackendKind,
) -> Option<AgyMetadata> {
    let mut cmd = Command::new(bin);
    cmd.env_clear();
    for var in SAFE_BASELINE_ENV_VARS {
        if let Some(val) = std::env::var_os(var) {
            cmd.env(var, val);
        }
    }
    if let Some((addr, token)) = hub {
        cmd.env("ANTIGRAVITY_LS_ADDRESS", addr)
            .env("ANTIGRAVITY_CSRF_TOKEN", token);
    }
    cmd.env("ANTIGRAVITY_CONVERSATION_ID", id);
    cmd.args(["get-conversation-metadata", id]);
    let raw = super::process::capture(&mut cmd, deadline, MAX_AGENTAPI_META_BYTES)?;
    parse_metadata(&raw, backend)
}

fn parse_metadata(buf: &[u8], backend: BackendKind) -> Option<AgyMetadata> {
    let val: serde_json::Value = serde_json::from_slice(buf).ok()?;
    if val.get("error").is_some() {
        return None;
    }
    let meta = val
        .pointer("/response/conversationMetadata/metadata")?
        .as_object()?;
    let parent = match meta.get("parentConversationId") {
        Some(v) => v.as_str()?,
        None => "",
    };
    let depth = match meta.get("nestingDepth") {
        Some(v) => v.as_u64()?,
        None if !parent.is_empty() => 1,
        None => return None,
    };
    if depth > 0 || !parent.is_empty() {
        return Some(AgyMetadata {
            classification: Classification::Subagent,
            cwd: None,
        });
    }
    let mut cwd = None;
    for field in ["workspaceUris", "workspaces"] {
        if let Some(list) = meta.get(field) {
            for ws in list.as_array()? {
                let uri = if field == "workspaces" {
                    ws.get("workspaceFolderAbsoluteUri")?
                } else {
                    ws
                };
                let path = parse_safe_local_file_uri(uri.as_str()?)?;
                // agentapi sends to a verified conversation ID. Validate every
                // URI but never probe or enter the conversation's workspace.
                if backend == BackendKind::Agentapi {
                    continue;
                }
                match aim_fs::open_local_dir(&path) {
                    Ok(_) => {
                        cwd.get_or_insert(path);
                    }
                    Err(_) => {
                        if std::fs::symlink_metadata(&path)
                            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                        {
                            continue;
                        }
                        return None;
                    }
                }
            }
        }
    }
    Some(AgyMetadata {
        classification: Classification::VerifiedRoot,
        cwd,
    })
}

fn parse_safe_local_file_uri(uri: &str) -> Option<PathBuf> {
    let parsed = url::Url::parse(uri.trim()).ok()?;
    if parsed.scheme() != "file" {
        return None;
    }
    if let Some(host) = parsed.host_str() {
        if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
            return None;
        }
    }
    let path = parsed.to_file_path().ok()?;
    let text = path.to_str()?;
    validate_safe_dir_syntax(text)
}

#[cfg(test)]
fn file_uri_to_existing_dir(uri: &str) -> Option<PathBuf> {
    let path = parse_safe_local_file_uri(uri)?;
    aim_fs::open_local_dir(&path).ok()?;
    Some(path)
}

fn validate_safe_dir_syntax(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if raw != trimmed
        || trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed
            .chars()
            .any(|c| c.is_control() || is_forbidden_unicode(c))
    {
        return None;
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return None;
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return None;
        }
        #[cfg(windows)]
        if let Component::Prefix(prefix) = comp {
            if matches!(
                prefix.kind(),
                std::path::Prefix::UNC(_, _)
                    | std::path::Prefix::VerbatimUNC(_, _)
                    | std::path::Prefix::DeviceNS(_)
                    | std::path::Prefix::Verbatim(_)
            ) {
                return None;
            }
        }
    }
    Some(path)
}

fn validate_existing_safe_dir(raw: &str) -> Option<PathBuf> {
    let path = validate_safe_dir_syntax(raw)?;
    aim_fs::open_local_dir(&path).ok()?;
    Some(path)
}

fn parse_title(raw: &str) -> Option<String> {
    let mut search_from = 0usize;
    let key_end = loop {
        let rel = raw[search_from..].find("title:")?;
        let idx = search_from + rel;
        let boundary_ok = idx == 0
            || raw[..idx]
                .chars()
                .next_back()
                .is_some_and(|ch| ch.is_ascii_whitespace());
        if boundary_ok {
            break idx + "title:".len();
        }
        search_from = idx + "title:".len();
    };
    let after_key = raw[key_end..].trim_start();
    let quote_stripped = after_key.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = quote_stripped.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => {
                if let Some(next) = chars.next() {
                    match next {
                        'n' => out.push(' '),
                        't' => out.push(' '),
                        '\\' | '"' => out.push(next),
                        other => out.push(other),
                    }
                }
            }
            other => out.push(other),
        }
    }
    let trimmed = out.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn read_bounded_utf8(path: &Path, max_bytes: usize) -> Result<String, ()> {
    bounded_utf8(trusted_file(path).ok_or(())?, max_bytes, &mut 0).ok_or(())
}

fn bounded_utf8(file: std::fs::File, max: usize, bytes: &mut usize) -> Option<String> {
    let mut data = Vec::new();
    let cap = max.min(MAX_SCAN_BYTES.saturating_sub(*bytes));
    file.take(cap as u64 + 1).read_to_end(&mut data).ok()?;
    *bytes += data.len();
    if data.len() > cap {
        return None;
    }
    String::from_utf8(data).ok()
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn default_claude_sessions_dir() -> Option<PathBuf> {
    Some(home_dir()?.join(".claude").join("sessions"))
}

fn default_codex_state_db() -> Option<PathBuf> {
    if let Some(codex_home) = std::env::var_os("CODEX_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(codex_home).join("state_5.sqlite"));
    }
    Some(home_dir()?.join(".codex").join("state_5.sqlite"))
}

fn codex(
    policy: &DiscoveryPolicy,
    reserved: &BTreeSet<String>,
    deadline: Instant,
) -> Vec<DiscoveredSession> {
    use rusqlite::types::Value as SqlValue;
    use rusqlite::{params_from_iter, Connection, OpenFlags};

    let Some(db_path) = policy
        .codex
        .state_db
        .clone()
        .or_else(default_codex_state_db)
    else {
        return Vec::new();
    };
    let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Vec::new();
    };
    let Ok(_pin) = aim_fs::open_local_dir(parent) else {
        return Vec::new();
    };
    if aim_fs::verify_dir_not_writable_by_others(parent).is_err() {
        return Vec::new();
    }
    if !std::fs::symlink_metadata(&db_path).is_ok_and(|m| m.is_file()) {
        return Vec::new();
    }
    let Ok(conn) = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return Vec::new();
    };
    let _ = conn.busy_timeout(Duration::from_secs(2));
    if conn.execute_batch("PRAGMA query_only = ON;").is_err() {
        return Vec::new();
    }

    // Queue delivery uses only the thread ID. Opening even one unrelated
    // workspace can stall the entire scan on a macOS privacy prompt. Keep
    // directory validation and pinning for exec resume.
    let session_template = policy.to_codex_session_policy(None);
    let cwd_column = match session_template.backend {
        Some(BackendKind::CodexQueue) => "NULL",
        _ => "cwd",
    };
    let mut sql = format!(
        "SELECT id, {cwd_column}, title, \
         COALESCE(created_at_ms, created_at * 1000) AS created_ms, \
         COALESCE(updated_at_ms, updated_at * 1000) AS updated_ms \
         FROM threads WHERE archived = 0",
    );
    let mut params: Vec<SqlValue> = Vec::new();

    if let Some(floor) = policy.codex.enabled_from_ms {
        sql.push_str(" AND COALESCE(created_at_ms, created_at * 1000) >= ?");
        params.push(SqlValue::Integer(floor));
    }
    if let Some(max_age_secs) = policy.codex.max_age_secs {
        let now_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .unwrap_or(0);
        let cutoff = now_ms.saturating_sub((max_age_secs as i64).saturating_mul(1000));
        sql.push_str(" AND COALESCE(updated_at_ms, updated_at * 1000) >= ?");
        params.push(SqlValue::Integer(cutoff));
    }
    for (col, values) in [
        ("originator", &policy.codex.originators),
        ("source", &policy.codex.sources),
        ("thread_source", &policy.codex.thread_sources),
    ] {
        if !values.is_empty() {
            let placeholders = std::iter::repeat_n("?", values.len())
                .collect::<Vec<_>>()
                .join(", ");
            sql.push_str(&format!(" AND {col} IN ({placeholders})"));
            for v in values {
                params.push(SqlValue::Text(v.clone()));
            }
        }
    }
    let fetch_limit = policy
        .codex
        .max_sessions
        .saturating_mul(2)
        .clamp(policy.codex.max_sessions, 512) as i64;
    sql.push_str(" ORDER BY COALESCE(updated_at_ms, updated_at * 1000) DESC, id DESC LIMIT ?");
    params.push(SqlValue::Integer(fetch_limit));

    let Ok(mut stmt) = conn.prepare(&sql) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map(params_from_iter(params), |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, Option<String>>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, i64>(3)?,
        ))
    }) else {
        return Vec::new();
    };

    let floor = policy.codex.enabled_from_ms.unwrap_or(0);
    let mut out = Vec::new();
    for row in rows.flatten() {
        if super::shutdown_requested() || Instant::now() >= deadline {
            break;
        }
        let (id, cwd_opt, title_opt, created_ms) = row;
        if check_name("session ID", &id).is_err() {
            continue;
        }
        let agent_id = format!("codex:{id}");
        if reserved.contains(&agent_id) || AgentId::validate_identity(&agent_id).is_err() {
            continue;
        }
        let cwd = cwd_opt.as_deref().and_then(validate_existing_safe_dir);
        let directory_id = cwd
            .as_deref()
            .and_then(|p| aim_fs::open_local_dir(p).and_then(|d| d.identity()).ok());
        let min_created_ms = created_ms.max(floor);
        let note = note(
            "codex",
            title_opt
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty()),
            policy.share_titles,
        );
        let mut session_policy = session_template.clone();
        session_policy.cwd = cwd.clone();
        out.push(DiscoveredSession {
            id: id.clone(),
            agent_id,
            harness: "codex".to_string(),
            cwd,
            note,
            busy: false,
            skip_busy: false,
            policy: session_policy,
            classification: Classification::VerifiedRoot,
            directory_id,
            created_at_ms: Some(min_created_ms),
            source: Source::Codex {
                db: db_path.clone(),
                id,
                created_at_ms: min_created_ms,
            },
        });
        if out.len() >= policy.codex.max_sessions {
            break;
        }
    }
    out
}

fn default_agy_conversations_dir() -> Option<PathBuf> {
    Some(
        home_dir()?
            .join(".gemini")
            .join("antigravity")
            .join("conversations"),
    )
}

fn default_agy_annotations_dir() -> Option<PathBuf> {
    Some(
        home_dir()?
            .join(".gemini")
            .join("antigravity")
            .join("annotations"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wake::config::{AgyDiscoveryPolicy, AllowedPerformative, ClaudeDiscoveryPolicy};
    use tempfile::TempDir;

    #[test]
    fn claude_discovery_filters_liveness_kind_and_respects_max_sessions() {
        let dir = TempDir::new().unwrap();
        let sessions_dir = dir.path().join("sessions");
        let work_dir = dir.path().join("rust-codex");
        std::fs::create_dir_all(&sessions_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();

        let alive_pid = std::process::id();
        let write_sess = |name: &str, content: serde_json::Value| {
            std::fs::write(sessions_dir.join(name), content.to_string()).unwrap();
        };

        // 1. Live interactive busy session (newer)
        write_sess(
            "live_busy.json",
            serde_json::json!({
                "pid": alive_pid,
                "sessionId": "659d18f3-2113-4d9d-a875-5b7afb4d3125",
                "cwd": work_dir,
                "kind": "interactive",
                "entrypoint": "claude-desktop",
                "status": "busy",
                "name": "rust-codex remediation",
                "updatedAt": 2000
            }),
        );
        // 2. Live interactive idle session (older)
        write_sess(
            "live_idle.json",
            serde_json::json!({
                "pid": alive_pid,
                "sessionId": "bab98bbc-96b9-4456-87f4-1fb5220f069d",
                "cwd": work_dir,
                "kind": "interactive",
                "entrypoint": "cli",
                "status": "idle",
                "name": "idle worker",
                "updatedAt": 1000
            }),
        );
        // 3. Dead PID session (must be ignored on Unix)
        #[cfg(unix)]
        write_sess(
            "dead.json",
            serde_json::json!({
                "pid": 999_999_999u64,
                "sessionId": "deaddead-0000-0000-0000-000000000001",
                "cwd": work_dir,
                "kind": "interactive",
                "status": "idle",
                "updatedAt": 9999
            }),
        );
        // 4. Non-interactive session (must be ignored)
        write_sess(
            "subagent.json",
            serde_json::json!({
                "pid": alive_pid,
                "sessionId": "subagent-0000-0000-0000-000000000002",
                "cwd": work_dir,
                "kind": "subagent",
                "status": "idle",
                "updatedAt": 9999
            }),
        );

        let policy = DiscoveryPolicy {
            enabled: true,
            trusted_sender_hosts: vec!["mac".into()],
            allowed_performatives: vec![AllowedPerformative::Request],
            claude: ClaudeDiscoveryPolicy {
                enabled: true,
                sessions_dir: Some(sessions_dir),
                max_sessions: 5,
                ..ClaudeDiscoveryPolicy::default()
            },
            ..DiscoveryPolicy::default()
        };

        let found = discover_claude_sessions(&policy);
        assert_eq!(found.len(), 2);
        assert_eq!(
            found[0].agent_id,
            "claude:659d18f3-2113-4d9d-a875-5b7afb4d3125"
        );
        assert!(found[0].busy);
        assert_eq!(found[0].cwd.as_deref(), Some(work_dir.as_path()));
        assert!(!found[0].note.contains("rust-codex remediation"));
        assert_eq!(
            found[1].agent_id,
            "claude:bab98bbc-96b9-4456-87f4-1fb5220f069d"
        );
        assert!(!found[1].busy);
    }

    #[test]
    fn agy_discovery_requires_pbtxt_parses_title_and_filters_subagents() {
        let dir = TempDir::new().unwrap();
        let conv_dir = dir.path().join("conversations");
        let ann_dir = dir.path().join("annotations");
        let ws_dir = dir.path().join("[project] rust-codex");
        std::fs::create_dir_all(&conv_dir).unwrap();
        std::fs::create_dir_all(&ann_dir).unwrap();
        std::fs::create_dir_all(&ws_dir).unwrap();

        let root_id = "2355300a-5d9a-4ab8-829e-6b4555fdd43f";
        let cli_id = "11111111-1111-1111-1111-111111111111";
        let sub_id = "22222222-2222-2222-2222-222222222222";

        std::fs::write(conv_dir.join(format!("{root_id}.db")), b"db").unwrap();
        std::fs::write(
            ann_dir.join(format!("{root_id}.pbtxt")),
            br#"title:"Unified \"Architecture\" Execution" last_user_view_time:{seconds:1}"#,
        )
        .unwrap();

        // CLI trajectory has .db without .pbtxt -> ignored
        std::fs::write(conv_dir.join(format!("{cli_id}.db")), b"db").unwrap();

        // Subagent has both .db and .pbtxt, filtered out by metadata
        std::fs::write(conv_dir.join(format!("{sub_id}.db")), b"db").unwrap();
        std::fs::write(
            ann_dir.join(format!("{sub_id}.pbtxt")),
            br#"title:"Subagent Run""#,
        )
        .unwrap();

        let mut cache = DiscoveryCache::default();
        for (id, classification) in [
            (root_id, Classification::VerifiedRoot),
            (sub_id, Classification::Subagent),
        ] {
            let db_identity =
                aim_fs::identity(&trusted_file(&conv_dir.join(format!("{id}.db"))).unwrap())
                    .unwrap();
            let annotation =
                Stamp::read(&trusted_file(&ann_dir.join(format!("{id}.pbtxt"))).unwrap()).unwrap();
            cache.agy_meta.insert(
                id.into(),
                Cached {
                    origin: AgyOrigin {
                        db_identity,
                        annotation,
                    },
                    checked: Instant::now(),
                    metadata: AgyMetadata {
                        classification,
                        cwd: Some(ws_dir.clone()),
                    },
                },
            );
        }

        let policy = DiscoveryPolicy {
            enabled: true,
            trusted_sender_hosts: vec!["mac".into()],
            allowed_performatives: vec![AllowedPerformative::Request],
            share_titles: true,
            agy: AgyDiscoveryPolicy {
                enabled: true,
                backend: Some(BackendKind::AgyCli),
                conversations_dir: Some(conv_dir),
                annotations_dir: Some(ann_dir),
                max_sessions: 10,
                max_age_secs: 3600,
                ..AgyDiscoveryPolicy::default()
            },
            ..DiscoveryPolicy::default()
        };

        let found = discover_all(&policy, Mode::Live(None), &BTreeSet::new(), &mut cache);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].agent_id, format!("agy:{root_id}"));
        assert_eq!(found[0].cwd.as_deref(), Some(ws_dir.as_path()));
        assert!(found[0].note.contains("Unified \"Architecture\" Execution"));

        let mut switched_policy = policy.clone();
        switched_policy.agy.backend = None;
        let mut switched_cache = cache.clone();
        // A different backend requires fresh metadata, even inside the TTL.
        assert!(discover_all(
            &switched_policy,
            Mode::Live(None),
            &BTreeSet::new(),
            &mut switched_cache
        )
        .is_empty());

        cache.agy_meta.get_mut(root_id).unwrap().checked = Instant::now() - CACHE_TTL;
        assert!(discover_all(&policy, Mode::Live(None), &BTreeSet::new(), &mut cache).is_empty());
        assert_eq!(
            cache.agy_meta[root_id].metadata.classification,
            Classification::Unknown
        );
        assert!(discover_all(&policy, Mode::Live(None), &BTreeSet::new(), &mut cache).is_empty());
        assert!(
            discover_all(&policy, Mode::Inspect, &BTreeSet::new(), &mut cache)
                .iter()
                .all(|d| !d.dispatchable())
        );

        let ws_uri = url::Url::from_directory_path(&ws_dir).unwrap().to_string();
        assert_eq!(
            file_uri_to_existing_dir(&ws_uri).as_deref(),
            Some(ws_dir.as_path())
        );
    }

    #[test]
    fn discovery_rejects_symlinks_oversized_paths_traversal_and_sanitizes_titles() {
        let dir = TempDir::new().unwrap();
        let sessions_dir = dir.path().join("sessions");
        let conv_dir = dir.path().join("conversations");
        let ann_dir = dir.path().join("annotations");
        let work_dir = dir.path().join("repo");
        std::fs::create_dir_all(&sessions_dir).unwrap();
        std::fs::create_dir_all(&conv_dir).unwrap();
        std::fs::create_dir_all(&ann_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();

        // URI & path safety checks.
        assert_eq!(
            file_uri_to_existing_dir("file://attacker.example/share"),
            None
        );
        let work_path_str = work_dir.to_str().unwrap();
        let localhost_uri = format!(
            "file://localhost/{}",
            work_path_str.trim_start_matches('/').replace('\\', "/")
        );
        assert_eq!(
            file_uri_to_existing_dir(&localhost_uri).as_deref(),
            Some(work_dir.as_path())
        );
        assert_eq!(validate_existing_safe_dir("relative/path"), None);
        assert_eq!(
            validate_existing_safe_dir(&format!("{}/../repo", work_dir.display())),
            None
        );
        assert_eq!(validate_existing_safe_dir("-flag-dir"), None);

        // parse_pbtxt_title ignores subtitle: and extracts real title:, then sanitize_display cleans it.
        let pb_sub = ann_dir.join("sub.pbtxt");
        std::fs::write(
            &pb_sub,
            "subtitle:\"Wrong\"\ntitle:\"Real\\x1b[31m\u{202E} Title\"",
        )
        .unwrap();
        let parsed_title = parse_title(&std::fs::read_to_string(&pb_sub).unwrap()).unwrap();
        let clean = sanitize_display(&parsed_title, 240);
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains('\x1b'));
        assert!(clean.contains("Real"));
        assert!(!clean.contains("Wrong"));

        // Invalid sessionId and oversized Claude files are rejected.
        let alive_pid = std::process::id();
        std::fs::write(
            sessions_dir.join("bad_id.json"),
            serde_json::json!({
                "pid": alive_pid,
                "sessionId": "../escape",
                "cwd": work_dir,
                "kind": "interactive",
                "updatedAt": 100
            })
            .to_string(),
        )
        .unwrap();
        let giant_name = "x".repeat(MAX_SESSION_JSON_BYTES + 1024);
        std::fs::write(
            sessions_dir.join("giant.json"),
            serde_json::json!({
                "pid": alive_pid,
                "sessionId": "33333333-3333-3333-3333-333333333333",
                "cwd": work_dir,
                "kind": "interactive",
                "name": giant_name,
                "updatedAt": 200
            })
            .to_string(),
        )
        .unwrap();

        // Symlinked session/db/pbtxt files are rejected on Unix.
        #[cfg(unix)]
        {
            let real_sess = dir.path().join("real_sess.json");
            std::fs::write(
                &real_sess,
                serde_json::json!({
                    "pid": alive_pid,
                    "sessionId": "44444444-4444-4444-4444-444444444444",
                    "cwd": work_dir,
                    "kind": "interactive",
                    "updatedAt": 300
                })
                .to_string(),
            )
            .unwrap();
            std::os::unix::fs::symlink(&real_sess, sessions_dir.join("sym.json")).unwrap();

            let sym_id = "55555555-5555-5555-5555-555555555555";
            let real_db = dir.path().join("real.db");
            std::fs::write(&real_db, b"db").unwrap();
            std::os::unix::fs::symlink(&real_db, conv_dir.join(format!("{sym_id}.db"))).unwrap();
            std::fs::write(ann_dir.join(format!("{sym_id}.pbtxt")), br#"title:"Sym""#).unwrap();
        }

        // Control chars / BiDi in valid session name get sanitized safely.
        std::fs::write(
            sessions_dir.join("dirty_title.json"),
            serde_json::json!({
                "pid": alive_pid,
                "sessionId": "66666666-6666-6666-6666-666666666666",
                "cwd": work_dir,
                "kind": "interactive",
                "name": "Hello\u{202E}\nWorld",
                "updatedAt": 50
            })
            .to_string(),
        )
        .unwrap();

        let policy = DiscoveryPolicy {
            enabled: true,
            trusted_sender_hosts: vec!["mac".into()],
            allowed_performatives: vec![AllowedPerformative::Request],
            share_titles: true,
            agy: AgyDiscoveryPolicy {
                enabled: true,
                conversations_dir: Some(conv_dir),
                annotations_dir: Some(ann_dir),
                max_sessions: 10,
                max_age_secs: 3600,
                ..AgyDiscoveryPolicy::default()
            },
            claude: ClaudeDiscoveryPolicy {
                enabled: true,
                sessions_dir: Some(sessions_dir),
                max_sessions: 10,
                ..ClaudeDiscoveryPolicy::default()
            },
            ..DiscoveryPolicy::default()
        };

        let found_claude = discover_claude_sessions(&policy);
        assert_eq!(found_claude.len(), 1);
        assert_eq!(
            found_claude[0].agent_id,
            "claude:66666666-6666-6666-6666-666666666666"
        );
        assert!(!found_claude[0].note.contains('\u{202E}'));
        assert!(!found_claude[0].note.contains('\n'));

        let mut cache = DiscoveryCache::default();
        let found_agy = agy(
            &policy,
            Mode::Live(None),
            &BTreeSet::new(),
            &mut cache,
            Instant::now() + SCAN_TIME,
        );
        assert!(found_agy.is_empty());
        assert!(cache.agy_meta.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn query_agy_metadata_handles_valid_subagent_large_output_and_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("workspace");
        std::fs::create_dir_all(&ws).unwrap();
        let ws_uri = url::Url::from_directory_path(&ws).unwrap().to_string();

        let mock = dir.path().join("mock-agentapi");
        let script = format!(
            r#"#!/bin/sh
case "$2" in
  root-ok)
    printf '{{"response":{{"conversationMetadata":{{"metadata":{{"nestingDepth":0,"workspaceUris":["{ws_uri}"]}}}}}}}}'
    ;;
  sub-depth)
    printf '{{"response":{{"conversationMetadata":{{"metadata":{{"nestingDepth":1}}}}}}}}'
    ;;
  sub-parent)
    printf '{{"response":{{"conversationMetadata":{{"metadata":{{"parentConversationId":"root-ok"}}}}}}}}'
    ;;
  large-out)
    pad=$(awk 'BEGIN {{ for (i=0;i<2200;i++) printf "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }}')
    printf '{{"response":{{"conversationMetadata":{{"metadata":{{"nestingDepth":0,"padding":"%s"}}}}}}}}' "$pad"
    ;;
  slow-hang)
    sleep 5
    ;;
  *)
    exit 1
    ;;
esac
"#
        );
        std::fs::write(&mock, script).unwrap();
        std::fs::set_permissions(&mock, std::fs::Permissions::from_mode(0o755)).unwrap();

        let query_agy_metadata_with_timeout = |bin: &Path, id: &str, timeout: Duration| {
            query_agy_metadata(bin, id, Instant::now() + timeout, None, BackendKind::AgyCli)
        };
        let ok = query_agy_metadata_with_timeout(&mock, "root-ok", Duration::from_secs(2)).unwrap();
        assert_eq!(ok.classification, Classification::VerifiedRoot);
        assert_eq!(ok.cwd.as_deref(), Some(ws.as_path()));
        let root = query_agy_metadata(
            &mock,
            "root-ok",
            Instant::now() + Duration::from_secs(2),
            None,
            BackendKind::Agentapi,
        )
        .unwrap();
        assert_eq!(root.classification, Classification::VerifiedRoot);
        assert_eq!(root.cwd, None);

        assert!(
            query_agy_metadata_with_timeout(&mock, "sub-depth", Duration::from_secs(2))
                .unwrap()
                .classification
                == Classification::Subagent
        );
        assert!(
            query_agy_metadata_with_timeout(&mock, "sub-parent", Duration::from_secs(2))
                .unwrap()
                .classification
                == Classification::Subagent
        );

        // >80 KiB output must not deadlock pipe; returns None after draining cleanly.
        assert!(
            query_agy_metadata_with_timeout(&mock, "large-out", Duration::from_secs(2)).is_none()
        );

        // Hung child is killed cleanly within ~timeout without waiting 5s.
        let started = Instant::now();
        assert!(
            query_agy_metadata_with_timeout(&mock, "slow-hang", Duration::from_millis(120))
                .is_none()
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "hung agentapi metadata query took too long: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn unknown_metadata_never_promotes_to_root() {
        use serde_json::json;
        for meta in [
            json!({}),
            json!({"nestingDepth":null}),
            json!({"nestingDepth":-1}),
            json!({"nestingDepth":"0"}),
            json!({"nestingDepth":0.5}),
            json!({"nestingDepth":0,"parentConversationId":false}),
            json!({"nestingDepth":0,"workspaceUris":"bad"}),
            json!({"nestingDepth":0,"workspaceUris":["file://remote/path"]}),
        ] {
            let raw = json!({"response":{"conversationMetadata":{"metadata":meta}}});
            for backend in [BackendKind::AgyCli, BackendKind::Agentapi] {
                assert!(parse_metadata(raw.to_string().as_bytes(), backend).is_none());
            }
        }
        assert!(parse_metadata(b"{}", BackendKind::Agentapi).is_none());
        assert!(parse_metadata(b"not-json", BackendKind::Agentapi).is_none());
    }

    #[test]
    fn reservations_precede_limits_and_live_busy_pid_and_directory_checks() {
        let dir = TempDir::new().unwrap();
        let work = dir.path().join("work");
        std::fs::create_dir(&work).unwrap();
        let policy = crate::wake::config::parse_policy_toml(&format!(
            r#"
[sessions.disabled]
enabled=false
harness="claude"
require_agent_auth=true
[sessions.alias]
enabled=true
harness="claude"
target_id="underlying"
trusted_sender_hosts=["private"]
require_agent_auth=true
allowed_performatives=["REQUEST"]
[discovery]
enabled=true
trusted_sender_hosts=["broader"]
allowed_performatives=["REQUEST"]
[discovery.claude]
enabled=true
max_sessions=1
sessions_dir={:?}
"#,
            dir.path()
        ))
        .unwrap();
        let write = |id: &str, pid: u32, status: &str, ts: i64| {
            std::fs::write(
                dir.path().join(format!("{id}.json")),
                serde_json::json!({
                    "pid":pid,"sessionId":id,"cwd":work,"kind":"interactive","status":status,
                    "name":"private title","updatedAt":ts
                })
                .to_string(),
            )
            .unwrap();
        };
        let pid = std::process::id();
        for (i, id) in ["eligible", "underlying", "disabled", "alias"]
            .iter()
            .enumerate()
        {
            write(id, pid, "idle", i as i64);
        }
        let reserved = crate::wake::reserved_ids(&policy);
        let rows = discover_all(
            &policy.discovery,
            Mode::Inspect,
            &reserved,
            &mut DiscoveryCache::default(),
        );
        assert_eq!(rows.len(), 1);
        let live = &rows[0];
        assert_eq!(live.id, "eligible");
        assert!(!live.note.contains("private title"));
        assert!(live.dispatchable());
        for status in ["busy", "new-status", ""] {
            write("eligible", pid, status, 4);
            assert!(!live.dispatchable());
        }
        write("eligible", 0, "idle", 5);
        assert!(!live.dispatchable());
        write("eligible", pid, "idle", 6);
        std::fs::rename(&work, dir.path().join("old")).unwrap();
        std::fs::create_dir(&work).unwrap();
        assert!(!live.dispatchable());
    }

    #[test]
    fn discovery_scan_caps_candidate_cache_bytes_and_elapsed_time() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        for n in 0..12 {
            std::fs::write(root.join(format!("s{n}.db")), b"db").unwrap();
            std::fs::write(root.join(format!("s{n}.pbtxt")), b"no title").unwrap();
        }
        let policy = DiscoveryPolicy {
            enabled: true,
            agy: AgyDiscoveryPolicy {
                enabled: true,
                max_sessions: 2,
                conversations_dir: Some(root.into()),
                annotations_dir: Some(root.into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut cache = DiscoveryCache::default();
        let reserved = BTreeSet::new();
        assert!(discover_all(&policy, Mode::Live(None), &reserved, &mut cache).is_empty());
        assert_eq!(cache.agy_meta.len(), 8);
        assert!(cache
            .agy_meta
            .values()
            .all(|v| v.metadata.classification == Classification::Unknown));
        assert!(agy(
            &policy,
            Mode::Inspect,
            &reserved,
            &mut cache,
            Instant::now()
        )
        .is_empty());
        assert!(claude(
            &DiscoveryPolicy {
                claude: ClaudeDiscoveryPolicy {
                    sessions_dir: Some(root.into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            &reserved,
            Instant::now()
        )
        .is_empty());
        let file = trusted_file(&root.join("s1.pbtxt")).unwrap();
        let mut used = MAX_SCAN_BYTES - 2;
        assert!(bounded_utf8(file, MAX_PBTXT_BYTES, &mut used).is_none());
        // One extra byte is sufficient to detect overflow.
        assert_eq!(used, MAX_SCAN_BYTES + 1);
    }

    #[test]
    fn agy_rejects_untrusted_files_and_invalidates_changed_source() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("root.db");
        let ann = dir.path().join("root.pbtxt");
        std::fs::write(&db, "db").unwrap();
        std::fs::write(&ann, "no title").unwrap();
        let policy = DiscoveryPolicy {
            enabled: true,
            agy: AgyDiscoveryPolicy {
                enabled: true,
                conversations_dir: Some(dir.path().into()),
                annotations_dir: Some(dir.path().into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let inspect = || {
            discover_all(
                &policy,
                Mode::Inspect,
                &BTreeSet::new(),
                &mut DiscoveryCache::default(),
            )
        };
        assert_eq!(inspect().len(), 1);
        let db_identity = aim_fs::identity(&trusted_file(&db).unwrap()).unwrap();
        let annotation = Stamp::read(&trusted_file(&ann).unwrap()).unwrap();
        let mut cache = DiscoveryCache::default();
        cache.agy_meta.insert(
            "root".into(),
            Cached {
                origin: AgyOrigin {
                    db_identity,
                    annotation,
                },
                checked: Instant::now(),
                metadata: AgyMetadata {
                    classification: Classification::VerifiedRoot,
                    cwd: None,
                },
            },
        );
        std::fs::write(&ann, "changed annotation").unwrap();
        assert!(discover_all(&policy, Mode::Live(None), &BTreeSet::new(), &mut cache).is_empty());
        for path in [&db, &ann] {
            let other = dir.path().join("link");
            std::fs::hard_link(path, &other).unwrap();
            assert!(inspect().is_empty());
            std::fs::remove_file(other).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o622)).unwrap();
                assert!(inspect().is_empty());
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        let file = std::fs::OpenOptions::new().write(true).open(&db).unwrap();
        file.set_modified(SystemTime::now() + Duration::from_secs(86400))
            .unwrap();
        assert!(inspect().is_empty());
    }

    #[test]
    fn agy_in_place_db_write_preserves_cache_and_dispatchable_while_inode_swap_invalidates() {
        let dir = TempDir::new().unwrap();
        let conv_dir = dir.path().join("conversations");
        let ann_dir = dir.path().join("annotations");
        std::fs::create_dir_all(&conv_dir).unwrap();
        std::fs::create_dir_all(&ann_dir).unwrap();

        let id = "11111111-1111-1111-1111-111111111111";
        let db = conv_dir.join(format!("{id}.db"));
        let ann = ann_dir.join(format!("{id}.pbtxt"));
        std::fs::write(&db, b"initial").unwrap();
        std::fs::write(&ann, br#"title:"Active""#).unwrap();

        let db_identity = aim_fs::identity(&trusted_file(&db).unwrap()).unwrap();
        let annotation = Stamp::read(&trusted_file(&ann).unwrap()).unwrap();
        let mut cache = DiscoveryCache::default();
        cache.agy_meta.insert(
            id.into(),
            Cached {
                origin: AgyOrigin {
                    db_identity,
                    annotation,
                },
                checked: Instant::now(),
                metadata: AgyMetadata {
                    classification: Classification::VerifiedRoot,
                    cwd: None,
                },
            },
        );

        let policy = DiscoveryPolicy {
            enabled: true,
            trusted_sender_hosts: vec!["host-a".into()],
            allowed_performatives: vec![AllowedPerformative::Request],
            agy: AgyDiscoveryPolicy {
                enabled: true,
                conversations_dir: Some(conv_dir),
                annotations_dir: Some(ann_dir),
                max_sessions: 4,
                max_age_secs: 3600,
                ..Default::default()
            },
            ..Default::default()
        };

        let found = discover_all(&policy, Mode::Live(None), &BTreeSet::new(), &mut cache);
        assert_eq!(found.len(), 1);
        assert!(found[0].dispatchable());

        // Appending to .db in place keeps the same file identity and stays dispatchable & cached.
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&db).unwrap();
            f.write_all(b"-more-sqlite-pages").unwrap();
        }
        assert!(found[0].dispatchable());
        let found2 = discover_all(&policy, Mode::Live(None), &BTreeSet::new(), &mut cache);
        assert_eq!(found2.len(), 1);
        assert!(found2[0].dispatchable());

        // Replacing .db with a new inode invalidates dispatchable() and cache hit.
        let replacement = dir.path().join("replacement.db");
        std::fs::write(&replacement, b"replaced").unwrap();
        std::fs::rename(&replacement, &db).unwrap();
        assert!(!found2[0].dispatchable());
        assert!(discover_all(&policy, Mode::Live(None), &BTreeSet::new(), &mut cache).is_empty());
    }

    #[test]
    fn agy_wal_mtime_revives_older_db_and_ranks_ahead_of_older_sessions() {
        let dir = TempDir::new().unwrap();
        let conv_dir = dir.path().join("conversations");
        let ann_dir = dir.path().join("annotations");
        std::fs::create_dir_all(&conv_dir).unwrap();
        std::fs::create_dir_all(&ann_dir).unwrap();

        let wal_id = "22222222-2222-2222-2222-222222222222";
        let newer_db_id = "33333333-3333-3333-3333-333333333333";

        let now = SystemTime::now();
        let old_db_time = now - Duration::from_secs(7200);
        let mid_db_time = now - Duration::from_secs(600);

        let wal_db = conv_dir.join(format!("{wal_id}.db"));
        let wal_file = conv_dir.join(format!("{wal_id}.db-wal"));
        std::fs::write(&wal_db, b"old-db").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&wal_db)
            .unwrap()
            .set_modified(old_db_time)
            .unwrap();
        std::fs::write(&wal_file, b"fresh-wal").unwrap();
        std::fs::write(ann_dir.join(format!("{wal_id}.pbtxt")), br#"title:"WAL""#).unwrap();

        let newer_db = conv_dir.join(format!("{newer_db_id}.db"));
        std::fs::write(&newer_db, b"mid-db").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&newer_db)
            .unwrap()
            .set_modified(mid_db_time)
            .unwrap();
        std::fs::write(
            ann_dir.join(format!("{newer_db_id}.pbtxt")),
            br#"title:"Mid""#,
        )
        .unwrap();

        let policy = DiscoveryPolicy {
            enabled: true,
            agy: AgyDiscoveryPolicy {
                enabled: true,
                conversations_dir: Some(conv_dir),
                annotations_dir: Some(ann_dir),
                max_sessions: 4,
                max_age_secs: 1800,
                ..Default::default()
            },
            ..Default::default()
        };

        let found = discover_all(
            &policy,
            Mode::Inspect,
            &BTreeSet::new(),
            &mut DiscoveryCache::default(),
        );
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].id, wal_id);
        assert_eq!(found[1].id, newer_db_id);
    }

    #[test]
    fn agentapi_checks_all_workspace_uris_without_using_them_as_directories() {
        use serde_json::json;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("metadata-only");
        std::fs::write(&path, b"not a directory").unwrap();
        let uri = url::Url::from_file_path(&path).unwrap().to_string();
        let mut data = json!({"response":{"conversationMetadata":{"metadata":{
            "nestingDepth":0,
            "workspaceUris":[uri],
            "workspaces":[{"workspaceFolderAbsoluteUri":uri}]
        }}}});
        let parse = |data: &serde_json::Value| {
            parse_metadata(data.to_string().as_bytes(), BackendKind::Agentapi)
        };
        let root = parse(&data).unwrap();
        assert_eq!(root.classification, Classification::VerifiedRoot);
        assert!(root.cwd.is_none());
        assert!(parse_metadata(data.to_string().as_bytes(), BackendKind::AgyCli).is_none());
        let meta = &mut data["response"]["conversationMetadata"]["metadata"];
        meta["workspaces"][0]["workspaceFolderAbsoluteUri"] = json!("file://remote/path");
        assert!(parse(&data).is_none());
    }

    #[test]
    fn parse_metadata_tolerates_deleted_local_workspace_while_rejecting_unsafe_uris() {
        use serde_json::json;
        let dir = TempDir::new().unwrap();
        let existing_ws = dir.path().join("existing-repo");
        std::fs::create_dir(&existing_ws).unwrap();
        let deleted_ws = dir.path().join("deleted-worktree");
        let file_ws = dir.path().join("not-a-dir");
        std::fs::write(&file_ws, b"file").unwrap();

        let deleted_uri = url::Url::from_directory_path(&deleted_ws)
            .unwrap()
            .to_string();
        let existing_uri = url::Url::from_directory_path(&existing_ws)
            .unwrap()
            .to_string();
        let file_uri = url::Url::from_file_path(&file_ws).unwrap().to_string();

        // Deleted first workspace falls back to existing second workspace.
        let both = json!({
            "response": {"conversationMetadata": {"metadata": {
                "nestingDepth": 0,
                "workspaceUris": [deleted_uri, existing_uri]
            }}}
        });
        let parsed = parse_metadata(both.to_string().as_bytes(), BackendKind::AgyCli).unwrap();
        assert_eq!(parsed.classification, Classification::VerifiedRoot);
        assert_eq!(parsed.cwd.as_deref(), Some(existing_ws.as_path()));

        // Only deleted workspace still classifies as VerifiedRoot with cwd=None.
        let only_deleted = json!({
            "response": {"conversationMetadata": {"metadata": {
                "nestingDepth": 0,
                "workspaces": [{"workspaceFolderAbsoluteUri": deleted_uri}]
            }}}
        });
        let parsed_del =
            parse_metadata(only_deleted.to_string().as_bytes(), BackendKind::AgyCli).unwrap();
        assert_eq!(parsed_del.classification, Classification::VerifiedRoot);
        assert_eq!(parsed_del.cwd, None);

        // Regular file (non-directory) or remote host still fails closed.
        let file_meta = json!({
            "response": {"conversationMetadata": {"metadata": {
                "nestingDepth": 0,
                "workspaceUris": [file_uri]
            }}}
        });
        assert!(parse_metadata(file_meta.to_string().as_bytes(), BackendKind::AgyCli).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn query_agy_metadata_sets_conversation_id_and_preserves_cached_hits_across_deadline() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let conv_dir = dir.path().join("conversations");
        let ann_dir = dir.path().join("annotations");
        std::fs::create_dir_all(&conv_dir).unwrap();
        std::fs::create_dir_all(&ann_dir).unwrap();

        let hit_id = "44444444-4444-4444-4444-444444444444";
        let slow_id = "55555555-5555-5555-5555-555555555555";
        for id in [hit_id, slow_id] {
            std::fs::write(conv_dir.join(format!("{id}.db")), b"db").unwrap();
            std::fs::write(ann_dir.join(format!("{id}.pbtxt")), br#"title:"Test""#).unwrap();
        }

        let mock = dir.path().join("mock-agentapi");
        let script = format!(
            r#"#!/bin/sh
if [ "$ANTIGRAVITY_CONVERSATION_ID" != "$2" ]; then
  exit 2
fi
case "$2" in
  {hit_id})
    printf '{{"response":{{"conversationMetadata":{{"metadata":{{"nestingDepth":0}}}}}}}}'
    ;;
  {slow_id})
    sleep 2
    printf '{{"response":{{"conversationMetadata":{{"metadata":{{"nestingDepth":0}}}}}}}}'
    ;;
  *)
    exit 1
    ;;
esac
"#
        );
        std::fs::write(&mock, script).unwrap();
        std::fs::set_permissions(&mock, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(
            query_agy_metadata(
                &mock,
                hit_id,
                Instant::now() + Duration::from_secs(2),
                None,
                BackendKind::Agentapi
            )
            .unwrap()
            .classification,
            Classification::VerifiedRoot
        );

        let db_identity =
            aim_fs::identity(&trusted_file(&conv_dir.join(format!("{hit_id}.db"))).unwrap())
                .unwrap();
        let annotation =
            Stamp::read(&trusted_file(&ann_dir.join(format!("{hit_id}.pbtxt"))).unwrap()).unwrap();
        let mut cache = DiscoveryCache::default();
        cache.agy_meta.insert(
            hit_id.into(),
            Cached {
                origin: AgyOrigin {
                    db_identity,
                    annotation,
                },
                checked: Instant::now(),
                metadata: AgyMetadata {
                    classification: Classification::VerifiedRoot,
                    cwd: None,
                },
            },
        );

        let policy = DiscoveryPolicy {
            enabled: true,
            agy: AgyDiscoveryPolicy {
                enabled: true,
                conversations_dir: Some(conv_dir),
                annotations_dir: Some(ann_dir),
                max_sessions: 4,
                max_age_secs: 3600,
                ..Default::default()
            },
            ..Default::default()
        };

        // Even when a slow miss exhausts the scan deadline, unexpired cache hit is preserved and returned.
        let found = agy(
            &policy,
            Mode::Live(Some(&mock)),
            &BTreeSet::new(),
            &mut cache,
            Instant::now() + Duration::from_millis(150),
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, hit_id);
        assert!(cache.agy_meta.contains_key(hit_id));
        assert!(!cache.agy_meta.contains_key(slow_id));
    }

    #[test]
    fn agy_tolerates_small_concurrent_mtime_skew_and_expires_unknown_cache_early() {
        let dir = TempDir::new().unwrap();
        let conv_dir = dir.path().join("conversations");
        let ann_dir = dir.path().join("annotations");
        std::fs::create_dir_all(&conv_dir).unwrap();
        std::fs::create_dir_all(&ann_dir).unwrap();

        let id = "66666666-6666-6666-6666-666666666666";
        let db = conv_dir.join(format!("{id}.db"));
        let wal = conv_dir.join(format!("{id}.db-wal"));
        let ann = ann_dir.join(format!("{id}.pbtxt"));
        std::fs::write(&db, b"db").unwrap();
        std::fs::write(&wal, b"wal").unwrap();
        std::fs::write(&ann, br#"title:"Active""#).unwrap();

        // Simulate concurrent write bumping .db-wal slightly after `now` was sampled.
        let slightly_ahead = SystemTime::now() + Duration::from_secs(1);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&wal)
            .unwrap()
            .set_modified(slightly_ahead)
            .unwrap();

        let policy = DiscoveryPolicy {
            enabled: true,
            agy: AgyDiscoveryPolicy {
                enabled: true,
                conversations_dir: Some(conv_dir.clone()),
                annotations_dir: Some(ann_dir.clone()),
                max_sessions: 4,
                max_age_secs: 3600,
                ..Default::default()
            },
            ..Default::default()
        };

        let found_inspect = discover_all(
            &policy,
            Mode::Inspect,
            &BTreeSet::new(),
            &mut DiscoveryCache::default(),
        );
        assert_eq!(found_inspect.len(), 1);
        assert_eq!(found_inspect[0].id, id);

        // Far-future .db-wal is still rejected fail-closed.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&wal)
            .unwrap()
            .set_modified(SystemTime::now() + Duration::from_secs(86400))
            .unwrap();
        assert!(discover_all(
            &policy,
            Mode::Inspect,
            &BTreeSet::new(),
            &mut DiscoveryCache::default(),
        )
        .is_empty());

        // Check Unknown cache TTL vs VerifiedRoot cache TTL directly via cache_fresh().
        let db_identity = aim_fs::identity(&trusted_file(&db).unwrap()).unwrap();
        let annotation = Stamp::read(&trusted_file(&ann).unwrap()).unwrap();
        let origin = AgyOrigin {
            db_identity,
            annotation,
        };
        let expired_unknown = Cached {
            origin: origin.clone(),
            checked: Instant::now() - UNKNOWN_CACHE_TTL - Duration::from_secs(1),
            metadata: AgyMetadata {
                classification: Classification::Unknown,
                cwd: None,
            },
        };
        assert!(!cache_fresh(&expired_unknown));

        let still_fresh_root = Cached {
            origin,
            checked: Instant::now() - UNKNOWN_CACHE_TTL - Duration::from_secs(1),
            metadata: AgyMetadata {
                classification: Classification::VerifiedRoot,
                cwd: None,
            },
        };
        assert!(cache_fresh(&still_fresh_root));
    }

    #[test]
    fn claude_discovery_filters_entrypoints_when_configured() {
        let dir = TempDir::new().unwrap();
        let sessions_dir = dir.path().join("sessions");
        let work_dir = dir.path().join("work");
        std::fs::create_dir_all(&sessions_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();
        let pid = std::process::id();
        std::fs::write(
            sessions_dir.join("desktop.json"),
            serde_json::json!({
                "pid": pid,
                "sessionId": "11111111-1111-1111-1111-111111111111",
                "cwd": work_dir,
                "kind": "interactive",
                "entrypoint": "claude-desktop",
                "status": "idle",
                "updatedAt": 2000
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            sessions_dir.join("cli.json"),
            serde_json::json!({
                "pid": pid,
                "sessionId": "22222222-2222-2222-2222-222222222222",
                "cwd": work_dir,
                "kind": "interactive",
                "entrypoint": "cli",
                "status": "idle",
                "updatedAt": 1000
            })
            .to_string(),
        )
        .unwrap();
        let mut policy = DiscoveryPolicy {
            enabled: true,
            trusted_sender_hosts: vec!["mac".into()],
            allowed_performatives: vec![AllowedPerformative::Request],
            claude: ClaudeDiscoveryPolicy {
                enabled: true,
                sessions_dir: Some(sessions_dir),
                ..ClaudeDiscoveryPolicy::default()
            },
            ..DiscoveryPolicy::default()
        };
        assert_eq!(discover_claude_sessions(&policy).len(), 2);
        policy.claude.entrypoints = vec!["cli".into()];
        let filtered = discover_claude_sessions(&policy);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, "22222222-2222-2222-2222-222222222222");
    }

    #[test]
    fn codex_discovery_filters_sqlite_schema_missing_cwd_and_symlinks() {
        use crate::wake::config::CodexDiscoveryPolicy;
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("state_5.sqlite");
        let work_dir = dir.path().join("repo");
        std::fs::create_dir_all(&work_dir).unwrap();
        let now_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let floor_ms = now_ms - 60_000;

        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE threads (
                id TEXT PRIMARY KEY,
                rollout_path TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                source TEXT NOT NULL,
                model_provider TEXT NOT NULL,
                cwd TEXT NOT NULL,
                title TEXT NOT NULL,
                sandbox_policy TEXT NOT NULL,
                approval_mode TEXT NOT NULL,
                archived INTEGER NOT NULL DEFAULT 0,
                created_at_ms INTEGER,
                updated_at_ms INTEGER,
                thread_source TEXT,
                originator TEXT
            );",
        )
        .unwrap();
        let insert = |id: &str,
                      cwd: &str,
                      title: &str,
                      created_ms: i64,
                      updated_ms: i64,
                      archived: i64,
                      originator: &str,
                      source: &str,
                      thread_source: &str| {
            conn.execute(
                "INSERT INTO threads (id, rollout_path, created_at, updated_at, source, model_provider, cwd, title, sandbox_policy, approval_mode, archived, created_at_ms, updated_at_ms, thread_source, originator)
                 VALUES (?1, '', ?2, ?3, ?4, 'openai', ?5, ?6, '', '', ?7, ?8, ?9, ?10, ?11)",
                rusqlite::params![
                    id,
                    created_ms / 1000,
                    updated_ms / 1000,
                    source,
                    cwd,
                    title,
                    archived,
                    created_ms,
                    updated_ms,
                    thread_source,
                    originator
                ],
            )
            .unwrap();
        };
        let valid_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        let missing_cwd_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        let reserved_id = "cccccccc-cccc-cccc-cccc-cccccccccccc";
        insert(
            valid_id,
            work_dir.to_str().unwrap(),
            "Secret Thread Title",
            now_ms - 10_000,
            now_ms - 1_000,
            0,
            "Codex Desktop",
            "vscode",
            "user",
        );
        insert(
            missing_cwd_id,
            dir.path().join("deleted-dir").to_str().unwrap(),
            "Missing CWD",
            now_ms - 20_000,
            now_ms - 2_000,
            0,
            "Codex Desktop",
            "vscode",
            "agent_created_thread",
        );
        insert(
            reserved_id,
            work_dir.to_str().unwrap(),
            "Reserved",
            now_ms - 5_000,
            now_ms - 500,
            0,
            "Codex Desktop",
            "vscode",
            "user",
        );
        // Archived, pre-floor, wrong originator, and invalid name must all be skipped.
        insert(
            "dddddddd-dddd-dddd-dddd-dddddddddddd",
            work_dir.to_str().unwrap(),
            "Archived",
            now_ms - 5_000,
            now_ms - 500,
            1,
            "Codex Desktop",
            "vscode",
            "user",
        );
        insert(
            "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
            work_dir.to_str().unwrap(),
            "Old",
            floor_ms - 10_000,
            now_ms - 500,
            0,
            "Codex Desktop",
            "vscode",
            "user",
        );
        insert(
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
            work_dir.to_str().unwrap(),
            "CLI",
            now_ms - 5_000,
            now_ms - 500,
            0,
            "codex-cli",
            "cli",
            "user",
        );
        insert(
            "bad id with spaces",
            work_dir.to_str().unwrap(),
            "BadID",
            now_ms - 5_000,
            now_ms - 500,
            0,
            "Codex Desktop",
            "vscode",
            "user",
        );
        drop(conn);

        let mut policy = DiscoveryPolicy {
            enabled: true,
            trusted_sender_hosts: vec!["mac".into()],
            allowed_performatives: vec![AllowedPerformative::Request],
            codex: CodexDiscoveryPolicy {
                enabled: true,
                state_db: Some(db_path.clone()),
                enabled_from_ms: Some(floor_ms),
                max_age_secs: Some(3600),
                ..CodexDiscoveryPolicy::default()
            },
            ..DiscoveryPolicy::default()
        };
        let reserved = BTreeSet::from([format!("codex:{reserved_id}")]);
        let found = codex(&policy, &reserved, Instant::now() + Duration::from_secs(5));
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].agent_id, format!("codex:{valid_id}"));
        assert!(found[0].cwd.is_none());
        assert!(found[0].policy.cwd.is_none());
        assert!(found[0].directory_id.is_none());
        assert!(!found[0].note.contains("Secret Thread Title"));
        assert!(!found[0].busy && !found[0].skip_busy);
        assert!(found[0].dispatchable());
        assert_eq!(found[0].created_at_ms, Some(now_ms - 10_000));
        assert_eq!(found[1].agent_id, format!("codex:{missing_cwd_id}"));
        assert_eq!(found[1].cwd, None);
        assert!(found[1].dispatchable());

        policy.codex.backend = Some(BackendKind::CodexCli);
        let cli = codex(&policy, &reserved, Instant::now() + Duration::from_secs(5));
        assert_eq!(cli[0].cwd.as_deref(), Some(work_dir.as_path()));
        assert_eq!(cli[0].policy.cwd, cli[0].cwd);
        assert!(cli[0].directory_id.is_some());
        assert!(cli[0].dispatchable());

        // A queue scan must not even require the cwd column.
        rusqlite::Connection::open(&db_path)
            .unwrap()
            .execute_batch("ALTER TABLE threads RENAME COLUMN cwd TO unused_cwd")
            .unwrap();
        policy.codex.backend = Some(BackendKind::CodexQueue);
        policy.share_titles = true;
        let titled = codex(&policy, &reserved, Instant::now() + Duration::from_secs(5));
        assert_eq!(titled.len(), 2);
        assert!(titled[0].dispatchable());
        assert!(titled[0].note.contains("Secret Thread Title"));

        #[cfg(unix)]
        {
            let link_path = dir.path().join("link.sqlite");
            std::os::unix::fs::symlink(&db_path, &link_path).unwrap();
            policy.codex.state_db = Some(link_path);
            assert!(discover_codex_sessions(&policy).is_empty());
        }
    }
}
