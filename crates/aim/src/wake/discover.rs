use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime};

use aim_proto::names::{check_name, is_forbidden_unicode, sanitize_display};
use aim_proto::AgentId;
use serde::Deserialize;

use super::config::{DiscoveryPolicy, SessionPolicy};
use super::dispatch::{is_pid_alive, resolve_agentapi_hub_env, SAFE_BASELINE_ENV_VARS};

const MAX_SESSION_JSON_BYTES: usize = 64 * 1024;
const MAX_PBTXT_BYTES: usize = 32 * 1024;
const MAX_AGENTAPI_META_BYTES: usize = 64 * 1024;
const AGENTAPI_META_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_ENTRIES: usize = 1024;
const MAX_SCAN_BYTES: usize = 4 * 1024 * 1024;
const SCAN_TIME: Duration = Duration::from_secs(4);
const CACHE_TTL: Duration = Duration::from_secs(60);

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

#[derive(Clone, Debug)]
enum Source {
    Claude {
        path: PathBuf,
        pid: u64,
    },
    Agy {
        db: PathBuf,
        annotation: PathBuf,
        origin: [Stamp; 2],
        checked: Instant,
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
                    && [db, annotation]
                        .into_iter()
                        .zip(origin)
                        .all(|(path, stamp)| {
                            trusted_file(path).and_then(|f| Stamp::read(&f)).as_ref() == Some(stamp)
                        })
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
    origin: [Stamp; 2],
    checked: Instant,
    metadata: AgyMetadata,
}

#[derive(Clone, Debug, Default)]
pub struct DiscoveryCache {
    agy_meta: BTreeMap<String, Cached>,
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
    if policy.agy.enabled {
        out.extend(agy(policy, mode, reserved, cache, deadline));
    }
    out
}

pub fn discover_claude_sessions(policy: &DiscoveryPolicy) -> Vec<DiscoveredSession> {
    claude(policy, &BTreeSet::new(), Instant::now() + SCAN_TIME)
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
    let limit = policy.agy.max_sessions.saturating_mul(2).min(128);
    for entry in entries.take(MAX_ENTRIES).flatten() {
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
        let Some(db) = trusted_file(&path).and_then(|f| Stamp::read(&f)) else {
            continue;
        };
        let Ok(age) = now.duration_since(db.modified) else {
            continue;
        };
        if age > Duration::from_secs(policy.agy.max_age_secs) {
            continue;
        }
        let annotation = ann_dir.join(format!("{id}.pbtxt"));
        let Some(ann) = trusted_file(&annotation).and_then(|f| Stamp::read(&f)) else {
            continue;
        };
        if ann.len > MAX_PBTXT_BYTES as u64 || ann.modified > now {
            continue;
        }
        candidates.push((std::cmp::Reverse(db.modified), id.to_owned(), [db, ann]));
        candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        candidates.truncate(limit);
    }
    let mut out = Vec::new();
    let mut bytes = 0;
    let previous = std::mem::take(&mut cache.agy_meta);
    for (_, id, origin) in candidates {
        if super::shutdown_requested() || Instant::now() >= deadline || bytes >= MAX_SCAN_BYTES {
            break;
        }
        let db = conv_dir.join(format!("{id}.db"));
        let annotation = ann_dir.join(format!("{id}.pbtxt"));
        let Some(file) = trusted_file(&annotation) else {
            continue;
        };
        if Stamp::read(&file).as_ref() != Some(&origin[1]) {
            continue;
        }
        let Some(raw) = bounded_utf8(file, MAX_PBTXT_BYTES, &mut bytes) else {
            continue;
        };
        let cached = match mode {
            Mode::Inspect => Cached {
                origin: origin.clone(),
                checked: Instant::now(),
                metadata: AgyMetadata::default(),
            },
            Mode::Live(bin) => {
                let hit = previous
                    .get(&id)
                    .filter(|v| v.origin == origin && v.checked.elapsed() < CACHE_TTL);
                let item = hit.cloned().unwrap_or_else(|| Cached {
                    origin: origin.clone(),
                    checked: Instant::now(),
                    metadata: bin
                        .and_then(|p| {
                            let end = deadline.min(Instant::now() + AGENTAPI_META_TIMEOUT);
                            query_agy_metadata(p, &id, end, resolve_agentapi_hub_env(end))
                        })
                        .unwrap_or_default(),
                });
                cache.agy_meta.insert(id.clone(), item.clone());
                item
            }
        };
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
            agent_id: format!("agy:{id}"),
            id,
            harness: "agy".into(),
            note: note("agy", parse_title(&raw).as_deref(), policy.share_titles),
            busy: false,
            skip_busy: false,
            policy: policy.to_agy_session_policy(cwd.clone()),
            cwd,
            classification,
            directory_id,
            source: Source::Agy {
                db,
                annotation,
                origin,
                checked: cached.checked,
            },
        };
        if matches!(mode, Mode::Inspect) || session.dispatchable() {
            out.push(session)
        }
        if out.len() >= policy.agy.max_sessions {
            break;
        }
    }
    out
}

fn query_agy_metadata(
    bin: &Path,
    id: &str,
    deadline: Instant,
    hub: Option<(String, String)>,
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
    cmd.args(["get-conversation-metadata", id]);
    parse_metadata(&super::process::capture(
        &mut cmd,
        deadline,
        MAX_AGENTAPI_META_BYTES,
    )?)
}

fn parse_metadata(buf: &[u8]) -> Option<AgyMetadata> {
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
                let path = file_uri_to_existing_dir(uri.as_str()?)?;
                cwd.get_or_insert(path);
            }
        }
    }
    Some(AgyMetadata {
        classification: Classification::VerifiedRoot,
        cwd,
    })
}

fn file_uri_to_existing_dir(uri: &str) -> Option<PathBuf> {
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
    validate_existing_safe_dir(text)
}

fn validate_existing_safe_dir(raw: &str) -> Option<PathBuf> {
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
            let origin = [
                conv_dir.join(format!("{id}.db")),
                ann_dir.join(format!("{id}.pbtxt")),
            ]
            .map(|p| Stamp::read(&trusted_file(&p).unwrap()).unwrap());
            cache.agy_meta.insert(
                id.into(),
                Cached {
                    origin,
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
            query_agy_metadata(bin, id, Instant::now() + timeout, None)
        };
        let ok = query_agy_metadata_with_timeout(&mock, "root-ok", Duration::from_secs(2)).unwrap();
        assert_eq!(ok.classification, Classification::VerifiedRoot);
        assert_eq!(ok.cwd.as_deref(), Some(ws.as_path()));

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
            assert!(parse_metadata(raw.to_string().as_bytes()).is_none());
        }
        assert!(parse_metadata(b"{}").is_none());
        assert!(parse_metadata(b"not-json").is_none());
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
        assert_eq!(cache.agy_meta.len(), 4);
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
        let origin = [&db, &ann].map(|p| Stamp::read(&trusted_file(p).unwrap()).unwrap());
        let mut cache = DiscoveryCache::default();
        cache.agy_meta.insert(
            "root".into(),
            Cached {
                origin,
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
}
