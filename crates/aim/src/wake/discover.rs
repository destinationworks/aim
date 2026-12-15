use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aim_proto::names::{check_name, is_forbidden_unicode, sanitize_display};
use aim_proto::AgentId;
use serde::Deserialize;

use super::config::{DiscoveryPolicy, SessionPolicy};
use super::dispatch::{
    is_pid_alive, resolve_agentapi_hub_env, terminate_process_tree, SAFE_BASELINE_ENV_VARS,
};

const MAX_SESSION_JSON_BYTES: usize = 64 * 1024;
const MAX_PBTXT_BYTES: usize = 32 * 1024;
const MAX_AGENTAPI_META_BYTES: usize = 64 * 1024;
const AGENTAPI_META_TIMEOUT: Duration = Duration::from_secs(3);
const AGY_META_FAILURE_TTL: Duration = Duration::from_secs(60);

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
}

#[derive(Clone, Debug, Default)]
pub struct AgyMetaCacheEntry {
    pub is_subagent: bool,
    pub cwd: Option<PathBuf>,
}

#[derive(Clone, Debug, Default)]
pub struct DiscoveryCache {
    pub agy_meta: BTreeMap<String, AgyMetaCacheEntry>,
    pub agy_meta_failures: BTreeMap<String, Instant>,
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
    agentapi_bin: Option<&Path>,
    cache: &mut DiscoveryCache,
) -> Vec<DiscoveredSession> {
    if !policy.enabled {
        return Vec::new();
    }
    let mut out = Vec::new();
    if policy.agy.enabled {
        out.extend(discover_agy_sessions(policy, agentapi_bin, cache));
    }
    if policy.claude.enabled {
        out.extend(discover_claude_sessions(policy));
    }
    out
}

pub fn discover_claude_sessions(policy: &DiscoveryPolicy) -> Vec<DiscoveredSession> {
    let Some(dir) = policy
        .claude
        .sessions_dir
        .clone()
        .or_else(default_claude_sessions_dir)
    else {
        return Vec::new();
    };
    if aim_fs::verify_dir_not_writable_by_others(&dir).is_err() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };

    let mut rows: Vec<(i64, DiscoveredSession)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.len() > MAX_SESSION_JSON_BYTES as u64
        {
            continue;
        }
        let Ok(raw) = read_bounded_utf8(&path, MAX_SESSION_JSON_BYTES) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<ClaudeSessionFile>(&raw) else {
            continue;
        };
        if parsed.kind.as_deref() != Some("interactive") {
            continue;
        }
        let Some(sid) = parsed
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if check_name("session ID", sid).is_err() {
            continue;
        }
        let agent_id = format!("claude:{sid}");
        if AgentId::validate_identity(&agent_id).is_err() {
            continue;
        }
        let Some(pid) = parsed.pid else {
            continue;
        };
        if !is_pid_alive(pid) {
            continue;
        }

        let cwd = parsed.cwd.as_deref().and_then(validate_existing_safe_dir);
        let entrypoint = parsed
            .entrypoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("cli");
        let title = parsed
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let note_raw = match title {
            Some(t) => format!("aim-wake discovered claude ({entrypoint}): {t}"),
            None => format!("aim-wake discovered claude ({entrypoint})"),
        };
        let note = sanitize_display(&note_raw, 240);
        let busy = parsed.status.as_deref() == Some("busy");
        let updated_at = parsed.updated_at.unwrap_or(0);
        let session_policy = policy.to_claude_session_policy(cwd.clone());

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
            },
        ));
    }

    rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (_, sess) in rows {
        if !seen.insert(sess.id.clone()) {
            continue;
        }
        out.push(sess);
        if out.len() >= policy.claude.max_sessions {
            break;
        }
    }
    out
}

pub fn discover_agy_sessions(
    policy: &DiscoveryPolicy,
    agentapi_bin: Option<&Path>,
    cache: &mut DiscoveryCache,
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
    if aim_fs::verify_dir_not_writable_by_others(&conv_dir).is_err()
        || aim_fs::verify_dir_not_writable_by_others(&ann_dir).is_err()
    {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(&conv_dir) else {
        return Vec::new();
    };

    let now_sys = SystemTime::now();
    let max_age = Duration::from_secs(policy.agy.max_age_secs);
    let mut candidates: Vec<(SystemTime, String, PathBuf)> = Vec::new();
    let mut active_ids = BTreeSet::new();

    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("db") {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if check_name("session ID", id).is_err() {
            continue;
        }
        let agent_id = format!("agy:{id}");
        if AgentId::validate_identity(&agent_id).is_err() {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
        if let Ok(age) = now_sys.duration_since(mtime) {
            if age > max_age {
                continue;
            }
        }
        let pbtxt_path = ann_dir.join(format!("{id}.pbtxt"));
        let Ok(pb_meta) = std::fs::symlink_metadata(&pbtxt_path) else {
            continue;
        };
        if pb_meta.file_type().is_symlink() || !pb_meta.is_file() {
            continue;
        }
        active_ids.insert(id.to_string());
        candidates.push((mtime, id.to_string(), pbtxt_path));
    }

    cache.agy_meta.retain(|id, _| active_ids.contains(id));
    let now_inst = Instant::now();
    cache.agy_meta_failures.retain(|id, failed_at| {
        active_ids.contains(id) && now_inst.duration_since(*failed_at) < AGY_META_FAILURE_TTL
    });

    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let scan_limit = policy.agy.max_sessions.saturating_mul(2);

    let mut out = Vec::new();
    for (_, id, pbtxt_path) in candidates.into_iter().take(scan_limit) {
        if super::shutdown_requested() {
            break;
        }
        let cached = if let Some(existing) = cache.agy_meta.get(&id) {
            Some(existing.clone())
        } else if cache.agy_meta_failures.contains_key(&id) {
            None
        } else if let Some(bin) = agentapi_bin {
            if let Some(fetched) = query_agy_metadata(bin, &id) {
                cache.agy_meta.insert(id.clone(), fetched.clone());
                cache.agy_meta_failures.remove(&id);
                Some(fetched)
            } else {
                cache.agy_meta_failures.insert(id.clone(), Instant::now());
                None
            }
        } else {
            None
        };

        if cached.as_ref().is_some_and(|c| c.is_subagent) {
            continue;
        }
        let cwd = cached.and_then(|c| c.cwd);
        let title = parse_pbtxt_title(&pbtxt_path);
        let note_raw = match title {
            Some(t) => format!("aim-wake discovered agy: {t}"),
            None => "aim-wake discovered agy session".to_string(),
        };
        let note = sanitize_display(&note_raw, 240);
        let session_policy = policy.to_agy_session_policy(cwd.clone());
        let agent_id = format!("agy:{id}");
        out.push(DiscoveredSession {
            id,
            agent_id,
            harness: "agy".to_string(),
            cwd,
            note,
            busy: false,
            skip_busy: false,
            policy: session_policy,
        });
        if out.len() >= policy.agy.max_sessions {
            break;
        }
    }
    out
}

fn query_agy_metadata(agentapi_bin: &Path, id: &str) -> Option<AgyMetaCacheEntry> {
    query_agy_metadata_with_timeout(agentapi_bin, id, AGENTAPI_META_TIMEOUT)
}

fn query_agy_metadata_with_timeout(
    agentapi_bin: &Path,
    id: &str,
    timeout: Duration,
) -> Option<AgyMetaCacheEntry> {
    let mut cmd = Command::new(agentapi_bin);
    cmd.env_clear();
    for var in SAFE_BASELINE_ENV_VARS {
        if let Some(val) = std::env::var_os(var) {
            cmd.env(var, val);
        }
    }
    if let Some((addr, token)) = resolve_agentapi_hub_env() {
        cmd.env("ANTIGRAVITY_LS_ADDRESS", addr);
        cmd.env("ANTIGRAVITY_CSRF_TOKEN", token);
    }
    cmd.args(["get-conversation-metadata", id])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;
    let reader_handle = std::thread::spawn(move || {
        let mut reader = stdout;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut overflowed = false;
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
                Ok(n) => {
                    if !overflowed {
                        if buf.len() + n <= MAX_AGENTAPI_META_BYTES {
                            buf.extend_from_slice(&chunk[..n]);
                        } else {
                            let avail = MAX_AGENTAPI_META_BYTES.saturating_sub(buf.len());
                            buf.extend_from_slice(&chunk[..avail]);
                            overflowed = true;
                        }
                    }
                }
            }
        }
        (buf, overflowed)
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        if super::shutdown_requested() || Instant::now() >= deadline {
            terminate_process_tree(&mut child);
            let _ = reader_handle.join();
            return None;
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => {
                terminate_process_tree(&mut child);
                let _ = reader_handle.join();
                return None;
            }
        }
    };
    let (buf, _overflowed) = reader_handle.join().ok()?;
    if !status.success() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(&buf).ok()?;
    if val.get("error").is_some() {
        return None;
    }
    let meta = val.pointer("/response/conversationMetadata/metadata")?;
    let nesting = meta
        .get("nestingDepth")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let has_parent = meta
        .get("parentConversationId")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    let is_subagent = nesting > 0 || has_parent;

    let mut cwd = None;
    if let Some(uris) = meta.get("workspaceUris").and_then(|v| v.as_array()) {
        for u in uris {
            if let Some(path) = u.as_str().and_then(file_uri_to_existing_dir) {
                cwd = Some(path);
                break;
            }
        }
    }
    if cwd.is_none() {
        if let Some(workspaces) = meta.get("workspaces").and_then(|v| v.as_array()) {
            for ws in workspaces {
                if let Some(path) = ws
                    .get("workspaceFolderAbsoluteUri")
                    .and_then(|v| v.as_str())
                    .and_then(file_uri_to_existing_dir)
                {
                    cwd = Some(path);
                    break;
                }
            }
        }
    }

    Some(AgyMetaCacheEntry { is_subagent, cwd })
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
    if trimmed.is_empty()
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
    path.is_dir().then_some(path)
}

fn parse_pbtxt_title(path: &Path) -> Option<String> {
    let raw = read_bounded_utf8(path, MAX_PBTXT_BYTES).ok()?;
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
    let bytes = aim_fs::read_trusted_config_bytes(path, max_bytes).map_err(|_| ())?;
    String::from_utf8(bytes).map_err(|_| ())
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
        assert!(found[0].note.contains("rust-codex remediation"));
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
        cache.agy_meta.insert(
            root_id.into(),
            AgyMetaCacheEntry {
                is_subagent: false,
                cwd: Some(ws_dir.clone()),
            },
        );
        cache.agy_meta.insert(
            sub_id.into(),
            AgyMetaCacheEntry {
                is_subagent: true,
                cwd: None,
            },
        );

        let policy = DiscoveryPolicy {
            enabled: true,
            trusted_sender_hosts: vec!["mac".into()],
            allowed_performatives: vec![AllowedPerformative::Request],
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

        let found = discover_agy_sessions(&policy, None, &mut cache);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].agent_id, format!("agy:{root_id}"));
        assert_eq!(found[0].cwd.as_deref(), Some(ws_dir.as_path()));
        assert!(found[0].note.contains("Unified \"Architecture\" Execution"));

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
        let parsed_title = parse_pbtxt_title(&pb_sub).unwrap();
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
        cache
            .agy_meta
            .insert("stale-id".into(), AgyMetaCacheEntry::default());
        cache
            .agy_meta_failures
            .insert("stale-fail".into(), Instant::now());
        let found_agy = discover_agy_sessions(&policy, None, &mut cache);
        assert!(found_agy.is_empty());
        assert!(
            cache.agy_meta.is_empty(),
            "stale agy cache should be pruned"
        );
        assert!(
            cache.agy_meta_failures.is_empty(),
            "stale negative cache should be pruned"
        );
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

        let ok = query_agy_metadata_with_timeout(&mock, "root-ok", Duration::from_secs(2)).unwrap();
        assert!(!ok.is_subagent);
        assert_eq!(ok.cwd.as_deref(), Some(ws.as_path()));

        assert!(
            query_agy_metadata_with_timeout(&mock, "sub-depth", Duration::from_secs(2))
                .unwrap()
                .is_subagent
        );
        assert!(
            query_agy_metadata_with_timeout(&mock, "sub-parent", Duration::from_secs(2))
                .unwrap()
                .is_subagent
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
}
