//! Local per-session claim watcher (`aim claim-watch`).
//!
//! When an agent claims paths via CLI or MCP and a local harness session artifact
//! exists for that exact `HARNESS:SESSION`, a single detached watcher process
//! probes the harness's own session state (read-only, bounded reads, never
//! logging content):
//! - While the session is running or within its idle grace, it refreshes
//!   `active_ms` and extends a sliding TTL floor via `POST /v1/claim/heartbeat`.
//! - When the session dies, aborts (`turn_aborted` / cancelled `agy` turn), or
//!   stays idle past its grace window (and no newer claim arrived), it releases
//!   that agent's claims guarded by `max_created_ms`.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aim_proto::wire::{ClaimHeartbeatRequest, ReleaseRequest, CLAIM_IDLE_GRACE_SECS};
use aim_proto::AgentId;
use clap::Args;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::client::AimClient;
use crate::config::ResolvedConfig;
use crate::wake::dispatch::{is_pid_alive, process_start_token};

const MAX_CLAUDE_FILES: usize = 1024;
const MAX_CLAUDE_JSON_BYTES: usize = 64 * 1024;
const MAX_CODEX_SCAN_ENTRIES: usize = 8192;
const CODEX_TAIL_BYTES: usize = 64 * 1024;
const CODEX_FALLBACK_TAIL_BYTES: usize = 512 * 1024;
const AGY_TAIL_BYTES: usize = 64 * 1024;
const AGY_ACTIVE_RECENT_MS: i64 = 180_000;
const AGY_TASK_LOG_RECENT_MS: i64 = 30_000;
const AGY_UNLOCK_SETTLE_MS: i64 = 2_000;
#[cfg(target_os = "linux")]
const PROC_LOCKS_MAX_BYTES: usize = 256 * 1024;
#[cfg(target_os = "linux")]
const PROC_LOCKS_MAX_LINES: usize = 4096;
const WATCH_PRUNE_AFTER_MS: i64 = 3_600_000;
const WATCH_PRUNE_MAX_ENTRIES: usize = 128;
const STATE_LOCK_WAIT_MS: u64 = 500;
const WATCHER_LOCK_WAIT_MS: u64 = 1_000;
/// Consecutive polls that must agree before a session counts as dead. Its file
/// can be missing or half-written for a moment during a restart.
const DEAD_POLLS_BEFORE_RELEASE: u32 = 2;
const MAX_HEARTBEAT_BACKOFF_SECS: u64 = 60;

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_stop_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Relaxed);
}

fn install_signal_handlers() {
    STOP_REQUESTED.store(false, Ordering::Relaxed);
    #[cfg(unix)]
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_stop_signal as *const () as libc::sighandler_t;
        sa.sa_flags = 0;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

fn sleep_interruptible(duration: Duration) -> bool {
    let deadline = Instant::now() + duration;
    loop {
        if STOP_REQUESTED.load(Ordering::Relaxed) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        let step = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(200));
        std::thread::sleep(step);
    }
}

#[derive(Args, Clone, Debug)]
pub struct WatchArgs {
    /// Parent process PID (e.g., MCP host harness) whose exit ends the session
    #[arg(long)]
    pub parent_pid: Option<u64>,

    /// Parent process start timestamp token to guard against PID reuse
    #[arg(long)]
    pub parent_start: Option<u64>,

    /// Seconds between local session state probes
    #[arg(long, default_value_t = 15)]
    pub poll_secs: u64,

    /// Seconds between hub claim heartbeats while active or within the idle grace
    #[arg(long, default_value_t = 60)]
    pub heartbeat_secs: u64,

    /// Sliding TTL floor (seconds from now) requested on each active heartbeat.
    /// It is also the longest hub outage that a live session's claims survive.
    #[arg(long, default_value_t = 1800)]
    pub extend_ttl_secs: u64,

    /// Grace seconds after `turn_aborted` / cancel before releasing claims
    #[arg(long, default_value_t = 60)]
    pub abort_grace_secs: u64,

    /// Grace seconds after becoming idle before releasing claims
    #[arg(long, default_value_t = CLAIM_IDLE_GRACE_SECS)]
    pub idle_grace_secs: u64,

    /// Maximum seconds an apparently active Codex/Orust/AGY turn may stay silent on disk
    #[arg(long, default_value_t = 1800)]
    pub max_silent_active_secs: u64,

    /// Run a single probe/action iteration then exit
    #[arg(long)]
    pub once: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionState {
    Active,
    Idle { since_ms: i64 },
    Aborted { since_ms: i64 },
    Dead,
    Unknown,
}

#[derive(Clone, Debug, Default)]
pub struct ProbePaths {
    pub claude_sessions_dir: Option<PathBuf>,
    pub codex_sessions_dir: Option<PathBuf>,
    pub agy_presence_dir: Option<PathBuf>,
    pub agy_conversations_dir: Option<PathBuf>,
    pub agy_brain_dir: Option<PathBuf>,
}

impl ProbePaths {
    pub fn from_env() -> Self {
        let home = home_dir();
        let claude_sessions_dir = non_empty_env_path("CLAUDE_CONFIG_DIR")
            .map(|d| d.join("sessions"))
            .or_else(|| home.as_ref().map(|h| h.join(".claude").join("sessions")));
        let codex_sessions_dir = non_empty_env_path("CODEX_HOME")
            .map(|d| d.join("sessions"))
            .or_else(|| home.as_ref().map(|h| h.join(".codex").join("sessions")));
        let agy_root = non_empty_env_path("ANTIGRAVITY_APP_DATA_DIR")
            .or_else(|| non_empty_env_path("ANTIGRAVITY_GEMINI_DIR").map(|d| d.join("antigravity")))
            .or_else(|| home.as_ref().map(|h| h.join(".gemini").join("antigravity")));
        let agy_presence_dir = agy_root.as_ref().map(|r| r.join("presence"));
        let agy_conversations_dir = agy_root.as_ref().map(|r| r.join("conversations"));
        let agy_brain_dir = agy_root.as_ref().map(|r| r.join("brain"));
        Self {
            claude_sessions_dir,
            codex_sessions_dir,
            agy_presence_dir,
            agy_conversations_dir,
            agy_brain_dir,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct ProbeCache {
    seen_artifact: bool,
    seen_parent_only: bool,
    claude_pid: Option<(u64, Option<u64>)>,
    parent_died_ms: Option<i64>,
    ignore_parent_pid: bool,
    codex_rollout: Option<PathBuf>,
    codex_terminal: Option<(u64, bool, i64)>,
    agy_idle_since_ms: Option<i64>,
    agy_aborted_since_ms: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WatchState {
    agent: String,
    last_claim_ms: i64,
    #[serde(default)]
    hub_claim_ms: Option<i64>,
    max_expires_ms: i64,
    #[serde(default)]
    seen_artifact: bool,
    /// Process that hosts the claiming session. A running watcher follows it,
    /// so a restarted session is not judged by its previous parent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_pid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_start: Option<u64>,
    #[serde(default)]
    stopped: bool,
}

impl WatchState {
    fn parent(&self, args: &WatchArgs) -> Option<(u64, Option<u64>)> {
        self.parent_pid
            .map(|pid| (pid, self.parent_start))
            .or_else(|| args.parent_pid.map(|pid| (pid, args.parent_start)))
    }
}

#[derive(Debug, Deserialize)]
struct ClaudeSessionFile {
    pid: Option<u64>,
    #[serde(rename = "sessionId")]
    session_id: Option<String>,
    status: Option<String>,
    #[serde(rename = "updatedAt")]
    updated_at: Option<i64>,
}

fn non_empty_env_path(key: &str) -> Option<PathBuf> {
    let raw = std::env::var_os(key)?;
    if raw.is_empty() {
        return None;
    }
    Some(PathBuf::from(raw))
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        non_empty_env_path("USERPROFILE").or_else(|| non_empty_env_path("HOME"))
    }
    #[cfg(not(windows))]
    {
        non_empty_env_path("HOME")
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn mtime_ms(meta: &std::fs::Metadata) -> Option<i64> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok())
}

fn is_disabled_by_env() -> bool {
    std::env::var("AIM_CLAIM_WATCH").is_ok_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        )
    })
}

pub fn current_parent_pid() -> Option<u64> {
    #[cfg(unix)]
    {
        let ppid = unsafe { libc::getppid() };
        (ppid > 1).then_some(ppid as u64)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

pub fn current_parent_identity() -> Option<(u64, Option<u64>)> {
    let ppid = current_parent_pid()?;
    Some((ppid, process_start_token(ppid)))
}

fn is_verified_pid_alive(pid: u64, expected_start: Option<u64>) -> bool {
    if !is_pid_alive(pid) {
        return false;
    }
    if let (Some(expected), Some(actual)) = (expected_start, process_start_token(pid)) {
        if expected != actual {
            return false;
        }
    }
    true
}

fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    h.finish()
}

/// Normalizes `HOST:HARNESS:SESSION` or `HARNESS:SESSION` into `(harness, session)`.
fn parse_local_agent(agent: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = agent.split(':').collect();
    let local = match parts.as_slice() {
        [harness, session] => format!("{harness}:{session}"),
        [_host, harness, session] => format!("{harness}:{session}"),
        _ => return None,
    };
    AgentId::validate_identity(&local).ok()?;
    let (h, s) = local.split_once(':')?;
    Some((h.to_string(), s.to_string()))
}

fn watch_dir() -> Result<PathBuf, String> {
    if let Some(explicit) = non_empty_env_path("AIM_CLAIM_WATCH_DIR") {
        return Ok(explicit);
    }
    #[cfg(windows)]
    {
        if let Some(local) = non_empty_env_path("LOCALAPPDATA") {
            return Ok(local.join("aim").join("claim-watch"));
        }
        let home = home_dir().ok_or("cannot locate LOCALAPPDATA or USERPROFILE")?;
        Ok(home
            .join(".local")
            .join("state")
            .join("aim")
            .join("claim-watch"))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = non_empty_env_path("XDG_STATE_HOME") {
            return Ok(xdg.join("aim").join("claim-watch"));
        }
        let home = home_dir().ok_or("HOME is not set")?;
        #[cfg(target_os = "macos")]
        {
            Ok(home
                .join("Library")
                .join("Application Support")
                .join("aim")
                .join("claim-watch"))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(home
                .join(".local")
                .join("state")
                .join("aim")
                .join("claim-watch"))
        }
    }
}

fn key_for_agent(local_agent: &str) -> String {
    let digest = Sha256::digest(local_agent.as_bytes());
    let mut hex = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn state_and_lock_paths(local_agent: &str) -> Result<(PathBuf, PathBuf), String> {
    let dir = watch_dir()?;
    aim_fs::ensure_private_dir(&dir)
        .map_err(|e| format!("cannot prepare claim-watch dir {}: {e}", dir.display()))?;
    let key = key_for_agent(local_agent);
    Ok((
        dir.join(format!("{key}.json")),
        dir.join(format!("{key}.lock")),
    ))
}

fn state_mutex_path(state_path: &Path) -> PathBuf {
    let stem = state_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("watch");
    state_path.with_file_name(format!("{stem}.state.lock"))
}

fn with_state_lock<T>(state_path: &Path, f: impl FnOnce() -> T) -> Result<T, String> {
    let lock_path = state_mutex_path(state_path);
    let deadline = Instant::now() + Duration::from_millis(STATE_LOCK_WAIT_MS);
    loop {
        match aim_fs::try_lock_file_exclusive(&lock_path) {
            Ok(_guard) => return Ok(f()),
            Err(_) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(format!("timed out locking watch state: {e}")),
        }
    }
}

fn read_state(path: &Path) -> Option<WatchState> {
    let raw = aim_fs::read_private_string(path, 16 * 1024).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_state(path: &Path, state: &WatchState) -> Result<(), String> {
    let bytes = serde_json::to_vec(state).map_err(|e| e.to_string())?;
    aim_fs::write_private_atomic(path, &bytes, true)
}

fn prune_finished_watch_files(dir: &Path, now: i64) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.take(WATCH_PRUNE_MAX_ENTRIES).flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if stem.len() != 32 || !stem.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let lock_path = dir.join(format!("{stem}.lock"));
        let Ok(_watcher_lock) = aim_fs::try_lock_file_exclusive(&lock_path) else {
            continue;
        };
        let state_lock_path = dir.join(format!("{stem}.state.lock"));
        let Ok(_state_lock) = aim_fs::try_lock_file_exclusive(&state_lock_path) else {
            continue;
        };
        let should_remove = match read_state(&path) {
            Some(st) => {
                (st.stopped && now.saturating_sub(st.last_claim_ms) > WATCH_PRUNE_AFTER_MS)
                    || now > st.max_expires_ms.saturating_add(WATCH_PRUNE_AFTER_MS)
            }
            None => std::fs::symlink_metadata(&path)
                .ok()
                .and_then(|m| mtime_ms(&m))
                .is_some_and(|m| now.saturating_sub(m) > WATCH_PRUNE_AFTER_MS),
        };
        if should_remove {
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(&lock_path);
            let _ = std::fs::remove_file(&state_lock_path);
        }
    }
}

fn resolve_claim_watch_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    #[cfg(target_os = "linux")]
    if let Some(raw) = exe.to_str() {
        if let Some(stripped) = raw.strip_suffix(" (deleted)") {
            let candidate = PathBuf::from(stripped);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    Some(exe)
}

fn is_boundary_byte(b: u8) -> bool {
    matches!(b, b'-' | b'_' | b'.')
}

fn filename_matches_session(filename: &str, session: &str) -> bool {
    if session.is_empty() {
        return false;
    }
    let bytes = filename.as_bytes();
    let needle = session.as_bytes();
    if bytes.len() < needle.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(rel) = filename[start..].find(session) {
        let idx = start + rel;
        let left_ok = idx == 0 || is_boundary_byte(bytes[idx - 1]);
        let end = idx + needle.len();
        let right_ok = end == bytes.len() || is_boundary_byte(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn read_tail_bytes(path: &Path, max_bytes: usize) -> Option<(Vec<u8>, i64, bool)> {
    let mut file = aim_fs::open_trusted_local_file(path).ok()?;
    let meta = file.metadata().ok()?;
    let file_mtime = mtime_ms(&meta)?;
    let len = meta.len();
    let limit = max_bytes as u64;
    let truncated = len > limit;
    if truncated {
        file.seek(SeekFrom::Start(len - limit)).ok()?;
    }
    let mut buf = Vec::with_capacity(len.min(limit) as usize);
    file.take(limit).read_to_end(&mut buf).ok()?;
    Some((buf, file_mtime, truncated))
}

fn probe_claude(
    paths: &ProbePaths,
    session: &str,
    parent_pid: Option<u64>,
    parent_start: Option<u64>,
    cache: &mut ProbeCache,
) -> SessionState {
    if let Some(dir) = &paths.claude_sessions_dir {
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut matched: Option<(i64, ClaudeSessionFile)> = None;
            for entry in entries.take(MAX_CLAUDE_FILES).flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let Ok(file) = aim_fs::open_trusted_local_file(&path) else {
                    continue;
                };
                let Ok(meta) = file.metadata() else {
                    continue;
                };
                if meta.len() > MAX_CLAUDE_JSON_BYTES as u64 {
                    continue;
                }
                let mut raw = String::new();
                if file
                    .take(MAX_CLAUDE_JSON_BYTES as u64)
                    .read_to_string(&mut raw)
                    .is_err()
                {
                    continue;
                }
                let Ok(parsed) = serde_json::from_str::<ClaudeSessionFile>(&raw) else {
                    continue;
                };
                if parsed.session_id.as_deref() != Some(session) {
                    continue;
                }
                let ts = parsed.updated_at.or_else(|| mtime_ms(&meta)).unwrap_or(0);
                if matched.as_ref().is_none_or(|(best, _)| ts >= *best) {
                    matched = Some((ts, parsed));
                }
            }
            if let Some((ts, parsed)) = matched {
                cache.seen_artifact = true;
                let Some(pid) = parsed.pid else {
                    return SessionState::Dead;
                };
                let expected_start = match cache.claude_pid {
                    Some((prev_pid, prev_start)) if prev_pid == pid => prev_start,
                    _ => {
                        let tok = process_start_token(pid);
                        cache.claude_pid = Some((pid, tok));
                        tok
                    }
                };
                if !is_verified_pid_alive(pid, expected_start) {
                    return SessionState::Dead;
                }
                if parsed.status.as_deref() == Some("idle") {
                    return SessionState::Idle { since_ms: ts };
                }
                return SessionState::Active;
            }
        }
    }
    if !cache.seen_artifact {
        if let Some(ppid) = parent_pid {
            if is_verified_pid_alive(ppid, parent_start) {
                cache.seen_parent_only = true;
                return SessionState::Active;
            }
            return SessionState::Dead;
        }
    }
    if cache.seen_artifact || cache.seen_parent_only {
        return SessionState::Dead;
    }
    SessionState::Unknown
}

fn find_newest_codex_rollout(root: &Path, session: &str) -> Option<PathBuf> {
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut seen = 0usize;
    let mut best: Option<(SystemTime, PathBuf)> = None;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut subdirs: Vec<(std::ffi::OsString, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            if seen >= MAX_CODEX_SCAN_ENTRIES {
                return best.map(|(_, p)| p);
            }
            seen += 1;
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if depth < 4 {
                    subdirs.push((entry.file_name(), path));
                }
                continue;
            }
            if !ft.is_file() || path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !filename_matches_session(name, session) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let Ok(modified) = meta.modified() else {
                continue;
            };
            if best.as_ref().is_none_or(|(best_t, _)| modified >= *best_t) {
                best = Some((modified, path));
            }
        }
        // Sort ascending so stack.pop() visits newest YYYY/MM/DD directories first.
        subdirs.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, sub) in subdirs {
            stack.push((sub, depth + 1));
        }
    }
    best.map(|(_, p)| p)
}

fn latch_terminal_since(
    cache: &mut ProbeCache,
    line_hash: u64,
    is_aborted: bool,
    fallback_ms: i64,
) -> i64 {
    if let Some((prev_hash, prev_aborted, prev_since)) = cache.codex_terminal {
        if prev_hash == line_hash && prev_aborted == is_aborted {
            return prev_since;
        }
    }
    cache.codex_terminal = Some((line_hash, is_aborted, fallback_ms));
    fallback_ms
}

fn classify_codex_tail(
    buf: &[u8],
    truncated: bool,
    file_mtime: i64,
    now: i64,
    max_silent_ms: i64,
    cache: &mut ProbeCache,
) -> Option<SessionState> {
    let slice = if truncated {
        buf.iter()
            .position(|&b| b == b'\n')
            .map_or(&[][..], |idx| &buf[idx + 1..])
    } else {
        buf
    };
    for line in slice.rsplit(|&b| b == b'\n') {
        if line.is_empty() || !line.iter().any(|b| !b.is_ascii_whitespace()) {
            continue;
        }
        let Ok(obj) = serde_json::from_slice::<serde_json::Value>(line) else {
            continue;
        };
        let ev_type = obj.get("type").and_then(serde_json::Value::as_str);
        let payload_type = obj
            .get("payload")
            .and_then(|p| p.get("type"))
            .and_then(serde_json::Value::as_str);
        match (ev_type, payload_type) {
            // Skip trailing metadata/accounting events written after lifecycle transitions.
            (
                Some("event_msg"),
                Some("item_completed" | "token_count" | "thread_settings_applied"),
            )
            | (Some("token_usage_record" | "world_state"), _)
            | (Some("response_item"), Some("configuration_update")) => continue,
            (Some("event_msg"), Some("turn_aborted")) => {
                let since_ms = latch_terminal_since(cache, hash_bytes(line), true, file_mtime);
                return Some(SessionState::Aborted { since_ms });
            }
            (Some("event_msg"), Some("task_complete")) => {
                let since_ms = latch_terminal_since(cache, hash_bytes(line), false, file_mtime);
                return Some(SessionState::Idle { since_ms });
            }
            (Some("event_msg"), Some("task_started"))
            | (
                Some("response_item"),
                Some(
                    "custom_tool_call"
                    | "function_call"
                    | "reasoning"
                    | "local_shell_call"
                    | "web_search_call"
                    | "custom_tool_call_output"
                    | "function_call_output"
                    | "message"
                    | "agent_message",
                ),
            ) => {
                cache.codex_terminal = None;
                return if now.saturating_sub(file_mtime) <= max_silent_ms {
                    Some(SessionState::Active)
                } else {
                    Some(SessionState::Idle {
                        since_ms: file_mtime,
                    })
                };
            }
            _ => continue,
        }
    }
    None
}

fn update_parent_liveness(
    cache: &mut ProbeCache,
    parent_pid: Option<u64>,
    parent_start: Option<u64>,
    now: i64,
    latest_mtime_ms: Option<i64>,
    daemon_running: bool,
) {
    if cache.ignore_parent_pid {
        return;
    }
    let Some(ppid) = parent_pid else {
        return;
    };
    if is_verified_pid_alive(ppid, parent_start) {
        cache.parent_died_ms = None;
        return;
    }
    let died_ms = *cache.parent_died_ms.get_or_insert(now);
    let resumed_on_disk = latest_mtime_ms.is_some_and(|m| m > died_ms.saturating_add(1_000));
    if daemon_running || resumed_on_disk {
        cache.parent_died_ms = None;
        cache.ignore_parent_pid = true;
    }
}

fn classify_codex_rollout(
    path: &Path,
    now: i64,
    max_silent_ms: i64,
    cache: &mut ProbeCache,
) -> Option<(SessionState, i64)> {
    let (buf, file_mtime, truncated) = read_tail_bytes(path, CODEX_TAIL_BYTES)?;
    if let Some(state) = classify_codex_tail(&buf, truncated, file_mtime, now, max_silent_ms, cache)
    {
        return Some((state, file_mtime));
    }
    if truncated {
        if let Some((wide, wide_mtime, wide_trunc)) =
            read_tail_bytes(path, CODEX_FALLBACK_TAIL_BYTES)
        {
            if let Some(state) =
                classify_codex_tail(&wide, wide_trunc, wide_mtime, now, max_silent_ms, cache)
            {
                return Some((state, wide_mtime));
            }
        }
    }
    let fallback = if now.saturating_sub(file_mtime) <= 60_000 {
        SessionState::Active
    } else {
        SessionState::Idle {
            since_ms: file_mtime,
        }
    };
    Some((fallback, file_mtime))
}

fn probe_codex(
    paths: &ProbePaths,
    session: &str,
    parent_pid: Option<u64>,
    parent_start: Option<u64>,
    now: i64,
    max_silent_ms: i64,
    cache: &mut ProbeCache,
) -> SessionState {
    let rollout = cache
        .codex_rollout
        .clone()
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
        .or_else(|| {
            paths
                .codex_sessions_dir
                .as_deref()
                .and_then(|root| find_newest_codex_rollout(root, session))
        });
    let Some(mut path) = rollout else {
        cache.codex_rollout = None;
        return if cache.seen_artifact {
            SessionState::Dead
        } else {
            SessionState::Unknown
        };
    };
    cache.seen_artifact = true;
    cache.codex_rollout = Some(path.clone());

    let mut classified = classify_codex_rollout(&path, now, max_silent_ms, cache);
    // Re-check for a rotated/newer rollout when the cached one is unreadable or non-active.
    if !matches!(classified, Some((SessionState::Active, _))) {
        if let Some(newer) = paths
            .codex_sessions_dir
            .as_deref()
            .and_then(|root| find_newest_codex_rollout(root, session))
        {
            if newer != path {
                path = newer;
                cache.codex_rollout = Some(path.clone());
                cache.codex_terminal = None;
                classified = classify_codex_rollout(&path, now, max_silent_ms, cache);
            }
        }
    }

    let Some((state, file_mtime)) = classified else {
        return SessionState::Unknown;
    };
    update_parent_liveness(
        cache,
        parent_pid,
        parent_start,
        now,
        Some(file_mtime),
        false,
    );
    if let (SessionState::Active, Some(died_ms)) = (&state, cache.parent_died_ms) {
        return SessionState::Aborted { since_ms: died_ms };
    }
    state
}

/// Checks read-only whether any process currently holds an OS kernel exclusive
/// lock on Antigravity's `presence/<conversation-id>.lock`. Never acquires a lock.
fn is_agy_presence_locked(lock_path: &Path) -> Option<bool> {
    let file = aim_fs::open_trusted_local_file(lock_path).ok()?;
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        use std::os::fd::AsRawFd;
        let mut fl: libc::flock = unsafe { std::mem::zeroed() };
        fl.l_type = libc::F_WRLCK as libc::c_short;
        fl.l_whence = libc::SEEK_SET as libc::c_short;
        // SAFETY: fl is zero-initialized and mutated only by fcntl(F_GETLK).
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut fl) } < 0 {
            return None;
        }
        Some(fl.l_type != libc::F_UNLCK as libc::c_short)
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        let mut fl: libc::flock = unsafe { std::mem::zeroed() };
        fl.l_type = libc::F_WRLCK as libc::c_short;
        fl.l_whence = libc::SEEK_SET as libc::c_short;
        // SAFETY: fl is zero-initialized and mutated only by fcntl(F_GETLK).
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut fl) } == 0
            && fl.l_type != libc::F_UNLCK as libc::c_short
        {
            return Some(true);
        }
        let meta = file.metadata().ok()?;
        let dev = meta.dev() as libc::dev_t;
        let ino = meta.ino();
        let maj = libc::major(dev);
        let min = libc::minor(dev);
        let expected = format!("{maj:02x}:{min:02x}:{ino}");
        let mut buf = String::new();
        std::fs::File::open("/proc/locks")
            .ok()?
            .take(PROC_LOCKS_MAX_BYTES as u64)
            .read_to_string(&mut buf)
            .ok()?;
        let inode_suffix = format!(":{ino}");
        let mut other_device = false;
        for line in buf.lines().take(PROC_LOCKS_MAX_LINES) {
            let mut fields = line.split_whitespace();
            let _id = fields.next();
            let _kind = fields.next();
            let _mode = fields.next();
            let lock_type = fields.next();
            let _pid = fields.next();
            let dev_ino = fields.next();
            if lock_type != Some("WRITE") {
                continue;
            }
            if dev_ino == Some(expected.as_str()) {
                return Some(true);
            }
            other_device |= dev_ino.is_some_and(|id| id.ends_with(&inode_suffix));
        }
        // btrfs reports another device number here than stat() does. The same
        // inode under another device leaves the answer open, so let the
        // transcript decide instead of calling a running session unlocked.
        if other_device {
            return None;
        }
        Some(false)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "linux"
    )))]
    {
        let _ = file;
        None
    }
}

enum AgyTranscriptLast {
    Running,
    Cancelled,
    Idle,
    Unknown,
}

fn classify_agy_transcript_last_step(path: &Path) -> AgyTranscriptLast {
    let Some((buf, _, truncated)) = read_tail_bytes(path, AGY_TAIL_BYTES) else {
        return AgyTranscriptLast::Unknown;
    };
    let slice = if truncated {
        buf.iter()
            .position(|&b| b == b'\n')
            .map_or(&[][..], |idx| &buf[idx + 1..])
    } else {
        &buf
    };
    for line in slice.rsplit(|&b| b == b'\n') {
        if line.is_empty() || !line.iter().any(|b| !b.is_ascii_whitespace()) {
            continue;
        }
        let Ok(obj) = serde_json::from_slice::<serde_json::Value>(line) else {
            continue;
        };
        let status = obj.get("status").and_then(serde_json::Value::as_str);
        let step_type = obj.get("type").and_then(serde_json::Value::as_str);
        let has_tool_calls = obj
            .get("tool_calls")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|arr| !arr.is_empty());
        if matches!(status, Some("CANCELED" | "CANCELLED" | "ABORTED")) {
            return AgyTranscriptLast::Cancelled;
        }
        if status == Some("RUNNING")
            || (step_type == Some("PLANNER_RESPONSE") && has_tool_calls)
            || matches!(step_type, Some("USER_INPUT" | "SYSTEM_MESSAGE"))
        {
            return AgyTranscriptLast::Running;
        }
        if step_type == Some("PLANNER_RESPONSE") {
            return AgyTranscriptLast::Idle;
        }
        return AgyTranscriptLast::Unknown;
    }
    AgyTranscriptLast::Unknown
}

fn probe_agy(
    paths: &ProbePaths,
    session: &str,
    parent_pid: Option<u64>,
    parent_start: Option<u64>,
    now: i64,
    max_silent_ms: i64,
    cache: &mut ProbeCache,
) -> SessionState {
    let mut latest_ms: Option<i64> = None;
    let mut recent_task_log = false;
    let mut record_path = |p: &Path, is_task_log: bool| {
        if let Ok(meta) = std::fs::symlink_metadata(p) {
            if meta.is_file() {
                if let Some(m) = mtime_ms(&meta) {
                    latest_ms = Some(latest_ms.map_or(m, |prev| prev.max(m)));
                    if is_task_log && now.saturating_sub(m) <= AGY_TASK_LOG_RECENT_MS {
                        recent_task_log = true;
                    }
                }
            }
        }
    };
    if let Some(conv) = &paths.agy_conversations_dir {
        record_path(&conv.join(format!("{session}.db")), false);
        record_path(&conv.join(format!("{session}.db-wal")), false);
    }
    let transcript = paths.agy_brain_dir.as_ref().map(|brain| {
        brain
            .join(session)
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl")
    });
    if let Some(tr) = &transcript {
        record_path(tr, false);
    }
    if let Some(brain) = &paths.agy_brain_dir {
        let tasks_dir = brain.join(session).join(".system_generated").join("tasks");
        if let Ok(entries) = std::fs::read_dir(&tasks_dir) {
            for entry in entries.take(64).flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("log") {
                    record_path(&p, true);
                }
            }
        }
    }

    let presence_lock_path = paths
        .agy_presence_dir
        .as_ref()
        .map(|d| d.join(format!("{session}.lock")));
    if let Some(lp) = &presence_lock_path {
        record_path(lp, false);
    }
    let presence_lock_state = presence_lock_path
        .as_deref()
        .and_then(is_agy_presence_locked);

    match presence_lock_state {
        Some(true) => {
            cache.seen_artifact = true;
            cache.agy_idle_since_ms = None;
            cache.agy_aborted_since_ms = None;
            update_parent_liveness(cache, parent_pid, parent_start, now, latest_ms, true);
            return SessionState::Active;
        }
        Some(false) => {
            cache.seen_artifact = true;
            if recent_task_log {
                cache.agy_idle_since_ms = None;
                cache.agy_aborted_since_ms = None;
                return SessionState::Active;
            }
            let last_step = transcript
                .as_deref()
                .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
                .map(classify_agy_transcript_last_step)
                .unwrap_or(AgyTranscriptLast::Unknown);
            let age_ms = latest_ms.map_or(i64::MAX, |m| now.saturating_sub(m));
            let base = latest_ms.unwrap_or(now).min(now);
            match last_step {
                AgyTranscriptLast::Cancelled => {
                    cache.agy_idle_since_ms = None;
                    let since_ms = *cache.agy_aborted_since_ms.get_or_insert(base);
                    return SessionState::Aborted { since_ms };
                }
                AgyTranscriptLast::Running if age_ms <= AGY_UNLOCK_SETTLE_MS => {
                    return SessionState::Active;
                }
                AgyTranscriptLast::Running => {
                    cache.agy_idle_since_ms = None;
                    let since_ms = *cache.agy_aborted_since_ms.get_or_insert(base);
                    return SessionState::Aborted { since_ms };
                }
                AgyTranscriptLast::Idle | AgyTranscriptLast::Unknown => {
                    cache.agy_aborted_since_ms = None;
                    let since_ms = *cache.agy_idle_since_ms.get_or_insert(base);
                    return SessionState::Idle { since_ms };
                }
            }
        }
        None => {}
    }

    let Some(latest_activity_ms) = latest_ms else {
        return if cache.seen_artifact {
            SessionState::Dead
        } else {
            SessionState::Unknown
        };
    };
    cache.seen_artifact = true;
    update_parent_liveness(
        cache,
        parent_pid,
        parent_start,
        now,
        Some(latest_activity_ms),
        false,
    );
    let age_ms = now.saturating_sub(latest_activity_ms);
    let file_state = if let Some(tr) = transcript
        .as_deref()
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
    {
        match classify_agy_transcript_last_step(tr) {
            AgyTranscriptLast::Cancelled => {
                let since_ms = *cache.agy_aborted_since_ms.get_or_insert(latest_activity_ms);
                SessionState::Aborted { since_ms }
            }
            AgyTranscriptLast::Running if age_ms <= max_silent_ms => {
                cache.agy_aborted_since_ms = None;
                SessionState::Active
            }
            AgyTranscriptLast::Running | AgyTranscriptLast::Idle => {
                cache.agy_aborted_since_ms = None;
                SessionState::Idle {
                    since_ms: latest_activity_ms,
                }
            }
            AgyTranscriptLast::Unknown => {
                cache.agy_aborted_since_ms = None;
                if age_ms <= AGY_ACTIVE_RECENT_MS {
                    SessionState::Active
                } else {
                    SessionState::Idle {
                        since_ms: latest_activity_ms,
                    }
                }
            }
        }
    } else if age_ms <= AGY_ACTIVE_RECENT_MS {
        SessionState::Active
    } else {
        SessionState::Idle {
            since_ms: latest_activity_ms,
        }
    };

    if let (SessionState::Active, Some(died_ms)) = (&file_state, cache.parent_died_ms) {
        return SessionState::Aborted { since_ms: died_ms };
    }
    file_state
}

fn probe_session(
    harness: &str,
    session: &str,
    paths: &ProbePaths,
    parent: Option<(u64, Option<u64>)>,
    now: i64,
    max_silent_ms: i64,
    cache: &mut ProbeCache,
) -> SessionState {
    let (parent_pid, parent_start) = match parent {
        Some((p, s)) => (Some(p), s),
        None => (None, None),
    };
    match harness {
        "claude" => probe_claude(paths, session, parent_pid, parent_start, cache),
        "codex" | "orust" => probe_codex(
            paths,
            session,
            parent_pid,
            parent_start,
            now,
            max_silent_ms,
            cache,
        ),
        "agy" => probe_agy(
            paths,
            session,
            parent_pid,
            parent_start,
            now,
            max_silent_ms,
            cache,
        ),
        _ => SessionState::Unknown,
    }
}

fn configure_detached(cmd: &mut Command) {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
        keep_std_handles_private();
    }
}

/// A Windows child inherits every inheritable handle, not only its own stdio.
/// The watcher would then hold the caller's output pipe open, and a tool that
/// captures `aim claim` would wait for end of file until the watcher exits.
#[cfg(windows)]
fn keep_std_handles_private() {
    use windows_sys::Win32::Foundation::{
        SetHandleInformation, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };
    for id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: GetStdHandle returns a process-owned handle or a sentinel,
        // and clearing the inherit flag leaves the handle itself usable.
        unsafe {
            let handle = GetStdHandle(id);
            if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
                SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

/// Best-effort hook called after a successful `claim`: atomically merges the
/// local watcher state and spawns a detached singleton `aim claim-watch` process
/// only when a local harness artifact (or live Claude MCP parent) exists.
pub fn record_claim_and_maybe_spawn(
    cfg: &ResolvedConfig,
    agent: &str,
    max_expires_ms: i64,
    hub_claim_ms: Option<i64>,
    parent_identity: Option<(u64, Option<u64>)>,
) {
    if is_disabled_by_env() {
        return;
    }
    let Some((harness, session)) = parse_local_agent(agent) else {
        return;
    };
    let local_agent = format!("{harness}:{session}");
    let paths = ProbePaths::from_env();
    let now = now_ms();
    let mut cache = ProbeCache::default();
    if matches!(
        probe_session(
            &harness,
            &session,
            &paths,
            parent_identity,
            now,
            1_800_000,
            &mut cache
        ),
        SessionState::Unknown
    ) {
        return;
    }

    let Ok((state_path, _lock_path)) = state_and_lock_paths(&local_agent) else {
        return;
    };
    if let Some(dir) = state_path.parent() {
        prune_finished_watch_files(dir, now);
    }
    let saved = with_state_lock(&state_path, || {
        let prev = read_state(&state_path).filter(|s| !s.stopped);
        // A CLI claim has no long-lived parent. Keep the known one while it lives.
        let parent = parent_identity.or_else(|| {
            let st = prev.as_ref()?;
            let pid = st.parent_pid?;
            is_verified_pid_alive(pid, st.parent_start).then_some((pid, st.parent_start))
        });
        let merged_max_exp = prev
            .as_ref()
            .map_or(max_expires_ms, |p| p.max_expires_ms.max(max_expires_ms));
        let merged_hub_ms = match (prev.and_then(|p| p.hub_claim_ms), hub_claim_ms) {
            (_, None) => None,
            (Some(old), Some(new)) => Some(old.max(new)),
            (None, Some(new)) => Some(new),
        };
        let state = WatchState {
            agent: local_agent.clone(),
            last_claim_ms: now,
            hub_claim_ms: merged_hub_ms,
            max_expires_ms: merged_max_exp,
            // A session known only by its live parent has no artifact yet.
            // Claiming one here would make the watcher read it as deleted.
            seen_artifact: cache.seen_artifact,
            parent_pid: parent.map(|(pid, _)| pid),
            parent_start: parent.and_then(|(_, start)| start),
            stopped: false,
        };
        write_state(&state_path, &state)
    });
    if !matches!(saved, Ok(Ok(()))) {
        return;
    }

    let Some(exe) = resolve_claim_watch_exe() else {
        return;
    };
    let mut cmd = Command::new(exe);
    cmd.args(["--agent", &local_agent, "claim-watch"]);
    if let Some((ppid, start)) = parent_identity {
        cmd.args(["--parent-pid", &ppid.to_string()]);
        if let Some(start) = start {
            cmd.args(["--parent-start", &start.to_string()]);
        }
    }
    // Pass only file paths and non-secret policy settings via env (never raw keys).
    cmd.env("AIM_URL", cfg.url.as_str())
        .env("AIM_CA_CERT", &cfg.ca_cert)
        .env("AIM_KEY_FILE", &cfg.key_file)
        .env("AIM_CRYPTO_POLICY", cfg.crypto_policy.as_str());
    if let Some(cert) = &cfg.client_cert {
        cmd.env("AIM_CLIENT_CERT", cert);
    }
    if let Some(key) = &cfg.client_key {
        cmd.env("AIM_CLIENT_KEY", key);
    }
    configure_detached(&mut cmd);
    let _ = spawn_and_reap(cmd);
}

/// Starts the detached watcher and collects its exit status in the background.
/// A long-lived `aim mcp` host would otherwise keep one zombie per claim,
/// because every spawn after the first exits at the singleton lock.
fn spawn_and_reap(mut cmd: Command) -> Option<std::thread::JoinHandle<()>> {
    let mut child = cmd.spawn().ok()?;
    std::thread::Builder::new()
        .name("aim-claim-watch-reaper".into())
        .stack_size(64 * 1024)
        .spawn(move || {
            let _ = child.wait();
        })
        .ok()
}

/// Marks the watcher state stopped after a full release or deregister so an
/// in-flight watcher exits cleanly without touching newer claims.
pub fn notify_claims_cleared(agent: &str) {
    let Some((harness, session)) = parse_local_agent(agent) else {
        return;
    };
    let local_agent = format!("{harness}:{session}");
    let Ok((state_path, _)) = state_and_lock_paths(&local_agent) else {
        return;
    };
    let _ = with_state_lock(&state_path, || {
        if let Some(mut state) = read_state(&state_path) {
            state.stopped = true;
            let _ = write_state(&state_path, &state);
        }
    });
}

fn should_release_after_confirm(
    state_path: &Path,
    expected_claim_ms: i64,
    harness: &str,
    session: &str,
    paths: &ProbePaths,
    args: &WatchArgs,
    cache: &mut ProbeCache,
) -> bool {
    let Some(latest_state) = read_state(state_path) else {
        return false;
    };
    if latest_state.stopped || latest_state.last_claim_ms != expected_claim_ms {
        return false;
    }
    if latest_state.seen_artifact {
        cache.seen_artifact = true;
    }
    let max_silent_ms = (args.max_silent_active_secs.max(1) as i64).saturating_mul(1000);
    let abort_grace_ms = (args.abort_grace_secs as i64).saturating_mul(1000);
    let idle_grace_ms = (args.idle_grace_secs as i64).saturating_mul(1000);
    let now = now_ms();
    match probe_session(
        harness,
        session,
        paths,
        latest_state.parent(args),
        now,
        max_silent_ms,
        cache,
    ) {
        SessionState::Dead => true,
        SessionState::Aborted { since_ms } => {
            now.saturating_sub(since_ms.max(expected_claim_ms)) >= abort_grace_ms
        }
        SessionState::Idle { since_ms } => {
            now.saturating_sub(since_ms.max(expected_claim_ms)) >= idle_grace_ms
        }
        SessionState::Active | SessionState::Unknown => false,
    }
}

fn is_permanent_http_error(err: &str) -> bool {
    is_http_error(err, &["400", "401", "403", "404"])
}

fn is_http_error(err: &str, codes: &[&str]) -> bool {
    codes
        .iter()
        .any(|code| err.starts_with(&format!("AIM server error ({code})")))
}

/// Attempts an ABA-safe release on the hub. Returns `true` when the watcher
/// should exit (released for this epoch or permanently rejected) and `false`
/// when it should keep running (new claim arrived mid-flight or transient error).
fn try_release_and_mark_stopped(
    client: &AimClient,
    local_agent: &str,
    state_path: &Path,
    expected_claim_ms: i64,
    hub_claim_ms: Option<i64>,
) -> bool {
    match client.release(&ReleaseRequest {
        agent: local_agent.to_string(),
        claim_id: None,
        repo: None,
        max_created_ms: hub_claim_ms,
    }) {
        Ok(_) => with_state_lock(state_path, || match read_state(state_path) {
            Some(mut cur) if !cur.stopped && cur.last_claim_ms == expected_claim_ms => {
                cur.stopped = true;
                let _ = write_state(state_path, &cur);
                true
            }
            Some(cur) if cur.stopped => true,
            Some(_) => false,
            None => true,
        })
        .unwrap_or(false),
        Err(err) => is_permanent_http_error(&err),
    }
}

/// Waits briefly, because a watcher that has just seen a full release may still
/// hold the lock while the session makes its next claim.
fn acquire_watcher_lock(lock_path: &Path) -> Option<impl Sized> {
    let deadline = Instant::now() + Duration::from_millis(WATCHER_LOCK_WAIT_MS);
    loop {
        match aim_fs::try_lock_file_exclusive(lock_path) {
            Ok(lock) => return Some(lock),
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => return None,
        }
    }
}

pub fn run(client: &AimClient, agent: &str, args: &WatchArgs) -> Result<i32, String> {
    let (harness, session) =
        parse_local_agent(agent).ok_or("claim-watch requires HARNESS:SESSION")?;
    let local_agent = format!("{harness}:{session}");
    let (state_path, lock_path) = state_and_lock_paths(&local_agent)?;
    let Some(_lock) = acquire_watcher_lock(&lock_path) else {
        // Another singleton watcher already owns this agent.
        return Ok(0);
    };

    install_signal_handlers();
    let paths = ProbePaths::from_env();
    let poll_dur = Duration::from_secs(args.poll_secs.max(1));
    let heartbeat_ms = (args.heartbeat_secs.max(1) as i64).saturating_mul(1000);
    let abort_grace_ms = (args.abort_grace_secs as i64).saturating_mul(1000);
    let idle_grace_ms = (args.idle_grace_secs as i64).saturating_mul(1000);
    let max_silent_ms = (args.max_silent_active_secs.max(1) as i64).saturating_mul(1000);

    let mut cache = ProbeCache::default();
    let mut heartbeat_supported = true;
    let mut next_heartbeat_ms = 0i64;
    let mut heartbeat_backoff_secs = 15u64;
    let mut dead_polls = 0u32;
    let mut last_parent = None;

    loop {
        if STOP_REQUESTED.load(Ordering::Relaxed) {
            return Ok(0);
        }
        let Some(state) = read_state(&state_path) else {
            return Ok(0);
        };
        if state.stopped {
            return Ok(0);
        }
        let parent = state.parent(args);
        if last_parent.is_some() && last_parent != parent {
            // The session moved to another process: old observations are void.
            cache = ProbeCache::default();
        }
        last_parent = parent;
        if state.seen_artifact {
            cache.seen_artifact = true;
        }
        let now = now_ms();
        if now > state.max_expires_ms.saturating_add(60_000) {
            return Ok(0);
        }

        let session_state = probe_session(
            &harness,
            &session,
            &paths,
            parent,
            now,
            max_silent_ms,
            &mut cache,
        );
        dead_polls = if session_state == SessionState::Dead {
            dead_polls.saturating_add(1)
        } else {
            0
        };
        match session_state {
            SessionState::Idle { since_ms }
                if now.saturating_sub(since_ms.max(state.last_claim_ms)) >= idle_grace_ms =>
            {
                if should_release_after_confirm(
                    &state_path,
                    state.last_claim_ms,
                    &harness,
                    &session,
                    &paths,
                    args,
                    &mut cache,
                ) && try_release_and_mark_stopped(
                    client,
                    &local_agent,
                    &state_path,
                    state.last_claim_ms,
                    state.hub_claim_ms,
                ) {
                    return Ok(0);
                }
            }
            // Within the grace an idle owner still holds its claims, so the hub
            // has to list them as live ones.
            SessionState::Active | SessionState::Idle { .. } => {
                if heartbeat_supported && now >= next_heartbeat_ms {
                    let req = ClaimHeartbeatRequest {
                        agent: local_agent.clone(),
                        extend_ttl_secs: Some(args.extend_ttl_secs.max(60)),
                    };
                    match client.claim_heartbeat_if_supported(&req) {
                        Ok(Some(res)) => {
                            next_heartbeat_ms = now.saturating_add(heartbeat_ms);
                            heartbeat_backoff_secs = 15;
                            if res.active_claims == 0 {
                                return Ok(0);
                            }
                            if let Some(new_max_exp) = res.max_expires_ms.or(res.min_expires_ms) {
                                let _ = with_state_lock(&state_path, || {
                                    if let Some(mut cur) = read_state(&state_path) {
                                        if !cur.stopped && new_max_exp > cur.max_expires_ms {
                                            cur.max_expires_ms = new_max_exp;
                                            let _ = write_state(&state_path, &cur);
                                        }
                                    }
                                });
                            }
                        }
                        Ok(None) => {
                            heartbeat_supported = false;
                        }
                        Err(err) => {
                            if is_http_error(&err, &["401", "403"]) {
                                return Ok(0);
                            }
                            next_heartbeat_ms =
                                now.saturating_add((heartbeat_backoff_secs as i64) * 1000);
                            heartbeat_backoff_secs = (heartbeat_backoff_secs.saturating_mul(2))
                                .min(MAX_HEARTBEAT_BACKOFF_SECS);
                        }
                    }
                }
            }
            SessionState::Dead => {
                if (args.once || dead_polls >= DEAD_POLLS_BEFORE_RELEASE)
                    && should_release_after_confirm(
                        &state_path,
                        state.last_claim_ms,
                        &harness,
                        &session,
                        &paths,
                        args,
                        &mut cache,
                    )
                    && try_release_and_mark_stopped(
                        client,
                        &local_agent,
                        &state_path,
                        state.last_claim_ms,
                        state.hub_claim_ms,
                    )
                {
                    return Ok(0);
                }
            }
            SessionState::Aborted { since_ms } => {
                if now.saturating_sub(since_ms.max(state.last_claim_ms)) >= abort_grace_ms
                    && should_release_after_confirm(
                        &state_path,
                        state.last_claim_ms,
                        &harness,
                        &session,
                        &paths,
                        args,
                        &mut cache,
                    )
                    && try_release_and_mark_stopped(
                        client,
                        &local_agent,
                        &state_path,
                        state.last_claim_ms,
                        state.hub_claim_ms,
                    )
                {
                    return Ok(0);
                }
            }
            // An unreadable file of a known session is not evidence of its end.
            SessionState::Unknown if cache.seen_artifact => {}
            SessionState::Unknown => {
                return Ok(0);
            }
        }

        if args.once || !sleep_interruptible(poll_dur) {
            return Ok(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn filename_matching_requires_delimiter_boundaries() {
        assert!(filename_matches_session(
            "rollout-2026-12-27-01a2b587-6284-7c52-8853-59842d73b9bb.jsonl",
            "01a2b587-6284-7c52-8853-59842d73b9bb"
        ));
        assert!(filename_matches_session(
            "rollout-2026-12-27-01a2b587-6284-7c52-8853-59842d73b9bb_01a2b5c1.jsonl",
            "01a2b587-6284-7c52-8853-59842d73b9bb"
        ));
        assert!(!filename_matches_session(
            "rollout-2026-12-27-01a2b587-6284-7c52-8853-59842d73b9bbx.jsonl",
            "01a2b587-6284-7c52-8853-59842d73b9bb"
        ));
    }

    #[test]
    fn claude_probe_tracks_busy_idle_dead_parent_only_and_disappeared() {
        let dir = TempDir::new().unwrap();
        let sessions = dir.path().join("sessions");
        std::fs::create_dir_all(&sessions).unwrap();
        let paths = ProbePaths {
            claude_sessions_dir: Some(sessions.clone()),
            ..Default::default()
        };
        let sid = "claude-sess-1";
        let file = sessions.join("123.json");
        let self_pid = std::process::id() as u64;
        let self_start = process_start_token(self_pid);
        let mut cache = ProbeCache::default();

        std::fs::write(
            &file,
            serde_json::json!({
                "pid": self_pid,
                "sessionId": sid,
                "status": "busy",
                "updatedAt": 1000
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            probe_claude(&paths, sid, None, None, &mut cache),
            SessionState::Active
        );

        std::fs::write(
            &file,
            serde_json::json!({
                "pid": self_pid,
                "sessionId": sid,
                "status": "idle",
                "updatedAt": 2000
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            probe_claude(&paths, sid, None, None, &mut cache),
            SessionState::Idle { since_ms: 2000 }
        );

        // PID mismatch via start token catches PID reuse.
        let mut reuse_cache = ProbeCache {
            claude_pid: Some((self_pid, self_start.map(|s| s.wrapping_add(1)))),
            ..Default::default()
        };
        if self_start.is_some() {
            assert_eq!(
                probe_claude(&paths, sid, None, None, &mut reuse_cache),
                SessionState::Dead
            );
        }

        std::fs::write(
            &file,
            serde_json::json!({
                "pid": 999_999_999u64,
                "sessionId": sid,
                "status": "busy",
                "updatedAt": 3000
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            probe_claude(&paths, sid, None, None, &mut cache),
            SessionState::Dead
        );

        std::fs::remove_file(&file).unwrap();
        assert_eq!(
            probe_claude(&paths, sid, None, None, &mut cache),
            SessionState::Dead
        );

        // Headless claude -p MCP session (no sessions/*.json, live parent PID).
        let mut parent_cache = ProbeCache::default();
        assert_eq!(
            probe_claude(
                &paths,
                "headless-sess",
                Some(self_pid),
                self_start,
                &mut parent_cache
            ),
            SessionState::Active
        );
        assert_eq!(
            probe_claude(
                &paths,
                "headless-sess",
                Some(999_999_999u64),
                None,
                &mut parent_cache
            ),
            SessionState::Dead
        );

        let mut fresh_cache = ProbeCache::default();
        assert_eq!(
            probe_claude(&paths, "unknown-sess", None, None, &mut fresh_cache),
            SessionState::Unknown
        );
    }

    #[test]
    fn codex_probe_handles_abort_latching_rotation_agent_message_and_parent_restart() {
        let dir = TempDir::new().unwrap();
        let nested = dir
            .path()
            .join("sessions")
            .join("2026")
            .join("12")
            .join("28");
        std::fs::create_dir_all(&nested).unwrap();
        let sid = "01a2b587-6284-7c52-8853-59842d73b9bb";
        let rollout = nested.join(format!("rollout-2026-12-28T00-00-00-{sid}.jsonl"));
        let paths = ProbePaths {
            codex_sessions_dir: Some(dir.path().join("sessions")),
            ..Default::default()
        };
        let mut cache = ProbeCache::default();
        let now = now_ms();

        // turn_aborted followed by item_completed and token_count stays Aborted and latches since_ms.
        let aborted_lines = [
            r#"{"type":"event_msg","payload":{"type":"task_started"}}"#,
            r#"{"type":"event_msg","payload":{"type":"turn_aborted"}}"#,
            r#"{"type":"event_msg","payload":{"type":"item_completed"}}"#,
            r#"{"type":"event_msg","payload":{"type":"token_count"}}"#,
        ]
        .join("\n");
        std::fs::write(&rollout, &aborted_lines).unwrap();
        let first_abort = probe_codex(&paths, sid, None, None, now, 1_800_000, &mut cache);
        let first_since = match first_abort {
            SessionState::Aborted { since_ms } => since_ms,
            other => panic!("expected Aborted, got {other:?}"),
        };
        // Appending trailing metadata must not reset latched abort timestamp.
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(
            &rollout,
            format!("{aborted_lines}\n{{\"type\":\"world_state\",\"payload\":{{}}}}"),
        )
        .unwrap();
        assert_eq!(
            probe_codex(&paths, sid, None, None, now, 1_800_000, &mut cache),
            SessionState::Aborted {
                since_ms: first_since
            }
        );

        // agent_message resumes Active and clears latched terminal state.
        let resumed = [
            r#"{"type":"event_msg","payload":{"type":"turn_aborted"}}"#,
            r#"{"type":"response_item","payload":{"type":"agent_message"}}"#,
            r#"{"type":"token_usage_record","payload":{}}"#,
        ]
        .join("\n");
        std::fs::write(&rollout, resumed).unwrap();
        assert_eq!(
            probe_codex(&paths, sid, None, None, now, 1_800_000, &mut cache),
            SessionState::Active
        );

        // Dead parent PID downgrades quiet Active rollout to Aborted (60s grace) rather than Dead.
        let mut dead_parent_cache = ProbeCache::default();
        assert!(matches!(
            probe_codex(
                &paths,
                sid,
                Some(999_999_999),
                None,
                now + 5_000,
                1_800_000,
                &mut dead_parent_cache
            ),
            SessionState::Aborted { .. }
        ));
        assert!(dead_parent_cache.parent_died_ms.is_some());

        // Subsequent file activity after parent death marks hot restart and restores Active.
        std::thread::sleep(Duration::from_millis(10));
        std::fs::write(
            &rollout,
            r#"{"type":"event_msg","payload":{"type":"task_started"}}"#,
        )
        .unwrap();
        let died_earlier = now - 5_000;
        dead_parent_cache.parent_died_ms = Some(died_earlier);
        assert_eq!(
            probe_codex(
                &paths,
                sid,
                Some(999_999_999),
                None,
                now,
                1_800_000,
                &mut dead_parent_cache
            ),
            SessionState::Active
        );
        assert!(dead_parent_cache.ignore_parent_pid);

        // Wide fallback tail: task_complete followed by >64 KiB of token_count noise.
        let mut wide =
            String::from("{\"type\":\"event_msg\",\"payload\":{\"type\":\"task_complete\"}}\n");
        for _ in 0..1000 {
            wide.push_str(&format!(
                "{{\"type\":\"event_msg\",\"payload\":{{\"type\":\"token_count\",\"pad\":\"{}\"}}}}\n",
                "x".repeat(80)
            ));
        }
        assert!(wide.len() > CODEX_TAIL_BYTES);
        assert!(wide.len() < CODEX_FALLBACK_TAIL_BYTES);
        std::fs::write(&rollout, wide).unwrap();
        assert!(matches!(
            probe_codex(&paths, sid, None, None, now, 1_800_000, &mut cache),
            SessionState::Idle { .. }
        ));
    }

    #[test]
    fn codex_probe_switches_to_newer_rollout_when_cached_is_idle() {
        let dir = TempDir::new().unwrap();
        let old_dir = dir.path().join("sessions/2026/12/27");
        let new_dir = dir.path().join("sessions/2026/12/28");
        std::fs::create_dir_all(&old_dir).unwrap();
        std::fs::create_dir_all(&new_dir).unwrap();
        let sid = "01a2b587-6284-7c52-8853-59842d73b9bb";
        let old_rollout = old_dir.join(format!("rollout-2026-12-27T00-00-00-{sid}.jsonl"));
        std::fs::write(
            &old_rollout,
            r#"{"type":"event_msg","payload":{"type":"task_complete"}}"#,
        )
        .unwrap();
        let paths = ProbePaths {
            codex_sessions_dir: Some(dir.path().join("sessions")),
            ..Default::default()
        };
        let mut cache = ProbeCache::default();
        let now = now_ms();
        assert!(matches!(
            probe_codex(&paths, sid, None, None, now, 1_800_000, &mut cache),
            SessionState::Idle { .. }
        ));
        std::thread::sleep(Duration::from_millis(20));
        let new_rollout = new_dir.join(format!("rollout-2026-12-28T00-00-00-{sid}.jsonl"));
        std::fs::write(
            &new_rollout,
            r#"{"type":"event_msg","payload":{"type":"task_started"}}"#,
        )
        .unwrap();
        assert_eq!(
            probe_codex(&paths, sid, None, None, now, 1_800_000, &mut cache),
            SessionState::Active
        );
        assert_eq!(cache.codex_rollout, Some(new_rollout));
    }

    #[test]
    fn agy_transcript_fallback_checks_only_last_step() {
        let dir = TempDir::new().unwrap();
        let conv = dir.path().join("conversations");
        let brain = dir.path().join("brain");
        let sid = "agy-conv-1";
        let logs = brain.join(sid).join(".system_generated").join("logs");
        std::fs::create_dir_all(&conv).unwrap();
        std::fs::create_dir_all(&logs).unwrap();
        let transcript = logs.join("transcript.jsonl");
        let paths = ProbePaths {
            agy_presence_dir: None,
            agy_conversations_dir: Some(conv),
            agy_brain_dir: Some(brain),
            ..Default::default()
        };
        let mut cache = ProbeCache::default();
        let now = now_ms();

        // Older RUNNING step followed by final PLANNER_RESPONSE without tool_calls -> Idle immediately.
        std::fs::write(
            &transcript,
            [
                r#"{"type":"GENERIC","status":"RUNNING"}"#,
                r#"{"type":"PLANNER_RESPONSE","status":"DONE"}"#,
            ]
            .join("\n"),
        )
        .unwrap();
        assert!(matches!(
            probe_agy(&paths, sid, None, None, now, 1_800_000, &mut cache),
            SessionState::Idle { .. }
        ));

        // PLANNER_RESPONSE with non-empty tool_calls -> Active.
        std::fs::write(
            &transcript,
            r#"{"type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command"}]}"#,
        )
        .unwrap();
        assert_eq!(
            probe_agy(&paths, sid, None, None, now, 1_800_000, &mut cache),
            SessionState::Active
        );

        // CANCELED final step -> Aborted.
        std::fs::write(&transcript, r#"{"type":"GENERIC","status":"CANCELED"}"#).unwrap();
        assert!(matches!(
            probe_agy(&paths, sid, None, None, now, 1_800_000, &mut cache),
            SessionState::Aborted { .. }
        ));
    }

    /// Other systems have no read-only lock probe and rely on the transcript.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn agy_kernel_presence_lock_tracks_active_crash_idle_and_deleted() {
        let dir = TempDir::new().unwrap();
        let presence = dir.path().join("presence");
        let conv = dir.path().join("conversations");
        let brain = dir.path().join("brain");
        let sid = "agy-lock-1";
        let logs = brain.join(sid).join(".system_generated").join("logs");
        std::fs::create_dir_all(&presence).unwrap();
        std::fs::create_dir_all(&conv).unwrap();
        std::fs::create_dir_all(&logs).unwrap();
        let lock_path = presence.join(format!("{sid}.lock"));
        let transcript = logs.join("transcript.jsonl");
        let db_path = conv.join(format!("{sid}.db"));
        std::fs::write(&db_path, b"").unwrap();
        std::fs::write(
            &transcript,
            r#"{"type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command"}]}"#,
        )
        .unwrap();
        let paths = ProbePaths {
            agy_presence_dir: Some(presence),
            agy_conversations_dir: Some(conv),
            agy_brain_dir: Some(brain),
            ..Default::default()
        };
        let mut cache = ProbeCache::default();
        let now = now_ms();

        // 1. Held kernel lock stays Active even far past silent file mtime.
        let guard = aim_fs::try_lock_file_exclusive(&lock_path).unwrap();
        assert_eq!(
            probe_agy(
                &paths,
                sid,
                None,
                None,
                now + 2_700_000,
                1_800_000,
                &mut cache
            ),
            SessionState::Active
        );

        // 2. Dropped lock while transcript ends mid-tool-call -> Aborted after settle window.
        drop(guard);
        assert!(matches!(
            probe_agy(&paths, sid, None, None, now + 5_000, 1_800_000, &mut cache),
            SessionState::Aborted { .. }
        ));

        // 3. Final PLANNER_RESPONSE without tool_calls while unlocked -> Idle.
        std::fs::write(
            &transcript,
            r#"{"type":"PLANNER_RESPONSE","status":"DONE"}"#,
        )
        .unwrap();
        assert!(matches!(
            probe_agy(&paths, sid, None, None, now + 5_000, 1_800_000, &mut cache),
            SessionState::Idle { .. }
        ));

        // 4. Cold cache seeded with persisted seen_artifact=true reports Dead once files vanish.
        std::fs::remove_file(&lock_path).unwrap();
        std::fs::remove_file(&transcript).unwrap();
        std::fs::remove_file(&db_path).unwrap();
        let mut cold_cache = ProbeCache {
            seen_artifact: true,
            ..Default::default()
        };
        assert_eq!(
            probe_agy(
                &paths,
                sid,
                None,
                None,
                now + 10_000,
                1_800_000,
                &mut cold_cache
            ),
            SessionState::Dead
        );
    }

    #[test]
    fn aba_confirm_and_watch_pruning_behave_safely() {
        let dir = TempDir::new().unwrap();
        let state_path = dir.path().join("state.json");
        let sessions = dir.path().join("sessions");
        std::fs::create_dir_all(&sessions).unwrap();
        let sid = "claude-aba";
        let file = sessions.join("1.json");
        std::fs::write(
            &file,
            serde_json::json!({
                "pid": 999_999_999u64,
                "sessionId": sid,
                "status": "idle",
                "updatedAt": 1000
            })
            .to_string(),
        )
        .unwrap();
        let paths = ProbePaths {
            claude_sessions_dir: Some(sessions),
            ..Default::default()
        };
        let mut cache = ProbeCache::default();

        write_state(
            &state_path,
            &WatchState {
                agent: format!("claude:{sid}"),
                last_claim_ms: 5000,
                hub_claim_ms: Some(5000),
                max_expires_ms: 999_999_999_999,
                seen_artifact: true,
                parent_pid: None,
                parent_start: None,
                stopped: false,
            },
        )
        .unwrap();
        let args = WatchArgs {
            parent_pid: None,
            parent_start: None,
            poll_secs: 1,
            heartbeat_secs: 60,
            extend_ttl_secs: 600,
            abort_grace_secs: 60,
            idle_grace_secs: 300,
            max_silent_active_secs: 1800,
            once: true,
        };
        assert!(should_release_after_confirm(
            &state_path,
            5000,
            "claude",
            sid,
            &paths,
            &args,
            &mut cache
        ));
        assert!(!should_release_after_confirm(
            &state_path,
            4000,
            "claude",
            sid,
            &paths,
            &args,
            &mut cache
        ));

        // Prune removes old stopped entries and preserves active ones.
        let watch_root = dir.path().join("watch");
        std::fs::create_dir_all(&watch_root).unwrap();
        let old_stem = "0123456789abcdef0123456789abcdef";
        let live_stem = "fedcba9876543210fedcba9876543210";
        let now = now_ms();
        write_state(
            &watch_root.join(format!("{old_stem}.json")),
            &WatchState {
                agent: "codex:old".into(),
                last_claim_ms: now - WATCH_PRUNE_AFTER_MS - 10_000,
                hub_claim_ms: None,
                max_expires_ms: now - 10_000,
                seen_artifact: true,
                parent_pid: None,
                parent_start: None,
                stopped: true,
            },
        )
        .unwrap();
        write_state(
            &watch_root.join(format!("{live_stem}.json")),
            &WatchState {
                agent: "codex:live".into(),
                last_claim_ms: now - 1_000,
                hub_claim_ms: Some(now - 1_000),
                max_expires_ms: now + 600_000,
                seen_artifact: true,
                parent_pid: None,
                parent_start: None,
                stopped: false,
            },
        )
        .unwrap();
        prune_finished_watch_files(&watch_root, now);
        assert!(!watch_root.join(format!("{old_stem}.json")).exists());
        assert!(watch_root.join(format!("{live_stem}.json")).exists());
    }

    #[test]
    fn permanent_errors_match_the_client_error_format() {
        assert!(is_permanent_http_error("AIM server error (403): denied"));
        assert!(is_permanent_http_error("AIM server error (401)"));
        assert!(!is_permanent_http_error("AIM server error (503): try 403"));
        assert!(!is_permanent_http_error(
            "connect to 10.0.0.1:4010 failed (404)"
        ));
    }

    #[test]
    fn stored_parent_wins_over_the_spawn_arguments() {
        let args = WatchArgs {
            parent_pid: Some(1),
            parent_start: Some(2),
            poll_secs: 1,
            heartbeat_secs: 1,
            extend_ttl_secs: 60,
            abort_grace_secs: 1,
            idle_grace_secs: 1,
            max_silent_active_secs: 1,
            once: true,
        };
        // State written by a build without the parent fields stays readable.
        let mut state: WatchState = serde_json::from_value(serde_json::json!({
            "agent": "claude:a", "last_claim_ms": 1, "max_expires_ms": 2
        }))
        .unwrap();
        assert_eq!(state.parent(&args), Some((1, Some(2))));
        state.parent_pid = Some(7);
        assert_eq!(state.parent(&args), Some((7, None)));
    }

    #[cfg(unix)]
    #[test]
    fn finished_watcher_children_are_reaped() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "echo $$ > \"$1\"", "sh"]).arg(&pid_file);
        configure_detached(&mut cmd);
        spawn_and_reap(cmd).unwrap().join().unwrap();
        let pid: libc::pid_t = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // An unreaped child would still be known to the parent here.
        let mut status = 0;
        assert_eq!(
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) },
            -1
        );
    }

    #[test]
    fn singleton_lock_prevents_duplicate_watchers() {
        let dir = TempDir::new().unwrap();
        let lock = dir.path().join("test.lock");
        let _guard = aim_fs::try_lock_file_exclusive(&lock).unwrap();
        assert!(aim_fs::try_lock_file_exclusive(&lock).is_err());
    }
}
