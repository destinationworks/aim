use std::collections::VecDeque;
use std::sync::Mutex;

use serde::Serialize;

use crate::store::{now_ms, StoreError};

/// In-memory snapshot size per ring. The durable, complete record is the JSON
/// line written to stderr (journald under systemd); the rings only back
/// `snapshot()`. Security events (denials, key reloads) live in their own ring
/// so routine traffic can never evict them.
const MAX_RETAINED_RECORDS: usize = 1024;

/// Structured security audit record. Never includes bearer tokens, message
/// bodies, payloads, notes, worktree paths, or raw URLs/query strings.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct AuditRecord {
    pub ts_ms: i64,
    pub event: &'static str,
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub performative: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicate: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl AuditRecord {
    fn base(event: &'static str, outcome: &'static str) -> Self {
        Self {
            ts_ms: now_ms(),
            event,
            outcome,
            host: None,
            agent: None,
            peer_ip: None,
            method: None,
            performative: None,
            seq: None,
            thread: None,
            duplicate: None,
            sha256: None,
            key_count: None,
            group_count: None,
            policy: None,
            reason: None,
        }
    }
}

pub struct AuditLogger {
    emit_stderr: bool,
    records: Mutex<VecDeque<AuditRecord>>,
    security_records: Mutex<VecDeque<AuditRecord>>,
}

impl Default for AuditLogger {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditLogger {
    pub fn new() -> Self {
        Self {
            emit_stderr: true,
            records: Mutex::new(VecDeque::with_capacity(64)),
            security_records: Mutex::new(VecDeque::with_capacity(64)),
        }
    }

    pub fn record(&self, rec: AuditRecord) {
        if self.emit_stderr {
            if let Ok(line) = serde_json::to_string(&rec) {
                eprintln!("aim-server: audit {line}");
            }
        }
        let ring = if matches!(rec.event, "auth_deny" | "authz_deny" | "key_reload") {
            &self.security_records
        } else {
            &self.records
        };
        let mut guard = ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_RETAINED_RECORDS {
            guard.pop_front();
        }
        guard.push_back(rec);
    }

    pub fn snapshot(&self) -> Vec<AuditRecord> {
        let collect = |ring: &Mutex<VecDeque<AuditRecord>>| -> Vec<AuditRecord> {
            ring.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .cloned()
                .collect()
        };
        let mut all = collect(&self.records);
        all.extend(collect(&self.security_records));
        all.sort_by_key(|r| r.ts_ms);
        all
    }

    pub fn record_register(
        &self,
        host: &str,
        agent: Option<&str>,
        outcome: &'static str,
        reason: Option<&str>,
    ) {
        let mut rec = AuditRecord::base("register", outcome);
        rec.host = Some(host.to_string());
        rec.agent = agent.map(str::to_string);
        rec.reason = reason.map(str::to_string);
        self.record(rec);
    }

    pub fn record_deregister(
        &self,
        host: &str,
        agent: Option<&str>,
        outcome: &'static str,
        reason: Option<&str>,
    ) {
        let mut rec = AuditRecord::base("deregister", outcome);
        rec.host = Some(host.to_string());
        rec.agent = agent.map(str::to_string);
        rec.reason = reason.map(str::to_string);
        self.record(rec);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_send(
        &self,
        host: &str,
        agent: Option<&str>,
        performative: &str,
        seq: Option<u64>,
        thread: Option<&str>,
        duplicate: Option<bool>,
        outcome: &'static str,
        reason: Option<&str>,
    ) {
        let mut rec = AuditRecord::base("send", outcome);
        rec.host = Some(host.to_string());
        rec.agent = agent.map(str::to_string);
        rec.performative = Some(performative.to_string());
        rec.seq = seq;
        rec.thread = thread.map(str::to_string);
        rec.duplicate = duplicate;
        rec.reason = reason.map(str::to_string);
        self.record(rec);
    }

    pub fn record_artifact_put(
        &self,
        host: &str,
        agent: Option<&str>,
        sha256: Option<&str>,
        outcome: &'static str,
        reason: Option<&str>,
    ) {
        let mut rec = AuditRecord::base("artifact_put", outcome);
        rec.host = Some(host.to_string());
        rec.agent = agent.map(str::to_string);
        rec.sha256 = sha256.map(str::to_string);
        rec.reason = reason.map(str::to_string);
        self.record(rec);
    }

    pub fn record_artifact_get(
        &self,
        host: &str,
        sha256: Option<&str>,
        outcome: &'static str,
        reason: Option<&str>,
    ) {
        let mut rec = AuditRecord::base("artifact_get", outcome);
        rec.host = Some(host.to_string());
        rec.sha256 = sha256.map(str::to_string);
        rec.reason = reason.map(str::to_string);
        self.record(rec);
    }

    pub fn record_auth_deny(&self, peer_ip: Option<&str>, method: &str, reason: &str) {
        let mut rec = AuditRecord::base("auth_deny", "deny");
        rec.peer_ip = peer_ip.map(str::to_string);
        rec.method = Some(method.to_string());
        rec.reason = Some(reason.to_string());
        self.record(rec);
    }

    pub fn record_quota_exceeded(&self, peer_ip: Option<&str>, method: &str, reason: &str) {
        let mut rec = AuditRecord::base("quota_exceeded", "deny");
        rec.peer_ip = peer_ip.map(str::to_string);
        rec.method = Some(method.to_string());
        rec.reason = Some(reason.to_string());
        self.record(rec);
    }

    pub fn record_authz_deny(&self, host: &str, action: &str, reason: &str) {
        let mut rec = AuditRecord::base("authz_deny", "deny");
        rec.host = Some(host.to_string());
        rec.method = Some(action.to_string());
        rec.reason = Some(reason.to_string());
        self.record(rec);
    }

    pub fn record_key_reload(
        &self,
        ok: bool,
        key_count: usize,
        group_count: usize,
        policy: Option<&str>,
        reason: Option<&str>,
    ) {
        let mut rec = AuditRecord::base("key_reload", if ok { "allow" } else { "error" });
        rec.key_count = Some(key_count);
        rec.group_count = Some(group_count);
        rec.policy = policy.map(str::to_string);
        rec.reason = reason.map(str::to_string);
        self.record(rec);
    }
}

pub(crate) fn store_error_reason(err: &StoreError) -> &'static str {
    match err {
        StoreError::BadRequest(_) => "bad_request",
        StoreError::Forbidden(_) => "forbidden",
        StoreError::NotFound(_) => "not_found",
        StoreError::Conflict(_) => "conflict",
        StoreError::QuotaExceeded(_) => "quota_exceeded",
        StoreError::StorageFull(_) => "storage_full",
        StoreError::Internal(_) => "internal_error",
    }
}

pub(crate) fn is_authz_denial(err: &StoreError) -> bool {
    matches!(err, StoreError::Forbidden(_) | StoreError::NotFound(_))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quiet() -> AuditLogger {
        AuditLogger {
            emit_stderr: false,
            records: Mutex::new(VecDeque::new()),
            security_records: Mutex::new(VecDeque::new()),
        }
    }

    #[test]
    fn routine_traffic_cannot_evict_security_events() {
        let log = quiet();
        log.record_auth_deny(Some("203.0.113.9"), "POST", "unauthorized");
        log.record_authz_deny("rogue", "claim", "forbidden");
        log.record_key_reload(true, 3, 0, Some("pqc"), None);
        for _ in 0..(MAX_RETAINED_RECORDS * 2) {
            log.record_register("macbook", Some("macbook:codex:s1"), "allow", None);
        }
        let events: Vec<&str> = log.snapshot().iter().map(|r| r.event).collect();
        for expected in ["auth_deny", "authz_deny", "key_reload"] {
            assert!(
                events.contains(&expected),
                "security event {expected} evicted by routine traffic"
            );
        }
        assert!(events.len() <= 2 * MAX_RETAINED_RECORDS);
    }

    #[test]
    fn snapshot_is_ordered_by_time_across_both_rings() {
        let log = quiet();
        log.record_register("a", None, "allow", None);
        log.record_auth_deny(None, "GET", "unauthorized");
        log.record_register("b", None, "allow", None);
        let ts: Vec<i64> = log.snapshot().iter().map(|r| r.ts_ms).collect();
        let mut sorted = ts.clone();
        sorted.sort();
        assert_eq!(ts, sorted);
        assert_eq!(ts.len(), 3);
    }
}
