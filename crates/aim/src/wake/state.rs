use std::collections::BTreeMap;
use std::path::Path;

use aim_proto::wire::Message;
use serde::{Deserialize, Serialize};

const MAX_STATE_BYTES: usize = 4 * 1024 * 1024;
const MAX_RECORDED_DISPATCHES_PER_AGENT: usize = 512;
const MAX_DEFERRED_PER_AGENT: usize = 256;
const MAX_TARGET_DEFERRED_BYTES: usize = 256 * 1024;
const MAX_DEFERRED_BYTES: usize = 2 * 1024 * 1024;
const RETENTION_MS: i64 = 86_400_000;
/// A rediscovered Codex thread is scanned from its creation, so its cursor must
/// outlive every message that could still be delivered again.
const CODEX_RETENTION_MS: i64 = aim_proto::wire::MAX_EXPIRY_SECS as i64 * 1000;
const MAX_RETIRED: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchStatus {
    InFlight,
    Delivered,
    Uncertain,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DispatchRecord {
    pub seq: u64,
    pub msg_id: String,
    pub status: DispatchStatus,
    pub updated_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_expiry: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_alert: Option<super::queue::Alert>,
}

impl DispatchRecord {
    // Keep the v1 state format readable by existing daemons. Only fixed local
    // tags can appear in delivery reports, never child process diagnostics.
    pub fn is_queued(&self) -> bool {
        self.status == DispatchStatus::Delivered
            && matches!(
                self.detail.as_deref(),
                Some("queued" | "queued_resume_warning")
            )
    }

    fn disposable(&self) -> bool {
        self.status == DispatchStatus::Delivered
            && (!self.is_queued() || self.queue_alert == Some(super::queue::Alert::Expired))
    }

    pub fn is_simulated(&self) -> bool {
        self.status == DispatchStatus::Delivered && self.detail.as_deref() == Some("dry-run")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeferredWake {
    pub deliver_at_ms: i64,
    pub message: Message,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AgentWakeState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovered_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presence_owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acked: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_ack: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_seq_head: Option<u64>,
    /// Highest message left to the interactive reader by the wake filter.
    /// The scan cursor may pass it. A cumulative ACK must not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_through: Option<u64>,
    #[serde(default)]
    pub records: BTreeMap<u64, DispatchRecord>,
    #[serde(default)]
    pub deferred: Vec<DeferredWake>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WakeState {
    pub version: u32,
    #[serde(default)]
    pub agents: BTreeMap<String, AgentWakeState>,
}

impl Default for WakeState {
    fn default() -> Self {
        Self {
            version: 1,
            agents: BTreeMap::new(),
        }
    }
}

impl WakeState {
    pub fn load_for_run(path: &Path, now_ms: i64) -> Result<(Self, bool), String> {
        let mut state = Self::load_readonly(path)?;
        let mut recovered_uncertain = false;
        for agent_state in state.agents.values_mut() {
            for record in agent_state.records.values_mut() {
                if record.status == DispatchStatus::InFlight {
                    record.status = DispatchStatus::Uncertain;
                    record.updated_ms = now_ms;
                    record.detail = Some(
                        "previous wake process exited before dispatch completed; refusing automatic retry"
                            .into(),
                    );
                    recovered_uncertain = true;
                }
            }
        }
        Ok((state, recovered_uncertain))
    }

    pub fn load_readonly(path: &Path) -> Result<Self, String> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("refusing symlink state file {}", path.display()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(e) => return Err(format!("cannot inspect {}: {e}", path.display())),
        }
        let raw = aim_fs::read_private_string(path, MAX_STATE_BYTES)?;
        let state: WakeState =
            serde_json::from_str(&raw).map_err(|e| format!("invalid wake state JSON: {e}"))?;
        if state.version != 1 {
            return Err(format!("unsupported wake state version {}", state.version));
        }
        Ok(state)
    }

    pub fn serialized_size_ok(&self) -> bool {
        serde_json::to_vec_pretty(self).is_ok_and(|bytes| bytes.len() <= MAX_STATE_BYTES)
    }

    pub fn prune_terminal_records_for_budget(&mut self) -> bool {
        if self.serialized_size_ok() {
            return false;
        }
        // Only delivered history covered by the cursor is disposable. Never lose
        // the record that prevents an ack or an automatic replay.
        let mut changed = false;
        for st in self.agents.values_mut() {
            st.records.retain(|seq, r| {
                let prune = r.disposable() && st.cursor.is_some_and(|c| *seq <= c);
                changed |= prune;
                !prune
            });
        }
        changed
    }

    pub fn collect_retired(
        &mut self,
        active: &std::collections::BTreeSet<String>,
        now: i64,
    ) -> bool {
        let mut changed = false;
        let mut retained = Vec::new();
        for (id, st) in &mut self.agents {
            let old = st.deferred.len();
            for item in st.deferred.iter().filter(|d| d.message.expires_ms <= now) {
                let seq = item.message.seq;
                if seq > st.acked.unwrap_or(0) {
                    st.skipped_through = st.skipped_through.max(Some(seq));
                    super::wake_log(
                        "WARN",
                        &format!("expired before scheduled dispatch seq={seq} for {id}; no ACK"),
                    );
                }
            }
            st.deferred.retain(|d| d.message.expires_ms > now);
            changed |= old != st.deferred.len();
            let Some(seen) = st.discovered_ms else {
                continue;
            };
            if active.contains(id)
                || st.presence_owner.is_some()
                || st.pending_ack.is_some()
                || !st.deferred.is_empty()
                || st.records.values().any(|r| !r.disposable())
            {
                continue;
            }
            let old = st.records.len();
            st.records
                .retain(|seq, _| st.cursor.is_none_or(|c| *seq > c));
            changed |= old != st.records.len();
            if st.records.is_empty() {
                retained.push((std::cmp::Reverse(seen), id.clone()));
            }
        }
        retained.sort_unstable();
        for (index, (std::cmp::Reverse(seen), id)) in retained.into_iter().enumerate() {
            let retention = if id.starts_with("codex:") {
                CODEX_RETENTION_MS
            } else {
                RETENTION_MS
            };
            if index >= MAX_RETIRED || now.saturating_sub(seen) >= retention {
                self.agents.remove(&id);
                changed = true;
            }
        }
        changed
    }

    pub fn defer(&mut self, id: &str, at: i64, msg: Message) -> Result<(), Box<Message>> {
        let used = self
            .agents
            .values()
            .map(AgentWakeState::deferred_bytes)
            .sum::<usize>();
        if used.saturating_add(deferred_size(at, &msg)) > MAX_DEFERRED_BYTES {
            return Err(Box::new(msg));
        }
        self.agent_mut(id).defer_message(at, msg)
    }

    pub fn save(&mut self, path: &Path) -> Result<(), String> {
        let _ = self.prune_terminal_records_for_budget();
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("cannot serialize wake state: {e}"))?;
        if json.len() > MAX_STATE_BYTES {
            return Err(format!(
                "wake state size {} exceeds maximum {} bytes",
                json.len(),
                MAX_STATE_BYTES
            ));
        }
        aim_fs::write_private_atomic(path, &json, true)
    }

    pub fn agent_mut(&mut self, agent_id: &str) -> &mut AgentWakeState {
        self.agents.entry(agent_id.to_string()).or_default()
    }

    pub fn earliest_due_ms_for<'a>(
        &self,
        target_ids: impl IntoIterator<Item = &'a str>,
    ) -> Option<i64> {
        target_ids
            .into_iter()
            .filter_map(|id| self.agents.get(id))
            .flat_map(|a| a.deferred.iter().map(|d| d.deliver_at_ms))
            .min()
    }
}

fn deferred_size(deliver_at_ms: i64, message: &Message) -> usize {
    serde_json::to_vec_pretty(&DeferredWake {
        deliver_at_ms,
        message: message.clone(),
    })
    .map_or(MAX_STATE_BYTES, |v| v.len())
}

impl AgentWakeState {
    pub fn leave_unread(&mut self, seq: u64) {
        if seq > self.acked.unwrap_or(0) {
            self.skipped_through = self.skipped_through.max(Some(seq));
        }
    }

    fn deferred_bytes(&self) -> usize {
        self.deferred
            .iter()
            .map(|d| deferred_size(d.deliver_at_ms, &d.message))
            .sum()
    }
    pub fn can_record(&self) -> bool {
        self.records.values().filter(|r| !r.disposable()).count()
            < MAX_RECORDED_DISPATCHES_PER_AGENT
    }

    pub fn has_seq(&self, seq: u64) -> bool {
        self.records.contains_key(&seq) || self.deferred.iter().any(|d| d.message.seq == seq)
    }

    pub fn mark_in_flight(&mut self, seq: u64, msg_id: &str, now_ms: i64) {
        self.records.insert(
            seq,
            DispatchRecord {
                seq,
                msg_id: msg_id.to_string(),
                status: DispatchStatus::InFlight,
                updated_ms: now_ms,
                detail: None,
                queue_expiry: None,
                queue_alert: None,
            },
        );
        self.prune_records();
    }

    pub fn finish_record(
        &mut self,
        seq: u64,
        msg_id: &str,
        status: DispatchStatus,
        now_ms: i64,
        detail: Option<String>,
    ) {
        self.records.insert(
            seq,
            DispatchRecord {
                seq,
                msg_id: msg_id.to_string(),
                status,
                updated_ms: now_ms,
                detail,
                queue_expiry: self.records.get(&seq).and_then(|r| r.queue_expiry),
                queue_alert: None,
            },
        );
        self.prune_records();
    }

    pub fn defer_message(&mut self, deliver_at_ms: i64, msg: Message) -> Result<(), Box<Message>> {
        if self.has_seq(msg.seq) {
            return Ok(());
        }
        if self.deferred.len() >= MAX_DEFERRED_PER_AGENT
            || self
                .deferred_bytes()
                .saturating_add(deferred_size(deliver_at_ms, &msg))
                > MAX_TARGET_DEFERRED_BYTES
        {
            return Err(Box::new(msg));
        }
        self.deferred.push(DeferredWake {
            deliver_at_ms,
            message: msg,
        });
        self.deferred
            .sort_by_key(|d| (d.deliver_at_ms, d.message.seq));
        Ok(())
    }

    pub fn next_due_at(&self, now_ms: i64) -> Option<i64> {
        self.deferred
            .iter()
            .find(|item| item.deliver_at_ms <= now_ms)
            .map(|item| item.deliver_at_ms)
    }

    pub fn pop_next_due_entry(&mut self, now_ms: i64) -> Option<DeferredWake> {
        let idx = self
            .deferred
            .iter()
            .position(|item| item.deliver_at_ms <= now_ms)?;
        Some(self.deferred.remove(idx))
    }

    pub fn take_due(&mut self, now_ms: i64) -> Vec<Message> {
        let mut due = Vec::new();
        let mut keep = Vec::with_capacity(self.deferred.len());
        for item in self.deferred.drain(..) {
            if item.deliver_at_ms <= now_ms {
                due.push(item.message);
            } else {
                keep.push(item);
            }
        }
        self.deferred = keep;
        due
    }

    fn prune_records(&mut self) {
        if self.records.len() <= MAX_RECORDED_DISPATCHES_PER_AGENT {
            return;
        }
        let excess = self.records.len() - MAX_RECORDED_DISPATCHES_PER_AGENT;
        let mut to_remove: Vec<u64> = self
            .records
            .iter()
            .filter(|(seq, rec)| self.cursor.is_some_and(|c| **seq <= c) && rec.disposable())
            .take(excess)
            .map(|(seq, _)| *seq)
            .collect();
        for seq in to_remove.drain(..) {
            self.records.remove(&seq);
        }
    }
}
