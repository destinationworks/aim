//! Durable evidence for thin Codex notifications. The CLI has no idempotent
//! resume-only operation. Re-enqueueing after an ambiguous exit can duplicate work.
use super::{state::DispatchRecord, wake_log, DispatchStatus, WakeState};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Alert {
    Delayed,
    Expired,
}

#[derive(Serialize)]
pub(super) struct View {
    agent: String,
    seq: u64,
    enqueue: &'static str,
    resume: &'static str,
    cursor_covers_seq: bool,
    expiry_ms: Option<i64>,
    alert: Option<Alert>,
}

fn alert(r: &DispatchRecord, now: i64, covered: bool) -> Option<Alert> {
    // A legacy record has no exact deadline. Its latest possible expiry
    // bounds retention, but must not appear as the message's actual TTL.
    let latest = r
        .updated_ms
        .saturating_add(aim_proto::wire::MAX_EXPIRY_SECS as i64 * 1000);
    if r.queue_alert == Some(Alert::Expired) || now >= r.queue_expiry.unwrap_or(latest) {
        Some(Alert::Expired)
    } else if !covered && now.saturating_sub(r.updated_ms) >= 300_000 {
        Some(Alert::Delayed)
    } else {
        None
    }
}

pub(super) fn views(state: &WakeState, now: i64) -> Vec<View> {
    let mut views = Vec::new();
    for (agent, st) in &state.agents {
        for r in st
            .records
            .values()
            .filter(|r| r.is_queued() || r.queue_expiry.is_some())
        {
            let covered = st.acked.is_some_and(|n| n >= r.seq);
            views.push(View {
                agent: agent.clone(),
                seq: r.seq,
                enqueue: if r.is_queued() {
                    "accepted"
                } else if r.status == DispatchStatus::Failed {
                    "not_started"
                } else {
                    "unknown"
                },
                resume: if r.detail.as_deref() == Some("queued_resume_warning") {
                    "warning"
                } else {
                    "unconfirmed"
                },
                cursor_covers_seq: covered,
                expiry_ms: r.queue_expiry,
                alert: alert(r, now, covered),
            });
        }
    }
    views
}

// Called before retirement and before the first ACK flush, including after a
// restart with a v1 "queued" record and a pending cumulative ACK.
pub(super) fn reconcile(state: &mut WakeState, now: i64) -> bool {
    let mut changed = false;
    for (id, st) in &mut state.agents {
        let mut barrier = st.skipped_through;
        for r in st.records.values_mut() {
            let covered = st.acked.is_some_and(|n| n >= r.seq);
            if !covered && (r.is_queued() || r.is_simulated() || r.queue_expiry.is_some()) {
                barrier = barrier.max(Some(r.seq));
            }
            if !r.is_queued() && r.queue_expiry.is_none() {
                continue;
            }
            let next = alert(r, now, covered);
            if next != r.queue_alert {
                changed = true;
                r.queue_alert = next;
                if let Some(reason) = next.filter(|_| !covered) {
                    wake_log("WARN", &format!("queue {reason:?} seq={} for {id}; processing unconfirmed, no replay or ACK", r.seq));
                }
            }
        }
        if barrier != st.skipped_through {
            st.skipped_through = barrier;
            changed = true;
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wake::safe_ack_watermark;

    #[test]
    fn legacy_pending_ack_and_later_delivery_cannot_skip_unread_queue() {
        let mut state = WakeState::default();
        let st = state.agent_mut("codex:synthetic");
        st.cursor = Some(8);
        st.pending_ack = Some(8);
        st.acked = Some(5);
        st.finish_record(
            6,
            "queue",
            DispatchStatus::Delivered,
            1,
            Some("queued".into()),
        );
        st.finish_record(8, "later", DispatchStatus::Delivered, 2, None);
        assert_eq!(safe_ack_watermark(st, 8), None);
        assert!(reconcile(&mut state, 300_002));
        assert_eq!(views(&state, 300_002)[0].alert, Some(Alert::Delayed));
        assert!(!reconcile(&mut state, 300_003));
        assert!(reconcile(&mut state, i64::MAX));
        assert_eq!(views(&state, i64::MAX)[0].alert, Some(Alert::Expired));
        let st = state.agent_mut("codex:synthetic");
        st.records.remove(&6);
        assert_eq!(safe_ack_watermark(st, 8), None);
        st.acked = Some(6);
        assert_eq!(safe_ack_watermark(st, 8), Some(8));
    }

    #[test]
    fn vanished_target_cannot_lose_queue_on_retirement() {
        let mut state = WakeState::default();
        let agent = "codex:retired";
        let st = state.agent_mut(agent);
        st.cursor = Some(10);
        st.discovered_ms = Some(1);
        st.finish_record(10, "m", DispatchStatus::Delivered, 1, Some("queued".into()));
        assert!(reconcile(&mut state, 2));
        state.collect_retired(&Default::default(), 3);
        assert!(state.agents[agent].has_seq(10));
        assert_eq!(views(&state, 3)[0].expiry_ms, None);
    }

    #[test]
    fn interrupted_worker_retains_deadline_and_never_claims_enqueue() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut state = WakeState::default();
        let st = state.agent_mut("codex:synthetic");
        st.mark_in_flight(2, "msg", 10);
        st.records.get_mut(&2).unwrap().queue_expiry = Some(50);
        state.save(&path).unwrap();
        let (mut restored, interrupted) = WakeState::load_for_run(&path, 20).unwrap();
        assert!(interrupted);
        assert!(reconcile(&mut restored, 50));
        let v = views(&restored, 50);
        assert_eq!(v[0].enqueue, "unknown");
        assert_eq!(v[0].alert, Some(Alert::Expired));
        restored.save(&path).unwrap();
        let (mut next, again) = WakeState::load_for_run(&path, 100).unwrap();
        assert!(!again && !reconcile(&mut next, 100));
        let st = &next.agents["codex:synthetic"];
        assert!(st.has_seq(2));
        assert_eq!(safe_ack_watermark(st, 3), None);
    }
}
