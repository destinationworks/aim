//! Exercise the entire policy/state/worker loop with deterministic hub responses.
use super::*;
use aim_proto::wire::{
    AckResponse, InboxResponse, MultiInboxResponse, WakePresence, WakePresenceResponse,
};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Hub {
    denied: bool,
    source: PathBuf,
    busy_on_poll: bool,
    polls: AtomicUsize,
    retired: AtomicUsize,
}

fn message(seq: u64) -> Message {
    Message {
        seq,
        msg_id: format!("msg-{seq}"),
        sender: "remote:codex:lead".into(),
        to: vec!["local:claude:one".into()],
        assigned_group: None,
        assigned_role: None,
        created_ms: now_ms() - 1000,
        expires_ms: now_ms() + 60_000,
        performative: aim_proto::Performative::Request,
        not_before_ms: None,
        task_category: Some("verification".into()),
        reply_to: None,
        thread: "work".into(),
        payload: None,
        body: "test message".into(),
    }
}

impl WakeHub for Hub {
    fn register_static(&self, _: RegisterRequest) -> Result<String, String> {
        panic!("unexpected static registration")
    }
    fn presence(&self, req: WakePresence) -> Result<Option<WakePresenceResponse>, String> {
        req.validate().unwrap();
        assert_eq!(req.registration.agent, "claude:one");
        if req.retire {
            self.retired.fetch_add(1, Ordering::Relaxed);
        } else {
            assert!(!req.registration.note.unwrap().contains("confidential"));
            assert!(req.registration.worktree.is_none());
        }
        if self.denied {
            return Err("AIM server error (403): denied".into());
        }
        Ok(Some(WakePresenceResponse {
            host: "local".into(),
            owned: !req.retire,
        }))
    }
    fn live_status(&self) -> Result<aim_proto::wire::StatusResponse, String> {
        panic!("a supported hub must not use legacy status")
    }
    fn multi(&self, req: MultiInboxRequest) -> Result<Option<MultiInboxResponse>, String> {
        self.polls.fetch_add(1, Ordering::Relaxed);
        assert_eq!(req.agents.len(), 1);
        if self.busy_on_poll {
            self.write("busy");
        }
        let mut messages = Vec::new();
        if req.agents[0].after == Some(0) {
            let mut query = message(1);
            query.performative = aim_proto::Performative::Query;
            query.task_category = None;
            messages.push(query);
        }
        messages.push(message(2));
        Ok(Some(MultiInboxResponse {
            notice: String::new(),
            seq_head: 2,
            inboxes: vec![MultiInboxEntry {
                agent: "claude:one".into(),
                thread: None,
                messages,
                seq_head: 2,
                next_after: 2,
                read_position: 0,
            }],
        }))
    }
    fn single(&self, _: MultiInboxAgentQuery, _: Option<u64>) -> Result<InboxResponse, String> {
        panic!("unexpected fallback")
    }
    fn acknowledge(&self, _: AckRequest) -> Result<AckResponse, String> {
        panic!("unexpected acknowledgment")
    }
}

impl Hub {
    fn write(&self, status: &str) {
        std::fs::write(
            &self.source,
            serde_json::json!({
                "sessionId":"one","pid":std::process::id(),"cwd":self.source.parent().unwrap(),
                "status":status,"kind":"interactive","name":"confidential"
            })
            .to_string(),
        )
        .unwrap();
    }

    fn run(&self, state: &mut WakeState, program: &Path, dry_run: bool) -> WakeRunSummary {
        let dir = self.source.parent().unwrap();
        let policy = config::parse_policy_toml(&format!(
            r#"
enabled=true
claude_bin={program:?}
[discovery]
enabled=true
trusted_sender_hosts=["remote"]
allowed_performatives=["REQUEST"]
max_schedule_delay_secs=60
[discovery.claude]
enabled=true
sessions_dir={dir:?}
"#
        ))
        .unwrap();
        let cfg = ResolvedConfig {
            url: "https://127.0.0.1".parse().unwrap(),
            ca_cert: "ca".into(),
            key_file: "key".into(),
            client_cert: None,
            client_key: None,
            crypto_policy: Default::default(),
            default_agent: None,
            caps: vec![],
            timeout_secs: 1,
            trusted_hosts: vec![],
            trusted_agents: vec![],
        };
        let args = WakeArgs {
            policy: None,
            state: None,
            once: true,
            status: false,
            dry_run,
            probe_metadata: false,
            wait: Some(0),
            max_cycles: None,
        };
        run_loop_with_state(
            &cfg,
            self,
            &policy,
            &AgentAuthPolicy::default(),
            &[],
            &dir.join("wake-state.json"),
            state,
            &args,
            false,
        )
        .unwrap()
    }
}

#[test]
fn registration_gates_both_queues_and_busy_after_poll_preserves_cursor() {
    let dir = tempfile::tempdir().unwrap();
    let mut hub = Hub {
        denied: true,
        source: dir.path().join("source.json"),
        busy_on_poll: false,
        polls: AtomicUsize::new(0),
        retired: AtomicUsize::new(0),
    };
    hub.write("idle");
    let program = std::env::current_exe().unwrap();
    let mut state = WakeState::default();
    let id = "claude:one";
    state.agent_mut(id).cursor = Some(1);
    let mut scheduled = message(1);
    scheduled.not_before_ms = Some(now_ms() - 100);
    state.defer(id, now_ms() - 100, scheduled).unwrap();
    let result = hub.run(&mut state, &program, true);
    assert_eq!(
        (
            result.registered,
            hub.polls.load(Ordering::Relaxed),
            result.dispatched
        ),
        (0, 0, 0)
    );
    assert_eq!(state.agents[id].deferred.len(), 1);
    assert_eq!(state.agents[id].cursor, Some(1));
    assert!(state.agents[id].presence_owner.is_none());
    hub.denied = false;
    hub.busy_on_poll = true;
    let result = hub.run(&mut state, &program, true);
    assert_eq!(result.dispatched, 1);
    assert_eq!(state.agents[id].cursor, Some(1));
    assert!(state.agents[id].deferred.is_empty());
    hub.write("idle");
    hub.busy_on_poll = false;
    let result = hub.run(&mut state, &program, true);
    assert_eq!(result.dispatched, 1);
    assert_eq!(state.agents[id].cursor, Some(2));
    std::fs::remove_file(&hub.source).unwrap();
    hub.run(&mut state, &program, false);
    assert_eq!(hub.retired.load(Ordering::Relaxed), 1);
    assert!(state.agents[id].presence_owner.is_none());
}

#[cfg(unix)]
#[test]
fn post_spawn_error_is_uncertain_and_never_replayed_or_copied() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let hub = Hub {
        denied: false,
        source: dir.path().join("one.json"),
        busy_on_poll: false,
        polls: AtomicUsize::new(0),
        retired: AtomicUsize::new(0),
    };
    hub.write("idle");
    let program = dir.path().join("mock");
    std::fs::write(
        &program,
        r#"#!/bin/sh
cat >/dev/null
echo side-effect >> calls
echo synthetic-output-canary
echo "synthetic-secret-canary Claude Code is still loading your organization's settings." >&2
exit 1
"#,
    )
    .unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut state = WakeState::default();
    state.agent_mut("claude:one").cursor = Some(1);
    let result = hub.run(&mut state, &program, false);
    assert_eq!(result.failed, 1);
    assert!(!serde_json::to_string(&result).unwrap().contains("canary"));
    let path = dir.path().join("wake-state.json");
    assert!(!std::fs::read_to_string(&path).unwrap().contains("canary"));
    let mut restored = WakeState::load_readonly(&path).unwrap();
    assert_eq!(
        restored.agents["claude:one"].records[&2].status,
        DispatchStatus::Uncertain
    );
    assert_eq!(hub.run(&mut restored, &program, false).dispatched, 0);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("calls")).unwrap(),
        "side-effect\n"
    );
}

#[test]
fn skipped_question_and_simulated_dispatch_stay_unread_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let hub = Hub {
        denied: false,
        source: dir.path().join("one.json"),
        busy_on_poll: false,
        polls: AtomicUsize::new(0),
        retired: AtomicUsize::new(0),
    };
    hub.write("idle");
    let id = "claude:one";
    for deferred in [false, true] {
        let mut state = WakeState::default();
        state.agent_mut(id).cursor = Some(u64::from(deferred));
        if deferred {
            let mut query = message(1);
            query.performative = aim_proto::Performative::Query;
            query.task_category = None;
            state.defer(id, now_ms() - 1, query).unwrap();
        }
        let result = hub.run(&mut state, &std::env::current_exe().unwrap(), true);
        assert_eq!((result.skipped, result.succeeded), (1, 1));
        let mut saved = WakeState::load_readonly(&dir.path().join("wake-state.json")).unwrap();
        let inbox = saved.agent_mut(id);
        assert_eq!(inbox.cursor, Some(2));
        assert_eq!(safe_ack_watermark(inbox, 2), None, "cannot ACK past QUERY");
        assert!(inbox.records[&2].is_simulated());
        inbox.acked = Some(1);
        assert_eq!(safe_ack_watermark(inbox, 2), None, "dry run cannot ACK");
        inbox.cursor = Some(3);
        inbox.finish_record(3, "real", DispatchStatus::Delivered, now_ms(), None);
        assert_eq!(safe_ack_watermark(inbox, 3), None);
        inbox.acked = Some(2);
        assert_eq!(safe_ack_watermark(inbox, 3), Some(3));
    }
}

#[test]
fn cancelled_worker_restores_the_prior_cursor_or_deferred_message() {
    for was_deferred in [true, false] {
        let mut state = WakeState::default();
        let key = "claude:one";
        let st = state.agent_mut(key);
        st.mark_in_flight(10, "msg-10", now_ms());
        st.cursor = Some(14);
        let mut active = BTreeSet::from([key.to_owned()]);
        let mut count = 1;
        let mut summary = WakeRunSummary {
            dispatched: 1,
            ..Default::default()
        };
        apply_completion(
            &mut state,
            CompletionEvent {
                agent_id: key.to_owned(),
                message: message(10),
                was_deferred,
                prior_cursor: Some(2),
                ack_on_dispatch: true,
                spawner_key: None,
                outcome: DispatchOutcome::Cancelled,
            },
            &mut active,
            &mut BTreeMap::new(),
            &mut count,
            &mut summary,
        );
        let st = &state.agents[key];
        assert!(st.records.is_empty() && st.pending_ack.is_none());
        assert_eq!(st.cursor, Some(if was_deferred { 14 } else { 2 }));
        assert_eq!(st.has_seq(10), was_deferred);
        assert!(active.is_empty());
        assert_eq!((count, summary.dispatched, summary.failed), (0, 0, 0));
    }
}
