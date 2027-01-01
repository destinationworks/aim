use super::*;
use crate::wake::state::DispatchStatus;

const AGENT: &str = "mac:codex:operator";
const OWNER: &str = "dev:claude:owner";

fn question() -> Message {
    Message {
        seq: 10,
        msg_id: "msg-first".into(),
        created_ms: 1,
        expires_ms: 1000,
        sender: OWNER.into(),
        to: vec![AGENT.into(), "mac:codex:another".into()],
        assigned_group: None,
        assigned_role: None,
        task_category: None,
        not_before_ms: None,
        performative: Performative::Query,
        thread: "original".into(),
        reply_to: None,
        body: "sensitive-canary-do-not-replay".into(),
        payload: Some(json!({"body":"payload-canary"})),
    }
}

#[test]
fn receipt_is_idempotent_exact_and_never_embeds_the_task() {
    let root = question();
    let note = notification(&root, AGENT, OWNER, "delivery").unwrap();
    assert_eq!(note.performative, Performative::RequestVerify);
    assert_eq!(note.to, [AGENT]);
    assert!(note.reply_to.is_none());
    assert_ne!(note.thread.as_deref(), Some("original"));
    assert!(!serde_json::to_string(&note).unwrap().contains("canary"));
    let again = notification(&root, AGENT, OWNER, "delivery").unwrap();
    assert_eq!(note.idempotency_key, again.idempotency_key);
    let other = notification(&root, &root.to[1], OWNER, "delivery").unwrap();
    assert_ne!(note.idempotency_key, other.idempotency_key);
    for wrong in ["mac:codex:oper", "repo:example", "operator", "*"] {
        assert!(notification(&root, wrong, OWNER, "delivery").is_err());
    }
}

#[test]
fn no_recursive_or_indirect_wake() {
    let mut m = question();
    m.performative = Performative::Announce;
    assert!(notification(&m, AGENT, OWNER, "delivery").is_err());
    m.performative = Performative::Request;
    m.not_before_ms = Some(400);
    assert!(notification(&m, AGENT, OWNER, "delivery").is_err());
    m.not_before_ms = None;
    m.assigned_group = Some("reviewers".into());
    assert!(notification(&m, AGENT, OWNER, "delivery").is_err());
    m.assigned_group = None;
    m.thread = "receipt-123".into();
    assert!(notification(&m, AGENT, OWNER, "delivery").is_err());
}

#[test]
fn confirmation_requires_the_specific_peer_root_and_seen_sequence() {
    let root = question();
    let req = notification(&root, AGENT, OWNER, "delivery").unwrap();
    let mut request = question();
    request.seq = 11;
    request.msg_id = "msg-notice".into();
    request.thread = req.thread.unwrap();
    request.body = req.body;
    request.performative = req.performative;
    request.to = req.to;
    request.task_category = req.task_category;
    request.payload = req.payload;
    let mut response = request.clone();
    response.seq = 12;
    response.reply_to = Some(request.seq);
    response.sender = AGENT.into();
    response.to = vec![OWNER.into()];
    response.performative = Performative::Result;
    response.body = "SEEN 10".into();
    let receipt = |m: &Message| Evidence {
        root: request.clone(),
        response: Some(m.clone()),
        closed: true,
    };
    assert!(confirmed(&receipt(&response), &root, OWNER, AGENT));
    assert!(!confirmed(&receipt(&response), &root, OWNER, &root.to[1]));
    response.performative = Performative::Accept;
    assert!(!confirmed(&receipt(&response), &root, OWNER, AGENT));
    response.performative = Performative::Result;
    response.body = "SEEN 99".into();
    assert!(!confirmed(&receipt(&response), &root, OWNER, AGENT));
    response.body = "SEEN 10".into();
    response.reply_to = Some(root.seq);
    assert!(!confirmed(&receipt(&response), &root, OWNER, AGENT));
    response.reply_to = Some(11);
    response.to = vec![root.to[1].clone()];
    assert!(!confirmed(&receipt(&response), &root, OWNER, AGENT));
    response.to = vec![OWNER.into()];
    response.sender = root.to[1].clone();
    assert!(!confirmed(&receipt(&response), &root, OWNER, AGENT));
}

#[test]
fn a_stale_dispatch_or_an_advanced_cursor_is_not_a_receipt() {
    let m = question();
    let mut state = WakeState::default();
    let id = "codex:operator";
    state.agent_mut(id).acked = Some(100);
    state
        .agent_mut(id)
        .finish_record(m.seq, "other", DispatchStatus::Delivered, 5, None);
    assert!(dispatch_evidence(&state, id, &m).is_null());
    state
        .agent_mut(id)
        .finish_record(m.seq, &m.msg_id, DispatchStatus::Delivered, 6, None);
    assert_eq!(dispatch_evidence(&state, id, &m), "delivered");
    assert!(!is_response(&m, &m, AGENT));
    for (tag, evidence) in [
        ("queued", "queued"),
        ("queued_resume_warning", "queued_resume_warning"),
        ("dry-run", "simulated"),
    ] {
        state.agent_mut(id).finish_record(
            m.seq,
            &m.msg_id,
            DispatchStatus::Delivered,
            7,
            Some(tag.into()),
        );
        assert_eq!(dispatch_evidence(&state, id, &m), evidence);
    }
}
