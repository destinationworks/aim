use aim_proto::wire::{ClaimRequest, RegisterRequest, SendRequest};
use aim_proto::Performative;
use aim_server::store::{Store, StoreConfig, StoreError};

fn message(to: &str, performative: Performative, reply_to: Option<u64>) -> SendRequest {
    SendRequest {
        agent: "codex:sender".into(),
        to: vec![to.into()],
        performative,
        thread: None,
        reply_to,
        body: "Build update".into(),
        payload: None,
        idempotency_key: None,
        expires_in_secs: None,
        lease_secs: None,
        task_category: None,
        not_before_ms: None,
    }
}

#[test]
fn retries_still_return_the_original_receipt_at_capacity() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        dir.path(),
        StoreConfig {
            max_messages: 1,
            ..StoreConfig::default()
        },
    )
    .unwrap();
    let mut req = message("host:reader", Performative::Request, None);
    req.idempotency_key = Some("build-1".into());
    let (first, notification) = store.send("source", req.clone()).unwrap();
    assert_eq!(notification.as_ref().map(|n| n.seq), Some(first.seq));
    let (retry, notification) = store.send("source", req.clone()).unwrap();
    assert!(retry.duplicate);
    assert_eq!(
        (retry.seq, &retry.msg_id, &retry.thread),
        (first.seq, &first.msg_id, &first.thread)
    );
    assert_eq!(notification, None);
    assert!(matches!(
        store.send("another-host", req.clone()),
        Err(StoreError::StorageFull(_))
    ));

    // An expired row reserves its unique key until normal pruning releases it.
    let db = rusqlite::Connection::open(dir.path().join("aim.sqlite")).unwrap();
    db.execute(
        "UPDATE messages SET expires_ms=0 WHERE seq=?1",
        [first.seq as i64],
    )
    .unwrap();
    assert!(matches!(
        store.send("source", req.clone()),
        Err(StoreError::Conflict(_))
    ));
    store.prune_expired().unwrap();
    let (new, _) = store.send("source", req).unwrap();
    assert!(!new.duplicate);
    assert!(new.seq > first.seq);
}

#[test]
fn claim_quotas_count_new_paths_and_preserve_atomic_renewals() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        dir.path(),
        StoreConfig {
            max_claims_per_host: 2,
            ..StoreConfig::default()
        },
    )
    .unwrap();
    let claim = |paths: &[&str], note: &str, ttl| {
        store.claim(
            "work_station",
            ClaimRequest {
                agent: "codex:editor".into(),
                repo: "app".into(),
                paths: paths.iter().map(|p| p.to_string()).collect(),
                note: Some(note.into()),
                ttl_secs: Some(ttl),
            },
        )
    };
    let first = claim(&["src/a.rs"], "initial", 60).unwrap();
    let mixed = claim(&["./src/a.rs", "src/b.rs"], "mixed", 120).unwrap();
    assert_eq!(mixed.claims[0].id, first.claims[0].id);
    let renewed = claim(&["src/a.rs", "src/b.rs", "src/./a.rs"], "renewed", 3600).unwrap();
    assert_eq!(renewed.claims.len(), 2);
    for (old, new) in mixed.claims.iter().zip(&renewed.claims) {
        assert_eq!(old.id, new.id);
        assert!(new.expires_ms > old.expires_ms);
    }
    assert!(matches!(
        claim(&["src/a.rs", "src/c.rs"], "over capacity", 7200),
        Err(StoreError::QuotaExceeded(_))
    ));
    assert_eq!(store.status("work_station").unwrap().claims, renewed.claims);
}

#[test]
fn status_limits_the_callers_visible_requests_in_sequence_order() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    store
        .register(
            "reader",
            RegisterRequest {
                agent: "codex:review".into(),
                repo: Some("app".into()),
                caps: vec!["linux".into()],
                ..RegisterRequest::default()
            },
        )
        .unwrap();
    for _ in 0..201 {
        store
            .send("source", message("repo:other", Performative::Request, None))
            .unwrap();
    }
    let addresses = [
        "host:reader",
        "reader:agy:session",
        "repo:app",
        "cap:linux",
        "harness:codex",
        "review",
        "*",
    ];
    let mut expected = Vec::new();
    for to in addresses.iter().cycle().take(201) {
        let (sent, _) = store
            .send("source", message(to, Performative::Request, None))
            .unwrap();
        expected.push(sent.seq);
    }
    let status = store.status("reader").unwrap();
    let actual: Vec<_> = status.open_requests.iter().map(|r| r.seq).collect();
    assert_eq!(actual, expected[..200]);
}

#[test]
fn thread_counts_only_visible_messages_and_reports_latest_visible_request_state() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    let send = |to, kind, parent| store.send("source", message(to, kind, parent)).unwrap().0;
    let root = send("host:internal", Performative::Query, None);
    for _ in 0..200 {
        send("host:internal", Performative::Reply, Some(root.seq));
    }
    assert!(matches!(
        store.thread("reader", &root.thread),
        Err(StoreError::NotFound(_))
    ));
    let visible = send("host:reader", Performative::Reply, Some(root.seq));
    let thread = store.thread("reader", &root.thread).unwrap();
    assert_eq!(thread.messages.len(), 1);
    assert_eq!(thread.messages[0].seq, visible.seq);
    assert!(!thread.truncated);
    for _ in 1..200 {
        send("host:reader", Performative::Reply, Some(root.seq));
    }
    send("host:internal", Performative::Reply, Some(root.seq));
    let full = store.thread("reader", &root.thread).unwrap();
    assert_eq!(full.messages.len(), 200);
    assert!(!full.truncated);

    let task = send("host:reader", Performative::Request, Some(visible.seq));
    store
        .send(
            "reader",
            message("host:source", Performative::Result, Some(task.seq)),
        )
        .unwrap();
    send("host:internal", Performative::Request, Some(visible.seq));
    let truncated = store.thread("reader", &root.thread).unwrap();
    assert!(truncated.truncated);
    assert_eq!(truncated.messages.len(), 200);
    assert!(truncated.messages.iter().all(|m| m.seq < task.seq));
    assert!(truncated.closed);
    assert_eq!(
        truncated.accepted_by.as_deref(),
        Some("reader:codex:sender")
    );
}
