use aim_proto::wire::{
    AckRequest, ClaimHeartbeatRequest, ClaimRequest, DeregisterRequest, RegisterRequest,
    ReleaseRequest, SendRequest, WakePresence,
};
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
fn stale_owner_claims_respect_grace_window_live_only_filtering_and_reaping() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        dir.path(),
        StoreConfig {
            agent_ttl_ms: 300_000,
            claim_stale_grace_ms: 600_000,
            max_agents_per_host: 5,
            ..StoreConfig::default()
        },
    )
    .unwrap();
    let claim = |agent: &str, path: &str| {
        store
            .claim(
                "mac",
                ClaimRequest {
                    agent: agent.into(),
                    repo: "app".into(),
                    paths: vec![path.into()],
                    ttl_secs: Some(3600),
                    note: None,
                },
            )
            .unwrap()
    };

    let c_live = claim("codex:live", "src/shared.rs").claims[0].clone();
    assert_eq!(c_live.agent_live, Some(true));
    assert!(c_live.owner_seen_ms.is_some());

    // Push `codex:live` into the stale grace window (8 min ago: >5m TTL, <15m TTL+grace).
    let grace_seen = aim_server::store::now_ms() - 480_000;
    {
        let db = rusqlite::Connection::open(dir.path().join("aim.sqlite")).unwrap();
        db.execute(
            "UPDATE agents SET seen_ms=?1, active_ms=?1 WHERE id='mac:codex:live'",
            [grace_seen],
        )
        .unwrap();
    }

    // Normal prune keeps grace-window claims intact (e.g. long-running build).
    let (_, pruned_claims, _) = store.prune_expired().unwrap();
    assert_eq!(pruned_claims, 0);

    // Registering extra agents near high-water mark must NOT drop an offline
    // agent row while its claim is still within the grace window.
    for s in ["a1", "a2", "a3"] {
        store
            .register(
                "mac",
                RegisterRequest {
                    agent: format!("codex:{s}"),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    let owner_retained: bool = rusqlite::Connection::open(dir.path().join("aim.sqlite"))
        .unwrap()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM agents WHERE id='mac:codex:live')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(owner_retained);

    // status --live-only excludes offline-owner claims; full status retains them annotated.
    assert!(store
        .status_filtered("mac", true)
        .unwrap()
        .claims
        .is_empty());
    let full = store.status_filtered("mac", false).unwrap();
    assert_eq!(full.claims.len(), 1);
    assert_eq!(full.claims[0].agent_live, Some(false));
    assert_eq!(full.claims[0].owner_seen_ms, Some(grace_seen));

    // Both register() and claim() still report grace-window overlaps marked agent_live=false.
    let reg = store
        .register(
            "mac",
            RegisterRequest {
                agent: "codex:peer".into(),
                repo: Some("app".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(reg.conflicts.len(), 1);
    assert_eq!(reg.conflicts[0].agent_live, Some(false));
    assert_eq!(reg.conflicts[0].owner_seen_ms, Some(grace_seen));

    let overlap = claim("codex:peer", "src/shared.rs");
    assert_eq!(overlap.conflicts.len(), 1);
    assert_eq!(overlap.conflicts[0].agent, "mac:codex:live");
    assert_eq!(overlap.conflicts[0].agent_live, Some(false));
    assert_eq!(overlap.conflicts[0].owner_seen_ms, Some(grace_seen));

    // Once past TTL + grace (16 min ago), prune_expired() deletes the abandoned claim
    // and register()/claim() no longer report ghost conflicts.
    let dead_seen = aim_server::store::now_ms() - 960_000;
    {
        let db = rusqlite::Connection::open(dir.path().join("aim.sqlite")).unwrap();
        db.execute(
            "UPDATE agents SET seen_ms=?1, active_ms=?1 WHERE id='mac:codex:live'",
            [dead_seen],
        )
        .unwrap();
    }
    let (_, pruned_claims, _) = store.prune_expired().unwrap();
    assert_eq!(pruned_claims, 1);
    assert_eq!(store.status_filtered("mac", false).unwrap().claims.len(), 1);
    assert_eq!(
        store.status_filtered("mac", false).unwrap().claims[0].agent,
        "mac:codex:peer"
    );
}

#[test]
fn host_claim_quota_reclaims_stale_and_orphan_claims_atomically_without_evicting_live() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        dir.path(),
        StoreConfig {
            agent_ttl_ms: 300_000,
            claim_stale_grace_ms: 600_000,
            max_claims_per_host: 4,
            max_claims_per_agent: 4,
            ..StoreConfig::default()
        },
    )
    .unwrap();
    let claim = |agent: &str, paths: &[&str]| {
        store.claim(
            "mac",
            ClaimRequest {
                agent: agent.into(),
                repo: "app".into(),
                paths: paths.iter().map(|p| p.to_string()).collect(),
                ttl_secs: Some(3600),
                note: None,
            },
        )
    };

    // 1 live claim, 2 stale-in-grace claims, 1 deregister(release_claims: false) orphan.
    claim("codex:live", &["src/live.rs"]).unwrap();
    claim("codex:stale-old", &["src/stale-old.rs"]).unwrap();
    claim("codex:stale-new", &["src/stale-new.rs"]).unwrap();
    claim("codex:orphan", &["src/orphan.rs"]).unwrap();
    store
        .deregister(
            "mac",
            DeregisterRequest {
                agent: "codex:orphan".into(),
                release_claims: false,
            },
        )
        .unwrap();

    let now = aim_server::store::now_ms();
    {
        let db = rusqlite::Connection::open(dir.path().join("aim.sqlite")).unwrap();
        db.execute(
            "UPDATE agents SET seen_ms=?1, active_ms=?1 WHERE id='mac:codex:stale-old'",
            [now - 600_000],
        )
        .unwrap();
        db.execute(
            "UPDATE agents SET seen_ms=?1, active_ms=?1 WHERE id='mac:codex:stale-new'",
            [now - 420_000],
        )
        .unwrap();
    }

    // Normal prune keeps the explicitly preserved deregister(release_claims: false) orphan.
    let (_, pruned, _) = store.prune_expired().unwrap();
    assert_eq!(pruned, 0);
    assert!(store
        .status_filtered("mac", false)
        .unwrap()
        .claims
        .iter()
        .any(|c| c.agent == "mac:codex:orphan"
            && c.agent_live == Some(false)
            && c.owner_seen_ms.is_none()));

    // Requesting 4 new paths cannot fit even after reclaiming all 3 non-live claims
    // (1 live claim remains). Transaction must roll back without dropping stale/orphan claims.
    assert!(matches!(
        claim("codex:fresh", &["a.rs", "b.rs", "c.rs", "d.rs"]),
        Err(StoreError::QuotaExceeded(msg)) if msg.contains("directory/glob")
    ));
    assert_eq!(store.status_filtered("mac", false).unwrap().claims.len(), 4);

    // Requesting 2 new paths reclaims the stalest in-agents claim first, then the newer stale
    // claim, leaving both the live claim and the orphan claim intact.
    // Overlapping `src/stale-old.rs` must not be reported as a conflict after reclamation.
    let res = claim("codex:fresh", &["src/stale-old.rs", "src/new.rs"]).unwrap();
    assert!(res.conflicts.is_empty());
    let remaining: Vec<_> = store
        .status_filtered("mac", false)
        .unwrap()
        .claims
        .into_iter()
        .map(|c| c.path)
        .collect();
    assert!(remaining.contains(&"src/live.rs".to_string()));
    assert!(remaining.contains(&"src/orphan.rs".to_string()));
    assert!(remaining.contains(&"src/stale-old.rs".to_string()));
    assert!(remaining.contains(&"src/new.rs".to_string()));
    assert!(!remaining.contains(&"src/stale-new.rs".to_string()));

    // Requesting 1 more new path now reclaims the orphan as last resort.
    claim("codex:fresh2", &["src/last.rs"]).unwrap();
    let remaining: Vec<_> = store
        .status_filtered("mac", false)
        .unwrap()
        .claims
        .into_iter()
        .map(|c| c.agent)
        .collect();
    assert!(remaining.contains(&"mac:codex:live".to_string()));
    assert!(!remaining.contains(&"mac:codex:orphan".to_string()));
}

#[test]
fn per_agent_claim_cap_blocks_hoarding_without_evicting_peers_and_allows_renewals() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        dir.path(),
        StoreConfig {
            max_claims_per_host: 2,
            max_claims_per_agent: 2,
            ..StoreConfig::default()
        },
    )
    .unwrap();
    let claim = |agent: &str, repo: &str, paths: &[&str]| {
        store.claim(
            "mac",
            ClaimRequest {
                agent: agent.into(),
                repo: repo.into(),
                paths: paths.iter().map(|p| p.to_string()).collect(),
                ttl_secs: Some(600),
                note: None,
            },
        )
    };

    // Put a stale peer claim on the host first (host is 2/2 once noisy holds 1).
    claim("codex:stale-peer", "app", &["peer.rs"]).unwrap();
    let now = aim_server::store::now_ms();
    rusqlite::Connection::open(dir.path().join("aim.sqlite"))
        .unwrap()
        .execute(
            "UPDATE agents SET seen_ms=?1, active_ms=?1 WHERE id='mac:codex:stale-peer'",
            [now - 420_000],
        )
        .unwrap();

    claim("codex:noisy", "app", &["a.rs"]).unwrap();
    // Reclaim stale peer so noisy reaches its own cap of 2 across repos.
    claim("codex:noisy", "other", &["b.rs"]).unwrap();
    // Renewing an existing path still works at cap.
    assert!(claim("codex:noisy", "app", &["a.rs"]).is_ok());

    // Put another stale peer claim (raise host cap via fresh store to isolate agent cap check).
    let dir2 = tempfile::tempdir().unwrap();
    let store2 = Store::open(
        dir2.path(),
        StoreConfig {
            max_claims_per_host: 3,
            max_claims_per_agent: 2,
            ..StoreConfig::default()
        },
    )
    .unwrap();
    store2
        .claim(
            "mac",
            ClaimRequest {
                agent: "codex:stale".into(),
                repo: "app".into(),
                paths: vec!["peer.rs".into()],
                ttl_secs: Some(600),
                note: None,
            },
        )
        .unwrap();
    rusqlite::Connection::open(dir2.path().join("aim.sqlite"))
        .unwrap()
        .execute(
            "UPDATE agents SET seen_ms=?1, active_ms=?1 WHERE id='mac:codex:stale'",
            [now - 420_000],
        )
        .unwrap();
    store2
        .claim(
            "mac",
            ClaimRequest {
                agent: "codex:noisy".into(),
                repo: "app".into(),
                paths: vec!["a.rs".into(), "b.rs".into()],
                ttl_secs: Some(600),
                note: None,
            },
        )
        .unwrap();
    let err = store2
        .claim(
            "mac",
            ClaimRequest {
                agent: "codex:noisy".into(),
                repo: "other".into(),
                paths: vec!["c.rs".into()],
                ttl_secs: Some(600),
                note: None,
            },
        )
        .unwrap_err();
    assert!(matches!(err, StoreError::QuotaExceeded(msg) if msg.contains("directory/glob")));
    assert!(store2
        .status_filtered("mac", false)
        .unwrap()
        .claims
        .iter()
        .any(|c| c.agent == "mac:codex:stale"));
}

#[test]
fn stale_caller_does_not_evict_own_grace_claims_and_status_prioritizes_live_claims() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        dir.path(),
        StoreConfig {
            max_claims_per_host: 2,
            max_claims_per_agent: 2,
            ..StoreConfig::default()
        },
    )
    .unwrap();
    store
        .claim(
            "mac",
            ClaimRequest {
                agent: "codex:self".into(),
                repo: "app".into(),
                paths: vec!["keep.rs".into()],
                ttl_secs: Some(3600),
                note: None,
            },
        )
        .unwrap();
    store
        .claim(
            "mac",
            ClaimRequest {
                agent: "codex:other".into(),
                repo: "app".into(),
                paths: vec!["drop.rs".into()],
                ttl_secs: Some(3600),
                note: None,
            },
        )
        .unwrap();
    let now = aim_server::store::now_ms();
    {
        let db = rusqlite::Connection::open(dir.path().join("aim.sqlite")).unwrap();
        // Self is stalest (8m ago), other is less stale (6m ago).
        db.execute(
            "UPDATE agents SET seen_ms=?1, active_ms=?1 WHERE id='mac:codex:self'",
            [now - 480_000],
        )
        .unwrap();
        db.execute(
            "UPDATE agents SET seen_ms=?1, active_ms=?1 WHERE id='mac:codex:other'",
            [now - 360_000],
        )
        .unwrap();
    }
    store
        .claim(
            "mac",
            ClaimRequest {
                agent: "codex:self".into(),
                repo: "app".into(),
                paths: vec!["added.rs".into()],
                ttl_secs: Some(3600),
                note: None,
            },
        )
        .unwrap();
    let paths: Vec<_> = store
        .status_filtered("mac", true)
        .unwrap()
        .claims
        .into_iter()
        .map(|c| c.path)
        .collect();
    assert_eq!(paths, vec!["keep.rs", "added.rs"]);

    // Verify >200 stale claims never crowd out a newer live claim in status().
    let dir2 = tempfile::tempdir().unwrap();
    let store2 = Store::open(
        dir2.path(),
        StoreConfig {
            max_claims_per_host: 300,
            max_claims_per_agent: 300,
            ..StoreConfig::default()
        },
    )
    .unwrap();
    let stale_paths: Vec<String> = (0..200).map(|i| format!("stale/{i}.rs")).collect();
    for chunk in stale_paths.chunks(50) {
        store2
            .claim(
                "mac",
                ClaimRequest {
                    agent: "codex:dead".into(),
                    repo: "app".into(),
                    paths: chunk.to_vec(),
                    ttl_secs: Some(3600),
                    note: None,
                },
            )
            .unwrap();
    }
    rusqlite::Connection::open(dir2.path().join("aim.sqlite"))
        .unwrap()
        .execute(
            "UPDATE agents SET seen_ms=?1, active_ms=?1 WHERE id='mac:codex:dead'",
            [now - 480_000],
        )
        .unwrap();
    store2
        .claim(
            "mac",
            ClaimRequest {
                agent: "codex:alive".into(),
                repo: "app".into(),
                paths: vec!["live.rs".into()],
                ttl_secs: Some(3600),
                note: None,
            },
        )
        .unwrap();
    let full = store2.status_filtered("mac", false).unwrap();
    assert_eq!(full.claims.len(), 200);
    assert_eq!(full.claims[0].path, "live.rs");
    assert_eq!(full.claims[0].agent_live, Some(true));
    assert_eq!(full.claims[1].agent_live, Some(false));
    let live = store2.status_filtered("mac", true).unwrap();
    assert_eq!(live.claims.len(), 1);
    assert_eq!(live.claims[0].path, "live.rs");
}

#[test]
fn default_limits_keep_the_claim_of_an_owner_silent_for_20_minutes_but_not_for_26() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    let claim = |agent: &str| {
        store
            .claim(
                "mac",
                ClaimRequest {
                    agent: agent.into(),
                    repo: "app".into(),
                    paths: vec!["src/a.rs".into()],
                    ttl_secs: Some(3600),
                    note: None,
                },
            )
            .unwrap()
    };
    let silent_for = |minutes: i64| {
        rusqlite::Connection::open(dir.path().join("aim.sqlite"))
            .unwrap()
            .execute(
                "UPDATE agents SET seen_ms=?1, active_ms=?1 WHERE id='mac:codex:idle'",
                [aim_server::store::now_ms() - minutes * 60_000],
            )
            .unwrap();
    };
    claim("codex:idle");

    silent_for(21);
    let conflicts = claim("codex:other").conflicts;
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].agent, "mac:codex:idle");
    assert_eq!(conflicts[0].agent_live, Some(false));

    silent_for(26);
    assert!(claim("codex:other").conflicts.is_empty());
    let left = store.status_filtered("mac", false).unwrap().claims;
    assert!(left.iter().all(|c| c.agent == "mac:codex:other"));
}

#[test]
fn passive_polls_and_wake_presence_do_not_mask_stale_claim_owners_and_heartbeat_renews() {
    use aim_proto::wire::{
        ClaimHeartbeatRequest, MultiInboxAgentQuery, MultiInboxRequest, WakePresence,
    };

    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        dir.path(),
        StoreConfig {
            agent_ttl_ms: 300_000,
            claim_stale_grace_ms: 600_000,
            max_claims_per_host: 1,
            max_claims_per_agent: 4,
            ..StoreConfig::default()
        },
    )
    .unwrap();

    store
        .register(
            "mac",
            RegisterRequest {
                agent: "codex:worker".into(),
                repo: Some("app".into()),
                branch: Some("main".into()),
                note: Some("keep-me".into()),
                caps: vec!["macos".into()],
                ..Default::default()
            },
        )
        .unwrap();
    store
        .claim(
            "mac",
            ClaimRequest {
                agent: "codex:worker".into(),
                repo: "app".into(),
                paths: vec!["src/a.rs".into()],
                ttl_secs: Some(3600),
                note: Some("editing".into()),
            },
        )
        .unwrap();

    // Simulate an aborted session whose wakeable presence (`seen_ms`) keeps getting
    // bumped by wake_presence / passive inbox / multi-inbox while `active_ms` goes stale.
    let now = aim_server::store::now_ms();
    let stale_active = now - 480_000;
    {
        let db = rusqlite::Connection::open(dir.path().join("aim.sqlite")).unwrap();
        db.execute(
            "UPDATE agents SET seen_ms=?1, active_ms=?2 WHERE id='mac:codex:worker'",
            rusqlite::params![now - 240_000, stale_active],
        )
        .unwrap();
    }

    store
        .wake_presence(
            "mac",
            WakePresence {
                registration: RegisterRequest {
                    agent: "codex:worker".into(),
                    ..Default::default()
                },
                owner: "a".repeat(32),
                retire: false,
            },
        )
        .unwrap();
    store
        .inbox_with_options("mac", "codex:worker", Some(0), Some(10), None, false, true)
        .unwrap();
    store
        .inbox_multi(
            "mac",
            &MultiInboxRequest {
                agents: vec![MultiInboxAgentQuery {
                    agent: "codex:worker".into(),
                    after: Some(0),
                    thread: None,
                    include_self: false,
                }],
                limit: Some(10),
                wait_secs: None,
                passive: None, // defaults to passive=true
            },
        )
        .unwrap();

    // Agent row stays wakeable (`live=true`), yet its claim is offline (`agent_live=false`)!
    let live_status = store.status_filtered("mac", true).unwrap();
    assert!(live_status
        .agents
        .iter()
        .any(|a| a.id == "mac:codex:worker" && a.live));
    assert!(live_status.claims.is_empty());

    let full_status = store.status_filtered("mac", false).unwrap();
    assert_eq!(full_status.claims.len(), 1);
    assert_eq!(full_status.claims[0].agent_live, Some(false));
    assert_eq!(full_status.claims[0].owner_seen_ms, Some(stale_active));

    // A genuine claim heartbeat refreshes `active_ms`, extends TTL floor, and keeps metadata.
    let hb = store
        .claim_heartbeat(
            "mac",
            ClaimHeartbeatRequest {
                agent: "codex:worker".into(),
                extend_ttl_secs: Some(7200),
            },
        )
        .unwrap();
    assert_eq!(hb.active_claims, 1);
    assert!(hb.min_expires_ms.unwrap() >= now + 7_190_000);
    let after_hb = store.status_filtered("mac", true).unwrap();
    assert_eq!(after_hb.claims.len(), 1);
    assert_eq!(after_hb.claims[0].agent_live, Some(true));
    let agent = after_hb
        .agents
        .iter()
        .find(|a| a.id == "mac:codex:worker")
        .unwrap();
    assert_eq!(agent.repo.as_deref(), Some("app"));
    assert_eq!(agent.branch.as_deref(), Some("main"));
    assert_eq!(agent.note.as_deref(), Some("keep-me"));
    assert_eq!(agent.caps, ["macos"]);

    // Heartbeat never inserts a new agent row.
    let unknown_hb = store
        .claim_heartbeat(
            "mac",
            ClaimHeartbeatRequest {
                agent: "codex:ghost".into(),
                extend_ttl_secs: Some(600),
            },
        )
        .unwrap();
    assert_eq!(unknown_hb.active_claims, 0);
    assert!(!store
        .status_filtered("mac", false)
        .unwrap()
        .agents
        .iter()
        .any(|a| a.id == "mac:codex:ghost"));

    // Push `active_ms` past grace while keeping `seen_ms` fresh -> claim is reaped.
    {
        let db = rusqlite::Connection::open(dir.path().join("aim.sqlite")).unwrap();
        db.execute(
            "UPDATE agents SET seen_ms=?1, active_ms=?2 WHERE id='mac:codex:worker'",
            rusqlite::params![now, now - 960_000],
        )
        .unwrap();
    }
    let (_, reaped, _) = store.prune_expired().unwrap();
    assert_eq!(reaped, 1);
    let after_reap = store
        .claim_heartbeat(
            "mac",
            ClaimHeartbeatRequest {
                agent: "codex:worker".into(),
                extend_ttl_secs: None,
            },
        )
        .unwrap();
    assert_eq!(after_reap.active_claims, 0);
    assert_eq!(after_reap.min_expires_ms, None);

    // Non-passive inbox refreshes `active_ms`, and passive quota-stale claim can be reclaimed.
    store
        .claim(
            "mac",
            ClaimRequest {
                agent: "codex:worker".into(),
                repo: "app".into(),
                paths: vec!["src/b.rs".into()],
                ttl_secs: Some(3600),
                note: None,
            },
        )
        .unwrap();
    {
        let db = rusqlite::Connection::open(dir.path().join("aim.sqlite")).unwrap();
        db.execute(
            "UPDATE agents SET seen_ms=?1, active_ms=?2 WHERE id='mac:codex:worker'",
            rusqlite::params![now, now - 480_000],
        )
        .unwrap();
    }
    store
        .claim(
            "mac",
            ClaimRequest {
                agent: "codex:peer".into(),
                repo: "app".into(),
                paths: vec!["src/c.rs".into()],
                ttl_secs: Some(3600),
                note: None,
            },
        )
        .unwrap();
    let claims = store.status_filtered("mac", false).unwrap().claims;
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].agent, "mac:codex:peer");

    // Non-passive single inbox refreshes `active_ms`.
    {
        let db = rusqlite::Connection::open(dir.path().join("aim.sqlite")).unwrap();
        db.execute(
            "UPDATE agents SET seen_ms=?1, active_ms=?2 WHERE id='mac:codex:peer'",
            rusqlite::params![now, now - 480_000],
        )
        .unwrap();
    }
    assert!(store
        .status_filtered("mac", true)
        .unwrap()
        .claims
        .is_empty());
    store
        .inbox_with_options("mac", "codex:peer", Some(0), Some(10), None, false, false)
        .unwrap();
    assert_eq!(store.status_filtered("mac", true).unwrap().claims.len(), 1);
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

#[test]
fn register_passive_preserves_wake_owner_and_does_not_touch_active_ms() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    let owner = "0123456789abcdef0123456789abcdef".to_string();

    let wp = store
        .wake_presence(
            "mac",
            WakePresence {
                registration: RegisterRequest {
                    agent: "codex:p1".into(),
                    note: Some("wake note".into()),
                    caps: vec!["wake".into()],
                    ..RegisterRequest::default()
                },
                owner: owner.clone(),
                retire: false,
            },
        )
        .unwrap();
    assert!(wp.owned);

    // Passive register preserves wake_owners and metadata, leaves active_ms NULL.
    store
        .register(
            "mac",
            RegisterRequest {
                agent: "codex:p1".into(),
                repo: Some("repo-a".into()),
                note: Some("should not overwrite wake note".into()),
                passive: true,
                ..RegisterRequest::default()
            },
        )
        .unwrap();

    let db = rusqlite::Connection::open(dir.path().join("aim.sqlite")).unwrap();
    let (repo, note, active_ms, has_owner): (Option<String>, Option<String>, Option<i64>, bool) = db
        .query_row(
            "SELECT repo, note, active_ms, EXISTS(SELECT 1 FROM wake_owners WHERE agent='mac:codex:p1' AND owner=?1)
             FROM agents WHERE id='mac:codex:p1'",
            [&owner],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(repo.as_deref(), Some("repo-a"));
    assert_eq!(note.as_deref(), Some("wake note"));
    assert_eq!(active_ms, None);
    assert!(has_owner);

    // Interactive ack revokes wake_owners so a later retire cannot delete the row.
    store
        .ack(
            "mac",
            AckRequest {
                agent: "codex:p1".into(),
                read_to: 0,
                passive: false,
            },
        )
        .unwrap();
    let has_owner_after_ack: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM wake_owners WHERE agent='mac:codex:p1')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!has_owner_after_ack);
}

#[test]
fn release_max_created_ms_guards_new_claims_and_reports_remaining() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    let first = store
        .claim(
            "mac",
            ClaimRequest {
                agent: "codex:aba".into(),
                repo: "app".into(),
                paths: vec!["src/a.rs".into()],
                ttl_secs: Some(600),
                note: None,
            },
        )
        .unwrap();
    let first_ms = first.claims[0].owner_seen_ms.unwrap();
    std::thread::sleep(std::time::Duration::from_millis(15));
    let second = store
        .claim(
            "mac",
            ClaimRequest {
                agent: "codex:aba".into(),
                repo: "app".into(),
                paths: vec!["src/b.rs".into()],
                ttl_secs: Some(1200),
                note: None,
            },
        )
        .unwrap();
    let second_ms = second.claims[0].owner_seen_ms.unwrap();
    assert!(second_ms > first_ms);

    let hb = store
        .claim_heartbeat(
            "mac",
            ClaimHeartbeatRequest {
                agent: "codex:aba".into(),
                extend_ttl_secs: Some(600),
            },
        )
        .unwrap();
    assert_eq!(hb.active_claims, 2);
    assert!(hb.max_expires_ms.unwrap() > hb.min_expires_ms.unwrap());

    // Release with old max_created_ms removes only src/a.rs and leaves src/b.rs intact.
    let (removed, remaining) = store
        .release(
            "mac",
            ReleaseRequest {
                agent: "codex:aba".into(),
                claim_id: None,
                repo: None,
                max_created_ms: Some(first_ms),
            },
        )
        .unwrap();
    assert_eq!(removed, 1);
    assert_eq!(remaining, 1);

    let st = store.status("mac").unwrap();
    assert_eq!(st.claims.len(), 1);
    assert_eq!(st.claims[0].path, "src/b.rs");

    let (removed2, remaining2) = store
        .release(
            "mac",
            ReleaseRequest {
                agent: "codex:aba".into(),
                claim_id: None,
                repo: None,
                max_created_ms: Some(second_ms),
            },
        )
        .unwrap();
    assert_eq!(removed2, 1);
    assert_eq!(remaining2, 0);
}

#[test]
fn agent_quota_pressure_reclaims_passive_then_offline_without_evicting_live_owners() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        dir.path(),
        StoreConfig {
            max_agents: 3,
            max_agents_per_host: 3,
            agent_ttl_ms: 60_000,
            claim_stale_grace_ms: 600_000,
            ..StoreConfig::default()
        },
    )
    .unwrap();
    let db = rusqlite::Connection::open(dir.path().join("aim.sqlite")).unwrap();

    // 1. Live interactive claim owner
    store
        .claim(
            "mac",
            ClaimRequest {
                agent: "codex:live".into(),
                repo: "app".into(),
                paths: vec!["src/live.rs".into()],
                ttl_secs: Some(600),
                note: None,
            },
        )
        .unwrap();
    // 2. Offline claim owner still within grace window
    store
        .claim(
            "mac",
            ClaimRequest {
                agent: "codex:offline".into(),
                repo: "app".into(),
                paths: vec!["src/offline.rs".into()],
                ttl_secs: Some(600),
                note: None,
            },
        )
        .unwrap();
    let stale_ts = aim_server::store::now_ms() - 120_000;
    db.execute(
        "UPDATE agents SET seen_ms=?1, active_ms=?1 WHERE id='mac:codex:offline'",
        [stale_ts],
    )
    .unwrap();
    // 3. Claim-free passive row
    store
        .register(
            "mac",
            RegisterRequest {
                agent: "codex:passive".into(),
                passive: true,
                ..RegisterRequest::default()
            },
        )
        .unwrap();

    // 4th interactive agent reclaims passive row first, preserving both live and offline grace claim.
    store
        .register(
            "mac",
            RegisterRequest {
                agent: "codex:new1".into(),
                ..RegisterRequest::default()
            },
        )
        .unwrap();
    let ids: Vec<String> = {
        let mut stmt = db.prepare("SELECT id FROM agents ORDER BY id").unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert_eq!(
        ids,
        vec!["mac:codex:live", "mac:codex:new1", "mac:codex:offline"]
    );

    // 5th interactive agent now has no passive row left, so it evicts offline + its stale claim, never live.
    store
        .register(
            "mac",
            RegisterRequest {
                agent: "codex:new2".into(),
                ..RegisterRequest::default()
            },
        )
        .unwrap();
    let remaining_claims: Vec<String> = {
        let mut stmt = db
            .prepare("SELECT agent FROM claims ORDER BY agent")
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert_eq!(remaining_claims, vec!["mac:codex:live"]);
}

fn register_passive(store: &Store, host: &str, agent: &str) {
    store
        .register(
            host,
            RegisterRequest {
                agent: agent.into(),
                passive: true,
                ..RegisterRequest::default()
            },
        )
        .unwrap();
}

#[test]
fn a_full_hub_never_evicts_the_agents_of_another_host() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        dir.path(),
        StoreConfig {
            max_agents: 2,
            ..StoreConfig::default()
        },
    )
    .unwrap();
    register_passive(&store, "pc", "codex:one");
    register_passive(&store, "pc", "codex:two");
    let new = |host: &str| {
        store.register(
            host,
            RegisterRequest {
                agent: "codex:new".into(),
                ..RegisterRequest::default()
            },
        )
    };
    assert!(new("mac").is_err());
    assert_eq!(store.status("pc").unwrap().agents.len(), 2);
    // The host itself may still replace its own passive row.
    new("pc").unwrap();
}

#[test]
fn quota_pressure_spares_rows_owned_by_a_running_wake_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        dir.path(),
        StoreConfig {
            max_agents_per_host: 1,
            ..StoreConfig::default()
        },
    )
    .unwrap();
    let presence = |agent: &str| {
        store.wake_presence(
            "mac",
            WakePresence {
                registration: RegisterRequest {
                    agent: agent.into(),
                    ..RegisterRequest::default()
                },
                owner: "a".repeat(32),
                retire: false,
            },
        )
    };
    assert!(presence("codex:one").unwrap().owned);
    assert!(presence("codex:two").is_err());
    // A daemon acknowledgment keeps the ownership and is not session activity.
    let ack = |passive| {
        store
            .ack(
                "mac",
                AckRequest {
                    agent: "codex:one".into(),
                    read_to: 0,
                    passive,
                },
            )
            .unwrap()
    };
    let db = rusqlite::Connection::open(dir.path().join("aim.sqlite")).unwrap();
    let row = || -> (bool, bool) {
        db.query_row(
            "SELECT active_ms IS NOT NULL, EXISTS(SELECT 1 FROM wake_owners) FROM agents",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    ack(true);
    assert_eq!(row(), (false, true));
    ack(false);
    assert_eq!(row(), (true, false));
    ack(true);
    assert_eq!(row(), (true, false));
}

#[test]
fn hub_downtime_does_not_count_as_owner_silence() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    store
        .claim(
            "mac",
            ClaimRequest {
                agent: "codex:builder".into(),
                repo: "app".into(),
                paths: vec!["src/*".into()],
                ttl_secs: Some(7200),
                note: None,
            },
        )
        .unwrap();
    rusqlite::Connection::open(dir.path().join("aim.sqlite"))
        .unwrap()
        .execute("UPDATE agents SET seen_ms=1000, active_ms=1000", [])
        .unwrap();
    drop(store);

    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    store.distrust_owner_silence_before_start();
    assert_eq!(store.prune_expired().unwrap().1, 0);
    let hb = store
        .claim_heartbeat(
            "mac",
            ClaimHeartbeatRequest {
                agent: "codex:builder".into(),
                extend_ttl_secs: None,
            },
        )
        .unwrap();
    assert_eq!(hb.active_claims, 1);
}
