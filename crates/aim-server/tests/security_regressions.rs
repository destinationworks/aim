use std::process::Command;

use aim_proto::artifact::compress_q6;
use aim_proto::wire::{AckRequest, ClaimRequest, RegisterRequest, SendRequest};
use aim_proto::Performative;
use aim_server::config::ServerConfig;
use aim_server::store::{Store, StoreConfig, StoreError};

fn message(agent: &str) -> SendRequest {
    SendRequest {
        agent: agent.into(),
        to: vec!["host:recipient".into()],
        performative: Performative::Announce,
        thread: None,
        reply_to: None,
        body: "synthetic evidence".into(),
        payload: None,
        idempotency_key: None,
        expires_in_secs: None,
        lease_secs: None,
        task_category: None,
        not_before_ms: None,
    }
}

#[test]
fn every_agent_creation_path_respects_retained_agent_quota() {
    for operation in ["register", "send", "ack", "claim"] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(
            dir.path(),
            StoreConfig {
                max_agents: 1,
                ..Default::default()
            },
        )
        .unwrap();
        store
            .register(
                "sender",
                RegisterRequest {
                    agent: "test:one".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        // Offline agents still consume storage and retain their read positions.
        let db = rusqlite::Connection::open(dir.path().join("aim.sqlite")).unwrap();
        db.execute("UPDATE agents SET seen_ms = 0", []).unwrap();
        let result = match operation {
            "register" => store
                .register(
                    "sender",
                    RegisterRequest {
                        agent: "test:two".into(),
                        ..Default::default()
                    },
                )
                .map(|_| ()),
            "send" => store.send("sender", message("test:two")).map(|_| ()),
            "ack" => store
                .ack(
                    "sender",
                    AckRequest {
                        agent: "test:two".into(),
                        read_to: 0,
                        passive: false,
                    },
                )
                .map(|_| ()),
            "claim" => store
                .claim(
                    "sender",
                    ClaimRequest {
                        agent: "test:two".into(),
                        repo: "demo".into(),
                        paths: vec!["src/*".into()],
                        ttl_secs: None,
                        note: None,
                    },
                )
                .map(|_| ()),
            _ => unreachable!(),
        };
        assert!(
            matches!(result, Err(StoreError::QuotaExceeded(_))),
            "quota bypass via {operation}: {result:?}"
        );
        store
            .register(
                "sender",
                RegisterRequest {
                    agent: "test:one".into(),
                    ..Default::default()
                },
            )
            .unwrap();
    }
}

#[test]
fn artifact_deduplication_does_not_replace_accounted_blob() {
    let dir = tempfile::tempdir().unwrap();
    let raw = b"synthetic repeated log line\n".repeat(4000);
    let (sha, small) = compress_q6(&raw).unwrap();
    let mut larger = Vec::new();
    let params = brotli::enc::BrotliEncoderParams {
        quality: 0,
        ..Default::default()
    };
    brotli::BrotliCompress(&mut &raw[..], &mut larger, &params).unwrap();
    assert!(larger.len() > small.len());
    let store = Store::open(
        dir.path(),
        StoreConfig {
            max_artifacts_total_bytes: small.len() as u64,
            ..Default::default()
        },
    )
    .unwrap();
    store
        .put_artifact("first", "test:one", &sha, "evidence.log", &small)
        .unwrap();
    let info = store
        .put_artifact("second", "test:two", &sha, "duplicate.log", &larger)
        .unwrap();
    let (_, stored) = store.get_artifact("second", &sha, true).unwrap();
    assert_eq!(
        stored, small,
        "duplicate upload replaced the blob without accounting for its size"
    );
    assert_eq!(info.br_bytes, stored.len() as u64);
}

#[test]
fn expired_artifact_owner_cannot_read_or_grant_access() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    let (sha, br) = compress_q6(b"synthetic private evidence").unwrap();
    store
        .put_artifact("first", "test:one", &sha, "evidence.log", &br)
        .unwrap();
    store
        .put_artifact("second", "test:two", &sha, "duplicate.log", &br)
        .unwrap();
    let db = rusqlite::Connection::open(dir.path().join("aim.sqlite")).unwrap();
    db.execute(
        "UPDATE artifact_owners SET expires_ms=0 WHERE host='first'",
        [],
    )
    .unwrap();
    let mut share = message("test:one");
    share.body = format!("see evidence {sha}");
    share.payload = Some(serde_json::json!({ "artifacts": [sha] }));
    store.send("first", share).unwrap();
    assert!(matches!(
        store.get_artifact("first", &sha, true),
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(
        store.get_artifact("recipient", &sha, true),
        Err(StoreError::NotFound(_))
    ));
    assert!(store.get_artifact("second", &sha, true).is_ok());
    // Reopening must not recreate an expired grant from legacy artifact metadata.
    drop(store);
    let reopened = Store::open(dir.path(), StoreConfig::default()).unwrap();
    assert!(matches!(
        reopened.get_artifact("first", &sha, true),
        Err(StoreError::NotFound(_))
    ));
}

#[test]
fn full_message_store_still_accepts_idempotent_retry() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        dir.path(),
        StoreConfig {
            max_messages: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let mut req = message("test:one");
    req.idempotency_key = Some("retry-1".into());
    let (first, _) = store.send("sender", req.clone()).unwrap();
    let (retry, seq) = store.send("sender", req).unwrap();
    assert!(retry.duplicate);
    assert_eq!(first.seq, retry.seq);
    assert!(seq.is_none());
}

#[test]
fn keygen_requires_private_output_and_does_not_mutate_config_on_output_failure() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("server.toml");
    ServerConfig::defaults_for(
        dir.path().join("data"),
        dir.path().join("cert"),
        dir.path().join("key"),
    )
    .save_atomic(&config, false)
    .unwrap();
    let original = std::fs::read(&config).unwrap();
    let binary = env!("CARGO_BIN_EXE_aim-server");
    let result = Command::new(binary)
        .arg("keygen")
        .arg("--config")
        .arg(&config)
        .args(["--host", "testhost"])
        .output()
        .unwrap();
    assert!(!result.status.success(), "keygen must require --out-key");
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(!stdout.contains("aim1_") && !stdout.contains("aim2_"));
    assert_eq!(std::fs::read(&config).unwrap(), original);
    let key = dir.path().join("existing.key");
    aim_fs::write_private_atomic(&key, b"existing", false).unwrap();
    let result = Command::new(binary)
        .arg("keygen")
        .arg("--config")
        .arg(&config)
        .args(["--host", "testhost", "--out-key"])
        .arg(&key)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert_eq!(std::fs::read(&config).unwrap(), original);
    assert_eq!(std::fs::read(&key).unwrap(), b"existing");
}
