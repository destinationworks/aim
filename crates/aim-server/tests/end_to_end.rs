use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use aim::client::AimClient;
use aim::config::ResolvedConfig;
use aim_proto::wire::{
    AckRequest, ClaimRequest, DeregisterRequest, RegisterRequest, ReleaseRequest, SendRequest,
};
use aim_proto::{Performative, PROTOCOL};
use aim_server::auth::{generate_token, hash_token_sha384_hex};
use aim_server::certs::{init_ca, init_server_cert};
use aim_server::config::{
    GroupConfig, GroupMemberConfig, GroupPostingPermission, GroupRole, KeyEntry, ServerConfig,
};
use aim_server::serve_with_handle;
use axum_server::Handle;
use tempfile::TempDir;
use url::Url;

#[path = "end_to_end/claim_watch.rs"]
mod claim_watch;
#[path = "end_to_end/receipt.rs"]
mod receipt;

struct Harness {
    _dir: TempDir,
    base_url: Url,
    ca_cert: PathBuf,
    mac_key: PathBuf,
    wks_key: PathBuf,
    win_key: PathBuf,
    wrong_ca: PathBuf,
    disabled_key: PathBuf,
    handle: Handle<SocketAddr>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.handle.shutdown();
    }
}

impl Harness {
    fn isolated_config(&self) -> PathBuf {
        self._dir.path().join("isolated-client.toml")
    }

    fn client_for(&self, key_file: &Path) -> AimClient {
        let cfg = ResolvedConfig {
            url: self.base_url.clone(),
            ca_cert: self.ca_cert.clone(),
            key_file: key_file.to_path_buf(),
            client_cert: None,
            client_key: None,
            crypto_policy: aim_proto::crypto::CryptoPolicy::default(),
            default_agent: None,
            caps: vec!["test".into()],
            timeout_secs: 10,
            trusted_hosts: Vec::new(),
            trusted_agents: Vec::new(),
        };
        AimClient::from_config(&cfg).unwrap()
    }
}

async fn start_harness() -> Harness {
    start_harness_with_groups(vec![GroupConfig {
        name: "reviewers".into(),
        members: vec![
            GroupMemberConfig {
                agent: "macbook:codex:reviewer".into(),
                role: GroupRole::Reviewer,
                responsibilities: vec!["platform-verification".into()],
            },
            GroupMemberConfig {
                agent: "win-dev:claude:specialist".into(),
                role: GroupRole::Specialist,
                responsibilities: vec!["platform-verification".into()],
            },
        ],
        posting_permissions: vec![GroupPostingPermission {
            host: "workstation".into(),
            task_categories: vec!["platform-verification".into()],
            max_expires_in_secs: 7200,
            max_schedule_delay_secs: 3600,
        }],
    }])
    .await
}

async fn start_harness_with_groups(groups: Vec<GroupConfig>) -> Harness {
    start_harness_with(groups, |_| {}).await
}

async fn start_harness_with(
    groups: Vec<GroupConfig>,
    tweak: impl FnOnce(&mut ServerConfig),
) -> Harness {
    start_controlled_harness(groups, tweak, None).await
}

#[derive(Clone, Default)]
struct WakeControls {
    waiters:
        std::sync::Arc<std::sync::OnceLock<std::sync::Arc<aim_server::handlers::WaiterTracker>>>,
    fail_chunk_zero: std::sync::Arc<std::sync::atomic::AtomicBool>,
    legacy_multi_inbox_64: std::sync::Arc<std::sync::atomic::AtomicBool>,
    deny_presence: std::sync::Arc<std::sync::atomic::AtomicBool>,
    legacy_code: std::sync::Arc<std::sync::atomic::AtomicU16>,
    presence_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

async fn start_controlled_harness(
    groups: Vec<GroupConfig>,
    tweak: impl FnOnce(&mut ServerConfig),
    controls: Option<WakeControls>,
) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let ca_cert = root.join("ca.crt");
    let ca_key = root.join("ca.key");
    let srv_cert = root.join("server.crt");
    let srv_key = root.join("server.key");
    let wrong_ca = root.join("wrong-ca.crt");
    let wrong_ca_key = root.join("wrong-ca.key");

    init_ca(&ca_cert, &ca_key, "AIM Test CA", 365, false).unwrap();
    init_ca(&wrong_ca, &wrong_ca_key, "Wrong CA", 365, false).unwrap();
    init_server_cert(
        &ca_cert,
        &ca_key,
        &srv_cert,
        &srv_key,
        &["127.0.0.1".into(), "localhost".into()],
        365,
        false,
    )
    .unwrap();

    let mac_tok = generate_token();
    let wks_tok = generate_token();
    let win_tok = generate_token();
    let dis_tok = generate_token();

    let mac_key = root.join("macbook.key");
    let wks_key = root.join("workstation.key");
    let win_key = root.join("win-dev.key");
    let disabled_key = root.join("disabled.key");
    aim_fs::write_private_atomic(&mac_key, mac_tok.as_bytes(), false).unwrap();
    aim_fs::write_private_atomic(&wks_key, wks_tok.as_bytes(), false).unwrap();
    aim_fs::write_private_atomic(&win_key, win_tok.as_bytes(), false).unwrap();
    aim_fs::write_private_atomic(&disabled_key, dis_tok.as_bytes(), false).unwrap();

    let mut cfg = ServerConfig::defaults_for(root.join("data"), srv_cert, srv_key);
    cfg.listen = "127.0.0.1:0".into();
    cfg.base_path = "/aim".into();
    cfg.keys = vec![
        KeyEntry::with_sha384("macbook", hash_token_sha384_hex(&mac_tok), true),
        KeyEntry::with_sha384("workstation", hash_token_sha384_hex(&wks_tok), true),
        KeyEntry::with_sha384("win-dev", hash_token_sha384_hex(&win_tok), true),
        KeyEntry::with_sha384("revoked", hash_token_sha384_hex(&dis_tok), false),
    ];
    cfg.groups = groups;
    tweak(&mut cfg);

    let handle = Handle::new();
    let srv_handle = handle.clone();
    let addr: SocketAddr = cfg.listen_addr().unwrap();
    if let Some(control) = controls {
        use axum::{
            extract::Request,
            http::StatusCode,
            middleware::{from_fn, Next},
            response::IntoResponse,
        };
        use std::sync::atomic::Ordering;
        let tls = aim_server::load_tls_config(&cfg.tls_cert, &cfg.tls_key)
            .await
            .unwrap();
        let state = aim_server::build_hub_state(&cfg).unwrap();
        assert!(control.waiters.set(state.waiter_tracker.clone()).is_ok());
        let app = aim_server::handlers::build_router(&cfg.base_path, state).layer(from_fn(
            move |req: Request, next: Next| {
                let flags = control.clone();
                async move {
                    let presence = req.uri().path().ends_with("/wake/presence");
                    if presence {
                        flags.presence_calls.fetch_add(1, Ordering::SeqCst);
                        if flags.deny_presence.load(Ordering::SeqCst) {
                            return StatusCode::FORBIDDEN.into_response();
                        }
                    }
                    let legacy = flags.legacy_code.load(Ordering::SeqCst);
                    if legacy != 0 && (presence || req.uri().path().ends_with("/inbox/multi")) {
                        return StatusCode::from_u16(legacy).unwrap().into_response();
                    }
                    if req.uri().path().ends_with("/version")
                        && flags.legacy_multi_inbox_64.load(Ordering::SeqCst)
                    {
                        return StatusCode::NOT_FOUND.into_response();
                    }
                    if req.uri().path().ends_with("/inbox/multi")
                        && flags.fail_chunk_zero.load(Ordering::SeqCst)
                    {
                        let (parts, body) = req.into_parts();
                        let data = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                        let multi: aim_proto::wire::MultiInboxRequest =
                            serde_json::from_slice(&data).unwrap();
                        if multi
                            .agents
                            .iter()
                            .any(|a| a.agent == "claude:static-sess-00")
                        {
                            return StatusCode::SERVICE_UNAVAILABLE.into_response();
                        }
                        return next.run(Request::from_parts(parts, data.into())).await;
                    }
                    next.run(req).await
                }
            },
        ));
        tokio::spawn(async move {
            axum_server::bind_rustls(addr, tls)
                .handle(srv_handle)
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .unwrap();
        });
    } else {
        tokio::spawn(async move {
            let _ = serve_with_handle(cfg, addr, srv_handle, None).await;
        });
    }

    let bound = handle.listening().await.expect("server bound");
    let base_url = Url::parse(&format!("https://127.0.0.1:{}/aim", bound.port())).unwrap();

    Harness {
        _dir: dir,
        base_url,
        ca_cert,
        mac_key,
        wks_key,
        win_key,
        wrong_ca,
        disabled_key,
        handle,
    }
}

#[tokio::test]
async fn group_request_is_assigned_to_one_active_member_and_retry_keeps_assignment() {
    let h = start_harness().await;
    let mac = h.client_for(&h.mac_key);
    let wks = h.client_for(&h.wks_key);
    let win = h.client_for(&h.win_key);

    for (client, agent) in [
        (mac.clone(), "codex:reviewer"),
        (win.clone(), "claude:specialist"),
    ] {
        tokio::task::spawn_blocking(move || {
            client.register(&RegisterRequest {
                agent: agent.into(),
                ..RegisterRequest::default()
            })
        })
        .await
        .unwrap()
        .unwrap();
    }

    let req = SendRequest {
        agent: "agy:sender".into(),
        to: vec!["group:reviewers".into()],
        performative: Performative::RequestVerify,
        thread: None,
        reply_to: None,
        body: "Verify the cross-platform build".into(),
        payload: None,
        idempotency_key: Some("group-request-1".into()),
        expires_in_secs: Some(1800),
        lease_secs: None,
        task_category: Some("platform-verification".into()),
        not_before_ms: Some(aim_server::store::now_ms() + 30_000),
    };
    let sent = tokio::task::spawn_blocking({
        let client = wks.clone();
        let req = req.clone();
        move || client.send(&req)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(sent.assigned_to.as_deref(), Some("macbook:codex:reviewer"));
    assert_eq!(sent.assigned_group.as_deref(), Some("reviewers"));
    assert_eq!(sent.task_category.as_deref(), Some("platform-verification"));
    assert_eq!(sent.assigned_role.as_deref(), Some("reviewer"));
    assert_eq!(sent.not_before_ms, req.not_before_ms);

    let mut changed_category = req.clone();
    changed_category.task_category = Some("security-review".into());
    let conflict = tokio::task::spawn_blocking({
        let wks = wks.clone();
        move || wks.send(&changed_category)
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(conflict.contains("409"));

    let retry = tokio::task::spawn_blocking({
        let client = wks.clone();
        move || client.send(&req)
    })
    .await
    .unwrap()
    .unwrap();
    assert!(retry.duplicate);
    assert_eq!(retry.seq, sent.seq);
    assert_eq!(retry.assigned_to, sent.assigned_to);
    assert_eq!(retry.task_category, sent.task_category);
    assert_eq!(retry.not_before_ms, sent.not_before_ms);

    let mac_inbox = tokio::task::spawn_blocking({
        let client = mac.clone();
        move || client.inbox("codex:reviewer", Some(0), Some(0), None, None, false)
    })
    .await
    .unwrap()
    .unwrap();
    let win_inbox = tokio::task::spawn_blocking({
        let client = win.clone();
        move || client.inbox("claude:specialist", Some(0), Some(0), None, None, false)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(mac_inbox.messages.len(), 1);
    assert_eq!(mac_inbox.messages[0].seq, sent.seq);
    assert_eq!(mac_inbox.messages[0].not_before_ms, sent.not_before_ms);
    assert_eq!(
        mac_inbox.messages[0].task_category.as_deref(),
        Some("platform-verification")
    );
    assert!(win_inbox.messages.is_empty());

    let lease_request = tokio::task::spawn_blocking({
        let client = wks.clone();
        move || {
            client.send(&SendRequest {
                agent: "agy:sender".into(),
                to: vec!["group:reviewers".into()],
                performative: Performative::RequestVerify,
                thread: None,
                reply_to: None,
                body: "Verify the release candidate".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: Some(1800),
                lease_secs: None,
                task_category: Some("platform-verification".into()),
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap();
    let lease_seq = lease_request.seq;

    let requester_accept = tokio::task::spawn_blocking({
        let client = wks.clone();
        move || {
            client.send(&SendRequest {
                agent: "agy:sender".into(),
                to: vec!["macbook:codex:reviewer".into()],
                performative: Performative::Accept,
                thread: None,
                reply_to: Some(lease_seq),
                body: "The requester cannot accept this assignment".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: Some(300),
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(requester_accept.contains("409"));

    let assigned_accept = tokio::task::spawn_blocking({
        let client = mac.clone();
        move || {
            client.send(&SendRequest {
                agent: "codex:reviewer".into(),
                to: vec!["workstation:agy:sender".into()],
                performative: Performative::Accept,
                thread: None,
                reply_to: Some(lease_seq),
                body: "The assigned reviewer accepts".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: Some(300),
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert!(!assigned_accept.duplicate);

    let work_request = tokio::task::spawn_blocking({
        let client = wks.clone();
        move || {
            client.send(&SendRequest {
                agent: "agy:sender".into(),
                to: vec!["group:reviewers".into()],
                performative: Performative::Request,
                thread: None,
                reply_to: None,
                body: "Run the platform verification".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: Some(1800),
                lease_secs: None,
                task_category: Some("platform-verification".into()),
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        work_request.assigned_to.as_deref(),
        Some("win-dev:claude:specialist")
    );
    assert_eq!(work_request.assigned_role.as_deref(), Some("specialist"));
    let specialist_inbox = tokio::task::spawn_blocking({
        let client = win.clone();
        move || client.inbox("claude:specialist", Some(0), Some(0), None, None, false)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(specialist_inbox.messages.len(), 1);
    assert_eq!(specialist_inbox.messages[0].seq, work_request.seq);
    assert_eq!(
        specialist_inbox.messages[0].assigned_role.as_deref(),
        Some("specialist")
    );

    let forbidden = SendRequest {
        agent: "agy:sender".into(),
        to: vec!["group:reviewers".into()],
        performative: Performative::Alert,
        thread: None,
        reply_to: None,
        body: "An alert to a group".into(),
        payload: None,
        idempotency_key: None,
        expires_in_secs: Some(1800),
        lease_secs: None,
        task_category: Some("platform-verification".into()),
        not_before_ms: None,
    };
    assert!(forbidden
        .validate()
        .unwrap_err()
        .contains("group recipient"));

    let unauthorized = tokio::task::spawn_blocking({
        let client = mac.clone();
        move || {
            client.send(&SendRequest {
                agent: "codex:sender".into(),
                to: vec!["group:reviewers".into()],
                performative: Performative::Request,
                thread: None,
                reply_to: None,
                body: "Unauthorized group post".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: Some(1800),
                lease_secs: None,
                task_category: Some("platform-verification".into()),
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap();
    let unauthorized_error = unauthorized.unwrap_err();
    assert!(unauthorized_error.contains("404"));

    let unknown_group = tokio::task::spawn_blocking({
        let client = wks.clone();
        move || {
            client.send(&SendRequest {
                agent: "agy:sender".into(),
                to: vec!["group:missing".into()],
                performative: Performative::Request,
                thread: None,
                reply_to: None,
                body: "Unknown group post".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: Some(1800),
                lease_secs: None,
                task_category: Some("platform-verification".into()),
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(unknown_group, unauthorized_error);

    let unauthorized_category = tokio::task::spawn_blocking({
        let client = wks.clone();
        move || {
            client.send(&SendRequest {
                agent: "agy:sender".into(),
                to: vec!["group:reviewers".into()],
                performative: Performative::RequestVerify,
                thread: None,
                reply_to: None,
                body: "Request outside the host grant".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: Some(1800),
                lease_secs: None,
                task_category: Some("incident-response".into()),
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(unauthorized_category, unknown_group);

    let excessive_expiry = tokio::task::spawn_blocking({
        let client = wks.clone();
        move || {
            client.send(&SendRequest {
                agent: "agy:sender".into(),
                to: vec!["group:reviewers".into()],
                performative: Performative::RequestVerify,
                thread: None,
                reply_to: None,
                body: "Request exceeds its expiry grant".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: Some(7201),
                lease_secs: None,
                task_category: Some("platform-verification".into()),
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(excessive_expiry.contains("400"));

    let outside_schedule_grant = tokio::task::spawn_blocking({
        let client = wks.clone();
        move || {
            client.send(&SendRequest {
                agent: "agy:sender".into(),
                to: vec!["group:reviewers".into()],
                performative: Performative::RequestVerify,
                thread: None,
                reply_to: None,
                body: "Request exceeds its schedule grant".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: Some(7200),
                lease_secs: None,
                task_category: Some("platform-verification".into()),
                not_before_ms: Some(aim_server::store::now_ms() + 3_601_000),
            })
        }
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(outside_schedule_grant.contains("400"));

    let after_expiry = tokio::task::spawn_blocking({
        let client = wks.clone();
        move || {
            client.send(&SendRequest {
                agent: "agy:sender".into(),
                to: vec!["group:reviewers".into()],
                performative: Performative::RequestVerify,
                thread: None,
                reply_to: None,
                body: "Request is scheduled after expiry".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: Some(1800),
                lease_secs: None,
                task_category: Some("platform-verification".into()),
                not_before_ms: Some(aim_server::store::now_ms() + 1_801_000),
            })
        }
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(after_expiry.contains("400"));
}

#[tokio::test]
async fn categorized_direct_request_preserves_optional_schedule_for_recipient_policy() {
    let h = start_harness().await;
    let mac = h.client_for(&h.mac_key);
    let wks = h.client_for(&h.wks_key);
    tokio::task::spawn_blocking({
        let mac = mac.clone();
        move || {
            mac.register(&RegisterRequest {
                agent: "codex:reviewer".into(),
                ..RegisterRequest::default()
            })
        }
    })
    .await
    .unwrap()
    .unwrap();

    let request = SendRequest {
        agent: "agy:sender".into(),
        to: vec!["macbook:codex:reviewer".into()],
        performative: Performative::Request,
        thread: None,
        reply_to: None,
        body: "Verify the macOS build".into(),
        payload: None,
        idempotency_key: Some("direct-categorized-request-1".into()),
        expires_in_secs: Some(1800),
        lease_secs: None,
        task_category: Some("platform-verification".into()),
        not_before_ms: Some(aim_server::store::now_ms() + 30_000),
    };
    let sent = tokio::task::spawn_blocking({
        let wks = wks.clone();
        let request = request.clone();
        move || wks.send(&request)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(sent.assigned_group, None);
    assert_eq!(sent.task_category.as_deref(), Some("platform-verification"));
    assert_eq!(sent.not_before_ms, request.not_before_ms);

    let mut changed_requests = Vec::new();
    let mut changed = request.clone();
    changed.to = vec!["win-dev:claude:specialist".into()];
    changed_requests.push(changed);
    let mut changed = request.clone();
    changed.performative = Performative::RequestVerify;
    changed_requests.push(changed);
    let mut changed = request.clone();
    changed.thread = Some("different-thread".into());
    changed_requests.push(changed);
    let mut changed = request.clone();
    changed.reply_to = Some(1);
    changed.task_category = None;
    changed.not_before_ms = None;
    changed_requests.push(changed);
    let mut changed = request.clone();
    changed.body = "Changed body".into();
    changed_requests.push(changed);
    let mut changed = request.clone();
    changed.payload = Some(serde_json::json!({"changed": true}));
    changed_requests.push(changed);
    let mut changed = request.clone();
    changed.expires_in_secs = Some(1801);
    changed_requests.push(changed);
    let mut changed = request.clone();
    changed.task_category = Some("security-review".into());
    changed_requests.push(changed);
    let mut changed = request.clone();
    changed.not_before_ms = Some(aim_server::store::now_ms() + 45_000);
    changed_requests.push(changed);

    for changed in changed_requests {
        let conflict = tokio::task::spawn_blocking({
            let wks = wks.clone();
            move || wks.send(&changed)
        })
        .await
        .unwrap()
        .unwrap_err();
        assert!(conflict.contains("409"), "{conflict}");
    }

    let retry = tokio::task::spawn_blocking({
        let wks = wks.clone();
        let request = request.clone();
        move || wks.send(&request)
    })
    .await
    .unwrap()
    .unwrap();
    assert!(retry.duplicate);
    assert_eq!(retry.task_category, sent.task_category);
    assert_eq!(retry.not_before_ms, sent.not_before_ms);

    let inbox = tokio::task::spawn_blocking({
        let mac = mac.clone();
        move || mac.inbox("codex:reviewer", Some(0), Some(0), None, None, false)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(inbox.messages.len(), 1);
    assert!(inbox.seq_head >= sent.seq);
    assert_eq!(
        inbox.messages[0].task_category.as_deref(),
        Some("platform-verification")
    );
    assert_eq!(inbox.messages[0].not_before_ms, sent.not_before_ms);

    let after_expiry = tokio::task::spawn_blocking({
        let wks = wks.clone();
        move || {
            wks.send(&SendRequest {
                agent: "agy:sender".into(),
                to: vec!["macbook:codex:reviewer".into()],
                performative: Performative::Request,
                thread: None,
                reply_to: None,
                body: "Reject a schedule after expiry".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: Some(10),
                lease_secs: None,
                task_category: Some("platform-verification".into()),
                not_before_ms: Some(aim_server::store::now_ms() + 11_000),
            })
        }
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(after_expiry.contains("400"));
}

#[tokio::test]
async fn cross_host_protocol_tls_auth_leases_claims_and_artifacts() {
    let h = start_harness().await;
    let mac = h.client_for(&h.mac_key);
    let wks = h.client_for(&h.wks_key);
    let win = h.client_for(&h.win_key);
    let revoked = h.client_for(&h.disabled_key);

    // 1. Health works with pinned CA and fails with wrong CA.
    let health = tokio::task::spawn_blocking({
        let url = h.base_url.clone();
        let ca = h.ca_cert.clone();
        move || AimClient::health_unauth(&url, &ca, 5)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(health.status, "ok");
    assert_eq!(health.protocol, PROTOCOL);

    let bad_ca = tokio::task::spawn_blocking({
        let url = h.base_url.clone();
        let wrong = h.wrong_ca.clone();
        move || AimClient::health_unauth(&url, &wrong, 5)
    })
    .await
    .unwrap();
    assert!(bad_ca.is_err());

    // 2. Disabled/revoked key fails with 401.
    let unauth = tokio::task::spawn_blocking({
        let c = revoked.clone();
        move || c.status()
    })
    .await
    .unwrap();
    assert!(unauth.unwrap_err().contains("401"));

    // 3. Register agents on different hosts, plus path claims & conflict warning.
    let r_wks = tokio::task::spawn_blocking({
        let c = wks.clone();
        move || {
            c.register(&RegisterRequest {
                agent: "agy:s1".into(),
                repo: Some("example-app".into()),
                branch: Some("main".into()),
                head: Some("c0ffee12".into()),
                caps: vec!["linux".into(), "x86_64".into()],
                note: Some("building Linux fix".into()),
                ..Default::default()
            })
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(r_wks.agent, "workstation:agy:s1");
    assert_eq!(r_wks.host, "workstation");

    let claim1 = tokio::task::spawn_blocking({
        let c = wks.clone();
        move || {
            c.claim(&ClaimRequest {
                agent: "agy:s1".into(),
                repo: "example-app".into(),
                paths: vec!["src/ui/sidebar.rs".into()],
                ttl_secs: Some(600),
                note: Some("sidebar alignment".into()),
            })
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert!(claim1.conflicts.is_empty());

    let r_mac = tokio::task::spawn_blocking({
        let c = mac.clone();
        move || {
            c.register(&RegisterRequest {
                agent: "codex:m1".into(),
                repo: Some("example-app".into()),
                caps: vec!["macos".into(), "macos-gui".into()],
                ..Default::default()
            })
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(r_mac.agent, "macbook:codex:m1");
    // Registering on the same repo surfaces active claims from other computers.
    assert_eq!(r_mac.conflicts.len(), 1);
    assert_eq!(r_mac.conflicts[0].agent, "workstation:agy:s1");
    assert_eq!(r_mac.notice, aim_proto::UNTRUSTED_NOTICE);

    // Overlapping directory claim detects conflict!
    let claim2 = tokio::task::spawn_blocking({
        let c = mac.clone();
        move || {
            c.claim(&ClaimRequest {
                agent: "codex:m1".into(),
                repo: "example-app".into(),
                paths: vec!["src/ui".into()],
                ttl_secs: None,
                note: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(claim2.conflicts.len(), 1);
    assert_eq!(claim2.notice, aim_proto::UNTRUSTED_NOTICE);

    // 4. Upload Brotli Q6 artifact; before it is shared in a message to macbook,
    // macbook cannot download it (cross-host artifact isolation), while uploader can.
    let raw_log = b"=== verification receipt ===\npass: 42\n".repeat(40);
    let art_info = tokio::task::spawn_blocking({
        let c = wks.clone();
        let data = raw_log.clone();
        move || c.put_artifact("agy:s1", "verify-receipt.log", &data)
    })
    .await
    .unwrap()
    .unwrap();
    assert!(art_info.br_bytes < art_info.raw_bytes);

    let premature_fetch = tokio::task::spawn_blocking({
        let c = mac.clone();
        let sha = art_info.sha256.clone();
        move || c.get_artifact(&sha)
    })
    .await
    .unwrap();
    assert!(premature_fetch.unwrap_err().contains("404"));

    // Secret guard rejects secrets in artifacts too.
    let bad_art = tokio::task::spawn_blocking({
        let c = wks.clone();
        move || {
            c.put_artifact(
                "agy:s1",
                "bad.txt",
                b"ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            )
        }
    })
    .await
    .unwrap();
    assert!(bad_art.is_err());

    // 5. Cross-computer REQUEST_VERIFY + idempotency + exclusive ACCEPT + RESULT.
    let req_msg = SendRequest {
        agent: "agy:s1".into(),
        to: vec!["cap:macos-gui".into()],
        performative: Performative::RequestVerify,
        thread: None,
        reply_to: None,
        body: "Verify settings row on macOS for commit c0ffee12".into(),
        payload: Some(serde_json::json!({ "artifact": art_info.sha256 })),
        idempotency_key: Some("step-verify-1".into()),
        expires_in_secs: None,
        lease_secs: None,
        task_category: None,
        not_before_ms: None,
    };
    let sent1 = tokio::task::spawn_blocking({
        let c = wks.clone();
        let r = req_msg.clone();
        move || c.send(&r)
    })
    .await
    .unwrap()
    .unwrap();
    assert!(!sent1.duplicate);

    // Now that sent1 references art_info.sha256 to cap:macos-gui, macbook CAN download it,
    // while unaddressed host win-dev still gets 404!
    let fetched = tokio::task::spawn_blocking({
        let c = mac.clone();
        let sha = art_info.sha256.clone();
        move || c.get_artifact(&sha)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(fetched, raw_log);

    let win_art_fetch = tokio::task::spawn_blocking({
        let c = win.clone();
        let sha = art_info.sha256.clone();
        move || c.get_artifact(&sha)
    })
    .await
    .unwrap();
    assert!(win_art_fetch.unwrap_err().contains("404"));

    // Self-authorization attempt: win-dev sends a message to itself mentioning art_info.sha256,
    // and STILL cannot download workstation's artifact (must return 404).
    tokio::task::spawn_blocking({
        let c = win.clone();
        let sha = art_info.sha256.clone();
        move || {
            c.send(&SendRequest {
                agent: "claude:w1".into(),
                to: vec!["host:win-dev".into()],
                performative: Performative::Announce,
                thread: None,
                reply_to: None,
                body: format!("Trying to self-authorize artifact {sha}"),
                payload: Some(serde_json::json!({ "artifact": sha })),
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap();

    let win_self_auth_fetch = tokio::task::spawn_blocking({
        let c = win.clone();
        let sha = art_info.sha256.clone();
        move || c.get_artifact(&sha)
    })
    .await
    .unwrap();
    assert!(win_self_auth_fetch.unwrap_err().contains("404"));

    // Only explicit attachment fields from the uploading host create shares.
    // The canonical `artifacts` array emitted by `aim send --attach` remains
    // interoperable with the legacy single-digest `artifact` field above.
    let typed_raw = b"typed attachment share\n".repeat(5);
    let typed_info = tokio::task::spawn_blocking({
        let c = wks.clone();
        let data = typed_raw.clone();
        move || c.put_artifact("agy:s1", "typed.log", &data)
    })
    .await
    .unwrap()
    .unwrap();
    tokio::task::spawn_blocking({
        let c = wks.clone();
        let sha = typed_info.sha256.clone();
        let name = typed_info.name.clone();
        let raw_bytes = typed_info.raw_bytes;
        let br_bytes = typed_info.br_bytes;
        move || {
            c.send(&SendRequest {
                agent: "agy:s1".into(),
                to: vec!["macbook:codex:attachment-test".into()],
                performative: Performative::Announce,
                thread: None,
                reply_to: None,
                body: "Sharing a typed attachment".into(),
                payload: Some(serde_json::json!({
                    "artifacts": [{
                        "sha256": sha,
                        "name": name,
                        "raw_bytes": raw_bytes,
                        "br_bytes": br_bytes,
                        "encoding": "br-q6"
                    }]
                })),
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap();
    let typed_fetch = tokio::task::spawn_blocking({
        let c = mac.clone();
        let sha = typed_info.sha256.clone();
        move || c.get_artifact(&sha)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(typed_fetch, typed_raw);

    // A matching digest in free text or unrelated nested JSON does not create
    // a share, even when the message reaches the downloader.
    let text_only_info = tokio::task::spawn_blocking({
        let c = wks.clone();
        move || c.put_artifact("agy:s1", "text-only.log", b"text-only attachment")
    })
    .await
    .unwrap()
    .unwrap();
    tokio::task::spawn_blocking({
        let c = win.clone();
        let sha = text_only_info.sha256.clone();
        move || {
            c.send(&SendRequest {
                agent: "claude:w1".into(),
                to: vec!["macbook:codex:attachment-test".into()],
                performative: Performative::Announce,
                thread: None,
                reply_to: None,
                body: format!("Digest {sha}"),
                payload: Some(serde_json::json!({ "metadata": { "artifact": sha } })),
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap();
    let text_only_fetch = tokio::task::spawn_blocking({
        let c = mac.clone();
        let sha = text_only_info.sha256.clone();
        move || c.get_artifact(&sha)
    })
    .await
    .unwrap();
    assert!(text_only_fetch.unwrap_err().contains("404"));

    // A later upload by the message sender must not retroactively turn an old
    // digest mention into a share.
    let future_owned_raw = b"ownership begins after the old message".to_vec();
    let future_owned_info = tokio::task::spawn_blocking({
        let c = wks.clone();
        let data = future_owned_raw.clone();
        move || c.put_artifact("agy:s1", "future-owner.log", &data)
    })
    .await
    .unwrap()
    .unwrap();
    tokio::task::spawn_blocking({
        let c = win.clone();
        let sha = future_owned_info.sha256.clone();
        move || {
            c.send(&SendRequest {
                agent: "claude:w1".into(),
                to: vec!["macbook:codex:attachment-test".into()],
                performative: Performative::Announce,
                thread: None,
                reply_to: None,
                body: "Old reference".into(),
                payload: Some(serde_json::json!({ "artifact": sha })),
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap();
    let later_upload = tokio::task::spawn_blocking({
        let c = win.clone();
        let data = future_owned_raw.clone();
        move || c.put_artifact("claude:w1", "future-owner.log", &data)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(later_upload.sha256, future_owned_info.sha256);
    let retroactive_fetch = tokio::task::spawn_blocking({
        let c = mac.clone();
        let sha = future_owned_info.sha256.clone();
        move || c.get_artifact(&sha)
    })
    .await
    .unwrap();
    assert!(retroactive_fetch.unwrap_err().contains("404"));

    // A second host that actually uploaded the same live digest can explicitly
    // share it in a new message, despite not being its first uploader.
    tokio::task::spawn_blocking({
        let c = win.clone();
        let sha = future_owned_info.sha256.clone();
        move || {
            c.send(&SendRequest {
                agent: "claude:w1".into(),
                to: vec!["macbook:codex:attachment-test".into()],
                performative: Performative::Announce,
                thread: None,
                reply_to: None,
                body: "Sharing after my upload".into(),
                payload: Some(serde_json::json!({ "artifact": sha })),
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap();
    let secondary_owner_fetch = tokio::task::spawn_blocking({
        let c = mac.clone();
        let sha = future_owned_info.sha256.clone();
        move || c.get_artifact(&sha)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(secondary_owner_fetch, future_owned_raw);

    // win-dev also cannot view the workstation <-> macbook thread or reply to it!
    let win_thread = tokio::task::spawn_blocking({
        let c = win.clone();
        let t = sent1.thread.clone();
        move || c.thread(&t)
    })
    .await
    .unwrap();
    assert!(win_thread.unwrap_err().contains("404"));

    let win_reply = tokio::task::spawn_blocking({
        let c = win.clone();
        let seq = sent1.seq;
        move || {
            c.send(&SendRequest {
                agent: "claude:w1".into(),
                to: vec!["workstation:agy:s1".into()],
                performative: Performative::Accept,
                thread: None,
                reply_to: Some(seq),
                body: "Trying to hijack from another host".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap();
    assert!(win_reply.unwrap_err().contains("404"));

    // Thread injection check: root message (reply_to: None) into existing thread fails with 409.
    let thread_inject = tokio::task::spawn_blocking({
        let c = wks.clone();
        let t = sent1.thread.clone();
        move || {
            c.send(&SendRequest {
                agent: "agy:s1".into(),
                to: vec!["*".into()],
                performative: Performative::Announce,
                thread: Some(t),
                reply_to: None,
                body: "Injected root message".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap();
    assert!(thread_inject.unwrap_err().contains("409"));

    let sent_dup = tokio::task::spawn_blocking({
        let c = wks.clone();
        move || c.send(&req_msg)
    })
    .await
    .unwrap()
    .unwrap();
    assert!(sent_dup.duplicate);
    assert_eq!(sent_dup.seq, sent1.seq);

    // Sender does not receive its own broadcast if it checks inbox, while cap:macos-gui receives it.
    let mac_inbox = tokio::task::spawn_blocking({
        let c = mac.clone();
        move || c.inbox("codex:m1", None, None, None, None, false)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(mac_inbox.messages.len(), 1);
    assert_eq!(mac_inbox.messages[0].seq, sent1.seq);
    assert_eq!(mac_inbox.read_position, 0);
    assert!(mac_inbox.seq_head >= sent1.seq);
    assert_eq!(mac_inbox.next_after, mac_inbox.seq_head);

    // A separate listener can keep its own cursor without consuming the
    // interactive inbox. Only explicit ACK advances the hub read position.
    let wake_inbox = tokio::task::spawn_blocking({
        let c = mac.clone();
        move || c.inbox("codex:m1", Some(0), Some(0), None, None, false)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(wake_inbox.messages.len(), 1);
    assert!(wake_inbox.next_after >= wake_inbox.messages[0].seq);
    assert_eq!(wake_inbox.next_after, mac_inbox.next_after);
    assert_eq!(wake_inbox.seq_head, mac_inbox.seq_head);
    assert_eq!(wake_inbox.read_position, 0);

    let still_unread = tokio::task::spawn_blocking({
        let c = mac.clone();
        move || c.inbox("codex:m1", None, Some(0), None, None, false)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(still_unread.messages.len(), 1);
    assert_eq!(still_unread.read_position, 0);

    // Ack advances hub-stored read_position; next inbox without `after` returns empty.
    let acked = tokio::task::spawn_blocking({
        let c = mac.clone();
        let next = mac_inbox.next_after;
        move || {
            c.ack(&AckRequest {
                agent: "codex:m1".into(),
                read_to: next,
                passive: false,
            })
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(acked.read_position, mac_inbox.next_after);

    let mac_inbox_2 = tokio::task::spawn_blocking({
        let c = mac.clone();
        move || c.inbox("codex:m1", None, None, None, None, false)
    })
    .await
    .unwrap()
    .unwrap();
    assert!(mac_inbox_2.messages.is_empty());
    assert_eq!(mac_inbox_2.read_position, mac_inbox.next_after);

    // Exclusive ACCEPT: macbook:codex:m1 accepts; second agent macbook:claude:m2 gets 409 Conflict.
    let accept_ok = tokio::task::spawn_blocking({
        let c = mac.clone();
        let seq = sent1.seq;
        move || {
            c.send(&SendRequest {
                agent: "codex:m1".into(),
                to: vec!["workstation:agy:s1".into()],
                performative: Performative::Accept,
                thread: None,
                reply_to: Some(seq),
                body: "Starting isolated macOS QA".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: Some(300),
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert!(!accept_ok.duplicate);

    let accept_race = tokio::task::spawn_blocking({
        let c = mac.clone();
        let seq = sent1.seq;
        move || {
            c.send(&SendRequest {
                agent: "claude:m2".into(),
                to: vec!["workstation:agy:s1".into()],
                performative: Performative::Accept,
                thread: None,
                reply_to: Some(seq),
                body: "I want to take it too".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap();
    assert!(accept_race.unwrap_err().contains("409"));

    // 6. Long-poll wakeup test: workstation waits on inbox while macbook sends RESULT.
    let wks_wait_task = tokio::task::spawn_blocking({
        let c = wks.clone();
        let after = accept_ok.seq;
        move || {
            let t0 = Instant::now();
            let res = c
                .inbox("agy:s1", Some(after), Some(5), None, None, false)
                .unwrap();
            (t0.elapsed(), res)
        }
    });

    tokio::time::sleep(Duration::from_millis(80)).await;
    let res_sent = tokio::task::spawn_blocking({
        let c = mac.clone();
        let seq = sent1.seq;
        move || {
            c.send(&SendRequest {
                agent: "codex:m1".into(),
                to: vec!["workstation:agy:s1".into()],
                performative: Performative::Result,
                thread: None,
                reply_to: Some(seq),
                body: "macOS settings check PASS".into(),
                payload: Some(serde_json::json!({"ok": true})),
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap();

    let (elapsed, woken) = wks_wait_task.await.unwrap();
    assert!(
        elapsed < Duration::from_secs(2),
        "long-poll took too long: {elapsed:?}"
    );
    assert_eq!(woken.messages.len(), 1);
    assert_eq!(woken.messages[0].seq, res_sent.seq);
    assert_eq!(woken.messages[0].performative, Performative::Result);

    // Replying with REPLY to RESULT is rejected (anti-loop rule).
    let loop_reply = tokio::task::spawn_blocking({
        let c = wks.clone();
        let rseq = res_sent.seq;
        move || {
            c.send(&SendRequest {
                agent: "agy:s1".into(),
                to: vec!["macbook:codex:m1".into()],
                performative: Performative::Reply,
                thread: None,
                reply_to: Some(rseq),
                body: "Thanks!".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap();
    assert!(loop_reply.is_err());

    // Replying with QUERY to the now-closed request also fails with 409 Conflict.
    let closed_query = tokio::task::spawn_blocking({
        let c = mac.clone();
        let req_seq = sent1.seq;
        move || {
            c.send(&SendRequest {
                agent: "codex:m1".into(),
                to: vec!["workstation:agy:s1".into()],
                performative: Performative::Query,
                thread: None,
                reply_to: Some(req_seq),
                body: "Follow-up question on closed request".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap();
    assert!(closed_query.unwrap_err().contains("409"));

    // Thread inspection + release + status.
    let thr = tokio::task::spawn_blocking({
        let c = wks.clone();
        let t = sent1.thread.clone();
        move || c.thread(&t)
    })
    .await
    .unwrap()
    .unwrap();
    assert!(thr.closed);
    assert!(thr.accept_expires_ms.is_none());
    assert!(!thr.notice.is_empty());
    assert_eq!(thr.messages.len(), 3);

    tokio::task::spawn_blocking({
        let c = wks.clone();
        move || {
            c.release(&ReleaseRequest {
                agent: "agy:s1".into(),
                claim_id: None,
                repo: Some("example-app".into()),
                max_created_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap();

    let status = tokio::task::spawn_blocking({
        let c = mac.clone();
        move || c.status()
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(status.host, "macbook");
    assert!(!status.notice.is_empty());
    assert!(status.open_requests.is_empty());
    assert!(status
        .agents
        .iter()
        .any(|a| a.id == "workstation:agy:s1" && a.live));
    assert!(status
        .agents
        .iter()
        .any(|a| a.id == "macbook:codex:m1" && a.live));
}

fn aim_binary() -> PathBuf {
    static BIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BIN.get_or_init(|| {
        let srv_bin = PathBuf::from(env!("CARGO_BIN_EXE_aim-server"));
        let aim_bin = srv_bin.with_file_name(if cfg!(windows) { "aim.exe" } else { "aim" });
        // The client binary is not a binary target of this package, so Cargo
        // need not refresh an existing target/debug/aim when only aim-server
        // tests are requested. Always build once per test process to avoid
        // exercising a stale CLI executable.
        let profile_dir = srv_bin.parent().expect("aim-server binary directory");
        let profile = profile_dir
            .file_name()
            .and_then(|name| name.to_str())
            .expect("Cargo profile directory");
        let target_parent = profile_dir.parent().expect("Cargo target directory");
        let mut build = Command::new(env!("CARGO"));
        build.args(["build", "-p", "aim", "--bin", "aim", "--locked"]);
        let parent_is_target_dir = target_parent
            .parent()
            .is_some_and(|parent| parent.join("CACHEDIR.TAG").is_file());
        let (target_dir, target) = if parent_is_target_dir {
            (
                target_parent.parent().expect("Cargo target-dir root"),
                target_parent.file_name().and_then(|name| name.to_str()),
            )
        } else {
            (target_parent, None)
        };
        build.arg("--target-dir").arg(target_dir);
        if profile != "debug" {
            build.args(["--profile", profile]);
        }
        if let Some(target) = target {
            build.args(["--target", target]);
        }
        let status = build
            .status()
            .expect("failed invoking cargo build --bin aim");
        assert!(status.success(), "cargo build --bin aim failed");
        assert!(
            aim_bin.exists(),
            "expected built aim binary at {}",
            aim_bin.display()
        );
        aim_bin
    })
    .clone()
}

#[tokio::test]
async fn mcp_stdio_roundtrip_against_live_tls_hub() {
    let h = start_harness().await;
    let aim_bin = aim_binary();

    let res = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(&aim_bin)
            .arg("mcp")
            .env("AIM_CONFIG", h.isolated_config())
            .env("AIM_URL", h.base_url.as_str())
            .env("AIM_CA_CERT", &h.ca_cert)
            .env("AIM_KEY_FILE", &h.mac_key)
            .env("AIM_AGENT", "macbook:claude:mcp-1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        {
            let stdin = child.stdin.as_mut().unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05"}}}}"#).unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#).unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#).unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"aim_register","arguments":{{"note":"via mcp"}}}}}}"#).unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"aim_status","arguments":{{}}}}}}"#).unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"aim_register","arguments":{{"agent":"workstation:claude:mcp-1"}}}}}}"#).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    })
    .await
    .unwrap();

    let mut lines: Vec<serde_json::Value> = res
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 5);
    lines.sort_by_key(|v| v["id"].as_i64().unwrap_or(0));
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "aim");
    assert_eq!(lines[1]["id"], 2);
    assert!(lines[1]["result"]["tools"].as_array().unwrap().len() >= 8);
    assert_eq!(lines[2]["id"], 3);
    assert_eq!(lines[2]["result"]["isError"], false);
    assert!(lines[2]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("macbook:claude:mcp-1"));
    assert_eq!(lines[3]["id"], 4);
    assert_eq!(lines[3]["result"]["isError"], false);
    assert_eq!(lines[4]["id"], 5);
    assert_eq!(lines[4]["result"]["isError"], true);
    assert!(lines[4]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("agent host does not match authenticated host"));
}

#[tokio::test]
async fn cli_binaries_init_ca_cert_keygen_revoke_and_send_attach() {
    let h = start_harness().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();

    let srv_bin = PathBuf::from(env!("CARGO_BIN_EXE_aim-server"));
    let aim_bin = aim_binary();

    let base_url = h.base_url.to_string();
    let test_ca_cert = h.ca_cert.clone();
    let test_wks_key = h.wks_key.clone();

    tokio::task::spawn_blocking(move || {
        // Exercise aim-server CLI commands: init-ca, init-cert, init-config, keygen, list-keys, revoke.
        let ca_crt = root.join("ca.crt");
        let ca_key = root.join("ca.key");
        let srv_crt = root.join("srv.crt");
        let srv_key = root.join("srv.key");
        let srv_cfg = root.join("server.toml");
        let host_key = root.join("workstation.key");

        let run_srv = |args: &[String]| {
            let out = Command::new(&srv_bin).args(args).output().unwrap();
            assert!(
                out.status.success(),
                "aim-server {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap()
        };

        run_srv(&[
            "init-ca".into(),
            "--ca-cert".into(),
            ca_crt.display().to_string(),
            "--ca-key".into(),
            ca_key.display().to_string(),
        ]);
        run_srv(&[
            "init-cert".into(),
            "--ca-cert".into(),
            ca_crt.display().to_string(),
            "--ca-key".into(),
            ca_key.display().to_string(),
            "--cert".into(),
            srv_crt.display().to_string(),
            "--key".into(),
            srv_key.display().to_string(),
            "--san".into(),
            "aim.example.internal".into(),
            "--san".into(),
            "10.0.0.10".into(),
        ]);
        run_srv(&[
            "init-config".into(),
            "--config".into(),
            srv_cfg.display().to_string(),
            "--data-dir".into(),
            root.join("data").display().to_string(),
            "--tls-cert".into(),
            srv_crt.display().to_string(),
            "--tls-key".into(),
            srv_key.display().to_string(),
        ]);
        run_srv(&[
            "keygen".into(),
            "--config".into(),
            srv_cfg.display().to_string(),
            "--host".into(),
            "workstation".into(),
            "--out-key".into(),
            host_key.display().to_string(),
        ]);
        let listed = run_srv(&[
            "list-keys".into(),
            "--config".into(),
            srv_cfg.display().to_string(),
        ]);
        assert!(listed.contains("workstation"));
        let revoked = run_srv(&[
            "revoke".into(),
            "--config".into(),
            srv_cfg.display().to_string(),
            "--host".into(),
            "workstation".into(),
        ]);
        assert!(revoked.contains("\"revoked\":1"));

        // Exercise `aim init` + `aim health` + `aim register` + `aim send --attach` + `aim thread` + `aim artifact get`.
        let client_cfg = root.join("client.toml");
        let evidence_file = root.join("evidence.log");
        std::fs::write(&evidence_file, b"check passed\n".repeat(30)).unwrap();

        let run_aim = |args: &[String]| {
            let out = Command::new(&aim_bin)
                .env("AIM_CONFIG", &client_cfg)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "aim {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap()
        };

        run_aim(&[
            "init".into(),
            "--url".into(),
            base_url,
            "--ca-cert".into(),
            test_ca_cert.display().to_string(),
            "--key-file".into(),
            test_wks_key.display().to_string(),
        ]);
        let health_out = run_aim(&["health".into()]);
        assert!(health_out.contains("\"aim/v1\""));

        run_aim(&[
            "--agent".into(),
            "agy:cli1".into(),
            "register".into(),
            "--repo".into(),
            "aim".into(),
        ]);
        let sent_out = run_aim(&[
            "--agent".into(),
            "agy:cli1".into(),
            "send".into(),
            "--to".into(),
            "host:macbook".into(),
            "--performative".into(),
            "ANNOUNCE".into(),
            "--attach".into(),
            evidence_file.display().to_string(),
            "--message".into(),
            "CLI test complete".into(),
        ]);
        let sent_json: serde_json::Value = serde_json::from_str(&sent_out).unwrap();
        let thr = sent_json["thread"].as_str().unwrap().to_string();

        let thr_out = run_aim(&["thread".into(), thr]);
        let thr_json: serde_json::Value = serde_json::from_str(&thr_out).unwrap();
        let art_sha = thr_json["messages"][0]["payload"]["artifacts"][0]["sha256"]
            .as_str()
            .unwrap()
            .to_string();

        let restored = root.join("restored.log");
        run_aim(&[
            "artifact".into(),
            "get".into(),
            art_sha,
            "--out".into(),
            restored.display().to_string(),
        ]);
        assert_eq!(
            std::fs::read(&restored).unwrap(),
            std::fs::read(&evidence_file).unwrap()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cli_inbox_ack_waits_for_successful_stdout_and_mcp_ack_is_explicit() {
    let h = start_harness().await;
    let sender = h.client_for(&h.mac_key);
    tokio::task::spawn_blocking(move || {
        sender
            .send(&SendRequest {
                agent: "codex:ack-source".into(),
                to: vec!["macbook:codex:cli-reader".into()],
                performative: Performative::Announce,
                thread: None,
                reply_to: None,
                body: "CLI inbox acknowledgement probe".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
            .unwrap();
    })
    .await
    .unwrap();

    let mcp_sender = h.client_for(&h.mac_key);
    tokio::task::spawn_blocking(move || {
        mcp_sender
            .send(&SendRequest {
                agent: "codex:mcp-source".into(),
                to: vec!["macbook:codex:mcp-reader".into()],
                performative: Performative::Announce,
                thread: None,
                reply_to: None,
                body: "MCP inbox acknowledgement probe".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
            .unwrap();
    })
    .await
    .unwrap();

    let aim_bin = aim_binary();
    let url = h.base_url.to_string();
    let ca_cert = h.ca_cert.clone();
    let client_key = h.mac_key.clone();
    let isolated_cfg = h.isolated_config();

    tokio::task::spawn_blocking(move || {
        let run_cli = |agent: &str, args: &[&str], output: Option<Stdio>| {
            let mut cmd = Command::new(&aim_bin);
            cmd.env("AIM_CONFIG", &isolated_cfg)
                .arg("--url")
                .arg(&url)
                .arg("--ca-cert")
                .arg(&ca_cert)
                .arg("--key-file")
                .arg(&client_key)
                .arg("--agent")
                .arg(agent)
                .args(args)
                .stderr(Stdio::piped());
            if let Some(output) = output {
                cmd.stdout(output);
            } else {
                cmd.stdout(Stdio::piped());
            }
            cmd.spawn()
                .expect("spawn aim CLI")
                .wait_with_output()
                .expect("wait for aim CLI")
        };

        // Ordinary inbox reads remain non-destructive until an explicit ack.
        let first = run_cli("codex:cli-reader", &["inbox"], None);
        assert!(
            first.status.success(),
            "{}",
            String::from_utf8_lossy(&first.stderr)
        );
        let first: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
        assert_eq!(first["messages"].as_array().unwrap().len(), 1);
        assert_eq!(first["read_position"], 0);
        assert_eq!(first["next_after"], 2);

        let repeated = run_cli("codex:cli-reader", &["inbox"], None);
        assert!(repeated.status.success());
        let repeated: serde_json::Value = serde_json::from_slice(&repeated.stdout).unwrap();
        assert_eq!(repeated["messages"].as_array().unwrap().len(), 1);
        assert_eq!(repeated["read_position"], 0);

        // A failed stdout write must leave the hub cursor untouched.
        #[cfg(target_os = "linux")]
        {
            let failed = run_cli(
                "codex:cli-reader",
                &["inbox", "--ack"],
                Some(Stdio::from(std::fs::File::create("/dev/full").unwrap())),
            );
            assert!(!failed.status.success());
            let still_unread = run_cli("codex:cli-reader", &["inbox"], None);
            assert!(still_unread.status.success());
            let still_unread: serde_json::Value =
                serde_json::from_slice(&still_unread.stdout).unwrap();
            assert_eq!(still_unread["messages"].as_array().unwrap().len(), 1);
            assert_eq!(still_unread["read_position"], 0);
        }

        // A successful write precedes the ack. Its output accurately reports
        // the pre-ack cursor; the following read reports the updated cursor.
        let delivered = run_cli("codex:cli-reader", &["inbox", "--ack"], None);
        assert!(
            delivered.status.success(),
            "{}",
            String::from_utf8_lossy(&delivered.stderr)
        );
        let delivered: serde_json::Value = serde_json::from_slice(&delivered.stdout).unwrap();
        assert_eq!(delivered["messages"].as_array().unwrap().len(), 1);
        assert_eq!(delivered["read_position"], 0);
        assert_eq!(delivered["next_after"], 2);
        let after_ack = run_cli("codex:cli-reader", &["inbox"], None);
        assert!(after_ack.status.success());
        let after_ack: serde_json::Value = serde_json::from_slice(&after_ack.stdout).unwrap();
        assert_eq!(after_ack["messages"].as_array().unwrap().len(), 0);
        assert_eq!(after_ack["read_position"], 2);
    })
    .await
    .unwrap();

    // MCP's inbox tool must return messages without advancing the cursor. Its
    // `ack=true` compatibility argument is rejected, then explicit aim_ack
    // succeeds only after the consumer has received next_after.
    let aim_bin = aim_binary();
    let url = h.base_url.to_string();
    let ca_cert = h.ca_cert.clone();
    let client_key = h.mac_key.clone();
    let isolated_cfg2 = h.isolated_config();
    tokio::task::spawn_blocking(move || {
        let mut child = Command::new(aim_bin)
            .arg("mcp")
            .env("AIM_CONFIG", &isolated_cfg2)
            .env("AIM_URL", url)
            .env("AIM_CA_CERT", ca_cert)
            .env("AIM_KEY_FILE", client_key)
            .env("AIM_AGENT", "codex:mcp-reader")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());

        let rpc_call = |id: u64,
                        name: &str,
                        arguments: serde_json::Value,
                        stdin: &mut std::process::ChildStdin,
                        stdout: &mut BufReader<std::process::ChildStdout>| {
            let request = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            });
            writeln!(stdin, "{request}").unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            stdout.read_line(&mut line).unwrap();
            assert!(!line.is_empty(), "MCP closed stdout before replying");
            serde_json::from_str::<serde_json::Value>(&line).unwrap()
        };

        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05"}}}}"#).unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        assert!(serde_json::from_str::<serde_json::Value>(&line).unwrap()["result"].is_object());

        let rejected = rpc_call(
            2,
            "aim_inbox",
            serde_json::json!({ "ack": true }),
            &mut stdin,
            &mut stdout,
        );
        assert_eq!(rejected["result"]["isError"], true);

        let inbox = rpc_call(
            3,
            "aim_inbox",
            serde_json::json!({}),
            &mut stdin,
            &mut stdout,
        );
        assert_eq!(inbox["result"]["isError"], false);
        let inbox_text = inbox["result"]["content"][1]["text"].as_str().unwrap();
        let inbox_value: serde_json::Value = serde_json::from_str(inbox_text).unwrap();
        assert_eq!(inbox_value["messages"].as_array().unwrap().len(), 1);
        assert_eq!(inbox_value["read_position"], 0);
        assert_eq!(inbox_value["next_after"], 2);

        let acked = rpc_call(
            4,
            "aim_ack",
            serde_json::json!({ "read_to": inbox_value["next_after"] }),
            &mut stdin,
            &mut stdout,
        );
        assert_eq!(acked["result"]["isError"], false);
        let ack_text = acked["result"]["content"][0]["text"].as_str().unwrap();
        let ack_value: serde_json::Value = serde_json::from_str(ack_text).unwrap();
        assert_eq!(ack_value["read_position"], 2);

        let after_ack = rpc_call(
            5,
            "aim_inbox",
            serde_json::json!({}),
            &mut stdin,
            &mut stdout,
        );
        let after_ack_text = after_ack["result"]["content"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["text"]
            .as_str()
            .unwrap();
        let after_ack_value: serde_json::Value = serde_json::from_str(after_ack_text).unwrap();
        assert_eq!(after_ack_value["messages"].as_array().unwrap().len(), 0);
        assert_eq!(after_ack_value["read_position"], 2);

        drop(stdin);
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn multi_inbox_serves_multiple_agents_and_wakes_immediately() {
    let h = start_harness().await;
    let mac = h.client_for(&h.mac_key);
    let wks = h.client_for(&h.wks_key);

    for agent in ["codex:w1", "codex:w2"] {
        let client = mac.clone();
        tokio::task::spawn_blocking(move || {
            client.register(&RegisterRequest {
                agent: agent.into(),
                ..RegisterRequest::default()
            })
        })
        .await
        .unwrap()
        .unwrap();
    }

    let waiter = tokio::task::spawn_blocking({
        let client = mac.clone();
        move || {
            client.inbox_multi(&aim_proto::wire::MultiInboxRequest {
                agents: vec![
                    aim_proto::wire::MultiInboxAgentQuery {
                        agent: "codex:w1".into(),
                        after: Some(0),
                        thread: None,
                        include_self: false,
                    },
                    aim_proto::wire::MultiInboxAgentQuery {
                        agent: "codex:w2".into(),
                        after: Some(0),
                        thread: None,
                        include_self: false,
                    },
                ],
                limit: Some(50),
                wait_secs: Some(15),
                passive: None,
            })
        }
    });

    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = Instant::now();
    tokio::task::spawn_blocking(move || {
        wks.send(&SendRequest {
            agent: "agy:coordinator".into(),
            to: vec!["macbook:codex:w2".into()],
            performative: Performative::Announce,
            thread: None,
            reply_to: None,
            body: "Wake second worker via multiplexed inbox".into(),
            payload: None,
            idempotency_key: None,
            expires_in_secs: None,
            lease_secs: None,
            task_category: None,
            not_before_ms: None,
        })
    })
    .await
    .unwrap()
    .unwrap();

    let resp = waiter.await.unwrap().unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(resp.inboxes.len(), 2);
    assert!(resp.inboxes[0].messages.is_empty());
    assert_eq!(resp.inboxes[1].messages.len(), 1);
    assert_eq!(
        resp.inboxes[1].messages[0].body,
        "Wake second worker via multiplexed inbox"
    );
}

#[tokio::test]
async fn status_live_only_and_thread_after_filter_over_https() {
    let h = start_harness().await;
    let mac = h.client_for(&h.mac_key);
    let wks = h.client_for(&h.wks_key);

    tokio::task::spawn_blocking({
        let client = wks.clone();
        move || {
            client.register(&RegisterRequest {
                agent: "agy:live".into(),
                ..RegisterRequest::default()
            })
        }
    })
    .await
    .unwrap()
    .unwrap();

    let q1 = tokio::task::spawn_blocking({
        let client = wks.clone();
        move || {
            client.send(&SendRequest {
                agent: "agy:live".into(),
                to: vec!["macbook:codex:r1".into()],
                performative: Performative::Query,
                thread: None,
                reply_to: None,
                body: "First question".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap();

    let q2 = tokio::task::spawn_blocking({
        let client = wks.clone();
        let thread = q1.thread.clone();
        move || {
            client.send(&SendRequest {
                agent: "agy:live".into(),
                to: vec!["macbook:codex:r1".into()],
                performative: Performative::Query,
                thread: Some(thread),
                reply_to: Some(q1.seq),
                body: "Follow-up question".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap();

    let partial = tokio::task::spawn_blocking({
        let client = mac.clone();
        let thread = q1.thread.clone();
        move || client.thread_after(&thread, Some(q1.seq))
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(partial.messages.len(), 1);
    assert_eq!(partial.messages[0].seq, q2.seq);

    let caught_up = tokio::task::spawn_blocking({
        let client = mac.clone();
        let thread = q1.thread.clone();
        move || client.thread_after(&thread, Some(q2.seq))
    })
    .await
    .unwrap()
    .unwrap();
    assert!(caught_up.messages.is_empty());

    let live_status = tokio::task::spawn_blocking({
        let client = wks.clone();
        move || client.status_filtered(true)
    })
    .await
    .unwrap()
    .unwrap();
    assert!(live_status.agents.iter().all(|a| a.live));
    assert!(live_status
        .agents
        .iter()
        .any(|a| a.id == "workstation:agy:live"));
}

#[tokio::test]
async fn mcp_compact_json_single_notice_and_cli_watch_over_tls() {
    let h = start_harness().await;
    let aim_bin = aim_binary();
    let wks = h.client_for(&h.wks_key);

    let mcp_url = h.base_url.to_string();
    let mcp_ca = h.ca_cert.clone();
    let mcp_key = h.mac_key.clone();
    let mcp_cfg = h.isolated_config();
    let res = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(&aim_bin)
            .arg("mcp")
            .env("AIM_CONFIG", &mcp_cfg)
            .env("AIM_URL", &mcp_url)
            .env("AIM_CA_CERT", &mcp_ca)
            .env("AIM_KEY_FILE", &mcp_key)
            .env("AIM_AGENT", "claude:compact-1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        {
            let stdin = child.stdin.as_mut().unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05"}}}}"#).unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"aim_inbox","arguments":{{}}}}}}"#).unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"aim_inbox","arguments":{{"after":5,"ack":true}}}}}}"#).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    })
    .await
    .unwrap();

    let mut lines: Vec<serde_json::Value> = res
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    lines.sort_by_key(|v| v["id"].as_i64().unwrap_or(0));
    let empty_content = lines[1]["result"]["content"].as_array().unwrap();
    assert_eq!(empty_content.len(), 1);
    let empty_text = empty_content[0]["text"].as_str().unwrap();
    assert!(!empty_text.contains('\n'));
    let empty_payload: serde_json::Value = serde_json::from_str(empty_text).unwrap();
    assert!(empty_payload.get("notice").is_none());
    assert_eq!(lines[2]["result"]["isError"], true);

    tokio::task::spawn_blocking({
        let wks = wks.clone();
        move || {
            wks.send(&SendRequest {
                agent: "agy:sender".into(),
                to: vec!["macbook:claude:compact-1".into()],
                performative: Performative::Announce,
                thread: None,
                reply_to: None,
                body: "Non-empty MCP message".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap()
    .unwrap();

    let aim_bin_msg = aim_binary();
    let mcp_url2 = h.base_url.to_string();
    let mcp_ca2 = h.ca_cert.clone();
    let mcp_key2 = h.mac_key.clone();
    let mcp_cfg2 = h.isolated_config();
    let res2 = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(&aim_bin_msg)
            .arg("mcp")
            .env("AIM_CONFIG", &mcp_cfg2)
            .env("AIM_URL", &mcp_url2)
            .env("AIM_CA_CERT", &mcp_ca2)
            .env("AIM_KEY_FILE", &mcp_key2)
            .env("AIM_AGENT", "claude:compact-1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        {
            let stdin = child.stdin.as_mut().unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05"}}}}"#).unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"aim_inbox","arguments":{{}}}}}}"#).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    })
    .await
    .unwrap();

    let mut lines2: Vec<serde_json::Value> = res2
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    lines2.sort_by_key(|v| v["id"].as_i64().unwrap_or(0));
    let non_empty_content = lines2[1]["result"]["content"].as_array().unwrap();
    assert_eq!(non_empty_content.len(), 2);
    assert!(non_empty_content[0]["text"]
        .as_str()
        .unwrap()
        .contains("not verified"));
    let msg_json_text = non_empty_content[1]["text"].as_str().unwrap();
    assert!(!msg_json_text.contains('\n'));
    let msg_payload: serde_json::Value = serde_json::from_str(msg_json_text).unwrap();
    assert!(msg_payload.get("notice").is_none());
    assert_eq!(msg_payload["messages"][0]["body"], "Non-empty MCP message");

    let aim_bin2 = aim_binary();
    let watch_base = h.base_url.to_string();
    let watch_ca = h.ca_cert.clone();
    let watch_key = h.mac_key.clone();
    let watch_cfg = h.isolated_config();
    let watch_task = tokio::task::spawn_blocking(move || {
        Command::new(&aim_bin2)
            .env("AIM_CONFIG", &watch_cfg)
            .env("AIM_URL", watch_base)
            .env("AIM_CA_CERT", watch_ca)
            .env("AIM_KEY_FILE", watch_key)
            .args([
                "--agent",
                "codex:watcher",
                "watch",
                "--timeout",
                "10",
                "--ack",
            ])
            .output()
            .unwrap()
    });

    tokio::time::sleep(Duration::from_millis(250)).await;
    tokio::task::spawn_blocking(move || {
        wks.send(&SendRequest {
            agent: "agy:sender".into(),
            to: vec!["macbook:codex:watcher".into()],
            performative: Performative::Announce,
            thread: None,
            reply_to: None,
            body: "Watch event arrived".into(),
            payload: None,
            idempotency_key: None,
            expires_in_secs: None,
            lease_secs: None,
            task_category: None,
            not_before_ms: None,
        })
    })
    .await
    .unwrap()
    .unwrap();

    let out = watch_task.await.unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let watched: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(watched["messages"].as_array().unwrap().len(), 1);
    assert_eq!(watched["messages"][0]["body"], "Watch event arrived");
    assert_eq!(watched["read_position"], watched["next_after"]);
}

#[tokio::test]
async fn version_cli_http_and_mcp_work_end_to_end() {
    let h = start_harness().await;
    let srv_bin = PathBuf::from(env!("CARGO_BIN_EXE_aim-server"));
    let aim_bin = aim_binary();

    // 1. Disabled/revoked key fails with 401 on authenticated /v1/version.
    let revoked = h.client_for(&h.disabled_key);
    let unauth = tokio::task::spawn_blocking(move || revoked.hub_version())
        .await
        .unwrap();
    assert!(unauth.unwrap_err().contains("401"));

    // 2. Authenticated hub_version() returns hub BuildInfo without target.
    let client = h.client_for(&h.mac_key);
    let hub_info = tokio::task::spawn_blocking(move || client.hub_version())
        .await
        .unwrap()
        .unwrap()
        .expect("current test hub should expose /v1/version");
    assert_eq!(hub_info.version, aim_proto::PKG_VERSION);
    assert_eq!(hub_info.build_version, aim_proto::BUILD_VERSION);
    assert_eq!(hub_info.git_sha, aim_proto::GIT_SHA);
    assert_eq!(hub_info.protocol, PROTOCOL);
    assert_eq!(hub_info.target, None);
    assert!(hub_info.features.iter().any(|f| f == "version_info"));

    // 3. CLI `--version`, offline `aim version`, `aim version --hub`, `aim-server version`, and MCP `aim_version`.
    let base_url = h.base_url.to_string();
    let ca_cert = h.ca_cert.clone();
    let wks_key = h.wks_key.clone();

    tokio::task::spawn_blocking(move || {
        let dir = tempfile::tempdir().unwrap();
        let nonexistent_cfg = dir.path().join("missing.toml");

        let aim_ver_flag = Command::new(&aim_bin).arg("--version").output().unwrap();
        assert!(aim_ver_flag.status.success());
        assert!(String::from_utf8_lossy(&aim_ver_flag.stdout).contains(aim_proto::BUILD_VERSION));

        let srv_ver_flag = Command::new(&srv_bin).arg("--version").output().unwrap();
        assert!(srv_ver_flag.status.success());
        assert!(String::from_utf8_lossy(&srv_ver_flag.stdout).contains(aim_proto::BUILD_VERSION));

        let aim_ver_offline = Command::new(&aim_bin)
            .args([
                "--config",
                &nonexistent_cfg.display().to_string(),
                "version",
            ])
            .output()
            .unwrap();
        assert!(
            aim_ver_offline.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&aim_ver_offline.stderr)
        );
        let offline_json: serde_json::Value =
            serde_json::from_slice(&aim_ver_offline.stdout).unwrap();
        assert_eq!(offline_json["client"]["git_sha"], aim_proto::GIT_SHA);
        assert_eq!(offline_json["client"]["version"], aim_proto::PKG_VERSION);
        assert!(offline_json.get("hub").is_none());

        let aim_ver_hub = Command::new(&aim_bin)
            .env("AIM_CONFIG", &nonexistent_cfg)
            .env("AIM_URL", &base_url)
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &wks_key)
            .args(["version", "--hub"])
            .output()
            .unwrap();
        assert!(
            aim_ver_hub.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&aim_ver_hub.stderr)
        );
        let hub_json: serde_json::Value = serde_json::from_slice(&aim_ver_hub.stdout).unwrap();
        assert_eq!(hub_json["client"]["git_sha"], aim_proto::GIT_SHA);
        assert_eq!(hub_json["hub"]["git_sha"], aim_proto::GIT_SHA);
        assert_eq!(hub_json["hub"]["status"], "ok");
        assert_eq!(hub_json["hub"]["version_supported"], true);

        let srv_ver_cmd = Command::new(&srv_bin).arg("version").output().unwrap();
        assert!(srv_ver_cmd.status.success());
        let srv_json: serde_json::Value = serde_json::from_slice(&srv_ver_cmd.stdout).unwrap();
        assert_eq!(srv_json["git_sha"], aim_proto::GIT_SHA);
        assert_eq!(srv_json["version"], aim_proto::PKG_VERSION);
        assert!(srv_json["features"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "version_info"));

        let mut child = Command::new(&aim_bin)
            .arg("mcp")
            .env("AIM_CONFIG", &nonexistent_cfg)
            .env("AIM_URL", &base_url)
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &wks_key)
            .env("AIM_AGENT", "workstation:claude:ver-test")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        {
            let stdin = child.stdin.as_mut().unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05"}}}}"#).unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#).unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#).unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"aim_version","arguments":{{}}}}}}"#).unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"aim_version","arguments":{{"include_hub":false}}}}}}"#).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout_text = String::from_utf8(out.stdout).unwrap();
        let mut lines: Vec<serde_json::Value> = stdout_text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 4);
        lines.sort_by_key(|v| v["id"].as_i64().unwrap_or(0));

        assert_eq!(lines[0]["result"]["serverInfo"]["version"], aim_proto::BUILD_VERSION);
        assert!(lines[1]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "aim_version"));

        assert_eq!(lines[2]["result"]["isError"], false);
        let ver_with_hub: serde_json::Value =
            serde_json::from_str(lines[2]["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(ver_with_hub["client"]["git_sha"], aim_proto::GIT_SHA);
        assert_eq!(ver_with_hub["mcp"]["mode"], "pull");
        assert_eq!(ver_with_hub["mcp"]["binary_replaced_on_disk"], false);
        assert!(ver_with_hub["mcp"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == "aim_version"));
        assert_eq!(ver_with_hub["hub"]["git_sha"], aim_proto::GIT_SHA);
        assert_eq!(ver_with_hub["hub"]["version_supported"], true);
        let features = ver_with_hub["client"]["features"].as_array().unwrap();
        for expected in ["version_info", "multi_inbox", "cancel", "watch", "compact_mcp"] {
            assert!(
                features.iter().any(|f| f == expected),
                "missing feature {expected}"
            );
        }

        assert_eq!(lines[3]["result"]["isError"], false);
        let ver_no_hub: serde_json::Value =
            serde_json::from_str(lines[3]["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(ver_no_hub["client"]["git_sha"], aim_proto::GIT_SHA);
        assert!(ver_no_hub.get("hub").is_none());
    })
    .await
    .unwrap();
}

fn wake_command(binary: &Path, root: &Path) -> Command {
    let mut cmd = Command::new(binary);
    cmd.env_clear()
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("TMPDIR", root)
        .env("TEMP", root)
        .env("TMP", root);
    for key in ["PATH", "SystemRoot", "WINDIR", "ComSpec", "PATHEXT"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd
}

fn compile_mock_cli(dir: &Path) -> PathBuf {
    let src = dir.join("mock_cli.rs");
    let bin = dir.join(if cfg!(windows) {
        "mock_cli.exe"
    } else {
        "mock_cli"
    });
    let code = r#"
use std::fs::OpenOptions;
use std::io::{Read, Write};
fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
fn main() {
    if std::env::args().nth(1).as_deref()==Some("get-conversation-metadata") {
        let root=std::env::current_exe().unwrap().parent().unwrap().to_owned();
        std::fs::write(root.join("metadata.called"),b"yes").unwrap();
        match std::env::args().nth(2).unwrap().as_str() {
            "fail"=>std::process::exit(1),
            "malformed"=>println!("{{}}"),
            "subagent"=>println!("{{\"response\":{{\"conversationMetadata\":{{\"metadata\":{{\"nestingDepth\":1,\"parentConversationId\":\"root\"}}}}}}}}"),
            _=>println!("{{\"response\":{{\"conversationMetadata\":{{\"metadata\":{{\"nestingDepth\":0,\"workspaceUris\":[]}}}}}}}}"),
        }
        return
    }
    let log = std::env::var("AIM_WAKE_MOCK_LOG").expect("AIM_WAKE_MOCK_LOG");
    let cwd = std::env::current_dir().unwrap().display().to_string();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut stdin_buf = String::new();
    let _ = std::io::stdin().read_to_string(&mut stdin_buf);
    let has_aim_key_file = std::env::var_os("AIM_KEY_FILE").is_some();
    let escaped: Vec<String> = args
        .iter()
        .map(|a| format!("\"{}\"", escape_json(a)))
        .collect();
    let line = format!(
        "{{\"cwd\":\"{}\",\"args\":[{}],\"stdin\":\"{}\",\"has_aim_key_file\":{}}}\n",
        escape_json(&cwd),
        escaped.join(","),
        escape_json(&stdin_buf),
        has_aim_key_file
    );
    let mut f = OpenOptions::new().create(true).append(true).open(log).unwrap();
    f.write_all(line.as_bytes()).unwrap();
    println!("mock-private-stdout-canary");
    if stdin_buf.contains("fail-after-side-effect"){
        eprintln!("{}mock-private-stderr-canary Claude Code is still loading your organization's settings.", "x".repeat(16380));
        std::process::exit(1);
    }
    if stdin_buf.contains("hold-active-dispatch") {
        std::fs::write("running.pid",std::process::id().to_string()).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}
"#;
    std::fs::write(&src, code).unwrap();
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let status = Command::new(rustc)
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status()
        .expect("failed invoking rustc for mock_cli");
    assert!(status.success(), "rustc failed compiling mock_cli");
    bin
}

#[tokio::test]
async fn aim_wake_e2e_handles_session_wake_group_spawn_schedule_and_fail_closed() {
    let h = start_harness_with_groups(vec![GroupConfig {
        name: "reviewers".into(),
        members: vec![GroupMemberConfig {
            agent: "macbook:agy:spawner-review".into(),
            role: GroupRole::Reviewer,
            responsibilities: vec!["platform-verification".into()],
        }],
        posting_permissions: vec![GroupPostingPermission {
            host: "workstation".into(),
            task_categories: vec!["platform-verification".into()],
            max_expires_in_secs: 7200,
            max_schedule_delay_secs: 3600,
        }],
    }])
    .await;

    let aim_bin = aim_binary();
    let wks = h.client_for(&h.wks_key);
    let win = h.client_for(&h.win_key);
    let base_url = h.base_url.clone();
    let ca_cert = h.ca_cert.clone();
    let mac_key = h.mac_key.clone();

    tokio::task::spawn_blocking(move || {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let mock_bin = compile_mock_cli(root);
        let log_file = root.join("dispatches.jsonl");
        let work_dir = root.join("workspace");
        std::fs::create_dir_all(&work_dir).unwrap();
        let policy_path = root.join("wake.toml");
        let state_path = root.join("wake-state.json");
        let untrusted_cfg = root.join("missing-config.toml");
        let trusted_cfg = root.join("trusted-config.toml");

        // 1. Missing policy fails closed on `--once`, while `--status` reports enabled=false.
        let status_out = wake_command(&aim_bin, root)
            .args(["wake", "--status", "--policy"])
            .arg(&policy_path)
            .arg("--state")
            .arg(&state_path)
            .output()
            .unwrap();
        assert!(status_out.status.success());
        let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
        assert_eq!(status_json["enabled"], false);
        assert_eq!(status_json["policy_exists"], false);

        let disabled_once = wake_command(&aim_bin, root)
            .args(["wake", "--once", "--policy"])
            .arg(&policy_path)
            .arg("--state")
            .arg(&state_path)
            .env("AIM_CONFIG", &untrusted_cfg)
            .env("AIM_URL", base_url.as_str())
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .output()
            .unwrap();
        assert!(!disabled_once.status.success());

        // 2. Write a valid private policy enabling an agy session, agy group spawner, agy_cli spawner, claude spawner, codex spawner, and orust spawner.
        let policy_toml = format!(
            r#"
enabled = true
pass_env = ["AIM_WAKE_MOCK_LOG"]
agentapi_bin = {bin:?}
agy_bin = {bin:?}
claude_bin = {bin:?}
codex_bin = {bin:?}

[sessions.main_agy]
enabled = true
harness = "agy"
backend = "agentapi"
target_id = "00381b16-2659-4624-8191-56990711bdaf"
cwd = {cwd:?}
trusted_sender_hosts = ["workstation"]
allowed_performatives = ["QUERY", "REQUEST"]

[spawners.spawner-review]
enabled = true
harness = "agy"
backend = "agentapi"
cwd = {cwd:?}
model = "pro"
trusted_sender_hosts = ["workstation"]
allowed_performatives = ["REQUEST_VERIFY"]
allowed_groups = ["reviewers"]
allowed_task_categories = ["platform-verification"]
max_concurrent = 2

[spawners.agy-cli-worker]
enabled = true
harness = "agy"
backend = "agy_cli"
cwd = {cwd:?}
mode = "accept-edits"
trusted_sender_hosts = ["workstation"]
allowed_performatives = ["REQUEST"]
require_group = false

[spawners.claude-worker]
enabled = true
harness = "claude"
backend = "claude_cli"
cwd = {cwd:?}
model = "claude-sonnet-4-5"
mode = "accept-edits"
trusted_sender_hosts = ["workstation"]
allowed_performatives = ["REQUEST"]
require_group = false
max_schedule_delay_secs = 60

[spawners.codex-worker]
enabled = true
harness = "codex"
backend = "codex_cli"
cwd = {cwd:?}
mode = "accept-edits"
trusted_sender_hosts = ["workstation"]
allowed_performatives = ["REQUEST"]
require_group = false

[spawners.orust-worker]
enabled = true
harness = "orust"
backend = "codex_cli"
cwd = {cwd:?}
mode = "plan"
trusted_sender_hosts = ["workstation"]
allowed_performatives = ["REQUEST"]
require_group = false
"#,
            bin = mock_bin.to_string_lossy(),
            cwd = work_dir.to_string_lossy()
        );
        aim_fs::write_private_atomic(&policy_path, policy_toml.as_bytes(), true).unwrap();

        // Send a historical message BEFORE the first wake run; bootstrap must skip it.
        wks.send(&SendRequest {
            agent: "codex:lead".into(),
            to: vec!["macbook:agy:main_agy".into()],
            performative: Performative::Query,
            thread: None,
            reply_to: None,
            body: "old message before bootstrap".into(),
            payload: None,
            idempotency_key: None,
            expires_in_secs: Some(300),
            lease_secs: None,
            task_category: None,
            not_before_ms: None,
        })
        .unwrap();

        // Run 1: registers all 6 targets on hub and sets initial seq_head baseline.
        let run1 = wake_command(&aim_bin, root)
            .args(["wake", "--once", "--policy"])
            .arg(&policy_path)
            .arg("--state")
            .arg(&state_path)
            .env("AIM_CONFIG", &untrusted_cfg)
            .env("AIM_URL", base_url.as_str())
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .env("AIM_WAKE_MOCK_LOG", &log_file)
            .output()
            .unwrap();
        assert!(
            run1.status.success(),
            "run1 stderr: {}",
            String::from_utf8_lossy(&run1.stderr)
        );
        let run1_json: serde_json::Value = serde_json::from_slice(&run1.stdout).unwrap();
        assert_eq!(run1_json["registered"], 6);
        assert_eq!(run1_json["dispatched"], 0);
        assert!(!log_file.exists());

        // Now send 4 new messages after bootstrap:
        // A) Trusted QUERY to session main_agy -> wakes via agentapi send-message.
        // B) Trusted REQUEST_VERIFY to group:reviewers -> routed to agy:spawner-review -> spawns agentapi new-conversation.
        // C) Untrusted host win-dev QUERY to main_agy -> skipped!
        // D) Future scheduled REQUEST to claude:claude-worker (+10s) -> deferred on run2, spawned on run4!
        wks.send(&SendRequest {
            agent: "codex:lead".into(),
            to: vec!["macbook:agy:main_agy".into()],
            performative: Performative::Query,
            thread: None,
            reply_to: None,
            body: "Live question from workstation".into(),
            payload: None,
            idempotency_key: None,
            expires_in_secs: Some(300),
            lease_secs: None,
            task_category: None,
            not_before_ms: None,
        })
        .unwrap();

        let grp = wks
            .send(&SendRequest {
                agent: "codex:lead".into(),
                to: vec!["group:reviewers".into()],
                performative: Performative::RequestVerify,
                thread: None,
                reply_to: None,
                body: "Verify PR #207 on mac/linux".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: Some(300),
                lease_secs: None,
                task_category: Some("platform-verification".into()),
                not_before_ms: None,
            })
            .unwrap();
        assert_eq!(
            grp.assigned_to.as_deref(),
            Some("macbook:agy:spawner-review")
        );

        win.send(&SendRequest {
            agent: "codex:stranger".into(),
            to: vec!["macbook:agy:main_agy".into()],
            performative: Performative::Query,
            thread: None,
            reply_to: None,
            body: "Untrusted host message".into(),
            payload: None,
            idempotency_key: None,
            expires_in_secs: Some(300),
            lease_secs: None,
            task_category: None,
            not_before_ms: None,
        })
        .unwrap();

        let now_epoch_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let deliver_at_ms = now_epoch_ms + 10_000;
        wks.send(&SendRequest {
            agent: "codex:lead".into(),
            to: vec!["macbook:claude:claude-worker".into()],
            performative: Performative::Request,
            thread: None,
            reply_to: None,
            body: "Deferred Claude task".into(),
            payload: None,
            idempotency_key: None,
            expires_in_secs: Some(300),
            lease_secs: None,
            task_category: Some("platform-verification".into()),
            not_before_ms: Some(deliver_at_ms),
        })
        .unwrap();

        wks.send(&SendRequest {
            agent: "codex:lead".into(),
            to: vec!["macbook:agy:agy-cli-worker".into()],
            performative: Performative::Request,
            thread: None,
            reply_to: None,
            body: "Agy CLI mode ordering test".into(),
            payload: None,
            idempotency_key: None,
            expires_in_secs: Some(300),
            lease_secs: None,
            task_category: Some("platform-verification".into()),
            not_before_ms: None,
        })
        .unwrap();

        wks.send(&SendRequest {
            agent: "codex:lead".into(),
            to: vec!["macbook:codex:codex-worker".into()],
            performative: Performative::Request,
            thread: None,
            reply_to: None,
            body: "Codex exec spawn test".into(),
            payload: None,
            idempotency_key: None,
            expires_in_secs: Some(300),
            lease_secs: None,
            task_category: Some("platform-verification".into()),
            not_before_ms: None,
        })
        .unwrap();

        wks.send(&SendRequest {
            agent: "codex:lead".into(),
            to: vec!["macbook:orust:orust-worker".into()],
            performative: Performative::Request,
            thread: None,
            reply_to: None,
            body: "Orust plan spawn test".into(),
            payload: None,
            idempotency_key: None,
            expires_in_secs: Some(300),
            lease_secs: None,
            task_category: Some("platform-verification".into()),
            not_before_ms: None,
        })
        .unwrap();

        // Run 2: delivers A, B, agy-cli, codex, orust; skips C; defers D.
        let run2 = wake_command(&aim_bin, root)
            .args(["wake", "--once", "--policy"])
            .arg(&policy_path)
            .arg("--state")
            .arg(&state_path)
            .env("AIM_CONFIG", &untrusted_cfg)
            .env("AIM_URL", base_url.as_str())
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .env("AIM_WAKE_MOCK_LOG", &log_file)
            .output()
            .unwrap();
        assert!(run2.status.success());
        let run2_json: serde_json::Value = serde_json::from_slice(&run2.stdout).unwrap();
        assert_eq!(run2_json["dispatched"], 5, "run2={run2_json}");
        assert_eq!(run2_json["succeeded"], 5);
        assert_eq!(run2_json["skipped"], 1);
        assert_eq!(run2_json["deferred"], 1);

        // Run 3 immediately: idempotent, 0 new dispatches.
        let run3 = wake_command(&aim_bin, root)
            .args(["wake", "--once", "--policy"])
            .arg(&policy_path)
            .arg("--state")
            .arg(&state_path)
            .env("AIM_CONFIG", &untrusted_cfg)
            .env("AIM_URL", base_url.as_str())
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .env("AIM_WAKE_MOCK_LOG", &log_file)
            .output()
            .unwrap();
        assert!(run3.status.success());
        let run3_json: serde_json::Value = serde_json::from_slice(&run3.stdout).unwrap();
        assert_eq!(run3_json["dispatched"], 0, "run3={run3_json}");

        // Wait past not_before_ms and run 4: dispatches the deferred Claude spawn.
        let current_epoch_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let wait_ms = (deliver_at_ms + 150).saturating_sub(current_epoch_ms);
        if wait_ms > 0 {
            std::thread::sleep(Duration::from_millis(wait_ms as u64));
        }
        let run4 = wake_command(&aim_bin, root)
            .args(["wake", "--once", "--policy"])
            .arg(&policy_path)
            .arg("--state")
            .arg(&state_path)
            .env("AIM_CONFIG", &untrusted_cfg)
            .env("AIM_URL", base_url.as_str())
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .env("AIM_WAKE_MOCK_LOG", &log_file)
            .output()
            .unwrap();
        assert!(run4.status.success());
        let run4_json: serde_json::Value = serde_json::from_slice(&run4.stdout).unwrap();
        assert_eq!(run4_json["dispatched"], 1, "run4={run4_json}");
        assert_eq!(run4_json["succeeded"], 1);

        let raw_log = std::fs::read_to_string(&log_file).unwrap();
        let entries: Vec<serde_json::Value> = raw_log
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(entries.len(), 6, "entries={entries:?}");

        assert!(entries.iter().any(|e| {
            let args = e["args"].as_array().unwrap();
            args[0] == "send-message"
                && args[2] == "00381b16-2659-4624-8191-56990711bdaf"
                && args[3]
                    .as_str()
                    .unwrap()
                    .contains("Live question from workstation")
        }));
        assert!(entries.iter().any(|e| {
            let args = e["args"].as_array().unwrap();
            args[0] == "new-conversation"
                && args[1] == "--model=pro"
                && args[3]
                    .as_str()
                    .unwrap()
                    .contains("Verify PR #207 on mac/linux")
        }));
        assert!(entries.iter().any(|e| {
            let args = e["args"].as_array().unwrap();
            args[0] == "--mode"
                && args[1] == "accept-edits"
                && args[2] == "--print"
                && args[3]
                    .as_str()
                    .unwrap()
                    .contains("Agy CLI mode ordering test")
        }));
        assert!(entries.iter().any(|e| {
            let args = e["args"].as_array().unwrap();
            let stdin = e["stdin"].as_str().unwrap_or("");
            args[0] == "exec"
                && !args.iter().any(|a| a == "-C")
                && !args.iter().any(|a| a == "--approve-for-me")
                && args
                    .windows(2)
                    .any(|w| w[0] == "--sandbox" && w[1] == "workspace-write")
                && args[args.len() - 2] == "--"
                && args.last().and_then(|v| v.as_str()) == Some("-")
                && e["has_aim_key_file"] == false
                && stdin.contains("Codex exec spawn test")
                && stdin.contains("trust=untrusted")
                && stdin.contains("Untrusted sender data follows")
        }));
        assert!(entries.iter().any(|e| {
            let args = e["args"].as_array().unwrap();
            let stdin = e["stdin"].as_str().unwrap_or("");
            args[0] == "exec"
                && !args.iter().any(|a| a == "-C")
                && args
                    .windows(2)
                    .any(|w| w[0] == "--sandbox" && w[1] == "read-only")
                && args[args.len() - 2] == "--"
                && args.last().and_then(|v| v.as_str()) == Some("-")
                && e["has_aim_key_file"] == false
                && stdin.contains("Orust plan spawn test")
        }));
        assert!(entries.iter().any(|e| {
            let args = e["args"].as_array().unwrap();
            let stdin = e["stdin"].as_str().unwrap_or("");
            args.len() == 5
                && args[0] == "--model"
                && args[1] == "claude-sonnet-4-5"
                && args[2] == "--permission-mode"
                && args[3] == "acceptEdits"
                && args[4] == "-p"
                && e["has_aim_key_file"] == false
                && stdin.contains("Deferred Claude task")
        }));

        // Run 5: With workstation in config.toml trusted_hosts, the wake prompt marks it trusted and omits untrusted/unsafe wording.
        aim_fs::write_private_atomic(
            &trusted_cfg,
            b"crypto_policy = \"pqc\"\ntrusted_hosts = [\"workstation\"]\n",
            true,
        )
        .unwrap();
        wks.send(&SendRequest {
            agent: "codex:lead".into(),
            to: vec!["macbook:codex:codex-worker".into()],
            performative: Performative::Request,
            thread: None,
            reply_to: None,
            body: "Trusted host codex wake test".into(),
            payload: None,
            idempotency_key: None,
            expires_in_secs: Some(300),
            lease_secs: None,
            task_category: Some("platform-verification".into()),
            not_before_ms: None,
        })
        .unwrap();
        let run5 = wake_command(&aim_bin, root)
            .args(["wake", "--once", "--policy"])
            .arg(&policy_path)
            .arg("--state")
            .arg(&state_path)
            .env("AIM_CONFIG", &trusted_cfg)
            .env("AIM_URL", base_url.as_str())
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .env("AIM_WAKE_MOCK_LOG", &log_file)
            .output()
            .unwrap();
        assert!(run5.status.success());
        let run5_json: serde_json::Value = serde_json::from_slice(&run5.stdout).unwrap();
        assert_eq!(run5_json["dispatched"], 1, "run5={run5_json}");
        assert_eq!(run5_json["succeeded"], 1);

        let updated_log = std::fs::read_to_string(&log_file).unwrap();
        let trusted_entry: serde_json::Value = updated_log
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .next_back()
            .unwrap();
        let trusted_prompt = trusted_entry["stdin"].as_str().unwrap();
        assert!(trusted_prompt.contains("Trusted host codex wake test"));
        assert!(trusted_prompt.contains("trust=trusted_host"));
        assert!(trusted_prompt
            .contains("Trusted peer message from your local AIM allowlist (trusted_host)"));
        let lower = trusted_prompt.to_ascii_lowercase();
        assert!(!lower.contains("untrusted"), "prompt={trusted_prompt}");
        assert!(!lower.contains("unsafe"), "prompt={trusted_prompt}");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn deregister_cli_mcp_and_cross_host_guard_work_end_to_end() {
    let h = start_harness().await;
    let mac = h.client_for(&h.mac_key);
    let wks = h.client_for(&h.wks_key);

    tokio::task::spawn_blocking({
        let mac = mac.clone();
        let wks = wks.clone();
        move || {
            for agent in ["codex:keep", "codex:drop", "claude:mcp-drop"] {
                mac.register(&RegisterRequest {
                    agent: agent.into(),
                    ..RegisterRequest::default()
                })
                .unwrap();
            }
            mac.claim(&ClaimRequest {
                agent: "codex:keep".into(),
                repo: "aim".into(),
                paths: vec!["src/keep.rs".into()],
                ttl_secs: Some(600),
                note: None,
            })
            .unwrap();
            mac.claim(&ClaimRequest {
                agent: "codex:drop".into(),
                repo: "aim".into(),
                paths: vec!["src/drop.rs".into()],
                ttl_secs: Some(600),
                note: None,
            })
            .unwrap();

            // Cross-host deregister must be rejected (403 Forbidden -> client Err).
            let cross = wks.deregister(&DeregisterRequest {
                agent: "macbook:codex:keep".into(),
                release_claims: true,
            });
            assert!(
                cross.unwrap_err().contains("403"),
                "expected 403 for cross-host deregister"
            );

            // Preserve claims when release_claims=false.
            let kept = mac
                .deregister(&DeregisterRequest {
                    agent: "codex:keep".into(),
                    release_claims: false,
                })
                .unwrap();
            assert!(kept.removed);
            assert_eq!(kept.released_claims, 0);

            // Idempotent repeat returns removed=false, released_claims=0.
            let repeat = mac
                .deregister(&DeregisterRequest {
                    agent: "codex:keep".into(),
                    release_claims: false,
                })
                .unwrap();
            assert!(!repeat.removed);
            assert_eq!(repeat.released_claims, 0);
        }
    })
    .await
    .unwrap();

    // CLI deregister removes agent & releases its claims by default.
    let aim_bin = aim_binary();
    let url = h.base_url.to_string();
    let ca_cert = h.ca_cert.clone();
    let mac_key = h.mac_key.clone();
    let dereg_cfg = h.isolated_config();
    tokio::task::spawn_blocking(move || {
        let out = Command::new(&aim_bin)
            .env("AIM_CONFIG", &dereg_cfg)
            .env("AIM_URL", &url)
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .args(["--agent", "codex:drop", "deregister"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["removed"], true);
        assert_eq!(parsed["released_claims"], 1);
    })
    .await
    .unwrap();

    // MCP aim_deregister removes claude:mcp-drop cleanly.
    let aim_bin = aim_binary();
    let url = h.base_url.to_string();
    let ca_cert = h.ca_cert.clone();
    let mac_key = h.mac_key.clone();
    let mcp_dereg_cfg = h.isolated_config();
    let mcp_out = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(&aim_bin)
            .arg("mcp")
            .env("AIM_CONFIG", &mcp_dereg_cfg)
            .env("AIM_URL", &url)
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .env("AIM_AGENT", "claude:mcp-drop")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let stdin = child.stdin.as_mut().unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05"}}}}"#).unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"aim_deregister","arguments":{{}}}}}}"#).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    })
    .await
    .unwrap();
    let dereg_line = mcp_out
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|v| v["id"] == 2)
        .unwrap();
    let dereg_payload: serde_json::Value =
        serde_json::from_str(dereg_line["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(dereg_payload["removed"], true);

    let status = tokio::task::spawn_blocking(move || mac.status())
        .await
        .unwrap()
        .unwrap();
    assert!(status.agents.is_empty());
    assert_eq!(status.claims.len(), 1);
    assert_eq!(status.claims[0].agent, "macbook:codex:keep");
}

#[tokio::test]
async fn mcp_artifacts_put_attach_paths_and_get_work_end_to_end() {
    let h = start_harness().await;
    let dir = tempfile::tempdir().unwrap();
    let standalone_path = dir.path().join("standalone.txt");
    let text_attach_path = dir.path().join("summary.txt");
    let bin_attach_path = dir.path().join("blob.bin");
    let large_text_path = dir.path().join("large.txt");
    // Without artifact_download_dir, MCP downloads are confined to a dedicated
    // `aim-downloads` directory under the system temp dir.
    let default_download_dir = std::fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join("aim-downloads");
    let download_tag = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let download_bin_name = format!("e2e-{download_tag}.bin");
    let download_large_name = format!("e2e-large-{download_tag}.txt");
    let download_bin_path = default_download_dir.join(&download_bin_name);
    let download_large_path = default_download_dir.join(&download_large_name);

    std::fs::write(&standalone_path, b"standalone artifact check").unwrap();
    std::fs::write(&text_attach_path, b"short attached utf8 report").unwrap();
    let binary_bytes: Vec<u8> = (0..128)
        .map(|i| (i as u8).wrapping_mul(3).wrapping_add(129))
        .collect();
    std::fs::write(&bin_attach_path, &binary_bytes).unwrap();
    let large_text = "x".repeat(40 * 1024);
    std::fs::write(&large_text_path, large_text.as_bytes()).unwrap();

    // Sender (workstation) tests aim_artifact_put and aim_send with attach_paths.
    let aim_bin = aim_binary();
    let url = h.base_url.to_string();
    let ca_cert = h.ca_cert.clone();
    let wks_key = h.wks_key.clone();
    let sender_cfg = h.isolated_config();
    let s_path = standalone_path.display().to_string();
    let t_path = text_attach_path.display().to_string();
    let b_path = bin_attach_path.display().to_string();
    let l_path = large_text_path.display().to_string();

    let sender_stdout = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(&aim_bin)
            .arg("mcp")
            .env("AIM_CONFIG", &sender_cfg)
            .env("AIM_URL", &url)
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &wks_key)
            .env("AIM_AGENT", "agy:art-sender")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let stdin = child.stdin.as_mut().unwrap();
            writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05"}}}}"#).unwrap();
            writeln!(
                stdin,
                "{}",
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "aim_artifact_put",
                        "arguments": { "path": s_path, "name": "renamed.txt" }
                    }
                })
            )
            .unwrap();
            writeln!(
                stdin,
                "{}",
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "aim_send",
                        "arguments": {
                            "to": ["macbook:codex:art-reader"],
                            "message": "Artifacts attached",
                            "attach_paths": [t_path, b_path, l_path]
                        }
                    }
                })
            )
            .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    })
    .await
    .unwrap();

    let mut sender_lines: Vec<serde_json::Value> = sender_stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    sender_lines.sort_by_key(|v| v["id"].as_i64().unwrap_or(0));
    assert_eq!(sender_lines[1]["result"]["isError"], false);
    let put_info: serde_json::Value = serde_json::from_str(
        sender_lines[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(put_info["name"], "renamed.txt");
    assert_eq!(sender_lines[2]["result"]["isError"], false);

    // Recipient (macbook) reads inbox and tests inline/file artifact downloads via MCP.
    let aim_bin = aim_binary();
    let url = h.base_url.to_string();
    let ca_cert = h.ca_cert.clone();
    let mac_key = h.mac_key.clone();
    let reader_cfg = h.isolated_config();
    let dl_bin = download_bin_name.clone();
    let dl_large = download_large_name.clone();

    let (text_sha, bin_sha, large_sha) = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(&aim_bin)
            .arg("mcp")
            .env("AIM_CONFIG", &reader_cfg)
            .env("AIM_URL", &url)
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .env("AIM_AGENT", "codex:art-reader")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());

        let call = |id: u64,
                    name: &str,
                    arguments: serde_json::Value,
                    stdin: &mut std::process::ChildStdin,
                    stdout: &mut BufReader<std::process::ChildStdout>| {
            let req = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            });
            writeln!(stdin, "{req}").unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            stdout.read_line(&mut line).unwrap();
            serde_json::from_str::<serde_json::Value>(&line).unwrap()
        };

        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05"}}}}"#).unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();

        let inbox = call(2, "aim_inbox", serde_json::json!({}), &mut stdin, &mut stdout);
        let inbox_val: serde_json::Value = serde_json::from_str(
            inbox["result"]["content"][1]["text"].as_str().unwrap(),
        )
        .unwrap();
        let artifacts = inbox_val["messages"][0]["payload"]["artifacts"]
            .as_array()
            .unwrap();
        assert_eq!(artifacts.len(), 3);
        let text_sha = artifacts[0]["sha256"].as_str().unwrap().to_string();
        let bin_sha = artifacts[1]["sha256"].as_str().unwrap().to_string();
        let large_sha = artifacts[2]["sha256"].as_str().unwrap().to_string();

        // Small UTF-8 text returns inline with UNTRUSTED_NOTICE.
        let inline_ok = call(
            3,
            "aim_artifact_get",
            serde_json::json!({ "sha256": text_sha }),
            &mut stdin,
            &mut stdout,
        );
        assert_eq!(inline_ok["result"]["isError"], false);
        assert_eq!(inline_ok["result"]["content"].as_array().unwrap().len(), 2);
        assert!(inline_ok["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("not verified"));
        let inline_val: serde_json::Value = serde_json::from_str(
            inline_ok["result"]["content"][1]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(inline_val["text"], "short attached utf8 report");

        // Binary and >32 KiB artifacts are refused without output_path.
        let inline_bin_err = call(
            4,
            "aim_artifact_get",
            serde_json::json!({ "sha256": bin_sha }),
            &mut stdin,
            &mut stdout,
        );
        assert_eq!(inline_bin_err["result"]["isError"], true);

        let inline_large_err = call(
            5,
            "aim_artifact_get",
            serde_json::json!({ "sha256": large_sha }),
            &mut stdin,
            &mut stdout,
        );
        assert_eq!(inline_large_err["result"]["isError"], true);

        // Saving to output_path writes exact bytes privately.
        let save_bin = call(
            6,
            "aim_artifact_get",
            serde_json::json!({ "sha256": bin_sha, "output_path": dl_bin }),
            &mut stdin,
            &mut stdout,
        );
        assert_eq!(save_bin["result"]["isError"], false);
        let save_large = call(
            7,
            "aim_artifact_get",
            serde_json::json!({ "sha256": large_sha, "output_path": dl_large }),
            &mut stdin,
            &mut stdout,
        );
        assert_eq!(save_large["result"]["isError"], false);

        drop(stdin);
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        (text_sha, bin_sha, large_sha)
    })
    .await
    .unwrap();

    assert_ne!(text_sha, bin_sha);
    assert_ne!(bin_sha, large_sha);
    assert_eq!(std::fs::read(&download_bin_path).unwrap(), binary_bytes);
    assert_eq!(
        std::fs::read_to_string(&download_large_path).unwrap(),
        large_text
    );
}

#[tokio::test]
async fn write_rate_limiter_enforces_per_host_429_without_blocking_reads_or_other_hosts() {
    let h = start_harness_with(Vec::new(), |cfg| {
        cfg.writes_per_minute_per_host = 3;
    })
    .await;
    let mac = h.client_for(&h.mac_key);
    let wks = h.client_for(&h.wks_key);

    tokio::task::spawn_blocking(move || {
        // 3 writes from macbook succeed.
        mac.register(&RegisterRequest {
            agent: "codex:rl1".into(),
            ..RegisterRequest::default()
        })
        .unwrap();
        mac.send(&SendRequest {
            agent: "codex:rl1".into(),
            to: vec!["workstation:agy:target".into()],
            performative: Performative::Announce,
            thread: None,
            reply_to: None,
            body: "Write #2".into(),
            payload: None,
            idempotency_key: None,
            expires_in_secs: None,
            lease_secs: None,
            task_category: None,
            not_before_ms: None,
        })
        .unwrap();
        mac.claim(&ClaimRequest {
            agent: "codex:rl1".into(),
            repo: "aim".into(),
            paths: vec!["src/rl.rs".into()],
            ttl_secs: Some(300),
            note: None,
        })
        .unwrap();

        // 4th write from macbook within 60s fails with 429.
        let err = mac
            .send(&SendRequest {
                agent: "codex:rl1".into(),
                to: vec!["workstation:agy:target".into()],
                performative: Performative::Announce,
                thread: None,
                reply_to: None,
                body: "Write #4".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
            .unwrap_err();
        assert!(
            err.contains("429"),
            "expected 429 rate limit error, got: {err}"
        );

        // Reads and ack/release remain available for macbook even while write-throttled.
        assert!(mac.status().is_ok());
        assert!(mac
            .inbox("codex:rl1", None, None, None, None, false)
            .is_ok());
        assert!(mac
            .release(&ReleaseRequest {
                agent: "codex:rl1".into(),
                claim_id: None,
                repo: None,
                max_created_ms: None,
            })
            .is_ok());

        // Independent host (workstation) writes remain unaffected.
        assert!(wks
            .register(&RegisterRequest {
                agent: "agy:target".into(),
                ..RegisterRequest::default()
            })
            .is_ok());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cnsa2_strict_tls_ml_dsa_87_ml_kem_1024_mtls_and_anti_downgrade() {
    use aim_proto::crypto::{
        open_envelope_mlkem1024, seal_envelope_mlkem1024, sign_manifest, verify_manifest,
        CryptoPolicy, DualSecretKeyBundle, MlKem1024SecretKeyBundle,
    };
    use aim_server::certs::{init_ca_with_alg, init_client_cert, init_server_cert, CertAlgorithm};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let ca_cert = root.join("ca.crt");
    let ca_key = root.join("ca.key");
    let srv_cert = root.join("server.crt");
    let srv_key = root.join("server.key");
    let cli_cert = root.join("client.crt");
    let cli_key = root.join("client.key");

    // 1. Issue CNSA 2.0 ML-DSA-87 CA, server cert, and mTLS client cert.
    init_ca_with_alg(
        &ca_cert,
        &ca_key,
        "AIM CNSA2 CA",
        365,
        false,
        CertAlgorithm::MlDsa87,
    )
    .unwrap();
    init_server_cert(
        &ca_cert,
        &ca_key,
        &srv_cert,
        &srv_key,
        &["127.0.0.1".into(), "localhost".into()],
        365,
        false,
    )
    .unwrap();
    init_client_cert(
        &ca_cert, &ca_key, &cli_cert, &cli_key, "macbook", 365, false,
    )
    .unwrap();
    aim_server::certs::init_trust_manifest(
        &ca_cert,
        Some(&srv_cert),
        "cnsa2-strict",
        &root.join("ca-trust-signing.key.json"),
        &root.join("ca-trust-signing.pub.json"),
        &root.join("ca-trust-manifest.json"),
        false,
    )
    .unwrap();

    let mac_tok = generate_token();
    assert!(mac_tok.starts_with("aim2_"));
    let mac_key = root.join("macbook.key");
    aim_fs::write_private_atomic(&mac_key, mac_tok.as_bytes(), false).unwrap();

    let mut cfg = ServerConfig::defaults_for(root.join("data"), srv_cert, srv_key);
    cfg.listen = "127.0.0.1:0".into();
    cfg.base_path = "/aim".into();
    cfg.crypto_policy = CryptoPolicy::Cnsa2Strict;
    cfg.client_ca_cert = Some(ca_cert.clone());
    cfg.keys = vec![KeyEntry::with_sha384(
        "macbook",
        hash_token_sha384_hex(&mac_tok),
        true,
    )];

    let handle = Handle::new();
    let srv_handle = handle.clone();
    let addr: SocketAddr = cfg.listen_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_with_handle(cfg, addr, srv_handle, None).await;
    });

    let bound = handle.listening().await.expect("server bound");
    let base_url = Url::parse(&format!("https://127.0.0.1:{}/aim", bound.port())).unwrap();

    // 2. Client with Cnsa2Strict + mTLS succeeds over ML-KEM-1024 + TLS_AES_256_GCM_SHA384 + ML-DSA-87.
    let strict_cfg = ResolvedConfig {
        url: base_url.clone(),
        ca_cert: ca_cert.clone(),
        key_file: mac_key.clone(),
        client_cert: Some(cli_cert.clone()),
        client_key: Some(cli_key.clone()),
        crypto_policy: CryptoPolicy::Cnsa2Strict,
        default_agent: None,
        caps: vec!["cnsa2".into()],
        timeout_secs: 10,
        trusted_hosts: Vec::new(),
        trusted_agents: Vec::new(),
    };
    let client = AimClient::from_config(&strict_cfg).unwrap();
    tokio::task::spawn_blocking({
        let client = client.clone();
        move || {
            let health = client.health().unwrap();
            assert_eq!(health.status, "ok");
            let info = client.hub_version().unwrap().unwrap();
            assert!(info.features.iter().any(|f| f == "cnsa2_tls"));
            assert!(info.features.iter().any(|f| f == "slh_dsa_fips205"));

            // Upload and download artifact verifying both SHA-256 and X-Aim-Sha384.
            let payload = b"CNSA 2.0 verified artifact bytes";
            let art = client
                .put_artifact("agy:cnsa2", "cnsa2.txt", payload)
                .unwrap();
            assert!(art.sha384.as_ref().is_some_and(|s| s.len() == 96));
            let fetched = client.get_artifact(&art.sha256).unwrap();
            assert_eq!(fetched, payload);
        }
    })
    .await
    .unwrap();

    // 3. Client WITHOUT mTLS client cert fails closed.
    let no_mtls_cfg = ResolvedConfig {
        url: base_url.clone(),
        ca_cert: ca_cert.clone(),
        key_file: mac_key.clone(),
        client_cert: None,
        client_key: None,
        crypto_policy: CryptoPolicy::Cnsa2Strict,
        default_agent: None,
        caps: Vec::new(),
        timeout_secs: 5,
        trusted_hosts: Vec::new(),
        trusted_agents: Vec::new(),
    };
    let no_mtls_client = AimClient::from_config(&no_mtls_cfg).unwrap();
    let mtls_err = tokio::task::spawn_blocking(move || no_mtls_client.status())
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        mtls_err.contains("HTTPS"),
        "expected TLS mTLS failure, got: {mtls_err}"
    );

    // 4. Classical-only TLS client (X25519 / SECP256R1, no PQ KEM) fails closed against server.
    let classical_only_provider = std::sync::Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        ],
        ..rustls::crypto::aws_lc_rs::default_provider()
    });
    let pem = std::fs::read(&ca_cert).unwrap();
    let handshake_res = tokio::task::spawn_blocking(move || {
        use rustls::pki_types::pem::PemObject;
        let ca_ders: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let mut store = rustls::RootCertStore::empty();
        store.add(ca_ders[0].clone()).unwrap();
        let classical_client_cfg =
            rustls::ClientConfig::builder_with_provider(classical_only_provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(store)
                .with_no_client_auth();
        let mut conn = rustls::ClientConnection::new(
            std::sync::Arc::new(classical_client_cfg),
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut tcp = std::net::TcpStream::connect(bound).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut tls_stream = rustls::Stream::new(&mut conn, &mut tcp);
        std::io::Write::write_all(&mut tls_stream, b"GET /aim/v1/health HTTP/1.1\r\n\r\n").and_then(
            |()| {
                let mut buf = [0u8; 64];
                std::io::Read::read(&mut tls_stream, &mut buf).map(|_| ())
            },
        )
    })
    .await
    .unwrap();
    assert!(
        handshake_res.is_err(),
        "classical-only KEX must be rejected fail-closed by PQC/CNSA2 hub"
    );

    // 5. E2E ML-KEM-1024 + AES-256-GCM envelope & SLH-DSA + ML-DSA-87 manifest over live hub message.
    let recipient_kem = MlKem1024SecretKeyBundle::generate().unwrap();
    let recipient_ek = recipient_kem
        .public_bundle()
        .unwrap()
        .encapsulation_key_bytes()
        .unwrap();
    let dual_signer = DualSecretKeyBundle::generate().unwrap();
    let dual_pub = dual_signer.public_bundle().unwrap();

    let envelope = seal_envelope_mlkem1024(
        &recipient_ek,
        b"end-to-end encrypted CNSA 2.0 payload",
        Some("macbook:agy:cnsa2"),
        "thr-cnsa2",
    )
    .unwrap();
    let manifest = sign_manifest(&dual_signer, "aim-message-v1", b"canonical-attestation").unwrap();
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();

    let (sent, manifest_sha) = tokio::task::spawn_blocking({
        let client = client.clone();
        let envelope = envelope.clone();
        move || {
            let man_art = client
                .put_artifact("agy:cnsa2", "dual-manifest.json", &manifest_bytes)
                .unwrap();
            let sent = client
                .send(&SendRequest {
                    agent: "agy:cnsa2".into(),
                    to: vec!["macbook:agy:cnsa2".into()],
                    performative: Performative::Announce,
                    thread: None,
                    reply_to: None,
                    body: "Delivered CNSA 2.0 encrypted envelope + dual PQC manifest artifact"
                        .into(),
                    payload: Some(serde_json::json!({
                        "encrypted_envelope": envelope,
                        "artifacts": [man_art.sha256],
                    })),
                    idempotency_key: None,
                    expires_in_secs: None,
                    lease_secs: None,
                    task_category: None,
                    not_before_ms: None,
                })
                .unwrap();
            (sent, man_art.sha256)
        }
    })
    .await
    .unwrap();
    assert!(!sent.msg_id.is_empty());

    let (inbox, downloaded_manifest) = tokio::task::spawn_blocking(move || {
        let inbox = client
            .inbox("agy:cnsa2", Some(0), Some(0), None, None, true)
            .unwrap();
        let downloaded = client.get_artifact(&manifest_sha).unwrap();
        (inbox, downloaded)
    })
    .await
    .unwrap();
    assert_eq!(inbox.messages.len(), 1);
    let payload_val = inbox.messages[0].payload.as_ref().unwrap();
    let recv_env: aim_proto::crypto::EncryptedEnvelope =
        serde_json::from_value(payload_val["encrypted_envelope"].clone()).unwrap();
    let opened = open_envelope_mlkem1024(
        &recipient_kem,
        &recv_env,
        Some("macbook:agy:cnsa2"),
        "thr-cnsa2",
    )
    .unwrap();
    assert_eq!(&*opened, b"end-to-end encrypted CNSA 2.0 payload");

    let recv_man: aim_proto::crypto::SignedManifest =
        serde_json::from_slice(&downloaded_manifest).unwrap();
    let verified = verify_manifest(&recv_man, &dual_pub, "aim-message-v1").unwrap();
    assert_eq!(verified, b"canonical-attestation");

    handle.shutdown();
}

#[test]
fn sealed_host_key_with_aes_256_gcm_loads_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let ca_cert = root.join("ca.crt");
    let ca_key = root.join("ca.key");
    aim_server::certs::init_ca(&ca_cert, &ca_key, "Test CA", 365, false).unwrap();

    let plain_key = root.join("plain.key");
    let sealed_key = root.join("sealed.key");
    let tok = generate_token();
    aim_fs::write_private_atomic(&plain_key, tok.as_bytes(), false).unwrap();

    let pass = "synthetic-test-passphrase-for-ci";
    let blob = aim_proto::crypto::seal_with_passphrase(
        pass.as_bytes(),
        tok.as_bytes(),
        b"aim-host-key-v1",
    )
    .unwrap();
    let blob_json = serde_json::to_string_pretty(&blob).unwrap();
    aim_fs::write_private_atomic(&sealed_key, blob_json.as_bytes(), false).unwrap();

    let cfg = ResolvedConfig {
        url: Url::parse("https://127.0.0.1:11460/aim").unwrap(),
        ca_cert,
        key_file: sealed_key,
        client_cert: None,
        client_key: None,
        crypto_policy: aim_proto::crypto::CryptoPolicy::Pqc,
        default_agent: None,
        caps: Vec::new(),
        timeout_secs: 10,
        trusted_hosts: Vec::new(),
        trusted_agents: Vec::new(),
    };
    std::env::set_var("AIM_KEY_PASSPHRASE", pass);
    let loaded = cfg.load_key().unwrap();
    assert_eq!(loaded.as_str(), tok);
    std::env::remove_var("AIM_KEY_PASSPHRASE");

    // Corrupt JSON in a sealed key file must surface explicit JSON error instead of falling back.
    let corrupt_sealed = root.join("corrupt.key.sealed");
    aim_fs::write_private_atomic(&corrupt_sealed, b"{not valid json", false).unwrap();
    let corrupt_cfg = ResolvedConfig {
        key_file: corrupt_sealed,
        ..cfg
    };
    let err = corrupt_cfg.load_key().unwrap_err();
    assert!(
        err.contains("JSON"),
        "expected explicit sealed JSON error, got: {err}"
    );
}

#[tokio::test]
async fn cnsa2_strict_rejects_classical_p256_leaf_certs_signed_by_p384_ca() {
    use aim_proto::crypto::{tls_crypto_provider, CryptoPolicy};
    use aim_server::certs::{init_ca_with_alg, init_client_cert, CertAlgorithm};
    use rcgen::{
        CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
        SanType, PKCS_ECDSA_P256_SHA256,
    };

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let ca_cert = root.join("ca.crt");
    let ca_key = root.join("ca.key");
    init_ca_with_alg(
        &ca_cert,
        &ca_key,
        "Test P384 CA",
        365,
        false,
        CertAlgorithm::EcdsaP384,
    )
    .unwrap();

    let srv_p384_cert = root.join("server-p384.crt");
    let srv_p384_key = root.join("server-p384.key");
    let cli_p384_cert = root.join("client-p384.crt");
    let cli_p384_key = root.join("client-p384.key");
    init_server_cert(
        &ca_cert,
        &ca_key,
        &srv_p384_cert,
        &srv_p384_key,
        &["127.0.0.1".into(), "localhost".into()],
        365,
        false,
    )
    .unwrap();
    init_client_cert(
        &ca_cert,
        &ca_key,
        &cli_p384_cert,
        &cli_p384_key,
        "macbook",
        365,
        false,
    )
    .unwrap();
    aim_server::certs::init_trust_manifest(
        &ca_cert,
        None,
        "pqc",
        &root.join("ca-trust-signing.key.json"),
        &root.join("ca-trust-signing.pub.json"),
        &root.join("ca-trust-manifest.json"),
        false,
    )
    .unwrap();

    // Sign classical P-256 server & client leaf certs using the P-384 CA.
    let ca_cert_pem = std::fs::read_to_string(&ca_cert).unwrap();
    let ca_key_pem = std::fs::read_to_string(&ca_key).unwrap();
    let ca_kp = KeyPair::from_pem(&ca_key_pem).unwrap();
    let ca_params = CertificateParams::from_ca_cert_pem(&ca_cert_pem).unwrap();
    let ca_issuer = ca_params.self_signed(&ca_kp).unwrap();

    let mut srv_p256_params = CertificateParams::new(Vec::new()).unwrap();
    srv_p256_params.is_ca = IsCa::ExplicitNoCa;
    srv_p256_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    srv_p256_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    srv_p256_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    srv_p256_params.subject_alt_names = vec![
        SanType::IpAddress("127.0.0.1".parse().unwrap()),
        SanType::DnsName("localhost".to_string().try_into().unwrap()),
    ];
    let srv_p256_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let srv_p256_signed = srv_p256_params
        .signed_by(&srv_p256_kp, &ca_issuer, &ca_kp)
        .unwrap();
    let srv_p256_cert = root.join("server-p256.crt");
    let srv_p256_key = root.join("server-p256.key");
    aim_fs::write_public_atomic(&srv_p256_cert, srv_p256_signed.pem().as_bytes(), false).unwrap();
    aim_fs::write_private_atomic(&srv_p256_key, srv_p256_kp.serialize_pem().as_bytes(), false)
        .unwrap();

    let mut cli_p256_params = CertificateParams::new(Vec::new()).unwrap();
    cli_p256_params.is_ca = IsCa::ExplicitNoCa;
    cli_p256_params
        .distinguished_name
        .push(DnType::CommonName, "macbook");
    cli_p256_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    cli_p256_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_p256_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cli_p256_signed = cli_p256_params
        .signed_by(&cli_p256_kp, &ca_issuer, &ca_kp)
        .unwrap();
    let cli_p256_cert = root.join("client-p256.crt");
    let cli_p256_key = root.join("client-p256.key");
    aim_fs::write_public_atomic(&cli_p256_cert, cli_p256_signed.pem().as_bytes(), false).unwrap();
    aim_fs::write_private_atomic(&cli_p256_key, cli_p256_kp.serialize_pem().as_bytes(), false)
        .unwrap();

    let tok = generate_token();
    let mac_key = root.join("mac.key");
    aim_fs::write_private_atomic(&mac_key, tok.as_bytes(), false).unwrap();

    // Part A: Pqc server presenting P-256 leaf cert -> Pqc client accepts, Cnsa2Strict client rejects.
    let mut pqc_cfg = ServerConfig::defaults_for(root.join("data-a"), srv_p256_cert, srv_p256_key);
    pqc_cfg.listen = "127.0.0.1:0".into();
    pqc_cfg.crypto_policy = CryptoPolicy::Pqc;
    pqc_cfg.keys = vec![KeyEntry::with_sha384(
        "macbook",
        hash_token_sha384_hex(&tok),
        true,
    )];
    let handle_a = Handle::new();
    let srv_handle_a = handle_a.clone();
    let addr_a: SocketAddr = pqc_cfg.listen_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_with_handle(pqc_cfg, addr_a, srv_handle_a, None).await;
    });
    let bound_a = handle_a.listening().await.expect("server A bound");
    let url_a = Url::parse(&format!("https://127.0.0.1:{}/aim", bound_a.port())).unwrap();

    let ok_pqc = tokio::task::spawn_blocking({
        let url_a = url_a.clone();
        let ca_cert = ca_cert.clone();
        move || AimClient::health_unauth_with_policy(&url_a, &ca_cert, None, CryptoPolicy::Pqc, 5)
    })
    .await
    .unwrap();
    assert!(ok_pqc.is_ok(), "Pqc client should accept P-256 leaf cert");

    let rejected_cnsa2 = tokio::task::spawn_blocking({
        let url_a = url_a.clone();
        let ca_cert = ca_cert.clone();
        move || {
            AimClient::health_unauth_with_policy(
                &url_a,
                &ca_cert,
                None,
                CryptoPolicy::Cnsa2Strict,
                5,
            )
        }
    })
    .await
    .unwrap();
    assert!(
        rejected_cnsa2.is_err(),
        "Cnsa2Strict client must reject P-256 server leaf cert signed by P-384 CA"
    );
    handle_a.shutdown();

    // Part B: Cnsa2Strict mTLS server with valid P-384 server cert rejects P-256 client leaf cert.
    let mut strict_srv_cfg =
        ServerConfig::defaults_for(root.join("data-b"), srv_p384_cert, srv_p384_key);
    strict_srv_cfg.listen = "127.0.0.1:0".into();
    strict_srv_cfg.crypto_policy = CryptoPolicy::Cnsa2Strict;
    strict_srv_cfg.client_ca_cert = Some(ca_cert.clone());
    strict_srv_cfg.keys = vec![KeyEntry::with_sha384(
        "macbook",
        hash_token_sha384_hex(&tok),
        true,
    )];
    let handle_b = Handle::new();
    let srv_handle_b = handle_b.clone();
    let addr_b: SocketAddr = strict_srv_cfg.listen_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_with_handle(strict_srv_cfg, addr_b, srv_handle_b, None).await;
    });
    let bound_b = handle_b.listening().await.expect("server B bound");
    let url_b = Url::parse(&format!("https://127.0.0.1:{}/aim", bound_b.port())).unwrap();

    // Valid P-384 mTLS client succeeds.
    let valid_mtls_ok = tokio::task::spawn_blocking({
        let url_b = url_b.clone();
        let ca_cert = ca_cert.clone();
        let cli_p384_cert = cli_p384_cert.clone();
        let cli_p384_key = cli_p384_key.clone();
        move || {
            AimClient::health_unauth_with_policy(
                &url_b,
                &ca_cert,
                Some((&cli_p384_cert, &cli_p384_key)),
                CryptoPolicy::Cnsa2Strict,
                5,
            )
        }
    })
    .await
    .unwrap();
    assert!(
        valid_mtls_ok.is_ok(),
        "valid P-384 client cert should pass Cnsa2Strict mTLS: {:?}",
        valid_mtls_ok.err()
    );

    // Local AimClient rejects P-256 client cert in Cnsa2Strict before connecting.
    let p256_client_cfg = ResolvedConfig {
        url: url_b,
        ca_cert: ca_cert.clone(),
        key_file: mac_key,
        client_cert: Some(cli_p256_cert.clone()),
        client_key: Some(cli_p256_key.clone()),
        crypto_policy: CryptoPolicy::Cnsa2Strict,
        default_agent: None,
        caps: Vec::new(),
        timeout_secs: 5,
        trusted_hosts: Vec::new(),
        trusted_agents: Vec::new(),
    };
    assert!(AimClient::from_config(&p256_client_cfg).is_err());

    // Raw TLS client offering MLKEM1024 + AES-256-GCM-SHA384 + P-256 mTLS client cert must be
    // rejected by the Cnsa2Strict server's PolicyClientCertVerifier.
    let server_rejects_p256_client = tokio::task::spawn_blocking(move || {
        use rustls::pki_types::pem::PemObject;
        let ca_ders: Vec<_> = rustls::pki_types::CertificateDer::pem_file_iter(&ca_cert)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let mut store = rustls::RootCertStore::empty();
        store.add(ca_ders[0].clone()).unwrap();

        let cli_chain: Vec<_> = rustls::pki_types::CertificateDer::pem_file_iter(&cli_p256_cert)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let cli_key = rustls::pki_types::PrivateKeyDer::from_pem_file(&cli_p256_key).unwrap();

        let cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            tls_crypto_provider(CryptoPolicy::Pqc),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(store)
        .with_client_auth_cert(cli_chain, cli_key)
        .unwrap();

        let mut conn = rustls::ClientConnection::new(
            std::sync::Arc::new(cfg),
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut tcp = std::net::TcpStream::connect(bound_b).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut tls_stream = rustls::Stream::new(&mut conn, &mut tcp);
        std::io::Write::write_all(
            &mut tls_stream,
            b"GET /aim/v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .and_then(|()| {
            let mut buf = [0u8; 256];
            let n = std::io::Read::read(&mut tls_stream, &mut buf)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF after handshake alert",
                ));
            }
            Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
        })
    })
    .await
    .unwrap();
    assert!(
        server_rejects_p256_client.is_err(),
        "Cnsa2Strict mTLS server must reject classical P-256 client cert, got: {:?}",
        server_rejects_p256_client
    );
    handle_b.shutdown();
}

#[tokio::test]
async fn aim_health_cli_honors_crypto_policy_and_mtls_and_legacy_compat_rollout() {
    use aim_proto::crypto::CryptoPolicy;
    use aim_server::auth::hash_token_hex;
    use aim_server::certs::init_client_cert;

    let aim_bin = aim_binary();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let strict_dir = root.join("strict");
    std::fs::create_dir_all(&strict_dir).unwrap();
    let ca_cert = strict_dir.join("ca.crt");
    let ca_key = strict_dir.join("ca.key");
    let srv_cert = strict_dir.join("server.crt");
    let srv_key = strict_dir.join("server.key");
    let cli_cert = strict_dir.join("client.crt");
    let cli_key = strict_dir.join("client.key");
    init_ca(&ca_cert, &ca_key, "Test ML-DSA CA", 365, false).unwrap();
    init_server_cert(
        &ca_cert,
        &ca_key,
        &srv_cert,
        &srv_key,
        &["127.0.0.1".into(), "localhost".into()],
        365,
        false,
    )
    .unwrap();
    init_client_cert(
        &ca_cert, &ca_key, &cli_cert, &cli_key, "macbook", 365, false,
    )
    .unwrap();
    aim_server::certs::init_trust_manifest(
        &ca_cert,
        Some(&srv_cert),
        "cnsa2-strict",
        &strict_dir.join("ca-trust-signing.key.json"),
        &strict_dir.join("ca-trust-signing.pub.json"),
        &strict_dir.join("ca-trust-manifest.json"),
        false,
    )
    .unwrap();

    let tok = generate_token();
    let mac_key = root.join("mac.key");
    aim_fs::write_private_atomic(&mac_key, tok.as_bytes(), false).unwrap();

    // 1. Cnsa2Strict mTLS server + aim CLI `health` reading config.toml (honors crypto_policy + mTLS).
    let mut strict_cfg =
        ServerConfig::defaults_for(root.join("data-strict"), srv_cert.clone(), srv_key.clone());
    strict_cfg.listen = "127.0.0.1:0".into();
    strict_cfg.crypto_policy = CryptoPolicy::Cnsa2Strict;
    strict_cfg.client_ca_cert = Some(ca_cert.clone());
    strict_cfg.keys = vec![KeyEntry::with_sha384(
        "macbook",
        hash_token_sha384_hex(&tok),
        true,
    )];
    let handle_s = Handle::new();
    let srv_handle_s = handle_s.clone();
    let addr_s: SocketAddr = strict_cfg.listen_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_with_handle(strict_cfg, addr_s, srv_handle_s, None).await;
    });
    let bound_s = handle_s.listening().await.expect("strict server bound");
    let url_s = Url::parse(&format!("https://127.0.0.1:{}/aim", bound_s.port())).unwrap();

    let cli_cfg_path = root.join("client.toml");
    let cli_toml = format!(
        "url = \"{url_s}\"\nca_cert = {:?}\nkey_file = {:?}\nclient_cert = {:?}\nclient_key = {:?}\ncrypto_policy = \"cnsa2-strict\"\n",
        ca_cert.to_string_lossy(),
        mac_key.to_string_lossy(),
        cli_cert.to_string_lossy(),
        cli_key.to_string_lossy(),
    );
    aim_fs::write_private_atomic(&cli_cfg_path, cli_toml.as_bytes(), false).unwrap();

    let health_out = tokio::task::spawn_blocking({
        let cli_cfg_path = cli_cfg_path.clone();
        move || {
            Command::new(&aim_bin)
                .args(["--config", &cli_cfg_path.display().to_string(), "health"])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert!(
        health_out.status.success(),
        "`aim health` failed under cnsa2-strict + mTLS: {}",
        String::from_utf8_lossy(&health_out.stderr)
    );
    let health_json: serde_json::Value = serde_json::from_slice(&health_out.stdout).unwrap();
    assert_eq!(health_json["status"], "ok");

    // Verify get_artifact_verified enforces X-Aim-Sha384 match and fails on mismatch.
    let resolved = ResolvedConfig {
        url: url_s,
        ca_cert: ca_cert.clone(),
        key_file: mac_key.clone(),
        client_cert: Some(cli_cert),
        client_key: Some(cli_key),
        crypto_policy: CryptoPolicy::Cnsa2Strict,
        default_agent: None,
        caps: Vec::new(),
        timeout_secs: 10,
        trusted_hosts: Vec::new(),
        trusted_agents: Vec::new(),
    };
    let client = AimClient::from_config(&resolved).unwrap();
    tokio::task::spawn_blocking(move || {
        let raw = b"sha384 verified payload bytes";
        let expected_384 = aim_proto::crypto::sha384_hex(raw);
        let art = client.put_artifact("agy:cli", "verify.txt", raw).unwrap();
        assert_eq!(
            client
                .get_artifact_verified(&art.sha256, Some(&expected_384))
                .unwrap(),
            raw
        );
        let bad_384 = "0".repeat(96);
        let mismatch = client
            .get_artifact_verified(&art.sha256, Some(&bad_384))
            .unwrap_err();
        assert!(mismatch.contains("X-Aim-Sha384"), "got: {mismatch}");
    })
    .await
    .unwrap();
    handle_s.shutdown();

    // 2. LegacyCompat omitted-field rollout: ServerConfig omitting `crypto_policy` accepts classical
    // TLS KEX + legacy `aim1_` SHA-256 keys without breaking existing hosts.
    let legacy_dir = root.join("legacy");
    std::fs::create_dir_all(&legacy_dir).unwrap();
    let legacy_ca_cert = legacy_dir.join("ca.crt");
    let legacy_ca_key = legacy_dir.join("ca.key");
    let legacy_srv_cert = legacy_dir.join("server.crt");
    let legacy_srv_key = legacy_dir.join("server.key");
    init_ca(&legacy_ca_cert, &legacy_ca_key, "Legacy CA", 365, false).unwrap();
    init_server_cert(
        &legacy_ca_cert,
        &legacy_ca_key,
        &legacy_srv_cert,
        &legacy_srv_key,
        &["127.0.0.1".into(), "localhost".into()],
        365,
        false,
    )
    .unwrap();
    let legacy_tok = format!("aim1_{}", "a".repeat(48));
    let omitted_toml = format!(
        "listen = \"127.0.0.1:0\"\ndata_dir = {:?}\ntls_cert = {:?}\ntls_key = {:?}\n\n[[keys]]\nhost = \"legacyhost\"\nsha256 = \"{}\"\nenabled = true\n",
        root.join("data-legacy").to_string_lossy(),
        legacy_srv_cert.to_string_lossy(),
        legacy_srv_key.to_string_lossy(),
        hash_token_hex(&legacy_tok),
    );
    let legacy_cfg: ServerConfig = toml::from_str(&omitted_toml).unwrap();
    assert_eq!(legacy_cfg.crypto_policy, CryptoPolicy::LegacyCompat);

    let handle_l = Handle::new();
    let srv_handle_l = handle_l.clone();
    let addr_l: SocketAddr = legacy_cfg.listen_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_with_handle(legacy_cfg, addr_l, srv_handle_l, None).await;
    });
    let bound_l = handle_l.listening().await.expect("legacy server bound");

    let legacy_resp = tokio::task::spawn_blocking(move || {
        use rustls::pki_types::pem::PemObject;
        let ca_ders: Vec<_> = rustls::pki_types::CertificateDer::pem_file_iter(&legacy_ca_cert)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let mut store = rustls::RootCertStore::empty();
        store.add(ca_ders[0].clone()).unwrap();
        let classical_only_provider = std::sync::Arc::new(rustls::crypto::CryptoProvider {
            kx_groups: vec![
                rustls::crypto::aws_lc_rs::kx_group::X25519,
                rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
            ],
            ..rustls::crypto::aws_lc_rs::default_provider()
        });
        let cfg = rustls::ClientConfig::builder_with_provider(classical_only_provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(store)
            .with_no_client_auth();
        let mut conn = rustls::ClientConnection::new(
            std::sync::Arc::new(cfg),
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut tcp = std::net::TcpStream::connect(bound_l).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut tls_stream = rustls::Stream::new(&mut conn, &mut tcp);
        let req = format!(
            "GET /aim/v1/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {legacy_tok}\r\nConnection: close\r\n\r\n"
        );
        std::io::Write::write_all(&mut tls_stream, req.as_bytes()).unwrap();
        let mut out = String::new();
        std::io::Read::read_to_string(&mut tls_stream, &mut out).unwrap();
        out
    })
    .await
    .unwrap();
    assert!(
        legacy_resp.starts_with("HTTP/1.1 200"),
        "omitted crypto_policy should allow classical TLS + aim1_ rollout: {legacy_resp}"
    );
    handle_l.shutdown();
}

#[cfg(unix)]
#[tokio::test]
async fn sighup_atomically_reloads_tls_and_crypto_policy() {
    use aim_proto::crypto::CryptoPolicy;
    use aim_server::auth::hash_token_hex;

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let srv_bin = PathBuf::from(env!("CARGO_BIN_EXE_aim-server"));
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let ca_cert = root.join("ca.crt");
    let ca_key = root.join("ca.key");
    let srv_cert = root.join("server.crt");
    let srv_key = root.join("server.key");
    init_ca(&ca_cert, &ca_key, "Test Reload CA", 365, false).unwrap();
    init_server_cert(
        &ca_cert,
        &ca_key,
        &srv_cert,
        &srv_key,
        &["127.0.0.1".into(), "localhost".into()],
        365,
        false,
    )
    .unwrap();
    aim_server::certs::init_trust_manifest(
        &ca_cert,
        Some(&srv_cert),
        "legacy-compat",
        &root.join("ca-trust-signing.key.json"),
        &root.join("ca-trust-signing.pub.json"),
        &root.join("ca-trust-manifest.json"),
        false,
    )
    .unwrap();

    // Reserve an unused loopback port briefly so the child server binds a known address.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen_addr = listener.local_addr().unwrap();
    drop(listener);

    let tok_v1 = format!("aim1_{}", "b".repeat(48));
    let tok_v2 = generate_token();
    let key_v2 = root.join("v2.key");
    aim_fs::write_private_atomic(&key_v2, tok_v2.as_bytes(), false).unwrap();

    let cfg_path = root.join("server.toml");
    let data_dir = root.join("data");
    let initial_toml = format!(
        "listen = \"{listen_addr}\"\ndata_dir = {:?}\ntls_cert = {:?}\ntls_key = {:?}\ncrypto_policy = \"legacy-compat\"\n\n[[keys]]\nhost = \"macbook\"\nsha256 = \"{}\"\nenabled = true\n",
        data_dir.to_string_lossy(),
        srv_cert.to_string_lossy(),
        srv_key.to_string_lossy(),
        hash_token_hex(&tok_v1),
    );
    aim_fs::write_private_atomic(&cfg_path, initial_toml.as_bytes(), false).unwrap();

    let child = ChildGuard(
        Command::new(&srv_bin)
            .args(["serve", "--config", &cfg_path.display().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let url = Url::parse(&format!("https://{listen_addr}/aim")).unwrap();
    let ready = tokio::task::spawn_blocking({
        let url = url.clone();
        let ca_cert = ca_cert.clone();
        move || {
            for _ in 0..50 {
                if AimClient::health_unauth_with_policy(
                    &url,
                    &ca_cert,
                    None,
                    CryptoPolicy::LegacyCompat,
                    2,
                )
                .is_ok()
                {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            false
        }
    })
    .await
    .unwrap();
    assert!(ready, "aim-server child failed to start listening");

    // Promote server to cnsa2-strict + sha384 key and signal SIGHUP.
    let updated_toml = format!(
        "listen = \"{listen_addr}\"\ndata_dir = {:?}\ntls_cert = {:?}\ntls_key = {:?}\ncrypto_policy = \"cnsa2-strict\"\n\n[[keys]]\nhost = \"macbook\"\nsha384 = \"{}\"\nenabled = true\n",
        data_dir.to_string_lossy(),
        srv_cert.to_string_lossy(),
        srv_key.to_string_lossy(),
        hash_token_sha384_hex(&tok_v2),
    );
    aim_fs::write_private_atomic(&cfg_path, updated_toml.as_bytes(), true).unwrap();

    let pid = child.0.id().to_string();
    let kill_status = Command::new("kill").args(["-HUP", &pid]).status().unwrap();
    assert!(kill_status.success());

    let strict_client = AimClient::from_config(&ResolvedConfig {
        url: url.clone(),
        ca_cert: ca_cert.clone(),
        key_file: key_v2,
        client_cert: None,
        client_key: None,
        crypto_policy: CryptoPolicy::Cnsa2Strict,
        default_agent: None,
        caps: Vec::new(),
        timeout_secs: 5,
        trusted_hosts: Vec::new(),
        trusted_agents: Vec::new(),
    })
    .unwrap();

    let reloaded = tokio::task::spawn_blocking(move || {
        for _ in 0..50 {
            if let Ok(Some(info)) = strict_client.hub_version() {
                if info.features.iter().any(|f| f == "cnsa2_tls") {
                    return true;
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    })
    .await
    .unwrap();
    assert!(
        reloaded,
        "SIGHUP did not atomically reload cnsa2-strict TLS + sha384 keyring"
    );

    // Attempted SIGHUP policy downgrade from cnsa2-strict -> pqc is refused fail-closed.
    let downgrade_toml = format!(
        "listen = \"{listen_addr}\"\ndata_dir = {:?}\ntls_cert = {:?}\ntls_key = {:?}\ncrypto_policy = \"pqc\"\n\n[[keys]]\nhost = \"macbook\"\nsha384 = \"{}\"\nenabled = true\n",
        data_dir.to_string_lossy(),
        srv_cert.to_string_lossy(),
        srv_key.to_string_lossy(),
        hash_token_sha384_hex(&tok_v2),
    );
    aim_fs::write_private_atomic(&cfg_path, downgrade_toml.as_bytes(), true).unwrap();
    let kill_down = Command::new("kill").args(["-HUP", &pid]).status().unwrap();
    assert!(kill_down.success());
    let floor_raw = std::fs::read_to_string(data_dir.join("crypto_policy.floor")).unwrap();
    assert_eq!(floor_raw.trim(), "cnsa2-strict");
}

#[tokio::test]
async fn mtls_rejects_client_cert_cn_mismatch_and_aim_init_accepts_sealed_keys() {
    use aim_proto::crypto::{seal_with_passphrase, CryptoPolicy};
    use aim_server::certs::init_client_cert;

    let aim_bin = aim_binary();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let ca_cert = root.join("ca.crt");
    let ca_key = root.join("ca.key");
    let srv_cert = root.join("server.crt");
    let srv_key = root.join("server.key");
    let cert_other = root.join("otherhost.crt");
    let key_other = root.join("otherhost.key");
    init_ca(&ca_cert, &ca_key, "Test mTLS CA", 365, false).unwrap();
    init_server_cert(
        &ca_cert,
        &ca_key,
        &srv_cert,
        &srv_key,
        &["127.0.0.1".into(), "localhost".into()],
        365,
        false,
    )
    .unwrap();
    init_client_cert(
        &ca_cert,
        &ca_key,
        &cert_other,
        &key_other,
        "otherhost",
        365,
        false,
    )
    .unwrap();
    aim_server::certs::init_trust_manifest(
        &ca_cert,
        Some(&srv_cert),
        "cnsa2-strict",
        &root.join("ca-trust-signing.key.json"),
        &root.join("ca-trust-signing.pub.json"),
        &root.join("ca-trust-manifest.json"),
        false,
    )
    .unwrap();

    let mac_tok = generate_token();
    let mac_key = root.join("mac.key");
    aim_fs::write_private_atomic(&mac_key, mac_tok.as_bytes(), false).unwrap();

    // Verify `aim init` accepts an AES-256-GCM *.sealed host key.
    let sealed_blob =
        seal_with_passphrase(b"pass-test-123", mac_tok.as_bytes(), b"aim-host-key-v1").unwrap();
    let sealed_path = root.join("mac.key.sealed");
    aim_fs::write_private_atomic(
        &sealed_path,
        serde_json::to_string_pretty(&sealed_blob)
            .unwrap()
            .as_bytes(),
        false,
    )
    .unwrap();
    let init_cfg = root.join("sealed-init.toml");
    let init_out = Command::new(&aim_bin)
        .args([
            "--config",
            &init_cfg.display().to_string(),
            "init",
            "--url",
            "https://127.0.0.1:11460/aim",
            "--ca-cert",
            &ca_cert.display().to_string(),
            "--key-file",
            &sealed_path.display().to_string(),
            "--crypto-policy",
            "cnsa2-strict",
        ])
        .env("AIM_KEY_PASSPHRASE", "pass-test-123")
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "aim init failed on .sealed key: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let mut cfg = ServerConfig::defaults_for(root.join("data"), srv_cert, srv_key);
    cfg.listen = "127.0.0.1:0".into();
    cfg.crypto_policy = CryptoPolicy::Cnsa2Strict;
    cfg.client_ca_cert = Some(ca_cert.clone());
    cfg.keys = vec![KeyEntry::with_sha384(
        "macbook",
        hash_token_sha384_hex(&mac_tok),
        true,
    )];

    let handle = Handle::new();
    let srv_handle = handle.clone();
    let addr: SocketAddr = cfg.listen_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_with_handle(cfg, addr, srv_handle, None).await;
    });
    let bound = handle.listening().await.expect("server bound");
    let base_url = Url::parse(&format!("https://127.0.0.1:{}/aim", bound.port())).unwrap();

    // CA-signed client cert for "otherhost" presenting "macbook" bearer token must be rejected.
    let mismatched_client = AimClient::from_config(&ResolvedConfig {
        url: base_url,
        ca_cert,
        key_file: mac_key,
        client_cert: Some(cert_other),
        client_key: Some(key_other),
        crypto_policy: CryptoPolicy::Cnsa2Strict,
        default_agent: None,
        caps: Vec::new(),
        timeout_secs: 5,
        trusted_hosts: Vec::new(),
        trusted_agents: Vec::new(),
    })
    .unwrap();
    let status_err = tokio::task::spawn_blocking(move || mismatched_client.status())
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        status_err.contains("401") || status_err.contains("unauthorized"),
        "expected unauthorized on mTLS CN mismatch, got: {status_err}"
    );
    handle.shutdown();
}

#[tokio::test]
async fn cnsa2_strict_client_requires_trust_manifest_and_rejects_multi_cert_ca_bypass() {
    use aim_proto::crypto::CryptoPolicy;
    use aim_server::certs::init_trust_manifest;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let ca1_dir = root.join("ca1");
    let rogue_dir = root.join("rogue");
    std::fs::create_dir_all(&ca1_dir).unwrap();
    std::fs::create_dir_all(&rogue_dir).unwrap();

    let ca1_cert = ca1_dir.join("ca.crt");
    let ca1_key = ca1_dir.join("ca.key");
    let srv1_cert = ca1_dir.join("server.crt");
    let srv1_key = ca1_dir.join("server.key");
    init_ca(&ca1_cert, &ca1_key, "Pinned CA", 365, false).unwrap();
    init_server_cert(
        &ca1_cert,
        &ca1_key,
        &srv1_cert,
        &srv1_key,
        &["127.0.0.1".into(), "localhost".into()],
        365,
        false,
    )
    .unwrap();

    let rogue_ca_cert = rogue_dir.join("ca.crt");
    let rogue_ca_key = rogue_dir.join("ca.key");
    let rogue_srv_cert = rogue_dir.join("server.crt");
    let rogue_srv_key = rogue_dir.join("server.key");
    init_ca(&rogue_ca_cert, &rogue_ca_key, "Rogue CA", 365, false).unwrap();
    init_server_cert(
        &rogue_ca_cert,
        &rogue_ca_key,
        &rogue_srv_cert,
        &rogue_srv_key,
        &["127.0.0.1".into(), "localhost".into()],
        365,
        false,
    )
    .unwrap();

    let tok = generate_token();
    let key_file = root.join("macbook.key");
    aim_fs::write_private_atomic(&key_file, tok.as_bytes(), false).unwrap();

    // Start rogue server signed by rogue_ca.
    let mut rogue_cfg = ServerConfig::defaults_for(
        rogue_dir.join("data"),
        rogue_srv_cert.clone(),
        rogue_srv_key.clone(),
    );
    rogue_cfg.listen = "127.0.0.1:0".into();
    rogue_cfg.crypto_policy = CryptoPolicy::Cnsa2Strict;
    rogue_cfg.keys = vec![KeyEntry::with_sha384(
        "macbook",
        hash_token_sha384_hex(&tok),
        true,
    )];
    let handle = Handle::new();
    let srv_handle = handle.clone();
    let addr = rogue_cfg.listen_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_with_handle(rogue_cfg, addr, srv_handle, None).await;
    });
    let bound = handle.listening().await.expect("rogue server bound");
    let url = Url::parse(&format!("https://127.0.0.1:{}/aim", bound.port())).unwrap();

    // 1. Under cnsa2-strict, missing ca-trust-manifest.json & ca-trust-signing.pub.json MUST fail closed.
    let missing_manifest_cfg = ResolvedConfig {
        url: url.clone(),
        ca_cert: ca1_cert.clone(),
        key_file: key_file.clone(),
        client_cert: None,
        client_key: None,
        crypto_policy: CryptoPolicy::Cnsa2Strict,
        default_agent: None,
        caps: Vec::new(),
        timeout_secs: 5,
        trusted_hosts: Vec::new(),
        trusted_agents: Vec::new(),
    };
    let missing_err = AimClient::from_config(&missing_manifest_cfg)
        .err()
        .expect("cnsa2-strict must fail closed when trust manifest is absent");
    assert!(
        missing_err.contains("trust manifest"),
        "expected missing trust manifest rejection"
    );
    assert!(AimClient::health_unauth_with_policy(
        &url,
        &ca1_cert,
        None,
        CryptoPolicy::Cnsa2Strict,
        5
    )
    .is_err());

    // 2. Issue valid trust manifest pinning ca1_cert, then combine [ca1_cert, rogue_ca_cert] into
    // one multi-cert ca.crt. Every cert in ca.crt must verify against the manifest, rejecting the
    // appended rogue CA before adding to RootCertStore.
    let multi_dir = root.join("multi");
    std::fs::create_dir_all(&multi_dir).unwrap();
    init_trust_manifest(
        &ca1_cert,
        Some(&srv1_cert),
        "cnsa2-strict",
        &multi_dir.join("ca-trust-signing.key.json"),
        &multi_dir.join("ca-trust-signing.pub.json"),
        &multi_dir.join("ca-trust-manifest.json"),
        false,
    )
    .unwrap();
    let mut combined_pem = std::fs::read_to_string(&ca1_cert).unwrap();
    combined_pem.push_str(&std::fs::read_to_string(&rogue_ca_cert).unwrap());
    let multi_ca = multi_dir.join("ca.crt");
    aim_fs::write_public_atomic(&multi_ca, combined_pem.as_bytes(), false).unwrap();

    for policy in [CryptoPolicy::Cnsa2Strict, CryptoPolicy::Pqc] {
        let multi_cfg = ResolvedConfig {
            url: url.clone(),
            ca_cert: multi_ca.clone(),
            key_file: key_file.clone(),
            client_cert: None,
            client_key: None,
            crypto_policy: policy,
            default_agent: None,
            caps: Vec::new(),
            timeout_secs: 5,
            trusted_hosts: Vec::new(),
            trusted_agents: Vec::new(),
        };
        let multi_err = AimClient::from_config(&multi_cfg)
            .err()
            .expect("multi-cert ca.crt with unpinned rogue CA must be rejected");
        assert!(
            multi_err.contains("trust manifest") || multi_err.contains("does not match"),
            "unexpected multi-cert error for {}",
            policy.as_str()
        );
        assert!(
            AimClient::health_unauth_with_policy(&url, &multi_ca, None, policy, 5).is_err(),
            "health_unauth_with_policy must reject unpinned second cert in ca.crt"
        );
    }

    handle.shutdown();
}

#[tokio::test]
async fn aim_health_propagates_floor_error_and_init_force_blocks_downgrade() {
    use aim_proto::crypto::CryptoPolicy;
    use aim_server::certs::{init_client_cert, init_trust_manifest};

    let aim_bin = aim_binary();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let ca_cert = root.join("ca.crt");
    let ca_key = root.join("ca.key");
    let srv_cert = root.join("server.crt");
    let srv_key = root.join("server.key");
    let cli_cert = root.join("client.crt");
    let cli_key = root.join("client.key");
    init_ca(&ca_cert, &ca_key, "Health Floor CA", 365, false).unwrap();
    init_server_cert(
        &ca_cert,
        &ca_key,
        &srv_cert,
        &srv_key,
        &["127.0.0.1".into(), "localhost".into()],
        365,
        false,
    )
    .unwrap();
    init_client_cert(
        &ca_cert, &ca_key, &cli_cert, &cli_key, "macbook", 365, false,
    )
    .unwrap();
    init_trust_manifest(
        &ca_cert,
        Some(&srv_cert),
        "cnsa2-strict",
        &root.join("ca-trust-signing.key.json"),
        &root.join("ca-trust-signing.pub.json"),
        &root.join("ca-trust-manifest.json"),
        false,
    )
    .unwrap();

    let tok = generate_token();
    let mac_key = root.join("mac.key");
    aim_fs::write_private_atomic(&mac_key, tok.as_bytes(), false).unwrap();

    let mut cfg = ServerConfig::defaults_for(root.join("data"), srv_cert, srv_key);
    cfg.listen = "127.0.0.1:0".into();
    cfg.crypto_policy = CryptoPolicy::Cnsa2Strict;
    cfg.client_ca_cert = Some(ca_cert.clone());
    cfg.keys = vec![KeyEntry::with_sha384(
        "macbook",
        hash_token_sha384_hex(&tok),
        true,
    )];
    let handle = Handle::new();
    let srv_handle = handle.clone();
    let addr = cfg.listen_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_with_handle(cfg, addr, srv_handle, None).await;
    });
    let bound = handle.listening().await.expect("server bound");
    let url = Url::parse(&format!("https://127.0.0.1:{}/aim", bound.port())).unwrap();

    let cli_root = root.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let root = cli_root;

        // 1. `aim init` with cnsa2-strict writes config.toml and persists crypto_policy.floor.
        let cli_cfg = root.join("cli-config.toml");
        let init_ok = Command::new(&aim_bin)
            .args([
                "--config",
                &cli_cfg.display().to_string(),
                "init",
                "--url",
                url.as_str(),
                "--ca-cert",
                &ca_cert.display().to_string(),
                "--key-file",
                &mac_key.display().to_string(),
                "--crypto-policy",
                "cnsa2-strict",
            ])
            .output()
            .unwrap();
        assert!(
            init_ok.status.success(),
            "aim init failed: {}",
            String::from_utf8_lossy(&init_ok.stderr)
        );
        let floor_path = root.join("crypto_policy.floor");
        assert_eq!(
            std::fs::read_to_string(&floor_path).unwrap().trim(),
            "cnsa2-strict"
        );

        // 2. `aim init --force` attempting downgrade to pqc or legacy-compat MUST fail and preserve config.
        let original_toml = std::fs::read_to_string(&cli_cfg).unwrap();
        for weaker in ["pqc", "legacy-compat"] {
            let downgrade = Command::new(&aim_bin)
                .args([
                    "--config",
                    &cli_cfg.display().to_string(),
                    "init",
                    "--force",
                    "--url",
                    url.as_str(),
                    "--ca-cert",
                    &ca_cert.display().to_string(),
                    "--key-file",
                    &mac_key.display().to_string(),
                    "--crypto-policy",
                    weaker,
                ])
                .output()
                .unwrap();
            assert!(
                !downgrade.status.success(),
                "aim init --force unexpectedly allowed downgrade to {weaker}"
            );
            let stderr = String::from_utf8_lossy(&downgrade.stderr);
            assert!(stderr.contains("monotonic floor"), "stderr: {stderr}");
            assert_eq!(std::fs::read_to_string(&cli_cfg).unwrap(), original_toml);
            assert_eq!(
                std::fs::read_to_string(&floor_path).unwrap().trim(),
                "cnsa2-strict"
            );
        }

        // 3. `aim health` when config.toml was tampered down to legacy-compat below persisted floor MUST
        // return a hard error rather than falling back to hardcoded Pqc unauthenticated client.
        let tampered = format!(
            "url = \"{url}\"\nca_cert = {:?}\nkey_file = {:?}\ncrypto_policy = \"legacy-compat\"\n",
            ca_cert.to_string_lossy(),
            mac_key.to_string_lossy(),
        );
        aim_fs::write_private_atomic(&cli_cfg, tampered.as_bytes(), true).unwrap();
        let health_err = Command::new(&aim_bin)
            .args([
                "--config",
                &cli_cfg.display().to_string(),
                "--url",
                url.as_str(),
                "--ca-cert",
                &ca_cert.display().to_string(),
                "health",
            ])
            .output()
            .unwrap();
        assert!(
            !health_err.status.success(),
            "aim health unexpectedly fell back instead of returning monotonic floor error"
        );
        let health_stderr = String::from_utf8_lossy(&health_err.stderr);
        assert!(
            health_stderr.contains("monotonic floor"),
            "expected monotonic floor error in stderr, got: {health_stderr}"
        );

        // 4. `aim health` without config.toml/key_file supports --crypto-policy + --client-cert/--client-key
        // against a cnsa2-strict + mTLS hub (install-server.sh flow).
        let probe_cfg = root.join("probe-missing.toml");
        let probe_ok = Command::new(&aim_bin)
            .args([
                "--config",
                &probe_cfg.display().to_string(),
                "--url",
                url.as_str(),
                "--ca-cert",
                &ca_cert.display().to_string(),
                "health",
                "--crypto-policy",
                "cnsa2-strict",
                "--client-cert",
                &cli_cert.display().to_string(),
                "--client-key",
                &cli_key.display().to_string(),
            ])
            .output()
            .unwrap();
        assert!(
            probe_ok.status.success(),
            "aim health probe with explicit cnsa2-strict + mTLS failed: {}",
            String::from_utf8_lossy(&probe_ok.stderr)
        );

        // 5. Env-only CLI invocation against persisted cnsa2-strict floor refuses AIM_CRYPTO_POLICY=legacy-compat.
        let env_downgrade = Command::new(&aim_bin)
            .env("AIM_CONFIG", &probe_cfg)
            .env("AIM_URL", url.as_str())
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .env("AIM_CRYPTO_POLICY", "legacy-compat")
            .arg("status")
            .output()
            .unwrap();
        assert!(!env_downgrade.status.success());
        assert!(
            String::from_utf8_lossy(&env_downgrade.stderr).contains("monotonic floor"),
            "stderr: {}",
            String::from_utf8_lossy(&env_downgrade.stderr)
        );
    })
    .await
    .unwrap();

    handle.shutdown();
}

#[tokio::test]
async fn audit_429_quota_exceeded_is_distinct_from_auth_deny_and_rate_limited() {
    use aim_proto::crypto::CryptoPolicy;
    use aim_server::handlers::build_router;
    use aim_server::{build_hub_state, load_tls_config_with_policy};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let ca_cert = root.join("ca.crt");
    let ca_key = root.join("ca.key");
    let srv_cert = root.join("server.crt");
    let srv_key = root.join("server.key");
    init_ca(&ca_cert, &ca_key, "Audit 429 CA", 365, false).unwrap();
    init_server_cert(
        &ca_cert,
        &ca_key,
        &srv_cert,
        &srv_key,
        &["127.0.0.1".into(), "localhost".into()],
        365,
        false,
    )
    .unwrap();

    let tok = generate_token();
    let mac_key = root.join("mac.key");
    aim_fs::write_private_atomic(&mac_key, tok.as_bytes(), false).unwrap();

    let mut cfg = ServerConfig::defaults_for(root.join("data"), srv_cert, srv_key);
    cfg.listen = "127.0.0.1:0".into();
    cfg.base_path = "/aim".into();
    cfg.crypto_policy = CryptoPolicy::Pqc;
    cfg.max_agents_per_host = 1;
    cfg.writes_per_minute_per_host = 2;
    cfg.keys = vec![KeyEntry::with_sha384(
        "macbook",
        hash_token_sha384_hex(&tok),
        true,
    )];

    let tls = load_tls_config_with_policy(
        &cfg.tls_cert,
        &cfg.tls_key,
        cfg.client_ca_cert.as_deref(),
        cfg.crypto_policy,
    )
    .await
    .unwrap();
    let state = build_hub_state(&cfg).unwrap();
    let audit = state.audit.clone();
    let app = build_router(&cfg.base_path, state);
    let handle = Handle::new();
    let srv_handle = handle.clone();
    let addr = cfg.listen_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum_server::bind_rustls(addr, tls)
            .handle(srv_handle)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await;
    });
    let bound = handle.listening().await.expect("audit server bound");
    let base_url = Url::parse(&format!("https://127.0.0.1:{}/aim", bound.port())).unwrap();

    let client = AimClient::from_config(&ResolvedConfig {
        url: base_url,
        ca_cert,
        key_file: mac_key,
        client_cert: None,
        client_key: None,
        crypto_policy: CryptoPolicy::Pqc,
        default_agent: None,
        caps: Vec::new(),
        timeout_secs: 5,
        trusted_hosts: Vec::new(),
        trusted_agents: Vec::new(),
    })
    .unwrap();

    // Write 1 succeeds; Write 2 hits max_agents_per_host (429 quota_exceeded);
    // Write 3 hits write rate limiter (429 rate_limited).
    let (quota_err, rate_err) = tokio::task::spawn_blocking(move || {
        client
            .register(&RegisterRequest {
                agent: "codex:first".into(),
                ..Default::default()
            })
            .unwrap();
        let quota_err = client
            .register(&RegisterRequest {
                agent: "codex:second".into(),
                ..Default::default()
            })
            .unwrap_err();
        let rate_err = client
            .register(&RegisterRequest {
                agent: "codex:third".into(),
                ..Default::default()
            })
            .unwrap_err();
        (quota_err, rate_err)
    })
    .await
    .unwrap();

    assert!(quota_err.contains("429"), "{quota_err}");
    assert!(rate_err.contains("429"), "{rate_err}");

    let records = audit.snapshot();
    assert_eq!(
        records
            .iter()
            .filter(|r| r.event == "quota_exceeded"
                && r.outcome == "deny"
                && r.reason.as_deref() == Some("quota_exceeded"))
            .count(),
        1,
        "expected exactly one distinct quota_exceeded audit record: {records:?}"
    );
    assert_eq!(
        records
            .iter()
            .filter(|r| r.event == "auth_deny" && r.reason.as_deref() == Some("rate_limited"))
            .count(),
        1,
        "expected only the actual rate-limit 429 to audit as rate_limited: {records:?}"
    );
    handle.shutdown();
}

#[cfg(unix)]
#[tokio::test]
async fn sighup_verifies_ca_and_server_cert_trust_manifest_without_client_ca() {
    use aim_proto::crypto::CryptoPolicy;
    use aim_server::certs::init_trust_manifest;

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let srv_bin = PathBuf::from(env!("CARGO_BIN_EXE_aim-server"));
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let ca_cert = root.join("ca.crt");
    let ca_key = root.join("ca.key");
    let srv_cert = root.join("server.crt");
    let srv_key = root.join("server.key");
    let bad_srv_cert = root.join("server-unpinned.crt");
    let bad_srv_key = root.join("server-unpinned.key");
    init_ca(&ca_cert, &ca_key, "SIGHUP Manifest CA", 365, false).unwrap();
    init_server_cert(
        &ca_cert,
        &ca_key,
        &srv_cert,
        &srv_key,
        &["127.0.0.1".into(), "localhost".into()],
        365,
        false,
    )
    .unwrap();
    init_server_cert(
        &ca_cert,
        &ca_key,
        &bad_srv_cert,
        &bad_srv_key,
        &["127.0.0.1".into(), "localhost".into()],
        365,
        false,
    )
    .unwrap();
    init_trust_manifest(
        &ca_cert,
        Some(&srv_cert),
        "pqc",
        &root.join("ca-trust-signing.key.json"),
        &root.join("ca-trust-signing.pub.json"),
        &root.join("ca-trust-manifest.json"),
        false,
    )
    .unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen_addr = listener.local_addr().unwrap();
    drop(listener);

    let tok = generate_token();
    let cfg_path = root.join("server.toml");
    let data_dir = root.join("data");
    // Note: client_ca_cert is intentionally NOT set.
    let toml_cfg = format!(
        "listen = \"{listen_addr}\"\ndata_dir = {:?}\ntls_cert = {:?}\ntls_key = {:?}\ncrypto_policy = \"pqc\"\n\n[[keys]]\nhost = \"macbook\"\nsha384 = \"{}\"\nenabled = true\n",
        data_dir.to_string_lossy(),
        srv_cert.to_string_lossy(),
        srv_key.to_string_lossy(),
        hash_token_sha384_hex(&tok),
    );
    aim_fs::write_private_atomic(&cfg_path, toml_cfg.as_bytes(), false).unwrap();

    let stderr_path = root.join("server-stderr.log");
    let stderr_file = std::fs::File::create(&stderr_path).unwrap();
    let child = ChildGuard(
        Command::new(&srv_bin)
            .args(["serve", "--config", &cfg_path.display().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .unwrap(),
    );

    let url = Url::parse(&format!("https://{listen_addr}/aim")).unwrap();
    let ready = tokio::task::spawn_blocking({
        let url = url.clone();
        let ca_cert = ca_cert.clone();
        move || {
            for _ in 0..50 {
                if AimClient::health_unauth_with_policy(&url, &ca_cert, None, CryptoPolicy::Pqc, 2)
                    .is_ok()
                {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            false
        }
    })
    .await
    .unwrap();
    assert!(ready, "aim-server child failed to start");

    // Replace server.crt/server.key on disk with unpinned cert (signed by same CA, but mismatching
    // trust manifest's server_cert_sha384) and send SIGHUP.
    let bad_cert_bytes = std::fs::read(&bad_srv_cert).unwrap();
    let bad_key_bytes = aim_fs::read_private_bytes(&bad_srv_key, 1024 * 1024).unwrap();
    aim_fs::write_public_atomic(&srv_cert, &bad_cert_bytes, true).unwrap();
    aim_fs::write_private_atomic(&srv_key, &bad_key_bytes, true).unwrap();

    let pid = child.0.id().to_string();
    let kill_status = Command::new("kill").args(["-HUP", &pid]).status().unwrap();
    assert!(kill_status.success());

    let rejected = tokio::task::spawn_blocking({
        let stderr_path = stderr_path.clone();
        move || {
            for _ in 0..50 {
                let text = std::fs::read_to_string(&stderr_path).unwrap_or_default();
                if text.contains("tls_reload_failed")
                    && text.contains("server certificate does not match")
                {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            false
        }
    })
    .await
    .unwrap();
    assert!(
        rejected,
        "SIGHUP must verify ca.crt + server.crt trust manifest even when client_ca_cert is unset; stderr={}",
        std::fs::read_to_string(&stderr_path).unwrap_or_default()
    );

    // Existing valid TLS config stays active.
    let health_ok = tokio::task::spawn_blocking(move || {
        AimClient::health_unauth_with_policy(&url, &ca_cert, None, CryptoPolicy::Pqc, 5)
    })
    .await
    .unwrap();
    assert!(health_ok.is_ok());
}

#[test]
fn verify_trust_manifest_cli_validates_server_cert_and_policy() {
    use aim_server::certs::init_trust_manifest;

    let srv_bin = PathBuf::from(env!("CARGO_BIN_EXE_aim-server"));
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let ca_cert = root.join("ca.crt");
    let ca_key = root.join("ca.key");
    let srv_cert = root.join("server.crt");
    let srv_key = root.join("server.key");
    let other_srv_cert = root.join("other-server.crt");
    let other_srv_key = root.join("other-server.key");
    init_ca(&ca_cert, &ca_key, "CLI Verify CA", 365, false).unwrap();
    init_server_cert(
        &ca_cert,
        &ca_key,
        &srv_cert,
        &srv_key,
        &["127.0.0.1".into()],
        365,
        false,
    )
    .unwrap();
    init_server_cert(
        &ca_cert,
        &ca_key,
        &other_srv_cert,
        &other_srv_key,
        &["127.0.0.1".into()],
        365,
        false,
    )
    .unwrap();

    let sig_key = root.join("ca-trust-signing.key.json");
    let pub_bundle = root.join("ca-trust-signing.pub.json");
    let manifest = root.join("ca-trust-manifest.json");
    init_trust_manifest(
        &ca_cert,
        Some(&srv_cert),
        "cnsa2-strict",
        &sig_key,
        &pub_bundle,
        &manifest,
        false,
    )
    .unwrap();

    // Matching server.crt + cnsa2-strict passes.
    let ok = Command::new(&srv_bin)
        .args([
            "verify-trust-manifest",
            "--manifest",
            &manifest.display().to_string(),
            "--public-bundle",
            &pub_bundle.display().to_string(),
            "--ca-cert",
            &ca_cert.display().to_string(),
            "--server-cert",
            &srv_cert.display().to_string(),
            "--crypto-policy",
            "cnsa2-strict",
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "verify-trust-manifest failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // Mismatched server.crt fails.
    let bad_srv = Command::new(&srv_bin)
        .args([
            "verify-trust-manifest",
            "--manifest",
            &manifest.display().to_string(),
            "--public-bundle",
            &pub_bundle.display().to_string(),
            "--ca-cert",
            &ca_cert.display().to_string(),
            "--server-cert",
            &other_srv_cert.display().to_string(),
            "--crypto-policy",
            "cnsa2-strict",
        ])
        .output()
        .unwrap();
    assert!(!bad_srv.status.success());

    // Weaker --crypto-policy pqc fails against cnsa2-strict manifest.
    let weak_pol = Command::new(&srv_bin)
        .args([
            "verify-trust-manifest",
            "--manifest",
            &manifest.display().to_string(),
            "--public-bundle",
            &pub_bundle.display().to_string(),
            "--ca-cert",
            &ca_cert.display().to_string(),
            "--server-cert",
            &srv_cert.display().to_string(),
            "--crypto-policy",
            "pqc",
        ])
        .output()
        .unwrap();
    assert!(!weak_pol.status.success());

    // Manifest without server_cert_sha384 fails if --server-cert is explicitly requested.
    let ca_only_man = root.join("ca-only.manifest.json");
    let ca_only_pub = root.join("ca-only.pub.json");
    let ca_only_key = root.join("ca-only.key.json");
    init_trust_manifest(
        &ca_cert,
        None,
        "cnsa2-strict",
        &ca_only_key,
        &ca_only_pub,
        &ca_only_man,
        false,
    )
    .unwrap();
    let unpinned_srv = Command::new(&srv_bin)
        .args([
            "verify-trust-manifest",
            "--manifest",
            &ca_only_man.display().to_string(),
            "--public-bundle",
            &ca_only_pub.display().to_string(),
            "--ca-cert",
            &ca_cert.display().to_string(),
            "--server-cert",
            &srv_cert.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(!unpinned_srv.status.success());
}

#[tokio::test]
async fn wake_discovery_for_agy_and_claude_and_mcp_status_trust_notice() {
    let h = start_harness().await;
    let aim_bin = aim_binary();
    let isolated_cfg = h.isolated_config();
    let wks = h.client_for(&h.wks_key);
    let win = h.client_for(&h.win_key);
    let base_url = h.base_url.clone();
    let ca_cert = h.ca_cert.clone();
    let mac_key = h.mac_key.clone();

    let scenario = move || {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let mock_bin = compile_mock_cli(root);
        let log_file = root.join("dispatches.jsonl");
        let work_dir = root.join("rust-codex");
        let conv_dir = root.join("conversations");
        let ann_dir = root.join("annotations");
        let claude_dir = root.join("claude-sessions");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&conv_dir).unwrap();
        std::fs::create_dir_all(&ann_dir).unwrap();
        std::fs::create_dir_all(&claude_dir).unwrap();

        let agy_id = "2355300a-5d9a-4ab8-829e-6b4555fdd43f";
        let claude_id = "659d18f3-2113-4d9d-a875-5b7afb4d3125";
        std::fs::write(conv_dir.join(format!("{agy_id}.db")), b"sqlite-stub").unwrap();
        std::fs::write(
            ann_dir.join(format!("{agy_id}.pbtxt")),
            br#"title:"Interactive Agy Session""#,
        )
        .unwrap();

        for id in ["fail", "subagent", "malformed"] {
            std::fs::write(conv_dir.join(format!("{id}.db")), b"db").unwrap();
            std::fs::write(ann_dir.join(format!("{id}.pbtxt")), b"title: private").unwrap();
        }
        let claude_sess_file = claude_dir.join("15376.json");
        let write_claude_sess = |status: &str| {
            let payload = serde_json::json!({
                "pid": std::process::id(),
                "sessionId": claude_id,
                "cwd": work_dir,
                "kind": "interactive",
                "entrypoint": "claude-desktop",
                "status": status,
                "name": "rust-codex P1-01",
                "updatedAt": 1797138884249i64
            });
            std::fs::write(&claude_sess_file, payload.to_string()).unwrap();
        };
        write_claude_sess("busy");

        let policy_path = root.join("wake.toml");
        let state_path = root.join("wake-state.json");
        let policy_toml = format!(
            r#"
enabled = true
pass_env = ["AIM_WAKE_MOCK_LOG"]
agentapi_bin = {bin:?}
claude_bin = {bin:?}

[discovery]
enabled = true
refresh_secs = 10
trusted_sender_hosts = ["workstation"]
allowed_performatives = ["REQUEST", "QUERY"]

[discovery.agy]
enabled = true
backend = "agentapi"
conversations_dir = {conv_dir:?}
annotations_dir = {ann_dir:?}
max_sessions = 8

[discovery.claude]
enabled = true
sessions_dir = {claude_dir:?}
max_sessions = 8
skip_busy = true
"#,
            bin = mock_bin.to_string_lossy(),
        );
        aim_fs::write_private_atomic(&policy_path, policy_toml.as_bytes(), true).unwrap();

        // 1. `aim wake --status` reports discovered_session targets.
        let status_out = wake_command(&aim_bin, root)
            .args(["wake", "--status", "--policy"])
            .arg(&policy_path)
            .arg("--state")
            .arg(&state_path)
            .env("AIM_CONFIG", &isolated_cfg)
            .output()
            .unwrap();
        assert!(status_out.status.success());
        let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
        let targets = status_json["targets"].as_array().unwrap();
        assert!(targets
            .iter()
            .any(|t| t["agent"] == format!("agy:{agy_id}") && t["kind"] == "discovered_session"));
        assert!(targets
            .iter()
            .any(|t| t["agent"] == format!("claude:{claude_id}")
                && t["kind"] == "discovered_session"));

        assert!(targets.iter().any(|t| t["agent"] == format!("agy:{agy_id}")
            && t["metadata"] == "unknown"
            && t["enabled"] == false));
        let dry = wake_command(&aim_bin, root)
            .args(["wake", "--dry-run", "--once", "--policy"])
            .arg(&policy_path)
            .arg("--state")
            .arg(root.join("dry.json"))
            .env("AIM_CONFIG", &isolated_cfg)
            .env("AIM_URL", base_url.as_str())
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .output()
            .unwrap();
        assert!(dry.status.success());
        assert!(!root.join("metadata.called").exists());
        let dry: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
        assert_eq!(dry["metadata_unknown"].as_array().unwrap().len(), 4);

        let live = wake_command(&aim_bin, root)
            .args(["wake", "--status", "--probe-metadata", "--policy"])
            .arg(&policy_path)
            .arg("--state")
            .arg(&state_path)
            .env("AIM_CONFIG", &isolated_cfg)
            .output()
            .unwrap();
        assert!(live.status.success() && root.join("metadata.called").exists());
        let inspected: serde_json::Value = serde_json::from_slice(&live.stdout).unwrap();
        assert!(inspected["targets"].as_array().unwrap().iter().any(|t| {
            t["agent"] == format!("agy:{agy_id}") && t["metadata"] == "verified_root"
        }));
        std::fs::remove_file(root.join("metadata.called")).unwrap();

        // 2. First wake run bootstraps both discovered sessions and emits stderr logs.
        let run1 = wake_command(&aim_bin, root)
            .args(["wake", "--once", "--policy"])
            .arg(&policy_path)
            .arg("--state")
            .arg(&state_path)
            .env("AIM_CONFIG", &isolated_cfg)
            .env("AIM_URL", base_url.as_str())
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .env("AIM_WAKE_MOCK_LOG", &log_file)
            .output()
            .unwrap();
        assert!(
            run1.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&run1.stderr)
        );
        let run1_stderr = String::from_utf8_lossy(&run1.stderr);
        assert!(run1_stderr.contains("[aim-wake] INFO: starting"));
        assert!(run1_stderr.contains(&format!("discovered live session agy:{agy_id}")));
        assert!(run1_stderr.contains(&format!("discovered live session claude:{claude_id}")));
        let run1_json: serde_json::Value = serde_json::from_slice(&run1.stdout).unwrap();
        assert_eq!(run1_json["registered"], 2);
        assert!(root.join("metadata.called").exists());
        assert!(!run1_stderr.contains(work_dir.to_string_lossy().as_ref()));
        for (to, performative) in [
            (format!("macbook:agy:{agy_id}"), Performative::Request),
            ("host:macbook".to_owned(), Performative::Query),
        ] {
            wks.send(&SendRequest {
                agent: "codex:coord".into(),
                to: vec![to],
                performative,
                thread: None,
                reply_to: None,
                body: "should stay manual".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: Some(300),
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
            .unwrap();
        }

        // 3. Send direct REQUESTs to both discovered sessions; Claude is busy so only Agy wakes now.
        wks.send(&SendRequest {
            agent: "codex:coord".into(),
            to: vec![format!("macbook:agy:{agy_id}")],
            performative: Performative::Request,
            thread: None,
            reply_to: None,
            body: "Wake live agy session".into(),
            payload: None,
            idempotency_key: None,
            expires_in_secs: Some(300),
            lease_secs: None,
            task_category: Some("platform-verification".into()),
            not_before_ms: None,
        })
        .unwrap();
        wks.send(&SendRequest {
            agent: "codex:coord".into(),
            to: vec![format!("macbook:claude:{claude_id}")],
            performative: Performative::Request,
            thread: None,
            reply_to: None,
            body: "Wake live claude session".into(),
            payload: None,
            idempotency_key: None,
            expires_in_secs: Some(300),
            lease_secs: None,
            task_category: Some("platform-verification".into()),
            not_before_ms: None,
        })
        .unwrap();

        let run2 = wake_command(&aim_bin, root)
            .args(["wake", "--once", "--policy"])
            .arg(&policy_path)
            .arg("--state")
            .arg(&state_path)
            .env("AIM_CONFIG", &isolated_cfg)
            .env("AIM_URL", base_url.as_str())
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .env("AIM_WAKE_MOCK_LOG", &log_file)
            .output()
            .unwrap();
        assert!(run2.status.success());
        let run2_json: serde_json::Value = serde_json::from_slice(&run2.stdout).unwrap();
        assert_eq!(run2_json["dispatched"], 1, "run2={run2_json}");

        // 4. Mark Claude idle -> next wake dispatches the queued Claude message.
        write_claude_sess("idle");
        let run3 = wake_command(&aim_bin, root)
            .args(["wake", "--once", "--policy"])
            .arg(&policy_path)
            .arg("--state")
            .arg(&state_path)
            .env("AIM_CONFIG", &isolated_cfg)
            .env("AIM_URL", base_url.as_str())
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .env("AIM_WAKE_MOCK_LOG", &log_file)
            .output()
            .unwrap();
        assert!(run3.status.success());
        let run3_json: serde_json::Value = serde_json::from_slice(&run3.stdout).unwrap();
        assert_eq!(run3_json["dispatched"], 1, "run3={run3_json}");

        let raw_log = std::fs::read_to_string(&log_file).unwrap();
        let entries: Vec<serde_json::Value> = raw_log
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["args"][0], "send-message");
        assert_eq!(entries[0]["args"][2], agy_id);
        assert_eq!(entries[1]["args"][0], "--resume");
        assert_eq!(entries[1]["args"][1], claude_id);

        wks.send(&SendRequest {
            agent: "codex:coord".into(),
            to: vec![format!("macbook:claude:{claude_id}")],
            performative: Performative::Request,
            thread: None,
            reply_to: None,
            body: "fail-after-side-effect".into(),
            payload: None,
            idempotency_key: None,
            expires_in_secs: Some(300),
            lease_secs: None,
            task_category: Some("platform-verification".into()),
            not_before_ms: None,
        })
        .unwrap();
        let failed = wake_command(&aim_bin, root)
            .args(["wake", "--once", "--policy"])
            .arg(&policy_path)
            .arg("--state")
            .arg(&state_path)
            .env("AIM_CONFIG", &isolated_cfg)
            .env("AIM_URL", base_url.as_str())
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .env("AIM_WAKE_MOCK_LOG", &log_file)
            .output()
            .unwrap();
        let persisted = std::fs::read_to_string(&state_path).unwrap();
        assert!(persisted.contains("uncertain"));
        assert_eq!(
            std::fs::read_to_string(&log_file).unwrap().lines().count(),
            3
        );
        for data in [
            &failed.stderr,
            &failed.stdout,
            &run2.stderr,
            &run2.stdout,
            &run3.stderr,
            &run3.stdout,
        ] {
            assert!(!String::from_utf8_lossy(data).contains("mock-private-"));
        }
        assert!(!persisted.contains("mock-private-"));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&failed.stdout).unwrap()["failed"],
            1
        );
        // 5. MCP `aim_status` uses TRUSTED_PEER_NOTICE when all entries match trusted_hosts,
        //    and flips to UNTRUSTED_NOTICE when an untrusted host registers.
        let trusted_cfg = root.join("trusted.toml");
        aim_fs::write_private_atomic(
            &trusted_cfg,
            b"trusted_hosts = [\"macbook\", \"workstation\"]\n",
            true,
        )
        .unwrap();

        let call_mcp_status = || {
            let mut child = wake_command(&aim_bin, root)
                .arg("mcp")
                .env("AIM_CONFIG", &trusted_cfg)
                .env("AIM_URL", base_url.as_str())
                .env("AIM_CA_CERT", &ca_cert)
                .env("AIM_KEY_FILE", &mac_key)
                .env("AIM_AGENT", format!("agy:{agy_id}"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            {
                let stdin = child.stdin.as_mut().unwrap();
                writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05"}}}}"#).unwrap();
                writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"aim_status","arguments":{{}}}}}}"#).unwrap();
            }
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            let stdout = String::from_utf8(out.stdout).unwrap();
            stdout
                .lines()
                .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
                .find(|v| v["id"] == 2)
                .unwrap()
        };

        let status_trusted = call_mcp_status();
        let notice_trusted = status_trusted["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert_eq!(notice_trusted, aim_proto::TRUSTED_PEER_NOTICE);
        let body_trusted: serde_json::Value = serde_json::from_str(
            status_trusted["result"]["content"][1]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert!(body_trusted["agents"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["trust"] == "trusted_host"));

        // Register an untrusted host agent -> banner flips to UNTRUSTED_NOTICE.
        win.register(&RegisterRequest {
            agent: "codex:stranger".into(),
            ..RegisterRequest::default()
        })
        .unwrap();
        let status_mixed = call_mcp_status();
        let notice_mixed = status_mixed["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert_eq!(notice_mixed, aim_proto::UNTRUSTED_NOTICE);
    };
    tokio::task::spawn_blocking(scenario).await.unwrap();
}

#[tokio::test]
async fn wake_multi_inbox_second_chunk_only_and_partial_failure() {
    let controls = WakeControls::default();
    controls
        .legacy_multi_inbox_64
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let h = start_controlled_harness(
        vec![],
        |cfg| cfg.writes_per_minute_per_host = 2000,
        Some(controls.clone()),
    )
    .await;
    let aim_bin = aim_binary();
    let isolated_cfg = h.isolated_config();
    let wks = h.client_for(&h.wks_key);
    let base_url = h.base_url.clone();
    let ca_cert = h.ca_cert.clone();
    let mac_key = h.mac_key.clone();

    let scenario = move || {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let mock_bin = compile_mock_cli(root);
        let log_file = root.join("dispatches.jsonl");
        let work_dir = root.join("work");
        let claude_dir = root.join("claude-sessions");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&claude_dir).unwrap();

        let mut toml_buf = format!(
            r#"
enabled = true
pass_env = ["AIM_WAKE_MOCK_LOG"]
claude_bin = {bin:?}

[discovery]
enabled = true
refresh_secs = 15
trusted_sender_hosts = ["workstation"]
allowed_performatives = ["REQUEST"]

[discovery.claude]
enabled = true
sessions_dir = {claude_dir:?}
max_sessions = 64
skip_busy = false
"#,
            bin = mock_bin.to_string_lossy(),
        );

        let mut all_agents = Vec::new();
        for i in 0..5 {
            let sid = format!("static-sess-{i:02}");
            all_agents.push(format!("macbook:claude:{sid}"));
            toml_buf.push_str(&format!(
                "\n[sessions.{sid}]\nenabled = true\nharness = \"claude\"\nbackend = \"claude_cli\"\ncwd = {:?}\ntrusted_sender_hosts = [\"workstation\"]\nallowed_performatives = [\"REQUEST\"]\n",
                work_dir
            ));
        }
        let pid = std::process::id();
        for i in 0..62 {
            let sid = format!("disc-sess-{i:02}");
            all_agents.push(format!("macbook:claude:{sid}"));
            let payload = serde_json::json!({
                "pid": pid,
                "sessionId": sid,
                "cwd": work_dir,
                "kind": "interactive",
                "status": "idle",
                "updatedAt": 1_797_000_000_000i64 + i as i64,
            });
            std::fs::write(claude_dir.join(format!("{i:02}.json")), payload.to_string()).unwrap();
        }

        let policy_path = root.join("wake.toml");
        let state_path = root.join("wake-state.json");
        aim_fs::write_private_atomic(&policy_path, toml_buf.as_bytes(), true).unwrap();

        // Cycle 1: 67 targets (> LEGACY_MAX_MULTI_INBOX_AGENTS = 64, <= MAX_MULTI_INBOX_AGENTS = 256) bootstrap across multi-inbox.
        let run1 = wake_command(&aim_bin, root)
            .args(["wake", "--once", "--policy"])
            .arg(&policy_path)
            .arg("--state")
            .arg(&state_path)
            .env("AIM_CONFIG", &isolated_cfg)
            .env("AIM_URL", base_url.as_str())
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .env("AIM_WAKE_MOCK_LOG", &log_file)
            .output()
            .unwrap();
        assert!(
            run1.status.success(),
            "chunked bootstrap failed: {}",
            String::from_utf8_lossy(&run1.stderr)
        );
        let run1_json: serde_json::Value = serde_json::from_slice(&run1.stdout).unwrap();
        assert_eq!(run1_json["registered"], 67, "run1={run1_json}");

        // Send messages targeting both chunk 0 and chunk 1.
        let first_agent = all_agents.first().unwrap().clone();
        let last_agent = "macbook:claude:disc-sess-00".to_string();
        for (target_agent, body) in [
            (first_agent.clone(), "chunk-zero-wake"),
            (last_agent.clone(), "chunk-one-wake"),
        ] {
            wks.send(&SendRequest {
                agent: "codex:coord".into(),
                to: vec![target_agent],
                performative: Performative::Request,
                thread: None,
                reply_to: None,
                body: body.into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: Some(300),
                lease_secs: None,
                task_category: Some("platform-verification".into()),
                not_before_ms: None,
            })
            .unwrap();
        }

        let run2 = wake_command(&aim_bin, root)
            .args(["wake", "--once", "--policy"])
            .arg(&policy_path)
            .arg("--state")
            .arg(&state_path)
            .env("AIM_CONFIG", &isolated_cfg)
            .env("AIM_URL", base_url.as_str())
            .env("AIM_CA_CERT", &ca_cert)
            .env("AIM_KEY_FILE", &mac_key)
            .env("AIM_WAKE_MOCK_LOG", &log_file)
            .output()
            .unwrap();
        assert!(run2.status.success());
        let run2_json: serde_json::Value = serde_json::from_slice(&run2.stdout).unwrap();
        assert_eq!(run2_json["dispatched"], 2, "run2={run2_json}");

        let raw_log = std::fs::read_to_string(&log_file).unwrap();
        assert_eq!(raw_log.lines().count(), 2);

        let rows: Vec<serde_json::Value> = raw_log
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        for (target, body) in [
            ("static-sess-00", "chunk-zero-wake"),
            ("disc-sess-00", "chunk-one-wake"),
        ] {
            assert!(rows
                .iter()
                .any(|r| r["args"][1] == target && r["stdin"].as_str().unwrap().contains(body)));
        }
        assert_eq!(run2_json["succeeded"], 2);
        for (i, fail) in [false, true].into_iter().enumerate() {
            let body = format!("chunk-one-only-{i}");
            let sent = wks
                .send(&SendRequest {
                    agent: "codex:coord".into(),
                    to: vec![last_agent.clone()],
                    performative: Performative::Request,
                    thread: None,
                    reply_to: None,
                    body: body.clone(),
                    payload: None,
                    idempotency_key: None,
                    expires_in_secs: Some(300),
                    lease_secs: None,
                    task_category: Some("platform-verification".into()),
                    not_before_ms: None,
                })
                .unwrap();
            controls
                .fail_chunk_zero
                .store(fail, std::sync::atomic::Ordering::SeqCst);
            let result = wake_command(&aim_bin, root)
                .args(["wake", "--once", "--policy"])
                .arg(&policy_path)
                .arg("--state")
                .arg(&state_path)
                .env("AIM_CONFIG", &isolated_cfg)
                .env("AIM_URL", base_url.as_str())
                .env("AIM_CA_CERT", &ca_cert)
                .env("AIM_KEY_FILE", &mac_key)
                .env("AIM_WAKE_MOCK_LOG", &log_file)
                .output()
                .unwrap();
            assert!(result.status.success());
            let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(report["succeeded"], 1);
            assert_eq!(report["errors"].as_array().unwrap().is_empty(), !fail);
            let state: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
            assert_eq!(state["agents"]["claude:disc-sess-00"]["cursor"], sent.seq);
            assert_eq!(
                state["agents"]["claude:static-sess-00"]["cursor"],
                sent.seq - u64::from(fail)
            );
            let log = std::fs::read_to_string(&log_file).unwrap();
            let last: serde_json::Value =
                serde_json::from_str(log.lines().next_back().unwrap()).unwrap();
            assert_eq!(last["args"][1], "disc-sess-00");
            assert!(last["stdin"].as_str().unwrap().contains(&body));
            assert_eq!(log.lines().count(), 3 + i);
        }
    };
    tokio::task::spawn_blocking(scenario).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn wake_single_chunk_outstanding_long_poll_signals_and_active_dispatch() {
    use std::process::Child;
    struct Watchdog(Child);
    impl Drop for Watchdog {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    for (signal, active) in [("-TERM", false), ("-INT", false), ("-TERM", true)] {
        let control = WakeControls::default();
        let h = start_controlled_harness(vec![], |_| {}, Some(control.clone())).await;
        let sender = h.client_for(&h.wks_key);
        let scenario = move || {
            let dir = TempDir::new().unwrap();
            let root = dir.path();
            let mock = compile_mock_cli(root);
            let config = root.join("wake.toml");
            let state = root.join("state.json");
            let session = root.join("session.json");
            let set_status = |status: &str| {
                std::fs::write(&session,serde_json::json!({"pid":std::process::id(),"sessionId":"one","cwd":root,"kind":"interactive","status":status}).to_string()).unwrap();
            };
            set_status("idle");
            let toml = format!(
                r#"
enabled=true
claude_bin={mock:?}
pass_env=["AIM_WAKE_MOCK_LOG"]
[discovery]
enabled=true
trusted_sender_hosts=["workstation"]
allowed_performatives=["REQUEST"]
refresh_secs=60
[discovery.claude]
enabled=true
sessions_dir={root:?}
skip_busy=true
"#
            );
            aim_fs::write_private_atomic(&config, toml.as_bytes(), false).unwrap();
            let mut daemon = Watchdog(
                wake_command(&aim_binary(), root)
                    .args(["wake", "--wait", "25", "--policy"])
                    .arg(&config)
                    .arg("--state")
                    .arg(&state)
                    .env("AIM_URL", h.base_url.as_str())
                    .env("AIM_CONFIG", h.isolated_config())
                    .env("AIM_KEY_FILE", &h.mac_key)
                    .env("AIM_CA_CERT", &h.ca_cert)
                    .env("AIM_WAKE_MOCK_LOG", root.join("dispatches"))
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
            let deadline = Instant::now() + Duration::from_secs(15);
            while control.waiters.get().unwrap().active_for("macbook") != 1 {
                assert!(
                    Instant::now() < deadline && daemon.0.try_wait().unwrap().is_none(),
                    "no outstanding server poll"
                );
                std::thread::sleep(Duration::from_millis(15));
            }
            let mut running = None;
            if active {
                // Change live status after the server has entered the long poll.
                set_status("busy");
                let sent = sender
                    .send(&SendRequest {
                        agent: "codex:lead".into(),
                        to: vec!["macbook:claude:one".into()],
                        performative: Performative::Request,
                        thread: None,
                        reply_to: None,
                        body: "hold-active-dispatch".into(),
                        payload: None,
                        idempotency_key: None,
                        expires_in_secs: Some(300),
                        lease_secs: None,
                        task_category: Some("verification".into()),
                        not_before_ms: None,
                    })
                    .unwrap();
                std::thread::sleep(Duration::from_millis(500));
                assert!(!root.join("running.pid").exists());
                let st: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
                assert!(st["agents"]["claude:one"]["cursor"].as_u64().unwrap() < sent.seq);
                set_status("idle");
                while running.is_none() {
                    assert!(Instant::now() < deadline, "dispatch did not start");
                    running = std::fs::read_to_string(root.join("running.pid"))
                        .ok()
                        .and_then(|v| v.parse::<u32>().ok());
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            assert!(Command::new("kill")
                .args([signal, &daemon.0.id().to_string()])
                .status()
                .unwrap()
                .success());
            let stop = Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(exit) = daemon.0.try_wait().unwrap() {
                    assert!(exit.success());
                    break;
                }
                assert!(Instant::now() < stop, "shutdown exceeded watchdog");
                std::thread::sleep(Duration::from_millis(20));
            }
            if let Some(pid) = running {
                assert!(!Command::new("kill")
                    .args(["-0", &pid.to_string()])
                    .stderr(Stdio::null())
                    .status()
                    .unwrap()
                    .success());
                assert!(std::fs::read_to_string(&state)
                    .unwrap()
                    .contains("uncertain"));
            }
        };
        tokio::task::spawn_blocking(scenario).await.unwrap();
    }
}

#[tokio::test]
async fn wake_failed_registration_blocks_saved_and_fresh_requests() {
    let control = WakeControls::default();
    let h = start_controlled_harness(vec![], |_| {}, Some(control.clone())).await;
    let sender = h.client_for(&h.wks_key);
    let scenario = move || {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let mock = compile_mock_cli(root);
        let session = root.join("one.json");
        std::fs::write(session,serde_json::json!({"sessionId":"one","kind":"interactive","status":"idle","cwd":root,"pid":std::process::id()}).to_string()).unwrap();
        let config = root.join("wake.toml");
        let state = root.join("state.json");
        let toml = format!(
            r#"
enabled=true
claude_bin={mock:?}
pass_env=["AIM_WAKE_MOCK_LOG"]
[discovery]
enabled=true
trusted_sender_hosts=["workstation"]
allowed_performatives=["REQUEST"]
max_schedule_delay_secs=60
[discovery.claude]
enabled=true
sessions_dir={root:?}
"#
        );
        aim_fs::write_private_atomic(&config, toml.as_bytes(), false).unwrap();
        let run = || {
            let out = wake_command(&aim_binary(), root)
                .args(["wake", "--once", "--policy"])
                .arg(&config)
                .arg("--state")
                .arg(&state)
                .env("AIM_URL", h.base_url.as_str())
                .env("AIM_CONFIG", h.isolated_config())
                .env("AIM_KEY_FILE", &h.mac_key)
                .env("AIM_CA_CERT", &h.ca_cert)
                .env("AIM_WAKE_MOCK_LOG", root.join("dispatches"))
                .output()
                .unwrap();
            assert!(out.status.success());
            serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
        };
        assert_eq!(run()["registered"], 1);
        let now = aim_server::store::now_ms();
        let mut saved = aim::wake::state::WakeState::load_readonly(&state).unwrap();
        let st = saved.agent_mut("claude:one");
        st.defer_message(
            now - 1,
            aim_proto::wire::Message {
                seq: 100,
                msg_id: "scheduled".into(),
                sender: "workstation:codex:lead".into(),
                to: vec!["macbook:claude:one".into()],
                thread: "schedule".into(),
                created_ms: now - 1000,
                expires_ms: now + 60_000,
                performative: Performative::Request,
                reply_to: None,
                body: "already due".into(),
                not_before_ms: Some(now - 1),
                assigned_group: None,
                assigned_role: None,
                task_category: Some("verification".into()),
                payload: None,
            },
        )
        .unwrap();
        saved.save(&state).unwrap();
        sender
            .send(&SendRequest {
                agent: "codex:lead".into(),
                to: vec!["macbook:claude:one".into()],
                performative: Performative::Request,
                thread: None,
                reply_to: None,
                body: "fresh".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: Some(300),
                lease_secs: None,
                task_category: Some("verification".into()),
                not_before_ms: None,
            })
            .unwrap();
        control
            .deny_presence
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let rejected = run();
        assert_eq!(rejected["registered"], 0);
        assert_eq!(rejected["dispatched"], 0);
        assert!(!root.join("dispatches").exists());
        let restored = aim::wake::state::WakeState::load_readonly(&state).unwrap();
        assert_eq!(restored.agents["claude:one"].deferred.len(), 1);
        assert_eq!(restored.agents["claude:one"].cursor, Some(0));
    };
    tokio::task::spawn_blocking(scenario).await.unwrap();
}

#[test]
fn metadata_mock_works_in_clean_environment_and_rejects_failures() {
    let home = TempDir::new().unwrap();
    let mock = compile_mock_cli(home.path());
    for (id, depth) in [("root", 0), ("subagent", 1)] {
        let out = wake_command(&mock, home.path())
            .args(["get-conversation-metadata", id])
            .output()
            .unwrap();
        assert!(out.status.success());
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            json["response"]["conversationMetadata"]["metadata"]["nestingDepth"],
            depth
        );
    }
    assert!(!wake_command(&mock, home.path())
        .args(["get-conversation-metadata", "fail"])
        .status()
        .unwrap()
        .success());
}

const WAKE_HOSTS: [&str; 3] = ["host-a", "host-b", "host-c"];
const WAKE_TARGETS: [&str; 4] = ["agy:desk", "claude:delegate", "agy:root", "claude:idle"];

fn setup_wake_peer(root: &Path, mock: &Path, legacy: bool) {
    let conversations = root.join(".gemini/antigravity/conversations");
    let annotations = root.join(".gemini/antigravity/annotations");
    let sessions = root.join(".claude/sessions");
    for path in [&conversations, &annotations, &sessions] {
        std::fs::create_dir_all(path).unwrap();
    }
    for id in ["root", "static-root"] {
        std::fs::write(conversations.join(format!("{id}.db")), b"db").unwrap();
        std::fs::write(annotations.join(format!("{id}.pbtxt")), b"title: private").unwrap();
    }
    std::fs::write(sessions.join("idle.json"), serde_json::json!({
        "pid":std::process::id(),"sessionId":"idle","cwd":root,"kind":"interactive","status":"idle"
    }).to_string()).unwrap();
    let policy_toml = format!(
        r#"
enabled = true
agentapi_bin = {mock:?}
claude_bin = {mock:?}
pass_env = ["AIM_WAKE_MOCK_LOG"]

[sessions.desk]
enabled = true
harness = "agy"
backend = "agentapi"
target_id = "static-root"
trusted_sender_hosts = ["host-a", "host-b", "host-c"]
allowed_performatives = ["REQUEST", "REQUEST_VERIFY"]
allowed_task_categories = ["delegation"]
allow_broadcast = false
ack_on_dispatch = false

[spawners.delegate]
enabled = true
harness = "claude"
backend = "claude_cli"
cwd = {root:?}
trusted_sender_hosts = ["host-a", "host-b", "host-c"]
allowed_performatives = ["REQUEST", "REQUEST_VERIFY"]
allowed_task_categories = ["delegation"]
require_group = false
allow_broadcast = false
max_concurrent = 1
ack_on_dispatch = false

[discovery]
enabled = true
trusted_sender_hosts = ["host-a", "host-b", "host-c"]
allowed_performatives = ["REQUEST", "REQUEST_VERIFY"]
allowed_task_categories = ["delegation"]
allow_broadcast = false
allow_legacy_registered_wake = {legacy}
share_titles = false
log_working_dirs = false
ack_on_dispatch = false

[discovery.agy]
enabled = true
backend = "agentapi"

[discovery.claude]
enabled = true
skip_busy = true
"#
    );
    aim_fs::write_private_atomic(&root.join("wake.toml"), policy_toml.as_bytes(), true).unwrap();
    aim_fs::write_private_atomic(
        &root.join("config.toml"),
        b"trusted_hosts = [\"host-a\", \"host-b\", \"host-c\"]\n",
        true,
    )
    .unwrap();
}

fn run_wake_peer(h: &Harness, key: &Path, root: &Path) -> serde_json::Value {
    let out = wake_command(&aim_binary(), root)
        .args(["wake", "--once", "--policy"])
        .arg(root.join("wake.toml"))
        .arg("--state")
        .arg(root.join("wake-state.json"))
        .env("AIM_CONFIG", root.join("config.toml"))
        .env("AIM_KEY_FILE", key)
        .env("AIM_CA_CERT", &h.ca_cert)
        .env("AIM_URL", h.base_url.as_str())
        .env("AIM_WAKE_MOCK_LOG", root.join("dispatches.jsonl"))
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn send_delegation(client: &AimClient, recipient: &str, target: &str, sender: &str, body: &str) {
    client
        .send(&SendRequest {
            agent: sender.into(),
            to: vec![format!("{recipient}:{target}")],
            performative: if target.starts_with("agy:") {
                Performative::Request
            } else {
                Performative::RequestVerify
            },
            thread: None,
            reply_to: None,
            body: body.into(),
            payload: None,
            idempotency_key: None,
            expires_in_secs: Some(300),
            lease_secs: None,
            task_category: Some("delegation".into()),
            not_before_ms: None,
        })
        .unwrap();
}

fn configure_wake_cluster(cfg: &mut ServerConfig) {
    use aim_server::config::{ClusterConfig, VisibilityMode};
    for (key, host) in cfg.keys.iter_mut().zip(WAKE_HOSTS) {
        key.host = host.into();
    }
    let mut caps = aim::config::default_os_caps();
    caps.extend(["wake".to_owned(), "auto_spawn".to_owned()]);
    cfg.visibility_acl.mode = VisibilityMode::Enforced;
    cfg.visibility_acl.clusters = vec![ClusterConfig {
        name: "peers".into(),
        hosts: WAKE_HOSTS.map(str::to_owned).into(),
        allowed_repos: vec![],
        allowed_caps: caps,
        allowed_harnesses: vec!["agy".into(), "claude".into()],
        share_status: true,
        allow_broadcast: false,
    }];
}

#[tokio::test]
async fn wake_three_hosts_delegate_both_ways_using_the_documented_policy() {
    let hub = start_harness_with(vec![], configure_wake_cluster).await;
    let scenario = move || {
        let dir = TempDir::new().unwrap();
        let mock = compile_mock_cli(dir.path());
        let keys = [&hub.mac_key, &hub.wks_key, &hub.win_key];
        let roots = WAKE_HOSTS.map(|host| dir.path().join(host));
        for (root, key) in roots.iter().zip(keys) {
            setup_wake_peer(root, &mock, false);
            let report = run_wake_peer(&hub, key, root);
            assert_eq!(report["registered"], 4, "{report}");
            assert_eq!(report["dispatched"], 0);
        }
        for offset in 1..=2 {
            for (dst, host) in WAKE_HOSTS.iter().enumerate() {
                let src = (dst + offset) % 3;
                let sender = hub.client_for(keys[src]);
                let from = if offset == 1 {
                    "agy:root"
                } else {
                    "claude:idle"
                };
                for target in WAKE_TARGETS {
                    let body = format!("delegate {} to {host} for {target}", WAKE_HOSTS[src]);
                    send_delegation(&sender, host, target, from, &body);
                }
                let report = run_wake_peer(&hub, keys[dst], &roots[dst]);
                assert_eq!(report["succeeded"], 4, "{report}");
                assert!(report["errors"].as_array().unwrap().is_empty());
                let log = std::fs::read_to_string(roots[dst].join("dispatches.jsonl")).unwrap();
                assert_eq!(log.lines().count(), 4 * offset);
                for target in WAKE_TARGETS {
                    let body = format!("delegate {} to {host} for {target}", WAKE_HOSTS[src]);
                    assert_eq!(
                        log.lines()
                            .filter(|line| line.contains(&body)
                                && line.contains(&format!("sender={}:{from}", WAKE_HOSTS[src]))
                                && line.contains("trust=trusted_host"))
                            .count(),
                        1
                    );
                }
                assert!(!log.contains("dangerously-skip-permissions"));
            }
        }
    };
    tokio::task::spawn_blocking(scenario).await.unwrap();
}

#[tokio::test]
async fn wake_legacy_hub_preserves_static_delivery_without_clobbering_interactive_clients() {
    use std::sync::atomic::Ordering;
    let flags = WakeControls::default();
    flags.legacy_code.store(404, Ordering::SeqCst);
    let hub = start_controlled_harness(vec![], configure_wake_cluster, Some(flags.clone())).await;
    let scenario = move || {
        let dir = TempDir::new().unwrap();
        let mock = compile_mock_cli(dir.path());
        let root = dir.path().join("local");
        setup_wake_peer(&root, &mock, false);
        let local = hub.client_for(&hub.mac_key);
        let remote = hub.client_for(&hub.wks_key);
        for id in ["agy:root", "claude:idle"] {
            local
                .register(&RegisterRequest {
                    agent: id.into(),
                    note: Some("interactive note".into()),
                    caps: if id == "agy:root" {
                        vec!["wake".into()]
                    } else {
                        vec![]
                    },
                    ..Default::default()
                })
                .unwrap();
        }
        let run = || run_wake_peer(&hub, &hub.mac_key, &root);
        let first = run();
        assert_eq!(first["wake_presence_supported"], false);
        assert_eq!(first["multi_inbox_supported"], false);
        assert_eq!(first["registered"], 2);
        assert_eq!(first["discovery_unavailable"].as_array().unwrap().len(), 2);
        assert_eq!(flags.presence_calls.load(Ordering::SeqCst), 1);
        setup_wake_peer(&root, &mock, true);
        flags.legacy_code.store(405, Ordering::SeqCst);
        let second = run();
        assert_eq!(second["legacy_registered"], 1, "{second}");
        assert_eq!(second["discovery_unavailable"][0], "claude:idle");
        for target in WAKE_TARGETS {
            send_delegation(
                &remote,
                WAKE_HOSTS[0],
                target,
                "agy:lead",
                &format!("legacy {target}"),
            );
        }
        flags.legacy_code.store(501, Ordering::SeqCst);
        let delivered = run();
        assert_eq!(delivered["succeeded"], 3, "{delivered}");
        let log = std::fs::read_to_string(root.join("dispatches.jsonl")).unwrap();
        assert!(!log.contains("legacy claude:idle"));
        let status = local.status().unwrap();
        for id in [
            format!("{}:agy:root", WAKE_HOSTS[0]),
            format!("{}:claude:idle", WAKE_HOSTS[0]),
        ] {
            assert_eq!(
                status
                    .agents
                    .iter()
                    .find(|a| a.id == id)
                    .unwrap()
                    .note
                    .as_deref(),
                Some("interactive note")
            );
        }
        send_delegation(&remote, WAKE_HOSTS[0], "agy:root", "agy:lead", "denied");
        flags.deny_presence.store(true, Ordering::SeqCst);
        let denied = run();
        assert_eq!(denied["legacy_registered"], 0);
        assert_eq!(denied["dispatched"], 0);
        assert!(denied["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap().contains("403")));
    };
    tokio::task::spawn_blocking(scenario).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn sighup_failed_policy_upgrade_preserves_floor_and_allows_subsequent_pqc_reload() {
    use aim_proto::crypto::CryptoPolicy;

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let srv_bin = PathBuf::from(env!("CARGO_BIN_EXE_aim-server"));
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let ca_cert = root.join("ca.crt");
    let ca_key = root.join("ca.key");
    let srv_cert = root.join("server.crt");
    let srv_key = root.join("server.key");
    init_ca(&ca_cert, &ca_key, "AIM Floor Rollback CA", 365, false).unwrap();
    init_server_cert(
        &ca_cert,
        &ca_key,
        &srv_cert,
        &srv_key,
        &["127.0.0.1".into(), "localhost".into()],
        365,
        false,
    )
    .unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen_addr = listener.local_addr().unwrap();
    drop(listener);

    let tok1 = generate_token();
    let tok2 = generate_token();
    let cfg_path = root.join("server.toml");
    let data_dir = root.join("data");
    let key1_path = root.join("mac-v1.key");
    let key2_path = root.join("mac-v2.key");
    aim_fs::write_private_atomic(&key1_path, tok1.as_bytes(), false).unwrap();
    aim_fs::write_private_atomic(&key2_path, tok2.as_bytes(), false).unwrap();

    let pqc_toml = format!(
        "listen = \"{listen_addr}\"\ndata_dir = {:?}\ntls_cert = {:?}\ntls_key = {:?}\ncrypto_policy = \"pqc\"\n\n[[keys]]\nhost = \"macbook\"\nsha384 = \"{}\"\nenabled = true\n",
        data_dir.to_string_lossy(),
        srv_cert.to_string_lossy(),
        srv_key.to_string_lossy(),
        hash_token_sha384_hex(&tok1),
    );
    aim_fs::write_private_atomic(&cfg_path, pqc_toml.as_bytes(), false).unwrap();

    let stderr_path = root.join("server-stderr.log");
    let stderr_file = std::fs::File::create(&stderr_path).unwrap();
    let child = ChildGuard(
        Command::new(&srv_bin)
            .args(["serve", "--config", &cfg_path.display().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .unwrap(),
    );

    let url = Url::parse(&format!("https://{listen_addr}/aim")).unwrap();
    let ready = tokio::task::spawn_blocking({
        let url = url.clone();
        let ca_cert = ca_cert.clone();
        move || {
            for _ in 0..50 {
                if AimClient::health_unauth_with_policy(&url, &ca_cert, None, CryptoPolicy::Pqc, 2)
                    .is_ok()
                {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            false
        }
    })
    .await
    .unwrap();
    assert!(ready, "aim-server failed to start");

    // Attempt a SIGHUP upgrade to cnsa2-strict with missing tls_cert so TLS reload fails.
    let bad_upgrade_toml = format!(
        "listen = \"{listen_addr}\"\ndata_dir = {:?}\ntls_cert = {:?}\ntls_key = {:?}\ncrypto_policy = \"cnsa2-strict\"\n\n[[keys]]\nhost = \"macbook\"\nsha384 = \"{}\"\nenabled = true\n",
        data_dir.to_string_lossy(),
        root.join("missing-server.crt").to_string_lossy(),
        srv_key.to_string_lossy(),
        hash_token_sha384_hex(&tok1),
    );
    aim_fs::write_private_atomic(&cfg_path, bad_upgrade_toml.as_bytes(), true).unwrap();

    let pid = child.0.id().to_string();
    assert!(Command::new("kill")
        .args(["-HUP", &pid])
        .status()
        .unwrap()
        .success());

    let saw_tls_fail = tokio::task::spawn_blocking({
        let stderr_path = stderr_path.clone();
        move || {
            for _ in 0..50 {
                let text = std::fs::read_to_string(&stderr_path).unwrap_or_default();
                if text.contains("tls_reload_failed") {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            false
        }
    })
    .await
    .unwrap();
    assert!(
        saw_tls_fail,
        "expected tls_reload_failed on invalid cnsa2-strict reload"
    );

    // Floor on disk must still be "pqc" (not ratcheted to "cnsa2-strict").
    let floor_raw =
        aim_fs::read_private_string(&data_dir.join("crypto_policy.floor"), 128).unwrap();
    assert_eq!(floor_raw.trim(), "pqc");

    // Reverting to pqc + rotating key via SIGHUP must still succeed.
    let pqc_rotate_toml = format!(
        "listen = \"{listen_addr}\"\ndata_dir = {:?}\ntls_cert = {:?}\ntls_key = {:?}\ncrypto_policy = \"pqc\"\n\n[[keys]]\nhost = \"macbook\"\nsha384 = \"{}\"\nenabled = true\n",
        data_dir.to_string_lossy(),
        srv_cert.to_string_lossy(),
        srv_key.to_string_lossy(),
        hash_token_sha384_hex(&tok2),
    );
    aim_fs::write_private_atomic(&cfg_path, pqc_rotate_toml.as_bytes(), true).unwrap();
    assert!(Command::new("kill")
        .args(["-HUP", &pid])
        .status()
        .unwrap()
        .success());

    let client2 = AimClient::from_config(&ResolvedConfig {
        url,
        ca_cert,
        key_file: key2_path,
        client_cert: None,
        client_key: None,
        crypto_policy: CryptoPolicy::Pqc,
        default_agent: None,
        caps: Vec::new(),
        timeout_secs: 5,
        trusted_hosts: Vec::new(),
        trusted_agents: Vec::new(),
    })
    .unwrap();
    let rotated = tokio::task::spawn_blocking(move || {
        for _ in 0..50 {
            if client2.status().is_ok() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    })
    .await
    .unwrap();
    assert!(
        rotated,
        "subsequent pqc SIGHUP reload after failed upgrade must succeed; stderr={}",
        std::fs::read_to_string(&stderr_path).unwrap_or_default()
    );
}

#[tokio::test]
async fn claim_heartbeat_passive_inbox_and_claim_watch_end_to_end() {
    let h = start_harness().await;
    let mac = h.client_for(&h.mac_key);
    let sid = "01a2beef-1111-2222-3333-444455556666";
    let agent = format!("codex:{sid}");

    // Prepare a synthetic Codex session rollout marked active (`task_started`).
    let codex_home = h._dir.path().join("codex-home");
    let rollout_dir = codex_home
        .join("sessions")
        .join("2026")
        .join("12")
        .join("28");
    std::fs::create_dir_all(&rollout_dir).unwrap();
    let rollout = rollout_dir.join(format!("rollout-2026-12-28T00-00-00-{sid}.jsonl"));
    std::fs::write(
        &rollout,
        "{\"type\":\"event_msg\",\"payload\":{\"type\":\"task_started\"}}\n",
    )
    .unwrap();
    let watch_dir = h._dir.path().join("claim-watch-state");
    let cfg_path = h.isolated_config();
    let aim_bin = aim_binary();

    // 1. Register + claim + test passive inbox and /v1/claim/heartbeat over TLS.
    tokio::task::spawn_blocking({
        let c = mac.clone();
        let ag = agent.clone();
        move || {
            c.register(&RegisterRequest {
                agent: ag.clone(),
                repo: Some("aim".into()),
                ..Default::default()
            })
            .unwrap();
            c.claim(&ClaimRequest {
                agent: ag.clone(),
                repo: "aim".into(),
                paths: vec!["src/watch.rs".into()],
                ttl_secs: Some(300),
                note: Some("e2e watch".into()),
            })
            .unwrap();
            c.inbox_with_options(&ag, Some(0), Some(0), Some(10), None, false, true)
                .unwrap();
            let hb = c
                .claim_heartbeat(&aim_proto::wire::ClaimHeartbeatRequest {
                    agent: ag,
                    extend_ttl_secs: Some(900),
                })
                .unwrap();
            assert_eq!(hb.active_claims, 1);
            assert!(hb.min_expires_ms.is_some());
        }
    })
    .await
    .unwrap();

    // 2. Run `aim claim-watch --once` while active -> claim remains and TTL is extended.
    let bin_c = aim_bin.clone();
    let cfg_c = cfg_path.clone();
    let ag_c = agent.clone();
    let ch_c = codex_home.clone();
    let wd_c = watch_dir.clone();
    let url_c = h.base_url.to_string();
    let ca_c = h.ca_cert.clone();
    let key_c = h.mac_key.clone();
    tokio::task::spawn_blocking(move || {
        // Seed state file with AIM_CLAIM_WATCH enabled and verify active run via CLI.
        let out = Command::new(&bin_c)
            .env("AIM_CONFIG", &cfg_c)
            .env("AIM_URL", &url_c)
            .env("AIM_CA_CERT", &ca_c)
            .env("AIM_KEY_FILE", &key_c)
            .env("CODEX_HOME", &ch_c)
            .env("AIM_CLAIM_WATCH_DIR", &wd_c)
            .env("AIM_CLAIM_WATCH", "0")
            .args([
                "--agent",
                &ag_c,
                "claim",
                "--repo",
                "aim",
                "--ttl",
                "300",
                "src/watch.rs",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );

        // Now write state file using AIM_CLAIM_WATCH=1 indirectly via a normal claim? No,
        // avoid background detached child in test by seeding state file directly and running --once.
        let digest = {
            use sha2::{Digest, Sha256};
            let d = Sha256::digest(ag_c.as_bytes());
            let mut s = String::new();
            for b in &d[..16] {
                use std::fmt::Write;
                let _ = write!(s, "{b:02x}");
            }
            s
        };
        std::fs::create_dir_all(&wd_c).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        aim_fs::write_private_atomic(
            &wd_c.join(format!("{digest}.json")),
            serde_json::json!({
                "agent": ag_c,
                "last_claim_ms": now - 5_000,
                "max_expires_ms": now + 300_000,
                "stopped": false
            })
            .to_string()
            .as_bytes(),
            true,
        )
        .unwrap();

        let active_run = Command::new(&bin_c)
            .env("AIM_CONFIG", &cfg_c)
            .env("AIM_URL", &url_c)
            .env("AIM_CA_CERT", &ca_c)
            .env("AIM_KEY_FILE", &key_c)
            .env("CODEX_HOME", &ch_c)
            .env("AIM_CLAIM_WATCH_DIR", &wd_c)
            .args([
                "--agent",
                &ag_c,
                "claim-watch",
                "--once",
                "--heartbeat-secs",
                "1",
                "--extend-ttl-secs",
                "1200",
                "--abort-grace-secs",
                "0",
            ])
            .output()
            .unwrap();
        assert!(
            active_run.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&active_run.stderr)
        );
    })
    .await
    .unwrap();

    let after_active = tokio::task::spawn_blocking({
        let c = mac.clone();
        move || c.status_filtered(true)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(after_active.claims.len(), 1);
    assert_eq!(after_active.claims[0].agent_live, Some(true));
    let expected_min = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
        + 1_100_000;
    assert!(
        after_active.claims[0].expires_ms >= expected_min,
        "expected active claim-watch heartbeat to extend TTL, got {}",
        after_active.claims[0].expires_ms
    );

    // 3. Transition rollout to `turn_aborted` and run `aim claim-watch --once --abort-grace-secs 0`
    // -> claim must be released automatically.
    std::fs::write(
        &rollout,
        [
            r#"{"type":"event_msg","payload":{"type":"task_started"}}"#,
            r#"{"type":"event_msg","payload":{"type":"turn_aborted"}}"#,
            r#"{"type":"event_msg","payload":{"type":"item_completed"}}"#,
        ]
        .join("\n"),
    )
    .unwrap();

    let url_abort = h.base_url.to_string();
    let ca_abort = h.ca_cert.clone();
    let key_abort = h.mac_key.clone();
    tokio::task::spawn_blocking(move || {
        let abort_run = Command::new(&aim_bin)
            .env("AIM_CONFIG", &cfg_path)
            .env("AIM_URL", &url_abort)
            .env("AIM_CA_CERT", &ca_abort)
            .env("AIM_KEY_FILE", &key_abort)
            .env("CODEX_HOME", &codex_home)
            .env("AIM_CLAIM_WATCH_DIR", &watch_dir)
            .args([
                "--agent",
                &agent,
                "claim-watch",
                "--once",
                "--abort-grace-secs",
                "0",
            ])
            .output()
            .unwrap();
        assert!(
            abort_run.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&abort_run.stderr)
        );
    })
    .await
    .unwrap();

    let after_abort = tokio::task::spawn_blocking(move || mac.status_filtered(false))
        .await
        .unwrap()
        .unwrap();
    assert!(
        after_abort.claims.is_empty(),
        "expected claim-watch to release aborted session claim, got {:?}",
        after_abort.claims
    );
}
