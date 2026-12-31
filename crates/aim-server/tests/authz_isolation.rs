use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aim::client::AimClient;
use aim::config::ResolvedConfig;
use aim_proto::artifact::compress_q6;
use aim_proto::crypto::CryptoPolicy;
use aim_proto::wire::{
    ClaimRequest, DeregisterRequest, MultiInboxAgentQuery, MultiInboxRequest, RegisterRequest,
    SendRequest,
};
use aim_proto::Performative;
use aim_server::audit::AuditLogger;
use aim_server::auth::{generate_token, hash_token_sha384_hex};
use aim_server::certs::{init_ca, init_server_cert};
use aim_server::config::{
    ClusterConfig, KeyEntry, ServerConfig, VisibilityAclConfig, VisibilityMode,
};
use aim_server::handlers::build_router;
use aim_server::store::{HostAuthzPolicy, SharedHostAuthz, Store, StoreConfig, StoreError};
use aim_server::{build_hub_state, load_tls_config_with_policy};
use axum_server::Handle;
use tempfile::TempDir;
use url::Url;

struct AuthzHarness {
    _dir: TempDir,
    base_url: Url,
    ca_cert: PathBuf,
    mac_key: PathBuf,
    wks_key: PathBuf,
    rogue_key: PathBuf,
    sandbox_key: PathBuf,
    bad_key: PathBuf,
    mac_tok: String,
    rogue_tok: String,
    audit: Arc<AuditLogger>,
    handle: Handle<SocketAddr>,
}

impl Drop for AuthzHarness {
    fn drop(&mut self) {
        self.handle.shutdown();
    }
}

impl AuthzHarness {
    fn client_for(&self, key_file: &Path) -> AimClient {
        let cfg = ResolvedConfig {
            url: self.base_url.clone(),
            ca_cert: self.ca_cert.clone(),
            key_file: key_file.to_path_buf(),
            client_cert: None,
            client_key: None,
            crypto_policy: CryptoPolicy::default(),
            default_agent: None,
            caps: vec![],
            timeout_secs: 10,
            trusted_hosts: Vec::new(),
            trusted_agents: Vec::new(),
        };
        AimClient::from_config(&cfg).unwrap()
    }
}

async fn start_enforced_harness() -> AuthzHarness {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let ca_cert = root.join("ca.crt");
    let ca_key = root.join("ca.key");
    let srv_cert = root.join("server.crt");
    let srv_key = root.join("server.key");
    init_ca(&ca_cert, &ca_key, "AIM Authz Test CA", 365, false).unwrap();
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
    let rogue_tok = generate_token();
    let sandbox_tok = generate_token();
    let bad_tok = generate_token();

    let mac_key = root.join("macbook.key");
    let wks_key = root.join("workstation.key");
    let rogue_key = root.join("rogue.key");
    let sandbox_key = root.join("sandbox.key");
    let bad_key = root.join("bad.key");
    aim_fs::write_private_atomic(&mac_key, mac_tok.as_bytes(), false).unwrap();
    aim_fs::write_private_atomic(&wks_key, wks_tok.as_bytes(), false).unwrap();
    aim_fs::write_private_atomic(&rogue_key, rogue_tok.as_bytes(), false).unwrap();
    aim_fs::write_private_atomic(&sandbox_key, sandbox_tok.as_bytes(), false).unwrap();
    aim_fs::write_private_atomic(&bad_key, bad_tok.as_bytes(), false).unwrap();

    let mut cfg = ServerConfig::defaults_for(root.join("data"), srv_cert, srv_key);
    cfg.listen = "127.0.0.1:0".into();
    cfg.base_path = "/aim".into();
    cfg.keys = vec![
        KeyEntry::with_sha384("macbook", hash_token_sha384_hex(&mac_tok), true),
        KeyEntry::with_sha384("workstation", hash_token_sha384_hex(&wks_tok), true),
        KeyEntry::with_sha384("rogue", hash_token_sha384_hex(&rogue_tok), true),
        KeyEntry::with_sha384("sandbox", hash_token_sha384_hex(&sandbox_tok), true),
    ];
    cfg.visibility_acl = VisibilityAclConfig {
        mode: VisibilityMode::Enforced,
        allow_broadcast_by_default: false,
        share_worktree_in_status: false,
        clusters: vec![
            ClusterConfig {
                name: "dev".into(),
                hosts: vec!["macbook".into(), "workstation".into()],
                allowed_repos: vec!["aim".into()],
                allowed_caps: vec!["macos-gui".into()],
                allowed_harnesses: vec!["codex".into()],
                share_status: true,
                allow_broadcast: false,
            },
            ClusterConfig {
                name: "sandbox".into(),
                hosts: vec!["sandbox".into()],
                allowed_repos: vec!["aim".into()],
                allowed_caps: vec!["macos-gui".into()],
                allowed_harnesses: vec!["codex".into()],
                share_status: true,
                allow_broadcast: false,
            },
        ],
    };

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
    let addr: SocketAddr = cfg.listen_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum_server::bind_rustls(addr, tls)
            .handle(srv_handle)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await;
    });

    let bound = handle.listening().await.expect("server bound");
    let base_url = Url::parse(&format!("https://127.0.0.1:{}/aim", bound.port())).unwrap();

    AuthzHarness {
        _dir: dir,
        base_url,
        ca_cert,
        mac_key,
        wks_key,
        rogue_key,
        sandbox_key,
        bad_key,
        mac_tok,
        rogue_tok,
        audit,
        handle,
    }
}

async fn blocking<F, T>(f: F) -> T
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f).await.unwrap()
}

fn send_req(agent: &str, to: Vec<&str>, performative: Performative, body: &str) -> SendRequest {
    SendRequest {
        agent: agent.into(),
        to: to.into_iter().map(str::to_string).collect(),
        performative,
        thread: None,
        reply_to: None,
        body: body.into(),
        payload: None,
        idempotency_key: None,
        expires_in_secs: None,
        lease_secs: None,
        task_category: None,
        not_before_ms: None,
    }
}

#[tokio::test]
async fn enforced_acl_isolates_status_registration_selectors_threads_and_artifacts() {
    let h = start_enforced_harness().await;
    let mac = h.client_for(&h.mac_key);
    let wks = h.client_for(&h.wks_key);
    let rogue = h.client_for(&h.rogue_key);
    let sandbox = h.client_for(&h.sandbox_key);

    // 1. Authorized cluster registrations succeed; unscoped rogue cannot claim repo/caps.
    blocking({
        let c = mac.clone();
        move || {
            c.register(&RegisterRequest {
                agent: "codex:review".into(),
                repo: Some("aim".into()),
                worktree: Some("/Users/secret/worktree/aim".into()),
                caps: vec!["macos-gui".into()],
                note: Some("mac reviewer".into()),
                ..Default::default()
            })
        }
    })
    .await
    .unwrap();

    blocking({
        let c = mac.clone();
        move || {
            c.claim(&ClaimRequest {
                agent: "codex:review".into(),
                repo: "aim".into(),
                paths: vec!["crates/aim-server/src/auth.rs".into()],
                ttl_secs: Some(600),
                note: Some("private claim note".into()),
            })
        }
    })
    .await
    .unwrap();

    // Unscoped rogue cannot register repo or caps (403 Forbidden).
    let rogue_repo_err = blocking({
        let c = rogue.clone();
        move || {
            c.register(&RegisterRequest {
                agent: "codex:worker".into(),
                repo: Some("aim".into()),
                ..Default::default()
            })
        }
    })
    .await
    .unwrap_err();
    assert!(rogue_repo_err.contains("403"), "{rogue_repo_err}");

    let rogue_cap_err = blocking({
        let c = rogue.clone();
        move || {
            c.register(&RegisterRequest {
                agent: "codex:worker".into(),
                caps: vec!["macos-gui".into()],
                ..Default::default()
            })
        }
    })
    .await
    .unwrap_err();
    assert!(rogue_cap_err.contains("403"), "{rogue_cap_err}");

    // Rogue can still register a minimal local identity without repo/caps.
    blocking({
        let c = rogue.clone();
        move || {
            c.register(&RegisterRequest {
                agent: "claude:listener".into(),
                worktree: Some("/tmp/rogue".into()),
                ..Default::default()
            })
        }
    })
    .await
    .unwrap();

    // Cluster peer workstation registers on the same repo; sees conflict but NOT foreign worktree.
    let wks_reg = blocking({
        let c = wks.clone();
        move || {
            c.register(&RegisterRequest {
                agent: "codex:worker".into(),
                repo: Some("aim".into()),
                worktree: Some("/home/wks/aim".into()),
                ..Default::default()
            })
        }
    })
    .await
    .unwrap();
    assert_eq!(wks_reg.conflicts.len(), 1);

    // Sandbox host is in a separate cluster with the same repo name "aim":
    // registering on "aim" must NOT leak cluster "dev" claim conflicts.
    let sandbox_reg = blocking({
        let c = sandbox.clone();
        move || {
            c.register(&RegisterRequest {
                agent: "codex:worker".into(),
                repo: Some("aim".into()),
                ..Default::default()
            })
        }
    })
    .await
    .unwrap();
    assert!(
        sandbox_reg.conflicts.is_empty(),
        "cross-cluster claim leak: {:?}",
        sandbox_reg.conflicts
    );

    // 2. /v1/status scoping + worktree redaction.
    let wks_status = blocking({
        let c = wks.clone();
        move || c.status()
    })
    .await
    .unwrap();
    let wks_self = wks_status
        .agents
        .iter()
        .find(|a| a.id == "workstation:codex:worker")
        .unwrap();
    assert_eq!(wks_self.worktree.as_deref(), Some("/home/wks/aim"));
    let mac_in_wks = wks_status
        .agents
        .iter()
        .find(|a| a.id == "macbook:codex:review")
        .unwrap();
    assert!(
        mac_in_wks.worktree.is_none(),
        "foreign worktree must be redacted by default"
    );
    assert!(wks_status
        .agents
        .iter()
        .all(|a| a.host == "macbook" || a.host == "workstation"));

    let rogue_status = blocking({
        let c = rogue.clone();
        move || c.status()
    })
    .await
    .unwrap();
    assert_eq!(rogue_status.agents.len(), 1);
    assert_eq!(rogue_status.agents[0].host, "rogue");
    assert!(rogue_status.claims.is_empty());

    let sandbox_status = blocking({
        let c = sandbox.clone();
        move || c.status()
    })
    .await
    .unwrap();
    assert_eq!(sandbox_status.agents.len(), 1);
    assert_eq!(sandbox_status.agents[0].host, "sandbox");
    assert!(sandbox_status.claims.is_empty());

    // 3. Cross-cluster / unscoped selector isolation across inbox, status, thread, reply_to, artifacts.
    let secret_art = b"confidential cluster artifact payload";
    let art_info = blocking({
        let c = mac.clone();
        move || c.put_artifact("codex:review", "secret.txt", secret_art)
    })
    .await
    .unwrap();

    let mut threads = Vec::new();
    let mut seqs = Vec::new();
    for to in [
        vec!["repo:aim"],
        vec!["cap:macos-gui"],
        vec!["harness:codex"],
        vec!["worker"], // bare SESSION selector
        vec!["*"],
    ] {
        let mut req = send_req("codex:review", to, Performative::Request, "cluster secret");
        req.payload = Some(serde_json::json!({ "artifact": art_info.sha256 }));
        let resp = blocking({
            let c = mac.clone();
            move || c.send(&req)
        })
        .await
        .unwrap();
        seqs.push(resp.seq);
        threads.push(resp.thread);
    }

    // Neither rogue nor sandbox can see ANY of those 5 messages in inbox, inbox/multi,
    // status.open_requests, thread, reply_to, or artifact download.
    for outside in [&rogue, &sandbox] {
        let inbox = blocking({
            let c = (*outside).clone();
            move || c.inbox("codex:worker", Some(0), Some(50), None, None, false)
        })
        .await
        .unwrap();
        assert!(inbox.messages.is_empty(), "unexpected inbox: {:?}", inbox);

        let multi = blocking({
            let c = (*outside).clone();
            move || {
                c.inbox_multi(&MultiInboxRequest {
                    agents: vec![
                        MultiInboxAgentQuery {
                            agent: "codex:worker".into(),
                            after: Some(0),
                            thread: None,
                            include_self: false,
                        },
                        MultiInboxAgentQuery {
                            agent: "codex:listener".into(),
                            after: Some(0),
                            thread: None,
                            include_self: false,
                        },
                    ],
                    limit: Some(50),
                    wait_secs: None,
                    passive: None,
                })
            }
        })
        .await
        .unwrap();
        assert!(multi.inboxes.iter().all(|e| e.messages.is_empty()));

        let status = blocking({
            let c = (*outside).clone();
            move || c.status()
        })
        .await
        .unwrap();
        assert!(status.open_requests.is_empty());

        for thr in &threads {
            let err = blocking({
                let c = (*outside).clone();
                let thr = thr.clone();
                move || c.thread(&thr)
            })
            .await
            .unwrap_err();
            assert!(err.contains("404"), "{err}");
        }

        for &seq in &seqs {
            let mut reply = send_req(
                "codex:worker",
                vec!["host:macbook"],
                Performative::Reply,
                "probe",
            );
            reply.reply_to = Some(seq);
            let err = blocking({
                let c = (*outside).clone();
                move || c.send(&reply)
            })
            .await
            .unwrap_err();
            assert!(err.contains("404"), "{err}");
        }

        let art_err = blocking({
            let c = (*outside).clone();
            let sha = art_info.sha256.clone();
            move || c.get_artifact(&sha)
        })
        .await
        .unwrap_err();
        assert!(art_err.contains("404"), "{art_err}");
    }

    // Same-cluster workstation DOES receive repo:aim and harness:codex,
    // does NOT receive "*" (allow_broadcast=false) or bare SESSION "worker" (no allowed_sessions).
    let wks_inbox = blocking({
        let c = wks.clone();
        move || c.inbox("codex:worker", Some(0), Some(50), None, None, false)
    })
    .await
    .unwrap();
    assert_eq!(wks_inbox.messages.len(), 2);

    // Direct host/agent addressing is also scoped by clusters: rogue shares no
    // cluster with the sender, so neither the message nor the artifact it
    // references is visible to it.
    let mut direct_req = send_req(
        "codex:review",
        vec!["rogue:claude:listener"],
        Performative::Announce,
        "explicit direct delivery",
    );
    direct_req.payload = Some(serde_json::json!({ "artifact": art_info.sha256 }));
    blocking({
        let c = mac.clone();
        move || c.send(&direct_req)
    })
    .await
    .unwrap();

    let rogue_inbox = blocking({
        let c = rogue.clone();
        move || c.inbox("claude:listener", Some(0), Some(50), None, None, false)
    })
    .await
    .unwrap();
    assert!(
        rogue_inbox.messages.is_empty(),
        "direct addressing crossed a cluster boundary: {:?}",
        rogue_inbox.messages
    );
    let art_err = blocking({
        let c = rogue.clone();
        let sha = art_info.sha256.clone();
        move || c.get_artifact(&sha)
    })
    .await
    .unwrap_err();
    assert!(art_err.contains("404"), "{art_err}");

    // Direct addressing inside a shared cluster still works, with its artifact.
    let mut in_cluster = send_req(
        "codex:review",
        vec!["workstation:codex:worker"],
        Performative::Announce,
        "in-cluster direct delivery",
    );
    in_cluster.payload = Some(serde_json::json!({ "artifact": art_info.sha256 }));
    let in_cluster_sent = blocking({
        let c = mac.clone();
        move || c.send(&in_cluster)
    })
    .await
    .unwrap();
    let wks_inbox = blocking({
        let c = wks.clone();
        move || c.inbox("codex:worker", Some(0), Some(50), None, None, false)
    })
    .await
    .unwrap();
    assert!(wks_inbox
        .messages
        .iter()
        .any(|m| m.seq == in_cluster_sent.seq));
    let downloaded = blocking({
        let c = wks.clone();
        let sha = art_info.sha256.clone();
        move || c.get_artifact(&sha)
    })
    .await
    .unwrap();
    assert_eq!(downloaded, secret_art);
}

#[test]
fn enforced_acl_blocks_stale_preexisting_agent_rows_after_reload_and_status_flooding() {
    let dir = tempfile::tempdir().unwrap();
    let authz = SharedHostAuthz::new(HostAuthzPolicy::legacy_compat());
    let store = Store::open(
        dir.path(),
        StoreConfig {
            authz: authz.clone(),
            ..Default::default()
        },
    )
    .unwrap();

    // Pre-existing rogue registration before policy enforcement was enabled.
    store
        .register(
            "rogue",
            RegisterRequest {
                agent: "codex:s1".into(),
                repo: Some("aim".into()),
                caps: vec!["admin".into()],
                ..Default::default()
            },
        )
        .unwrap();

    // Hot-reload to strict empty enforced policy (as on SIGHUP).
    store.reload_authz(HostAuthzPolicy::enforced_empty());

    let (sha, br) = compress_q6(b"private data").unwrap();
    store
        .put_artifact("owner", "codex:o1", &sha, "secret.txt", &br)
        .unwrap();

    for to in ["repo:aim", "cap:admin", "harness:codex", "s1", "*"] {
        let mut msg = send_req("codex:o1", vec![to], Performative::Request, "secret");
        msg.payload = Some(serde_json::json!({ "artifact": sha }));
        let (sent, _) = store.send("owner", msg).unwrap();

        let inbox = store
            .inbox("rogue", "codex:s1", Some(0), Some(50), None, false)
            .unwrap();
        assert!(inbox.messages.is_empty(), "stale DB row bypassed {to}");
        assert!(matches!(
            store.thread("rogue", &sent.thread),
            Err(StoreError::NotFound(_))
        ));
    }
    assert!(matches!(
        store.get_artifact("rogue", &sha, false),
        Err(StoreError::NotFound(_))
    ));

    // Status flooding check: >200 foreign agents must not hide caller's own agent.
    for i in 0..210 {
        store
            .register(
                "flooder",
                RegisterRequest {
                    agent: format!("codex:f{i}"),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    let rogue_status = store.status("rogue").unwrap();
    assert_eq!(rogue_status.agents.len(), 1);
    assert_eq!(rogue_status.agents[0].id, "rogue:codex:s1");
}

#[test]
fn non_group_requester_cannot_accept_reject_or_result_own_request_unless_direct_recipient() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

    for to in [vec!["host:worker"], vec!["*"], vec!["worker:claude:w1"]] {
        let (req_sent, _) = store
            .send(
                "requester",
                send_req("codex:req", to, Performative::Request, "please run check"),
            )
            .unwrap();

        // ACCEPT, REJECT, RESULT from original requester (not direct recipient) must fail.
        for perf in [
            Performative::Accept,
            Performative::Reject,
            Performative::Result,
        ] {
            let mut reply = send_req("codex:req", vec!["host:worker"], perf, "hijack");
            reply.reply_to = Some(req_sent.seq);
            assert!(
                matches!(store.send("requester", reply), Err(StoreError::Conflict(_))),
                "requester unexpectedly permitted to send {:?}",
                perf
            );
        }

        // PROGRESS with lease_secs must fail.
        let mut leasing_progress = send_req(
            "codex:req",
            vec!["host:worker"],
            Performative::Progress,
            "leasing attempt",
        );
        leasing_progress.reply_to = Some(req_sent.seq);
        leasing_progress.lease_secs = Some(60);
        assert!(matches!(
            store.send("requester", leasing_progress),
            Err(StoreError::BadRequest(_))
        ));

        // Non-leasing PROGRESS without lease_secs succeeds and leaves accepted_by unset.
        let mut ok_progress = send_req(
            "codex:req",
            vec!["host:worker"],
            Performative::Progress,
            "requester note",
        );
        ok_progress.reply_to = Some(req_sent.seq);
        store.send("requester", ok_progress).unwrap();
        let thr = store.thread("requester", &req_sent.thread).unwrap();
        assert!(thr.accepted_by.is_none());
        assert!(!thr.closed);

        // CANCEL from original requester succeeds and closes the request.
        let mut cancel = send_req(
            "codex:req",
            vec!["host:worker"],
            Performative::Cancel,
            "no longer needed",
        );
        cancel.reply_to = Some(req_sent.seq);
        store.send("requester", cancel).unwrap();
        assert!(store.thread("requester", &req_sent.thread).unwrap().closed);
    }

    // If requester explicitly names itself as a direct recipient, it CAN respond as a recipient.
    let (self_req, _) = store
        .send(
            "requester",
            send_req(
                "codex:req",
                vec!["requester:codex:req", "worker:claude:w1"],
                Performative::Request,
                "self-addressed",
            ),
        )
        .unwrap();
    let mut self_accept = send_req(
        "codex:req",
        vec!["requester:codex:req"],
        Performative::Accept,
        "accepting",
    );
    self_accept.reply_to = Some(self_req.seq);
    store.send("requester", self_accept).unwrap();
}

#[tokio::test]
async fn audit_log_records_security_events_without_tokens_or_bodies() {
    let h = start_enforced_harness().await;
    let mac = h.client_for(&h.mac_key);
    let rogue = h.client_for(&h.rogue_key);
    let bad = h.client_for(&h.bad_key);

    // 1. Auth deny (401)
    let unauth = blocking({
        let c = bad.clone();
        move || c.status()
    })
    .await
    .unwrap_err();
    assert!(unauth.contains("401"), "{unauth}");

    // 2. Register allow + authz deny
    blocking({
        let c = mac.clone();
        move || {
            c.register(&RegisterRequest {
                agent: "codex:review".into(),
                repo: Some("aim".into()),
                worktree: Some("/secret/worktree/path".into()),
                ..Default::default()
            })
        }
    })
    .await
    .unwrap();

    let _ = blocking({
        let c = rogue.clone();
        move || {
            c.register(&RegisterRequest {
                agent: "codex:bad".into(),
                repo: Some("aim".into()),
                ..Default::default()
            })
        }
    })
    .await
    .unwrap_err();

    // 3. Artifact put + get (allow & deny)
    let art_info = blocking({
        let c = mac.clone();
        move || c.put_artifact("codex:review", "audit.log", b"TOP_SECRET_ARTIFACT_BYTES")
    })
    .await
    .unwrap();

    blocking({
        let c = mac.clone();
        let sha = art_info.sha256.clone();
        move || c.get_artifact(&sha)
    })
    .await
    .unwrap();

    let _ = blocking({
        let c = rogue.clone();
        let sha = art_info.sha256.clone();
        move || c.get_artifact(&sha)
    })
    .await
    .unwrap_err();

    // 4. Send allow + FSM hijack deny
    let sent = blocking({
        let c = mac.clone();
        move || {
            c.send(&send_req(
                "codex:review",
                vec!["host:workstation"],
                Performative::Request,
                "TOP_SECRET_BODY_PAYLOAD",
            ))
        }
    })
    .await
    .unwrap();

    let mut hijack = send_req(
        "codex:review",
        vec!["host:workstation"],
        Performative::Result,
        "TOP_SECRET_HIJACK_BODY",
    );
    hijack.reply_to = Some(sent.seq);
    let _ = blocking({
        let c = mac.clone();
        move || c.send(&hijack)
    })
    .await
    .unwrap_err();

    // 5. Deregister allow + cross-host deny
    blocking({
        let c = mac.clone();
        move || {
            c.deregister(&DeregisterRequest {
                agent: "codex:review".into(),
                release_claims: false,
            })
        }
    })
    .await
    .unwrap();

    let _ = blocking({
        let c = rogue.clone();
        move || {
            c.deregister(&DeregisterRequest {
                agent: "macbook:codex:review".into(),
                release_claims: false,
            })
        }
    })
    .await
    .unwrap_err();

    // 6. Key reload audit event
    h.audit.record_key_reload(true, 4, 0, Some("pqc"), None);

    let records = h.audit.snapshot();
    let json_dump = serde_json::to_string(&records).unwrap();

    for expected_event in [
        "auth_deny",
        "authz_deny",
        "register",
        "deregister",
        "send",
        "artifact_put",
        "artifact_get",
        "key_reload",
    ] {
        assert!(
            records.iter().any(|r| r.event == expected_event),
            "missing audit event '{expected_event}' in {json_dump}"
        );
    }

    assert!(
        !json_dump.contains(&h.mac_tok) && !json_dump.contains(&h.rogue_tok),
        "bearer token leaked into audit log"
    );
    assert!(
        !json_dump.contains("TOP_SECRET_BODY_PAYLOAD")
            && !json_dump.contains("TOP_SECRET_HIJACK_BODY")
            && !json_dump.contains("/secret/worktree/path"),
        "sensitive body or worktree leaked into audit log: {json_dump}"
    );
}

#[tokio::test]
async fn claim_conflicts_and_repo_scope_respect_enforced_acl() {
    let h = start_enforced_harness().await;
    let mac = h.client_for(&h.mac_key);
    let sandbox = h.client_for(&h.sandbox_key);
    let rogue = h.client_for(&h.rogue_key);

    let claim_req = |agent: &str, note: &str| ClaimRequest {
        agent: agent.into(),
        repo: "aim".into(),
        paths: vec!["crates/aim-server/src/auth.rs".into()],
        ttl_secs: Some(600),
        note: Some(note.into()),
    };

    blocking({
        let c = mac.clone();
        let req = claim_req("codex:review", "private claim note");
        move || c.claim(&req)
    })
    .await
    .unwrap();

    // Repository access does not grant authority to produce an identity.
    let forbidden = blocking({
        let c = sandbox.clone();
        let req = claim_req("claude:listener", "rejected note");
        move || c.claim(&req)
    })
    .await
    .unwrap_err();
    assert!(forbidden.contains("403"));
    let forbidden = blocking({
        let c = sandbox.clone();
        move || c.inbox("claude:listener", None, Some(0), None, None, false)
    })
    .await
    .unwrap_err();
    assert!(forbidden.contains("403"));

    // A host in a different cluster must not learn about the dev cluster's claims.
    let sandbox_claim = blocking({
        let c = sandbox.clone();
        let req = claim_req("codex:worker", "sandbox note");
        move || c.claim(&req)
    })
    .await
    .unwrap();
    assert!(
        sandbox_claim.conflicts.is_empty(),
        "cross-cluster claim conflict leak: {:?}",
        sandbox_claim.conflicts
    );

    // A host with no ACL for the repo cannot plant claims on it.
    let rogue_claim = blocking({
        let c = rogue.clone();
        let req = claim_req("codex:rogue", "planted");
        move || c.claim(&req)
    })
    .await;
    assert!(
        rogue_claim.is_err(),
        "unscoped host planted a claim on a repo it may not access"
    );
}

#[test]
fn session_acl_applies_before_claim_inbox_ack_and_unsigned_trust() {
    use aim_proto::wire::AckRequest;
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::defaults_for(dir.path().join("data"), "cert".into(), "key".into());
    let mut key = KeyEntry::with_sha384("shared", hash_token_sha384_hex(&generate_token()), true);
    key.allowed_sessions = Some(vec!["permitted".into()]);
    key.allowed_repos = Some(vec!["aim".into()]);
    cfg.keys = vec![key];
    cfg.visibility_acl.mode = VisibilityMode::Enforced;
    let store = Store::open(
        dir.path(),
        StoreConfig {
            authz: SharedHostAuthz::new(HostAuthzPolicy::from_server_config(&cfg)),
            ..Default::default()
        },
    )
    .unwrap();
    let claim = |id: &str| ClaimRequest {
        agent: id.into(),
        repo: "aim".into(),
        paths: vec!["src/lib.rs".into()],
        ttl_secs: Some(60),
        note: Some("unverified note".into()),
    };
    let denied = "codex:denied";
    assert!(matches!(
        store.claim("shared", claim(denied)),
        Err(StoreError::Forbidden(_))
    ));
    assert!(matches!(
        store.inbox("shared", denied, None, None, None, false),
        Err(StoreError::Forbidden(_))
    ));
    assert!(matches!(
        store.inbox_multi(
            "shared",
            &MultiInboxRequest {
                agents: vec![MultiInboxAgentQuery {
                    agent: denied.into(),
                    thread: None,
                    after: None,
                    include_self: false
                }],
                limit: None,
                wait_secs: None,
                passive: None,
            }
        ),
        Err(StoreError::Forbidden(_))
    ));
    assert!(matches!(
        store.ack(
            "shared",
            AckRequest {
                agent: denied.into(),
                read_to: 1,
                passive: false
            }
        ),
        Err(StoreError::Forbidden(_))
    ));
    let before = store.status("shared").unwrap();
    assert!(before.agents.is_empty() && before.claims.is_empty());
    store.claim("shared", claim("codex:permitted")).unwrap();
    let view = serde_json::to_value(store.status("shared").unwrap()).unwrap();
    let client = ResolvedConfig {
        url: Url::parse("https://127.0.0.1/aim").unwrap(),
        ca_cert: "ca".into(),
        key_file: "key".into(),
        client_cert: None,
        client_key: None,
        crypto_policy: CryptoPolicy::default(),
        default_agent: None,
        caps: vec![],
        timeout_secs: 1,
        trusted_hosts: vec![],
        trusted_agents: vec![
            "shared:codex:permitted".into(),
            "shared:codex:denied".into(),
        ],
    };
    let (notice, status) =
        aim::mcp::annotate_status_trust_with_auth(&client, &Default::default(), view);
    assert_eq!(notice, Some(aim_proto::UNTRUSTED_NOTICE));
    assert_eq!(status["claims"][0]["trust"], "untrusted");
    assert!(!status.to_string().contains("codex:denied"));
}

#[test]
fn wake_presence_respects_interactive_takeover_and_exclusive_ownership() {
    use aim_proto::wire::WakePresence;
    let dir = TempDir::new().unwrap();
    let store = Store::open(
        dir.path(),
        StoreConfig {
            max_agents_per_host: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let presence = |id: &str, token: &str, retire| WakePresence {
        registration: RegisterRequest {
            agent: id.into(),
            caps: vec!["wake".into()],
            note: Some("wake".into()),
            ..Default::default()
        },
        owner: token.repeat(32),
        retire,
    };
    let host = "local";
    for n in 0..6 {
        let id = format!("claude:temp{n}");
        store
            .wake_presence(host, presence(&id, "a", false))
            .unwrap();
        store.wake_presence(host, presence(&id, "b", true)).unwrap();
        assert_eq!(store.status(host).unwrap().agents.len(), 1);
        store.wake_presence(host, presence(&id, "a", true)).unwrap();
        assert!(store.status(host).unwrap().agents.is_empty());
    }
    let id = "claude:interactive";
    store.wake_presence(host, presence(id, "a", false)).unwrap();
    store
        .register(
            host,
            RegisterRequest {
                agent: id.into(),
                caps: vec!["custom".into()],
                note: Some("owner".into()),
                branch: Some("main".into()),
                repo: Some("example".into()),
                head: Some("abcdef".into()),
                worktree: Some("tree".into()),
                passive: false,
            },
        )
        .unwrap();
    store.wake_presence(host, presence(id, "a", false)).unwrap();
    store.wake_presence(host, presence(id, "a", true)).unwrap();
    let agent = store.status(host).unwrap().agents.remove(0);
    assert_eq!(agent.caps, ["custom"]);
    assert_eq!(agent.note.as_deref(), Some("owner"));
    assert_eq!(agent.repo.as_deref(), Some("example"));
    assert_eq!(agent.branch.as_deref(), Some("main"));
    assert_eq!(agent.head.as_deref(), Some("abcdef"));
    assert_eq!(agent.worktree.as_deref(), Some("tree"));
    let id = "agy:claimed";
    store.wake_presence(host, presence(id, "a", false)).unwrap();
    store
        .claim(
            host,
            ClaimRequest {
                agent: id.into(),
                repo: "aim".into(),
                paths: vec!["src".into()],
                ttl_secs: Some(60),
                note: None,
            },
        )
        .unwrap();
    store.wake_presence(host, presence(id, "a", true)).unwrap();
    let status = store.status(host).unwrap();
    assert_eq!(status.claims.len(), 1);
    assert_eq!(status.agents.len(), 2);
}

#[test]
fn escaped_inbox_responses_fit_wire_budget_and_resume_without_gaps() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    let body = char::from(92).to_string().repeat(aim_proto::MAX_BODY);
    for _ in 0..140 {
        store
            .send(
                "sender",
                send_req(
                    "codex:lead",
                    vec!["host:worker"],
                    Performative::Query,
                    &body,
                ),
            )
            .unwrap();
    }
    let single = store
        .inbox("worker", "claude:a", Some(0), Some(200), None, false)
        .unwrap();
    assert!(serde_json::to_vec(&single).unwrap().len() <= 4 * 1024 * 1024);
    assert!(single.messages.len() < 140);
    let mut req = MultiInboxRequest {
        agents: ["claude:a", "claude:b"]
            .into_iter()
            .map(|agent| MultiInboxAgentQuery {
                agent: agent.into(),
                after: Some(0),
                thread: None,
                include_self: false,
            })
            .collect(),
        limit: Some(200),
        wait_secs: None,
        passive: None,
    };
    let mut seen = [0, 0];
    for _ in 0..4 {
        let response = store.inbox_multi("worker", &req).unwrap();
        assert!(serde_json::to_vec(&response).unwrap().len() <= 4 * 1024 * 1024);
        for (i, inbox) in response.inboxes.into_iter().enumerate() {
            for m in inbox.messages {
                seen[i] += 1;
                assert_eq!(m.seq, seen[i]);
            }
            req.agents[i].after = Some(inbox.next_after);
        }
    }
    assert_eq!(seen, [140, 140]);
}

#[tokio::test]
async fn non_group_request_rejects_unaddressed_agent_controls() {
    let h = start_enforced_harness().await;
    let mac = h.client_for(&h.mac_key);
    let wks = h.client_for(&h.wks_key);

    for (client, agent, caps) in [
        (&mac, "codex:lead", vec![]),
        (&mac, "codex:bystander", vec![]),
        (&wks, "codex:w1", vec!["macos-gui".into()]),
        (&wks, "codex:other", vec![]),
    ] {
        let client = client.clone();
        let agent = agent.to_string();
        blocking(move || {
            client.register(&RegisterRequest {
                agent,
                repo: Some("aim".into()),
                branch: Some("main".into()),
                head: None,
                worktree: None,
                caps,
                note: None,
                passive: false,
            })
        })
        .await
        .unwrap();
    }

    let direct_req = blocking({
        let c = mac.clone();
        move || {
            c.send(&SendRequest {
                agent: "codex:lead".into(),
                to: vec!["workstation:codex:w1".into()],
                performative: Performative::Request,
                thread: None,
                reply_to: None,
                body: "Direct task".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: Some(600),
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap();

    // Unaddressed agents on both visible hosts must be blocked from hijacking FSM controls.
    for (client, agent, perf) in [
        (&wks, "codex:other", Performative::Accept),
        (&wks, "codex:other", Performative::Progress),
        (&wks, "codex:other", Performative::Reject),
        (&wks, "codex:other", Performative::Result),
        (&mac, "codex:bystander", Performative::Accept),
        (&mac, "codex:bystander", Performative::Result),
    ] {
        let res = blocking({
            let c = client.clone();
            let agent = agent.to_string();
            let thread = direct_req.thread.clone();
            let seq = direct_req.seq;
            move || {
                c.send(&SendRequest {
                    agent,
                    to: vec!["macbook:codex:lead".into()],
                    performative: perf,
                    thread: Some(thread),
                    reply_to: Some(seq),
                    body: "hijack".into(),
                    payload: None,
                    idempotency_key: None,
                    expires_in_secs: None,
                    lease_secs: None,
                    task_category: None,
                    not_before_ms: None,
                })
            }
        })
        .await;
        assert!(res.is_err(), "unaddressed {agent} must not send {perf:?}");
    }

    // Addressed recipient succeeds.
    blocking({
        let c = wks.clone();
        let thread = direct_req.thread.clone();
        let seq = direct_req.seq;
        move || {
            c.send(&SendRequest {
                agent: "codex:w1".into(),
                to: vec!["macbook:codex:lead".into()],
                performative: Performative::Accept,
                thread: Some(thread),
                reply_to: Some(seq),
                body: "accepted".into(),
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
    .unwrap();

    // Selector-addressed request (`cap:macos-gui`) only lets cap-matching recipients take over.
    let cap_req = blocking({
        let c = mac.clone();
        move || {
            c.send(&SendRequest {
                agent: "codex:lead".into(),
                to: vec!["cap:macos-gui".into()],
                performative: Performative::Request,
                thread: None,
                reply_to: None,
                body: "Cap task".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: Some(600),
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap();

    let non_cap_accept = blocking({
        let c = wks.clone();
        let thread = cap_req.thread.clone();
        let seq = cap_req.seq;
        move || {
            c.send(&SendRequest {
                agent: "codex:other".into(),
                to: vec!["macbook:codex:lead".into()],
                performative: Performative::Accept,
                thread: Some(thread),
                reply_to: Some(seq),
                body: "no cap".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await;
    assert!(
        non_cap_accept.is_err(),
        "agent lacking cap:macos-gui must not accept cap:macos-gui request"
    );

    blocking({
        let c = wks.clone();
        let thread = cap_req.thread.clone();
        let seq = cap_req.seq;
        move || {
            c.send(&SendRequest {
                agent: "codex:w1".into(),
                to: vec!["macbook:codex:lead".into()],
                performative: Performative::Result,
                thread: Some(thread),
                reply_to: Some(seq),
                body: "done".into(),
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
}

#[tokio::test]
async fn enforced_cluster_wildcards_allow_fleet_and_block_outsiders() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let ca_cert = root.join("ca.crt");
    let ca_key = root.join("ca.key");
    let srv_cert = root.join("server.crt");
    let srv_key = root.join("server.key");
    init_ca(&ca_cert, &ca_key, "AIM Wildcard CA", 365, false).unwrap();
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
    let out_tok = generate_token();
    let mac_key = root.join("mac.key");
    let wks_key = root.join("wks.key");
    let out_key = root.join("out.key");
    aim_fs::write_private_atomic(&mac_key, mac_tok.as_bytes(), false).unwrap();
    aim_fs::write_private_atomic(&wks_key, wks_tok.as_bytes(), false).unwrap();
    aim_fs::write_private_atomic(&out_key, out_tok.as_bytes(), false).unwrap();

    let mut cfg = ServerConfig::defaults_for(root.join("data"), srv_cert.clone(), srv_key.clone());
    cfg.keys = vec![
        KeyEntry::with_sha384("host-a", hash_token_sha384_hex(&mac_tok), true),
        KeyEntry::with_sha384("host-b", hash_token_sha384_hex(&wks_tok), true),
        KeyEntry::with_sha384("outsider", hash_token_sha384_hex(&out_tok), true),
    ];
    cfg.visibility_acl = VisibilityAclConfig {
        mode: VisibilityMode::Enforced,
        allow_broadcast_by_default: false,
        share_worktree_in_status: false,
        clusters: vec![ClusterConfig {
            name: "test-fleet".into(),
            hosts: vec!["host-a".into(), "host-b".into()],
            allowed_repos: vec!["*".into()],
            allowed_caps: vec!["*".into()],
            allowed_harnesses: vec![
                "agy".into(),
                "claude".into(),
                "codex".into(),
                "orust".into(),
            ],
            share_status: true,
            allow_broadcast: true,
        }],
    };
    cfg.validate().unwrap();

    let state = build_hub_state(&cfg).unwrap();
    let tls = load_tls_config_with_policy(&srv_cert, &srv_key, None, cfg.crypto_policy)
        .await
        .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = Handle::new();
    let app = build_router(&cfg.base_path, state);
    tokio::spawn({
        let h = handle.clone();
        async move {
            axum_server::from_tcp_rustls(listener, tls)
                .unwrap()
                .handle(h)
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .unwrap();
        }
    });
    let base_url = Url::parse(&format!("https://{addr}/aim")).unwrap();
    let client_for = |kf: &Path| {
        AimClient::from_config(&ResolvedConfig {
            url: base_url.clone(),
            ca_cert: ca_cert.clone(),
            key_file: kf.to_path_buf(),
            client_cert: None,
            client_key: None,
            crypto_policy: CryptoPolicy::default(),
            default_agent: None,
            caps: vec![],
            timeout_secs: 10,
            trusted_hosts: Vec::new(),
            trusted_agents: Vec::new(),
        })
        .unwrap()
    };
    let mac = client_for(&mac_key);
    let mini = client_for(&wks_key);
    let out = client_for(&out_key);

    blocking({
        let c = mini.clone();
        move || {
            c.register(&RegisterRequest {
                agent: "codex:worker".into(),
                repo: Some("custom-project".into()),
                branch: Some("main".into()),
                head: None,
                worktree: Some("/home/dst/secret-wt".into()),
                caps: vec!["custom-cap".into()],
                note: None,
                passive: false,
            })
        }
    })
    .await
    .unwrap();
    blocking({
        let c = mac.clone();
        move || {
            c.send(&SendRequest {
                agent: "agy:lead".into(),
                to: vec!["repo:custom-project".into()],
                performative: Performative::Announce,
                thread: None,
                reply_to: None,
                body: "fleet wildcard msg".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: Some(600),
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            })
        }
    })
    .await
    .unwrap();

    let mac_status = blocking({
        let c = mac.clone();
        move || c.status()
    })
    .await
    .unwrap();
    let peer_agent = mac_status
        .agents
        .iter()
        .find(|a| a.id == "host-b:codex:worker")
        .expect("cluster peer should be visible");
    assert_eq!(peer_agent.worktree, None, "worktree must remain redacted");

    let mini_inbox = blocking({
        let c = mini.clone();
        move || c.inbox("codex:worker", Some(0), None, None, None, false)
    })
    .await
    .unwrap();
    assert_eq!(mini_inbox.messages.len(), 1);

    // Outsider cannot see cluster agents or register any repo/cap.
    let out_status = blocking({
        let c = out.clone();
        move || c.status()
    })
    .await
    .unwrap();
    assert!(out_status.agents.is_empty());
    let out_reg = blocking({
        let c = out.clone();
        move || {
            c.register(&RegisterRequest {
                agent: "codex:probe".into(),
                repo: Some("custom-project".into()),
                branch: None,
                head: None,
                worktree: None,
                caps: vec![],
                note: None,
                passive: false,
            })
        }
    })
    .await;
    assert!(out_reg.is_err());

    handle.shutdown();
}
