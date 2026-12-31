use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aim::client::AimClient;
use aim::config::ResolvedConfig;
use aim_proto::artifact::compress_q6;
use aim_proto::crypto::{tls_crypto_provider, CryptoPolicy};
use aim_proto::wire::{
    AckRequest, MultiInboxAgentQuery, MultiInboxRequest, RegisterRequest, ReleaseRequest,
    SendRequest,
};
use aim_proto::Performative;
use aim_server::auth::{generate_token, hash_token_sha384_hex};
use aim_server::certs::{init_ca, init_server_cert};
use aim_server::config::{KeyEntry, ServerConfig};
use aim_server::serve_with_timeouts;
use aim_server::store::{Store, StoreConfig, StoreError};
use axum_server::Handle;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use url::Url;

struct TestHub {
    _dir: tempfile::TempDir,
    addr: SocketAddr,
    base_url: Url,
    ca_cert: PathBuf,
    host_a_tok: String,
    host_a_key: PathBuf,
    host_b_key: PathBuf,
    handle: Handle<SocketAddr>,
}

impl Drop for TestHub {
    fn drop(&mut self) {
        self.handle.shutdown();
    }
}

fn connect_tls(
    addr: SocketAddr,
    ca_cert: &Path,
) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    let ca_bytes = std::fs::read(ca_cert).unwrap();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&ca_bytes)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots.add(c).unwrap();
    }
    let provider = Arc::new(tls_crypto_provider(CryptoPolicy::Pqc));
    let tls_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let server_name = ServerName::try_from("localhost").unwrap();
    let conn = rustls::ClientConnection::new(tls_cfg, server_name).unwrap();
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    // Complete TLS handshake immediately so timeouts test HTTP-layer bounds.
    stream.conn.complete_io(&mut stream.sock).unwrap();
    stream
}

impl TestHub {
    fn client_for(&self, key_file: &Path) -> AimClient {
        let cfg = ResolvedConfig {
            url: self.base_url.clone(),
            ca_cert: self.ca_cert.clone(),
            key_file: key_file.to_path_buf(),
            client_cert: None,
            client_key: None,
            crypto_policy: CryptoPolicy::default(),
            default_agent: None,
            caps: vec!["test".into()],
            timeout_secs: 5,
            trusted_hosts: Vec::new(),
            trusted_agents: Vec::new(),
        };
        AimClient::from_config(&cfg).unwrap()
    }
}

async fn start_hub(
    first_request_timeout: Duration,
    header_read_timeout: Duration,
    body_read_timeout: Duration,
    tweak: impl FnOnce(&mut ServerConfig),
) -> TestHub {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let ca_cert = root.join("ca.crt");
    let ca_key = root.join("ca.key");
    let srv_cert = root.join("server.crt");
    let srv_key = root.join("server.key");

    init_ca(&ca_cert, &ca_key, "AIM DoS Test CA", 365, false).unwrap();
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

    let host_a_tok = generate_token();
    let host_b_tok = generate_token();
    let host_a_key = root.join("host-a.key");
    let host_b_key = root.join("host-b.key");
    aim_fs::write_private_atomic(&host_a_key, host_a_tok.as_bytes(), false).unwrap();
    aim_fs::write_private_atomic(&host_b_key, host_b_tok.as_bytes(), false).unwrap();

    let mut cfg = ServerConfig::defaults_for(root.join("data"), srv_cert, srv_key);
    cfg.listen = "127.0.0.1:0".into();
    cfg.base_path = "/aim".into();
    cfg.keys = vec![
        KeyEntry::with_sha384("host-a", hash_token_sha384_hex(&host_a_tok), true),
        KeyEntry::with_sha384("host-b", hash_token_sha384_hex(&host_b_tok), true),
    ];
    tweak(&mut cfg);

    let handle = Handle::new();
    let srv_handle = handle.clone();
    let addr: SocketAddr = cfg.listen_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_with_timeouts(
            cfg,
            addr,
            srv_handle,
            None,
            first_request_timeout,
            header_read_timeout,
            body_read_timeout,
        )
        .await;
    });

    let bound = handle.listening().await.expect("server bound");
    let base_url = Url::parse(&format!("https://127.0.0.1:{}/aim", bound.port())).unwrap();
    TestHub {
        _dir: dir,
        addr: bound,
        base_url,
        ca_cert,
        host_a_tok,
        host_a_key,
        host_b_key,
        handle,
    }
}

fn read_http_head(stream: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                break;
            }
            Err(e) => panic!("unexpected read error: {e}"),
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[test]
fn systemd_unit_raises_nofile_limit() {
    let service = include_str!("../../../deploy/aim-server.service");
    assert!(
        service.contains("LimitNOFILE=65536"),
        "deploy/aim-server.service must set LimitNOFILE=65536"
    );
}

#[tokio::test]
async fn slowloris_first_request_header_body_timeouts_and_connection_cap() {
    let hub = start_hub(
        Duration::from_millis(250),
        Duration::from_millis(250),
        Duration::from_millis(250),
        |cfg| {
            cfg.max_concurrent_connections = 3;
        },
    )
    .await;

    // 1. First-request timeout closes idle TLS connection without sending HTTP.
    let closed_in = tokio::task::spawn_blocking({
        let addr = hub.addr;
        let ca = hub.ca_cert.clone();
        move || {
            let mut idle = connect_tls(addr, &ca);
            let start = Instant::now();
            let mut buf = [0u8; 64];
            let res = idle.read(&mut buf);
            (res, start.elapsed())
        }
    })
    .await
    .unwrap();
    assert!(
        matches!(closed_in.0, Ok(0) | Err(_)),
        "idle TLS connection should close on first_request_timeout"
    );
    assert!(closed_in.1 < Duration::from_secs(2));

    // 2. Partial HTTP header read times out quickly.
    let partial_hdr = tokio::task::spawn_blocking({
        let addr = hub.addr;
        let ca = hub.ca_cert.clone();
        move || {
            let mut s = connect_tls(addr, &ca);
            s.write_all(b"GET /aim/v1/health HTTP/1.1\r\nHost: localhost\r\n")
                .unwrap();
            s.flush().unwrap();
            let mut buf = [0u8; 128];
            s.read(&mut buf)
        }
    })
    .await
    .unwrap();
    assert!(
        matches!(partial_hdr, Ok(0) | Err(_)),
        "partial header connection should be closed on header_read_timeout, got {partial_hdr:?}"
    );

    // 3. Partial HTTP body read returns 408 Request Timeout.
    let tok = hub.host_a_tok.clone();
    let body_resp = tokio::task::spawn_blocking({
        let addr = hub.addr;
        let ca = hub.ca_cert.clone();
        move || {
            let mut s = connect_tls(addr, &ca);
            let req = format!(
                "POST /aim/v1/send HTTP/1.1\r\n\
                 Host: localhost\r\n\
                 Authorization: Bearer {tok}\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: 512\r\n\r\n\
                 {{\"agent\":"
            );
            s.write_all(req.as_bytes()).unwrap();
            s.flush().unwrap();
            read_http_head(&mut s)
        }
    })
    .await
    .unwrap();
    assert!(
        body_resp.starts_with("HTTP/1.1 408 "),
        "expected 408 Request Timeout for slow body, got: {body_resp}"
    );

    // 4. Concurrency cap rejects connections beyond max_concurrent_connections=2.
    let held_hub = start_hub(
        Duration::from_secs(10),
        Duration::from_secs(10),
        Duration::from_secs(10),
        |cfg| {
            cfg.max_concurrent_connections = 2;
        },
    )
    .await;

    let h1 = tokio::task::spawn_blocking({
        let addr = held_hub.addr;
        let ca = held_hub.ca_cert.clone();
        move || connect_tls(addr, &ca)
    })
    .await
    .unwrap();
    let h2 = tokio::task::spawn_blocking({
        let addr = held_hub.addr;
        let ca = held_hub.ca_cert.clone();
        move || connect_tls(addr, &ca)
    })
    .await
    .unwrap();

    // Third concurrent connection must be rejected immediately by the acceptor.
    let addr = held_hub.addr;
    let rejected = tokio::task::spawn_blocking(move || {
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let _ = s.write_all(b"GET /aim/v1/health HTTP/1.1\r\n\r\n");
        let mut buf = [0u8; 64];
        s.read(&mut buf)
    })
    .await
    .unwrap();
    assert!(
        matches!(rejected, Ok(0) | Err(_)),
        "expected 3rd connection to be dropped under max_concurrent_connections=2, got {rejected:?}"
    );

    // Once one slot frees up, a normal AimClient request succeeds.
    drop(h1);
    let client = held_hub.client_for(&held_hub.host_a_key);
    let health = tokio::task::spawn_blocking(move || client.health())
        .await
        .unwrap();
    assert!(
        health.is_ok(),
        "health should succeed after slot freed: {health:?}"
    );
    drop(h2);
}

#[tokio::test]
async fn health_rate_limit_and_trusted_proxy_xff_handling() {
    // 1. Without trusted_proxies, X-Forwarded-For is ignored and peer 127.0.0.1 is throttled.
    let hub_untrusted = start_hub(
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
        |cfg| {
            cfg.health_requests_per_minute = 2;
        },
    )
    .await;

    let send_health = |addr: SocketAddr, ca: PathBuf, xff: &'static str| {
        tokio::task::spawn_blocking(move || {
            let mut s = connect_tls(addr, &ca);
            let req = format!(
                "GET /aim/v1/health HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: {xff}\r\nConnection: close\r\n\r\n"
            );
            s.write_all(req.as_bytes()).unwrap();
            read_http_head(&mut s)
        })
    };

    let r1 = send_health(
        hub_untrusted.addr,
        hub_untrusted.ca_cert.clone(),
        "198.51.100.1",
    )
    .await
    .unwrap();
    let r2 = send_health(
        hub_untrusted.addr,
        hub_untrusted.ca_cert.clone(),
        "198.51.100.2",
    )
    .await
    .unwrap();
    let r3 = send_health(
        hub_untrusted.addr,
        hub_untrusted.ca_cert.clone(),
        "198.51.100.3",
    )
    .await
    .unwrap();
    assert!(r1.starts_with("HTTP/1.1 200 "));
    assert!(r2.starts_with("HTTP/1.1 200 "));
    assert!(r3.starts_with("HTTP/1.1 429 "), "expected 429, got {r3}");

    // 2. With trusted_proxies = ["127.0.0.1"], distinct X-Forwarded-For clients have separate buckets.
    let hub_trusted = start_hub(
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
        |cfg| {
            cfg.health_requests_per_minute = 2;
            cfg.trusted_proxies = vec!["127.0.0.1".into()];
        },
    )
    .await;

    for i in 0..3 {
        let resp = send_health(
            hub_trusted.addr,
            hub_trusted.ca_cert.clone(),
            "203.0.113.10",
        )
        .await
        .unwrap();
        if i < 2 {
            assert!(resp.starts_with("HTTP/1.1 200 "));
        } else {
            assert!(
                resp.starts_with("HTTP/1.1 429 "),
                "expected 429 on 3rd req for .10: {resp}"
            );
        }
    }

    let other_resp = send_health(
        hub_trusted.addr,
        hub_trusted.ca_cert.clone(),
        "1.1.1.1, 203.0.113.20",
    )
    .await
    .unwrap();
    assert!(
        other_resp.starts_with("HTTP/1.1 200 "),
        "different forwarded client should not be blocked: {other_resp}"
    );
}

#[tokio::test]
async fn ack_release_and_read_endpoints_are_rate_limited_per_host() {
    let hub = start_hub(
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
        |cfg| {
            cfg.writes_per_minute_per_host = 2;
            cfg.reads_per_minute_per_host = 3;
        },
    )
    .await;

    let client_a = hub.client_for(&hub.host_a_key);
    let client_b = hub.client_for(&hub.host_b_key);

    // Exhaust ack/release budget (2) on host-a.
    let ca = client_a.clone();
    tokio::task::spawn_blocking(move || {
        ca.ack(&AckRequest {
            agent: "codex:a1".into(),
            read_to: 0,
            passive: false,
        })
        .unwrap();
        ca.release(&ReleaseRequest {
            agent: "codex:a1".into(),
            claim_id: Some(999_999),
            repo: None,
            max_created_ms: None,
        })
        .unwrap();
        let err = ca
            .ack(&AckRequest {
                agent: "codex:a1".into(),
                read_to: 0,
                passive: false,
            })
            .unwrap_err();
        assert!(
            err.contains("429") || err.contains("rate limit"),
            "expected ack rate-limit error, got: {err}"
        );
    })
    .await
    .unwrap();

    // host-b ack still works independently.
    let cb = client_b.clone();
    tokio::task::spawn_blocking(move || {
        cb.ack(&AckRequest {
            agent: "codex:b1".into(),
            read_to: 0,
            passive: false,
        })
        .unwrap();
    })
    .await
    .unwrap();

    // Exhaust read budget (3) on host-a across /v1/status, /v1/inbox, /v1/inbox/multi.
    let ca = client_a.clone();
    tokio::task::spawn_blocking(move || {
        ca.status().unwrap();
        ca.inbox("codex:a1", None, Some(10), None, None, false)
            .unwrap();
        ca.inbox_multi(&MultiInboxRequest {
            agents: vec![MultiInboxAgentQuery {
                agent: "codex:a1".into(),
                after: None,
                thread: None,
                include_self: false,
            }],
            limit: Some(10),
            wait_secs: Some(0),
            passive: None,
        })
        .unwrap();
        let err = ca.status().unwrap_err();
        assert!(
            err.contains("429") || err.contains("rate limit"),
            "expected read rate-limit error, got: {err}"
        );
    })
    .await
    .unwrap();

    // host-b read still succeeds.
    tokio::task::spawn_blocking(move || {
        client_b.status().unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn per_host_quotas_prevent_cross_host_starvation() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        dir.path(),
        StoreConfig {
            max_agents: 100,
            max_agents_per_host: 2,
            max_messages: 100,
            max_messages_per_host: 2,
            max_artifacts_total_bytes: 1024 * 1024,
            max_artifacts_bytes_per_host: 512,
            ..Default::default()
        },
    )
    .unwrap();

    // Agents per host
    for s in ["s1", "s2"] {
        store
            .register(
                "host-a",
                RegisterRequest {
                    agent: format!("codex:{s}"),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    let err = store
        .register(
            "host-a",
            RegisterRequest {
                agent: "codex:s3".into(),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(matches!(err, StoreError::QuotaExceeded(_)));
    store
        .register(
            "host-b",
            RegisterRequest {
                agent: "codex:b1".into(),
                ..Default::default()
            },
        )
        .unwrap();

    // Messages per host
    let make_msg = |body: &str| SendRequest {
        agent: "codex:s1".into(),
        to: vec!["host-b:codex:b1".into()],
        performative: Performative::Announce,
        thread: None,
        reply_to: None,
        body: body.into(),
        payload: None,
        idempotency_key: None,
        expires_in_secs: None,
        lease_secs: None,
        task_category: None,
        not_before_ms: None,
    };
    store.send("host-a", make_msg("one")).unwrap();
    store.send("host-a", make_msg("two")).unwrap();
    let err = store.send("host-a", make_msg("three")).unwrap_err();
    assert!(matches!(err, StoreError::StorageFull(_)));
    store
        .send(
            "host-b",
            SendRequest {
                agent: "codex:b1".into(),
                to: vec!["host-a:codex:s1".into()],
                performative: Performative::Announce,
                thread: None,
                reply_to: None,
                body: "b-one".into(),
                payload: None,
                idempotency_key: None,
                expires_in_secs: None,
                lease_secs: None,
                task_category: None,
                not_before_ms: None,
            },
        )
        .unwrap();

    // Artifacts bytes per host + staging cleanup on quota rejection
    let mut prng = 0x9e37_79b9_7f4a_7c15u64;
    let mut next_ascii_bytes = |len: usize| -> Vec<u8> {
        (0..len)
            .map(|_| {
                prng ^= prng << 13;
                prng ^= prng >> 7;
                prng ^= prng << 17;
                b' ' + ((prng % 95) as u8)
            })
            .collect()
    };
    let raw_a1 = next_ascii_bytes(350);
    let (sha_a1, br_a1) = compress_q6(&raw_a1).unwrap();
    assert!(br_a1.len() <= 512);
    store
        .put_artifact("host-a", "codex:s1", &sha_a1, "a1.txt", &br_a1)
        .unwrap();

    // Second upload pushes host-a over 512 bytes, while staying under 512 bytes for host-b.
    let raw_a2 = next_ascii_bytes(350);
    let (sha_a2, br_a2) = compress_q6(&raw_a2).unwrap();
    assert!(br_a2.len() <= 512);
    assert!(br_a2.len() + br_a1.len() > 512);
    let err = store
        .put_artifact("host-a", "codex:s1", &sha_a2, "a2.bin", &br_a2)
        .unwrap_err();
    assert!(matches!(err, StoreError::StorageFull(_)));

    // host-b still has its own 512-byte artifact quota.
    store
        .put_artifact("host-b", "codex:b1", &sha_a2, "b2.bin", &br_a2)
        .unwrap();

    // No staging temp files remain in artifacts_dir.
    let artifacts_dir = dir.path().join("artifacts");
    let staging_leftovers: Vec<_> = std::fs::read_dir(&artifacts_dir)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(".staging."))
        })
        .collect();
    assert!(
        staging_leftovers.is_empty(),
        "staging files must be cleaned up on quota failure: {staging_leftovers:?}"
    );
}

#[test]
fn inbox_multi_rejects_duplicates_and_caps_total_budget_without_skipping_messages() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

    // Duplicate local/canonical agent entries are rejected.
    let dup_err = store
        .inbox_multi(
            "host-a",
            &MultiInboxRequest {
                agents: vec![
                    MultiInboxAgentQuery {
                        agent: "codex:s1".into(),
                        after: None,
                        thread: None,
                        include_self: false,
                    },
                    MultiInboxAgentQuery {
                        agent: "host-a:codex:s1".into(),
                        after: None,
                        thread: None,
                        include_self: false,
                    },
                ],
                limit: None,
                wait_secs: None,
                passive: None,
            },
        )
        .unwrap_err();
    assert!(matches!(dup_err, StoreError::BadRequest(_)));

    // Send 600 messages across 6 distinct agents (100 each) -> total cap is 500.
    for agent_idx in 0..6 {
        let recipient = format!("host-a:codex:r{agent_idx}");
        for m in 0..100 {
            store
                .send(
                    "host-b",
                    SendRequest {
                        agent: "codex:sender".into(),
                        to: vec![recipient.clone()],
                        performative: Performative::Announce,
                        thread: Some(format!("thr-{agent_idx}-{m}")),
                        reply_to: None,
                        body: format!("msg-{agent_idx}-{m}"),
                        payload: None,
                        idempotency_key: None,
                        expires_in_secs: None,
                        lease_secs: None,
                        task_category: None,
                        not_before_ms: None,
                    },
                )
                .unwrap();
        }
    }

    let queries: Vec<MultiInboxAgentQuery> = (0..6)
        .map(|idx| MultiInboxAgentQuery {
            agent: format!("codex:r{idx}"),
            after: Some(0),
            thread: None,
            include_self: false,
        })
        .collect();

    let first = store
        .inbox_multi(
            "host-a",
            &MultiInboxRequest {
                agents: queries.clone(),
                limit: Some(200),
                wait_secs: None,
                passive: None,
            },
        )
        .unwrap();
    assert_eq!(first.inboxes.len(), 6);
    let first_total: usize = first.inboxes.iter().map(|e| e.messages.len()).sum();
    assert_eq!(first_total, 500);
    // Sixth agent got 0 messages; its next_after must stay 0 (not advance to seq_head).
    assert_eq!(first.inboxes[5].messages.len(), 0);
    assert_eq!(first.inboxes[5].next_after, 0);

    // Follow-up poll using next_after retrieves the remaining 100 messages with zero loss.
    let follow_queries: Vec<MultiInboxAgentQuery> = first
        .inboxes
        .iter()
        .zip(queries.iter())
        .map(|(entry, q)| MultiInboxAgentQuery {
            agent: q.agent.clone(),
            after: Some(entry.next_after),
            thread: q.thread.clone(),
            include_self: q.include_self,
        })
        .collect();
    let second = store
        .inbox_multi(
            "host-a",
            &MultiInboxRequest {
                agents: follow_queries,
                limit: Some(200),
                wait_secs: None,
                passive: None,
            },
        )
        .unwrap();
    let second_total: usize = second.inboxes.iter().map(|e| e.messages.len()).sum();
    assert_eq!(second_total, 100);

    // Byte-budget test: 350 large (~16 KB) messages exceed the 4 MiB total response budget
    // even though count < 500, and remaining messages are delivered cleanly on follow-up poll.
    let dir_bytes = tempfile::tempdir().unwrap();
    let store_bytes = Store::open(dir_bytes.path(), StoreConfig::default()).unwrap();
    let big_body = "x".repeat(15 * 1024);
    for idx in 0..350 {
        let recipient = format!("host-a:codex:b{}", idx % 4);
        store_bytes
            .send(
                "host-b",
                SendRequest {
                    agent: "codex:sender".into(),
                    to: vec![recipient],
                    performative: Performative::Announce,
                    thread: Some(format!("thr-big-{idx}")),
                    reply_to: None,
                    body: big_body.clone(),
                    payload: None,
                    idempotency_key: None,
                    expires_in_secs: None,
                    lease_secs: None,
                    task_category: None,
                    not_before_ms: None,
                },
            )
            .unwrap();
    }
    let big_queries: Vec<MultiInboxAgentQuery> = (0..4)
        .map(|i| MultiInboxAgentQuery {
            agent: format!("codex:b{i}"),
            after: Some(0),
            thread: None,
            include_self: false,
        })
        .collect();
    let first_big = store_bytes
        .inbox_multi(
            "host-a",
            &MultiInboxRequest {
                agents: big_queries.clone(),
                limit: Some(200),
                wait_secs: None,
                passive: None,
            },
        )
        .unwrap();
    let first_big_count: usize = first_big.inboxes.iter().map(|e| e.messages.len()).sum();
    assert!(
        first_big_count > 200 && first_big_count < 350,
        "expected 4 MiB cap to bound count below 350, got {first_big_count}"
    );
    let follow_big: Vec<MultiInboxAgentQuery> = first_big
        .inboxes
        .iter()
        .zip(big_queries.iter())
        .map(|(entry, q)| MultiInboxAgentQuery {
            agent: q.agent.clone(),
            after: Some(entry.next_after),
            thread: q.thread.clone(),
            include_self: q.include_self,
        })
        .collect();
    let second_big = store_bytes
        .inbox_multi(
            "host-a",
            &MultiInboxRequest {
                agents: follow_big,
                limit: Some(200),
                wait_secs: None,
                passive: None,
            },
        )
        .unwrap();
    let second_big_count: usize = second_big.inboxes.iter().map(|e| e.messages.len()).sum();
    assert_eq!(first_big_count + second_big_count, 350);
}

#[test]
fn prune_expired_cleans_orphans_and_expired_artifacts_outside_write_lock() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

    let live_raw = b"live artifact payload";
    let (live_sha, live_br) = compress_q6(live_raw).unwrap();
    store
        .put_artifact("host-a", "codex:s1", &live_sha, "live.txt", &live_br)
        .unwrap();

    let artifacts_dir = dir.path().join("artifacts");
    let orphan_path = artifacts_dir.join(format!("{}.br", "f".repeat(64)));
    std::fs::write(&orphan_path, b"orphan-data").unwrap();
    assert!(orphan_path.exists());

    let (_msgs, _claims, _arts) = store.prune_expired().unwrap();
    assert!(!orphan_path.exists(), "orphan .br file should be removed");
    assert!(
        artifacts_dir.join(format!("{live_sha}.br")).exists(),
        "live .br file must remain"
    );
}

#[tokio::test]
async fn per_ip_connection_cap_and_close_header_on_401_and_429() {
    let hub = start_hub(
        Duration::from_secs(10),
        Duration::from_secs(10),
        Duration::from_secs(10),
        |cfg| {
            cfg.max_concurrent_connections = 8;
            cfg.max_concurrent_connections_per_ip = 2;
            cfg.health_requests_per_minute = 1;
        },
    )
    .await;

    // Hold 2 concurrent connections from 127.0.0.1; 3rd must be dropped even though global cap is 8.
    let h1 = tokio::task::spawn_blocking({
        let addr = hub.addr;
        let ca = hub.ca_cert.clone();
        move || connect_tls(addr, &ca)
    })
    .await
    .unwrap();
    let h2 = tokio::task::spawn_blocking({
        let addr = hub.addr;
        let ca = hub.ca_cert.clone();
        move || connect_tls(addr, &ca)
    })
    .await
    .unwrap();

    let addr = hub.addr;
    let rejected = tokio::task::spawn_blocking(move || {
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let _ = s.write_all(b"GET /aim/v1/health HTTP/1.1\r\n\r\n");
        let mut buf = [0u8; 64];
        s.read(&mut buf)
    })
    .await
    .unwrap();
    assert!(
        matches!(rejected, Ok(0) | Err(_)),
        "expected 3rd connection from same IP to drop under per-IP cap=2: {rejected:?}"
    );
    drop(h1);
    drop(h2);

    // Verify 401 includes Connection: close.
    let r401 = tokio::task::spawn_blocking({
        let addr = hub.addr;
        let ca = hub.ca_cert.clone();
        move || {
            let mut s = connect_tls(addr, &ca);
            s.write_all(
                b"GET /aim/v1/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong-token\r\n\r\n",
            )
            .unwrap();
            read_http_head(&mut s)
        }
    })
    .await
    .unwrap();
    assert!(r401.starts_with("HTTP/1.1 401 "), "got: {r401}");
    assert!(
        r401.to_ascii_lowercase().contains("connection: close"),
        "401 must send Connection: close, got: {r401}"
    );

    // Verify 429 on /v1/health includes Connection: close.
    let send_health = |addr: SocketAddr, ca: PathBuf| {
        tokio::task::spawn_blocking(move || {
            let mut s = connect_tls(addr, &ca);
            s.write_all(b"GET /aim/v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            read_http_head(&mut s)
        })
    };
    let h_ok = send_health(hub.addr, hub.ca_cert.clone()).await.unwrap();
    assert!(h_ok.starts_with("HTTP/1.1 200 "), "got: {h_ok}");
    let r429 = send_health(hub.addr, hub.ca_cert.clone()).await.unwrap();
    assert!(r429.starts_with("HTTP/1.1 429 "), "got: {r429}");
    assert!(
        r429.to_ascii_lowercase().contains("connection: close"),
        "429 must send Connection: close, got: {r429}"
    );
}
