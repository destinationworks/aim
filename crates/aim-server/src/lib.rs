pub(crate) mod assignment;
pub mod audit;
pub mod auth;
pub mod certs;
pub mod config;
pub mod handlers;
pub mod store;

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use aim_proto::crypto::{
    tls_crypto_provider, validate_cnsa2_certificate_der, CryptoPolicy, PolicyClientCertVerifier,
};
use axum_server::tls_rustls::RustlsConfig;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::audit::AuditLogger;
use crate::auth::{AuthRateLimiter, AuthState, IpRateLimiter, KeyRing, TrustedProxies};
use crate::config::ServerConfig;
use crate::handlers::{
    build_router, HostRateLimiter, HubState, SeqNotifier, WaiterTracker, DEFAULT_BODY_READ_TIMEOUT,
};
use crate::store::{HostAuthzPolicy, SharedHostAuthz, Store, StoreConfig};

pub const DEFAULT_FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) trait PeerIp {
    fn peer_ip(&self) -> Option<IpAddr>;
}

impl PeerIp for tokio::net::TcpStream {
    fn peer_ip(&self) -> Option<IpAddr> {
        self.peer_addr()
            .ok()
            .map(|addr| crate::config::canonical_ip(addr.ip()))
    }
}

struct IpConnectionGuard {
    ip: IpAddr,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for IpConnectionGuard {
    fn drop(&mut self) {
        let mut guard = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = guard.get_mut(&self.ip) {
            if *count <= 1 {
                guard.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}

#[derive(Clone)]
struct ConcurrencyLimitAcceptor<A> {
    inner: A,
    semaphore: Arc<Semaphore>,
    max_per_ip: usize,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl<A> ConcurrencyLimitAcceptor<A> {
    fn new(inner: A, max_connections: usize, max_per_ip: usize) -> Self {
        Self {
            inner,
            semaphore: Arc::new(Semaphore::new(max_connections.max(1))),
            max_per_ip: max_per_ip.max(1),
            per_ip: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

struct PermitStream<IO> {
    inner: IO,
    _permit: OwnedSemaphorePermit,
    _ip_guard: Option<IpConnectionGuard>,
}

impl<IO: AsyncRead + Unpin> AsyncRead for PermitStream<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for PermitStream<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

impl<I, S, A> axum_server::accept::Accept<I, S> for ConcurrencyLimitAcceptor<A>
where
    A: axum_server::accept::Accept<I, S> + Clone + Send + Sync + 'static,
    A::Stream: Send,
    A::Service: Send,
    A::Future: Send,
    I: PeerIp + Send + 'static,
    S: Send + 'static,
{
    type Stream = PermitStream<A::Stream>;
    type Service = A::Service;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let ip_guard = if let Some(ip) = stream.peer_ip() {
            let mut guard = self.per_ip.lock().unwrap_or_else(|e| e.into_inner());
            let entry = guard.entry(ip).or_insert(0);
            if *entry >= self.max_per_ip {
                drop(guard);
                drop(stream);
                return Box::pin(std::future::ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "max concurrent connections per IP reached",
                ))));
            }
            *entry += 1;
            Some(IpConnectionGuard {
                ip,
                counts: self.per_ip.clone(),
            })
        } else {
            None
        };
        let Ok(permit) = self.semaphore.clone().try_acquire_owned() else {
            drop(ip_guard);
            drop(stream);
            return Box::pin(std::future::ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "max concurrent connections reached",
            ))));
        };
        let inner = self.inner.clone();
        Box::pin(async move {
            let (io, svc) = inner.accept(stream, service).await?;
            Ok((
                PermitStream {
                    inner: io,
                    _permit: permit,
                    _ip_guard: ip_guard,
                },
                svc,
            ))
        })
    }
}

pub fn build_hub_state(cfg: &ServerConfig) -> Result<HubState, String> {
    let store_cfg = StoreConfig {
        agent_ttl_ms: (cfg.agent_ttl_secs as i64) * 1000,
        default_message_ttl_ms: (cfg.default_message_ttl_secs as i64) * 1000,
        default_claim_ttl_ms: (cfg.default_claim_ttl_secs as i64) * 1000,
        claim_stale_grace_ms: (cfg.claim_stale_grace_secs as i64) * 1000,
        default_accept_lease_ms: (cfg.default_accept_lease_secs as i64) * 1000,
        max_messages: cfg.max_messages,
        max_messages_per_host: cfg.max_messages_per_host,
        max_agents: cfg.max_agents,
        max_agents_per_host: cfg.max_agents_per_host,
        max_claims_per_host: cfg.max_claims_per_host,
        max_claims_per_agent: cfg.max_claims_per_agent,
        max_artifacts_total_bytes: cfg.max_artifacts_total_bytes,
        max_artifacts_bytes_per_host: cfg.max_artifacts_bytes_per_host,
        agent_retention_ms: (cfg.agent_retention_secs as i64) * 1000,
        groups: cfg.groups.clone(),
        authz: SharedHostAuthz::new(HostAuthzPolicy::from_server_config(cfg)),
    };
    let keyring = KeyRing::from_config_with_policy(&cfg.keys, &cfg.groups, cfg.crypto_policy)?;
    let store = Store::open_with_keyring(&cfg.data_dir, store_cfg, keyring.clone())?;
    store.distrust_owner_silence_before_start();
    let limiter = AuthRateLimiter::new(cfg.auth_failures_per_minute);
    let trusted_proxies = TrustedProxies::from_strings(&cfg.trusted_proxies)?;
    let auth = AuthState {
        keyring,
        limiter,
        trusted_proxies,
    };
    let notifier = Arc::new(SeqNotifier::new());
    let waiter_tracker = Arc::new(WaiterTracker::new(
        cfg.max_concurrent_waiters,
        cfg.max_waiters_per_host,
    ));
    let write_limiter = Arc::new(HostRateLimiter::new(cfg.writes_per_minute_per_host));
    let ack_limiter = Arc::new(HostRateLimiter::new(cfg.writes_per_minute_per_host));
    let read_limiter = Arc::new(HostRateLimiter::new(cfg.reads_per_minute_per_host));
    let health_limiter = IpRateLimiter::new(cfg.health_requests_per_minute);
    let audit = Arc::new(AuditLogger::new());
    Ok(HubState {
        store,
        auth,
        notifier,
        waiter_tracker,
        write_limiter,
        ack_limiter,
        read_limiter,
        health_limiter,
        body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
        audit,
    })
}

pub fn check_server_policy_floor(
    data_dir: &Path,
    active_policy: CryptoPolicy,
) -> Result<Option<CryptoPolicy>, String> {
    let floor_path = data_dir.join("crypto_policy.floor");
    let current_floor = match std::fs::symlink_metadata(&floor_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlinked crypto_policy.floor at {}",
                    floor_path.display()
                ));
            }
            let raw = aim_fs::read_private_string(&floor_path, 128)?;
            Some(CryptoPolicy::from_wire(raw.trim())?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("cannot read {}: {e}", floor_path.display())),
    };
    if let Some(floor) = current_floor {
        if active_policy.rank() < floor.rank() {
            return Err(format!(
                "refusing crypto_policy '{}' below persisted monotonic floor '{}'",
                active_policy.as_str(),
                floor.as_str()
            ));
        }
    }
    Ok(current_floor)
}

pub fn enforce_server_policy_floor(
    data_dir: &Path,
    active_policy: CryptoPolicy,
) -> Result<(), String> {
    aim_fs::ensure_private_dir(data_dir).map_err(|e| {
        format!(
            "failed preparing aim-server data_dir {}: {e}",
            data_dir.display()
        )
    })?;
    let current_floor = check_server_policy_floor(data_dir, active_policy)?;
    if let Some(floor) = current_floor {
        if active_policy.rank() == floor.rank() {
            return Ok(());
        }
    }
    let floor_path = data_dir.join("crypto_policy.floor");
    aim_fs::write_private_atomic(&floor_path, active_policy.as_str().as_bytes(), true)
}

pub async fn load_tls_config(cert_path: &Path, key_path: &Path) -> Result<RustlsConfig, String> {
    load_tls_config_with_policy(cert_path, key_path, None, CryptoPolicy::Pqc).await
}

pub fn build_rustls_server_config(
    cert_path: &Path,
    key_path: &Path,
    client_ca_cert: Option<&Path>,
    policy: CryptoPolicy,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let provider = Arc::new(tls_crypto_provider(policy));
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cert_bytes = aim_fs::read_trusted_config_bytes(cert_path, 1024 * 1024)?;
    let key_bytes = zeroize::Zeroizing::new(aim_fs::read_private_bytes(key_path, 1024 * 1024)?);
    use rustls::pki_types::pem::PemObject;
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_slice_iter(&cert_bytes)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid TLS certificate PEM {}: {e}", cert_path.display()))?;
    if certs.is_empty() {
        return Err(format!(
            "TLS certificate {} contains no certificates",
            cert_path.display()
        ));
    }
    if policy.requires_cnsa2_certs() {
        for cert in &certs {
            validate_cnsa2_certificate_der(cert.as_ref()).map_err(|e| {
                format!(
                    "TLS certificate {} rejected by {} policy: {e}",
                    cert_path.display(),
                    policy.as_str()
                )
            })?;
        }
    }
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|e| format!("invalid TLS private key PEM {}: {e}", key_path.display()))?;

    let versions: &[&'static rustls::SupportedProtocolVersion] = if policy.requires_tls13_only() {
        &[&rustls::version::TLS13]
    } else {
        rustls::ALL_VERSIONS
    };
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| format!("invalid TLS protocol configuration: {e}"))?;

    let sibling_ca = cert_path.with_file_name("ca.crt");
    let sibling_ca_present = std::fs::symlink_metadata(&sibling_ca).is_ok();
    if sibling_ca_present && client_ca_cert.is_none_or(|p| p != sibling_ca.as_path()) {
        crate::certs::verify_companion_trust_manifest_if_present(
            &sibling_ca,
            Some(cert_path),
            policy,
        )?;
    } else if !sibling_ca_present && client_ca_cert.is_none() {
        let companion_man = cert_path.with_file_name("ca-trust-manifest.json");
        let companion_pub = cert_path.with_file_name("ca-trust-signing.pub.json");
        if std::fs::symlink_metadata(&companion_man).is_ok()
            || std::fs::symlink_metadata(&companion_pub).is_ok()
        {
            return Err(format!(
                "dual-signed trust manifest companion files exist next to {}, but {} is missing",
                cert_path.display(),
                sibling_ca.display()
            ));
        }
    }

    let builder = if let Some(client_ca_path) = client_ca_cert {
        crate::certs::verify_companion_trust_manifest_if_present(
            client_ca_path,
            Some(cert_path),
            policy,
        )?;
        let ca_bytes = aim_fs::read_trusted_config_bytes(client_ca_path, 1024 * 1024)?;
        let ca_certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(&ca_bytes)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| {
                    format!(
                        "invalid client CA certificate PEM {}: {e}",
                        client_ca_path.display()
                    )
                })?;
        if ca_certs.is_empty() {
            return Err(format!(
                "client CA certificate {} contains no certificates",
                client_ca_path.display()
            ));
        }
        let mut roots = rustls::RootCertStore::empty();
        for der in ca_certs {
            if policy.requires_cnsa2_certs() {
                validate_cnsa2_certificate_der(der.as_ref()).map_err(|e| {
                    format!(
                        "client CA {} rejected by {} policy: {e}",
                        client_ca_path.display(),
                        policy.as_str()
                    )
                })?;
            }
            roots.add(der).map_err(|e| {
                format!(
                    "invalid client CA certificate {}: {e}",
                    client_ca_path.display()
                )
            })?;
        }
        let verifier = PolicyClientCertVerifier::new(Arc::new(roots), policy)?;
        builder.with_client_cert_verifier(Arc::new(verifier))
    } else {
        builder.with_no_client_auth()
    };

    let mut tls_cfg = builder
        .with_single_cert(certs, key)
        .map_err(|e| format!("invalid TLS cert/key pair: {e}"))?;
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(tls_cfg))
}

pub async fn load_tls_config_with_policy(
    cert_path: &Path,
    key_path: &Path,
    client_ca_cert: Option<&Path>,
    policy: CryptoPolicy,
) -> Result<RustlsConfig, String> {
    let tls_cfg = build_rustls_server_config(cert_path, key_path, client_ca_cert, policy)?;
    Ok(RustlsConfig::from_config(tls_cfg))
}

pub async fn serve(cfg: ServerConfig, addr: SocketAddr) -> Result<(), String> {
    let handle = axum_server::Handle::new();
    serve_with_handle(cfg, addr, handle, None).await
}

pub async fn serve_with_config_path(
    cfg: ServerConfig,
    addr: SocketAddr,
    config_path: PathBuf,
) -> Result<(), String> {
    let handle = axum_server::Handle::new();
    serve_with_handle(cfg, addr, handle, Some(config_path)).await
}

pub async fn serve_with_handle(
    cfg: ServerConfig,
    addr: SocketAddr,
    handle: axum_server::Handle<SocketAddr>,
    config_path: Option<PathBuf>,
) -> Result<(), String> {
    serve_with_timeouts(
        cfg,
        addr,
        handle,
        config_path,
        DEFAULT_FIRST_REQUEST_TIMEOUT,
        DEFAULT_HEADER_READ_TIMEOUT,
        DEFAULT_BODY_READ_TIMEOUT,
    )
    .await
}

pub async fn serve_with_timeouts(
    cfg: ServerConfig,
    addr: SocketAddr,
    handle: axum_server::Handle<SocketAddr>,
    config_path: Option<PathBuf>,
    first_request_timeout: Duration,
    header_read_timeout: Duration,
    body_read_timeout: Duration,
) -> Result<(), String> {
    let tls = load_tls_config_with_policy(
        &cfg.tls_cert,
        &cfg.tls_key,
        cfg.client_ca_cert.as_deref(),
        cfg.crypto_policy,
    )
    .await?;
    enforce_server_policy_floor(&cfg.data_dir, cfg.crypto_policy)?;
    let mut state = build_hub_state(&cfg)?;
    state.body_read_timeout = body_read_timeout;

    let shutdown_notify = Arc::new(tokio::sync::Notify::new());

    // Background pruner (every 5 minutes)
    let cleanup_store = state.store.clone();
    let pruner_shutdown = shutdown_notify.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(300));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let s = cleanup_store.clone();
                    let _ = tokio::task::spawn_blocking(move || s.prune_expired()).await;
                }
                _ = pruner_shutdown.notified() => {
                    break;
                }
            }
        }
    });

    // Unix SIGHUP reload (atomically updates TLS config + keyring/policy/authz without split-brain)
    #[cfg(unix)]
    if let Some(cfg_path) = config_path {
        let keyring = state.auth.keyring.clone();
        let trusted_proxies = state.auth.trusted_proxies.clone();
        let reload_store = state.store.clone();
        let reload_audit = state.audit.clone();
        let reload_tls = tls.clone();
        let initial_data_dir = cfg.data_dir.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            if let Ok(mut sighup) = signal(SignalKind::hangup()) {
                while sighup.recv().await.is_some() {
                    match ServerConfig::load(&cfg_path) {
                        Ok(new_cfg) => {
                            if let Err(floor_err) =
                                check_server_policy_floor(&initial_data_dir, new_cfg.crypto_policy)
                            {
                                reload_audit.record_key_reload(
                                    false,
                                    0,
                                    new_cfg.groups.len(),
                                    Some(new_cfg.crypto_policy.as_str()),
                                    Some("policy_floor_downgrade_rejected"),
                                );
                                eprintln!(
                                    "aim-server: SIGHUP: rejected config reload: {floor_err}"
                                );
                                continue;
                            }
                            let tls_res = build_rustls_server_config(
                                &new_cfg.tls_cert,
                                &new_cfg.tls_key,
                                new_cfg.client_ca_cert.as_deref(),
                                new_cfg.crypto_policy,
                            );
                            match tls_res {
                                Ok(new_tls_cfg) => {
                                    match keyring.reload_config_with_policy(
                                        &new_cfg.keys,
                                        &new_cfg.groups,
                                        new_cfg.crypto_policy,
                                    ) {
                                        Ok(n) => {
                                            if let Err(floor_err) = enforce_server_policy_floor(
                                                &initial_data_dir,
                                                new_cfg.crypto_policy,
                                            ) {
                                                reload_audit.record_key_reload(
                                                    false,
                                                    0,
                                                    new_cfg.groups.len(),
                                                    Some(new_cfg.crypto_policy.as_str()),
                                                    Some("policy_floor_write_failed"),
                                                );
                                                eprintln!(
                                                    "aim-server: SIGHUP: failed persisting policy floor: {floor_err}"
                                                );
                                                continue;
                                            }
                                            let _ =
                                                trusted_proxies.reload(&new_cfg.trusted_proxies);
                                            reload_store.reload_authz(
                                                HostAuthzPolicy::from_server_config(&new_cfg),
                                            );
                                            reload_tls.reload_from_config(new_tls_cfg);
                                            reload_audit.record_key_reload(
                                                true,
                                                n,
                                                new_cfg.groups.len(),
                                                Some(new_cfg.crypto_policy.as_str()),
                                                None,
                                            );
                                            eprintln!(
                                                "aim-server: SIGHUP: reloaded {n} keys, {} groups, and TLS policy '{}' from {}",
                                                new_cfg.groups.len(),
                                                new_cfg.crypto_policy.as_str(),
                                                cfg_path.display()
                                            );
                                        }
                                        Err(e) => {
                                            reload_audit.record_key_reload(
                                                false,
                                                0,
                                                new_cfg.groups.len(),
                                                Some(new_cfg.crypto_policy.as_str()),
                                                Some("keyring_reload_failed"),
                                            );
                                            eprintln!(
                                                "aim-server: SIGHUP: failed reloading keys/groups: {e}"
                                            );
                                        }
                                    }
                                }
                                Err(e) => {
                                    reload_audit.record_key_reload(
                                        false,
                                        0,
                                        new_cfg.groups.len(),
                                        Some(new_cfg.crypto_policy.as_str()),
                                        Some("tls_reload_failed"),
                                    );
                                    eprintln!(
                                        "aim-server: SIGHUP: failed reloading TLS config (keeping existing TLS and auth): {e}"
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            reload_audit.record_key_reload(
                                false,
                                0,
                                0,
                                None,
                                Some("config_load_failed"),
                            );
                            eprintln!(
                                "aim-server: SIGHUP: failed reading config {}: {e}",
                                cfg_path.display()
                            );
                        }
                    }
                }
            }
        });
    }

    // Graceful shutdown listener (SIGINT / SIGTERM)
    let shutdown_handle = handle.clone();
    let shutdown_alert = shutdown_notify.clone();
    tokio::spawn(async move {
        let ctrl_c = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = ctrl_c => {},
                _ = async {
                    if let Some(ref mut st) = sigterm {
                        st.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {},
            }
        }
        #[cfg(not(unix))]
        {
            let _ = ctrl_c.await;
        }
        eprintln!("aim-server: shutting down gracefully...");
        shutdown_alert.notify_waiters();
        shutdown_handle.graceful_shutdown(Some(Duration::from_secs(5)));
    });

    let app = build_router(&cfg.base_path, state.clone());
    eprintln!(
        "aim-server listening on https://{}{} (keys={})",
        addr,
        cfg.base_path,
        cfg.keys.iter().filter(|k| k.enabled).count()
    );
    if let Some(warning) = cfg.claim_silence_warning() {
        eprintln!("aim-server: warning: {warning}");
    }

    #[cfg(not(unix))]
    let _ = &config_path;

    let mut server = axum_server::bind_rustls(addr, tls)
        .handle(handle)
        .http1_only()
        .first_request_timeout(Some(first_request_timeout))
        .map(|inner| {
            ConcurrencyLimitAcceptor::new(
                inner,
                cfg.max_concurrent_connections,
                cfg.max_concurrent_connections_per_ip,
            )
        });
    server
        .http_builder()
        .http1()
        .header_read_timeout(Some(header_read_timeout))
        .max_buf_size(64 * 1024);

    let res = server
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .map_err(|e| format!("server error: {e}"));

    let _ = state.store.checkpoint_truncate();
    res
}
