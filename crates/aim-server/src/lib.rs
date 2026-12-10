pub(crate) mod assignment;
pub mod auth;
pub mod certs;
pub mod config;
pub mod handlers;
pub mod store;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aim_proto::crypto::{
    tls_crypto_provider, validate_cnsa2_certificate_der, CryptoPolicy, PolicyClientCertVerifier,
};
use axum_server::tls_rustls::RustlsConfig;

use crate::auth::{AuthRateLimiter, AuthState, KeyRing};
use crate::config::ServerConfig;
use crate::handlers::{build_router, HubState, SeqNotifier, WaiterTracker, WriteRateLimiter};
use crate::store::{Store, StoreConfig};

pub fn build_hub_state(cfg: &ServerConfig) -> Result<HubState, String> {
    let store_cfg = StoreConfig {
        agent_ttl_ms: (cfg.agent_ttl_secs as i64) * 1000,
        default_message_ttl_ms: (cfg.default_message_ttl_secs as i64) * 1000,
        default_claim_ttl_ms: (cfg.default_claim_ttl_secs as i64) * 1000,
        default_accept_lease_ms: (cfg.default_accept_lease_secs as i64) * 1000,
        max_messages: cfg.max_messages,
        max_agents: cfg.max_agents,
        max_claims_per_host: cfg.max_claims_per_host,
        max_artifacts_total_bytes: cfg.max_artifacts_total_bytes,
        agent_retention_ms: (cfg.agent_retention_secs as i64) * 1000,
        groups: cfg.groups.clone(),
    };
    let keyring = KeyRing::from_config_with_policy(&cfg.keys, &cfg.groups, cfg.crypto_policy)?;
    let store = Store::open_with_keyring(&cfg.data_dir, store_cfg, keyring.clone())?;
    let limiter = AuthRateLimiter::new(cfg.auth_failures_per_minute);
    let auth = AuthState { keyring, limiter };
    let notifier = Arc::new(SeqNotifier::new());
    let waiter_tracker = Arc::new(WaiterTracker::new(
        cfg.max_concurrent_waiters,
        cfg.max_waiters_per_host,
    ));
    let write_limiter = Arc::new(WriteRateLimiter::new(cfg.writes_per_minute_per_host));
    Ok(HubState {
        store,
        auth,
        notifier,
        waiter_tracker,
        write_limiter,
    })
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

    let builder = if let Some(client_ca_path) = client_ca_cert {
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
    let tls = load_tls_config_with_policy(
        &cfg.tls_cert,
        &cfg.tls_key,
        cfg.client_ca_cert.as_deref(),
        cfg.crypto_policy,
    )
    .await?;
    let state = build_hub_state(&cfg)?;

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

    // Unix SIGHUP reload (atomically updates TLS config + keyring/policy without split-brain)
    #[cfg(unix)]
    if let Some(cfg_path) = config_path {
        let keyring = state.auth.keyring.clone();
        let reload_tls = tls.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            if let Ok(mut sighup) = signal(SignalKind::hangup()) {
                while sighup.recv().await.is_some() {
                    match ServerConfig::load(&cfg_path) {
                        Ok(new_cfg) => {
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
                                            reload_tls.reload_from_config(new_tls_cfg);
                                            eprintln!(
                                                "aim-server: SIGHUP: reloaded {n} keys, {} groups, and TLS policy '{}' from {}",
                                                new_cfg.groups.len(),
                                                new_cfg.crypto_policy.as_str(),
                                                cfg_path.display()
                                            );
                                        }
                                        Err(e) => eprintln!(
                                            "aim-server: SIGHUP: failed reloading keys/groups: {e}"
                                        ),
                                    }
                                }
                                Err(e) => eprintln!(
                                    "aim-server: SIGHUP: failed reloading TLS config (keeping existing TLS and auth): {e}"
                                ),
                            }
                        }
                        Err(e) => eprintln!(
                            "aim-server: SIGHUP: failed reading config {}: {e}",
                            cfg_path.display()
                        ),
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

    #[cfg(not(unix))]
    let _ = &config_path;

    let mut server = axum_server::bind_rustls(addr, tls).handle(handle);
    server.http_builder().http1().max_buf_size(64 * 1024);

    let res = server
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .map_err(|e| format!("server error: {e}"));

    let _ = state.store.checkpoint_truncate();
    res
}
