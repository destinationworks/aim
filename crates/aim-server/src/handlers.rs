use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aim_proto::address::AgentId;
use aim_proto::wire::{
    check_sha256, AckRequest, BuildInfo, ClaimHeartbeatRequest, ClaimRequest, DeregisterRequest,
    HealthResponse, MultiInboxRequest, MultiInboxResponse, RegisterRequest, ReleaseRequest,
    SendRequest,
};
use aim_proto::{MAX_ARTIFACT_BR_BYTES, MAX_WAIT_SECS, PROTOCOL};
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::header::{CONNECTION, CONTENT_DISPOSITION, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::watch;
use tokio::time::{sleep_until, Instant};

use crate::audit::{is_authz_denial, store_error_reason, AuditLogger};
use crate::auth::{require_bearer, resolve_client_ip, AuthState, AuthenticatedHost, IpRateLimiter};
use crate::store::{SendNotify, Store, StoreError};

pub const DEFAULT_BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub struct WaiterTracker {
    max_concurrent: usize,
    max_per_host: usize,
    state: Mutex<WaiterState>,
}

#[derive(Default)]
struct WaiterState {
    active_global: usize,
    active_per_host: HashMap<String, usize>,
}

impl WaiterTracker {
    pub fn new(max_concurrent: usize, max_per_host: usize) -> Self {
        Self {
            max_concurrent,
            max_per_host,
            state: Mutex::new(WaiterState::default()),
        }
    }

    pub fn active_for(&self, host: &str) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active_per_host
            .get(host)
            .copied()
            .unwrap_or_default()
    }

    pub fn try_acquire(self: &Arc<Self>, host: &str) -> Result<WaiterGuard, String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "waiter tracker lock poisoned".to_string())?;
        if state.active_global >= self.max_concurrent {
            return Err("too many concurrent long-poll connections".into());
        }

        let host_count = state.active_per_host.entry(host.to_string()).or_insert(0);
        if *host_count >= self.max_per_host {
            return Err(format!(
                "too many concurrent long-poll connections for host '{host}'"
            ));
        }

        *host_count += 1;
        state.active_global += 1;
        drop(state);

        Ok(WaiterGuard {
            tracker: self.clone(),
            host: host.to_string(),
        })
    }
}

pub struct WaiterGuard {
    tracker: Arc<WaiterTracker>,
    host: String,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        let mut state = self
            .tracker
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.active_global = state.active_global.saturating_sub(1);
        if let Some(count) = state.active_per_host.get_mut(&self.host) {
            if *count > 1 {
                *count -= 1;
            } else {
                state.active_per_host.remove(&self.host);
            }
        }
    }
}

pub struct SeqNotifier {
    broadcast: watch::Sender<u64>,
    by_host: Mutex<HashMap<String, watch::Sender<u64>>>,
}

impl Default for SeqNotifier {
    fn default() -> Self {
        Self::new()
    }
}

impl SeqNotifier {
    pub fn new() -> Self {
        let (broadcast, _) = watch::channel(0u64);
        Self {
            broadcast,
            by_host: Mutex::new(HashMap::new()),
        }
    }

    pub fn subscribe(&self, host: &str) -> (watch::Receiver<u64>, watch::Receiver<u64>) {
        let broadcast_rx = self.broadcast.subscribe();
        let host_rx = match self.by_host.lock() {
            Ok(mut map) => {
                if map.len() > 64 {
                    map.retain(|_, sender| sender.receiver_count() > 0);
                }
                map.entry(host.to_string())
                    .or_insert_with(|| watch::channel(0u64).0)
                    .subscribe()
            }
            Err(_) => self.broadcast.subscribe(),
        };
        (broadcast_rx, host_rx)
    }

    pub fn notify(&self, event: &SendNotify) {
        match &event.target_hosts {
            None => {
                let _ = self.broadcast.send(event.seq);
            }
            Some(hosts) => {
                let targets: Vec<watch::Sender<u64>> = self
                    .by_host
                    .lock()
                    .map(|map| {
                        hosts
                            .iter()
                            .filter_map(|host| map.get(host).cloned())
                            .collect()
                    })
                    .unwrap_or_default();
                for sender in targets {
                    let _ = sender.send(event.seq);
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct HubState {
    pub store: Store,
    pub auth: AuthState,
    pub notifier: Arc<SeqNotifier>,
    pub waiter_tracker: Arc<WaiterTracker>,
    pub write_limiter: Arc<HostRateLimiter>,
    pub ack_limiter: Arc<HostRateLimiter>,
    pub read_limiter: Arc<HostRateLimiter>,
    pub health_limiter: IpRateLimiter,
    pub body_read_timeout: Duration,
    pub audit: Arc<AuditLogger>,
}

pub struct HostRateLimiter {
    max_per_minute: u32,
    hits: Mutex<HashMap<String, VecDeque<std::time::Instant>>>,
}

pub type WriteRateLimiter = HostRateLimiter;

impl HostRateLimiter {
    pub fn new(max_per_minute: u32) -> Self {
        Self {
            max_per_minute,
            hits: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_and_record(&self, host: &str) -> Result<(), u64> {
        self.check_and_record_at(host, std::time::Instant::now())
    }

    fn check_and_record_at(&self, host: &str, now: std::time::Instant) -> Result<(), u64> {
        let window = Duration::from_secs(60);
        let mut guard = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() > 64 {
            guard.retain(|_, q| {
                while q
                    .front()
                    .is_some_and(|t| now.saturating_duration_since(*t) >= window)
                {
                    q.pop_front();
                }
                !q.is_empty()
            });
        }
        let entries = guard.entry(host.to_string()).or_default();
        while entries
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= window)
        {
            entries.pop_front();
        }
        if entries.len() >= self.max_per_minute as usize {
            let oldest = entries.front().copied().unwrap_or(now);
            let remaining = window
                .saturating_sub(now.saturating_duration_since(oldest))
                .as_secs()
                .max(1);
            return Err(remaining);
        }
        entries.push_back(now);
        Ok(())
    }
}

fn rate_limited_response(retry_after: u64, msg: &str) -> Response {
    let mut resp = (StatusCode::TOO_MANY_REQUESTS, Json(json!({ "error": msg }))).into_response();
    if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
        resp.headers_mut().insert(RETRY_AFTER, val);
    }
    resp.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    resp
}

async fn enforce_host_limiter(
    limiter: &HostRateLimiter,
    host: &str,
    msg: &str,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    if let Err(retry_after) = limiter.check_and_record(host) {
        return rate_limited_response(retry_after, msg);
    }
    next.run(req).await
}

async fn enforce_write_rate_limit(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    enforce_host_limiter(
        &state.write_limiter,
        &host,
        "write rate limit exceeded for host",
        req,
        next,
    )
    .await
}

async fn enforce_ack_rate_limit(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    enforce_host_limiter(
        &state.ack_limiter,
        &host,
        "ack/release rate limit exceeded for host",
        req,
        next,
    )
    .await
}

async fn enforce_read_rate_limit(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    enforce_host_limiter(
        &state.read_limiter,
        &host,
        "read rate limit exceeded for host",
        req,
        next,
    )
    .await
}

async fn throttle_health(
    State(state): State<HubState>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    if let Some(ip) = resolve_client_ip(&req, &state.auth.trusted_proxies) {
        if let Err(retry_after) = state.health_limiter.check_and_record(ip) {
            return rate_limited_response(retry_after, "too many health checks");
        }
    }
    next.run(req).await
}

async fn body_read_timeout(
    State(state): State<HubState>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let is_artifact_put =
        req.method() == Method::PUT && req.uri().path().starts_with("/v1/artifacts/");
    let max_bytes = if is_artifact_put {
        MAX_ARTIFACT_BR_BYTES + 16 * 1024
    } else {
        64 * 1024
    };
    let timeout_dur = if is_artifact_put {
        state.body_read_timeout.saturating_mul(3)
    } else {
        state.body_read_timeout
    };

    let (parts, body) = req.into_parts();
    if body.is_end_stream() {
        return next
            .run(axum::extract::Request::from_parts(parts, body))
            .await;
    }

    match tokio::time::timeout(timeout_dur, axum::body::to_bytes(body, max_bytes)).await {
        Ok(Ok(bytes)) => {
            let req = axum::extract::Request::from_parts(parts, Body::from(bytes));
            next.run(req).await
        }
        Ok(Err(_)) => {
            let mut resp = (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "error": "request body exceeds size limit or failed to read" })),
            )
                .into_response();
            resp.headers_mut()
                .insert(CONNECTION, HeaderValue::from_static("close"));
            resp
        }
        Err(_) => {
            let mut resp = (
                StatusCode::REQUEST_TIMEOUT,
                Json(json!({ "error": "request body read timed out" })),
            )
                .into_response();
            resp.headers_mut()
                .insert(CONNECTION, HeaderValue::from_static("close"));
            resp
        }
    }
}

async fn security_headers(req: axum::extract::Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    resp
}

#[derive(Clone, Copy)]
struct QuotaExceededAudit;

async fn audit_auth_middleware(
    State(state): State<HubState>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string());
    let method = req.method().as_str().to_string();
    let resp = next.run(req).await;
    match resp.status() {
        StatusCode::UNAUTHORIZED => {
            state
                .audit
                .record_auth_deny(peer_ip.as_deref(), &method, "unauthorized");
        }
        StatusCode::TOO_MANY_REQUESTS => {
            if resp.extensions().get::<QuotaExceededAudit>().is_some() {
                state
                    .audit
                    .record_quota_exceeded(peer_ip.as_deref(), &method, "quota_exceeded");
            } else {
                state
                    .audit
                    .record_auth_deny(peer_ip.as_deref(), &method, "rate_limited");
            }
        }
        _ => {}
    }
    resp
}

pub fn build_router(base_path: &str, state: HubState) -> Router {
    let write_limited = Router::new()
        .route("/v1/register", post(register_handler))
        .route("/v1/wake/presence", post(wake_presence_handler))
        .route("/v1/deregister", post(deregister_handler))
        .route("/v1/send", post(send_handler))
        .route("/v1/claim", post(claim_handler))
        .route(
            "/v1/artifacts/{sha256}",
            put(put_artifact_handler)
                .layer(DefaultBodyLimit::max(MAX_ARTIFACT_BR_BYTES + 16 * 1024)),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            body_read_timeout,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_write_rate_limit,
        ));

    let ack_limited = Router::new()
        .route("/v1/ack", post(ack_handler))
        .route("/v1/release", post(release_handler))
        .route("/v1/claim/heartbeat", post(claim_heartbeat_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            body_read_timeout,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_ack_rate_limit,
        ));

    let read_limited = Router::new()
        .route("/v1/inbox", get(inbox_handler))
        .route("/v1/inbox/multi", post(inbox_multi_handler))
        .route("/v1/status", get(status_handler))
        .route("/v1/version", get(version_handler))
        .route("/v1/thread/{thread}", get(thread_handler))
        .route("/v1/artifacts/{sha256}", get(get_artifact_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            body_read_timeout,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_read_rate_limit,
        ));

    let authed = Router::new()
        .merge(write_limited)
        .merge(ack_limited)
        .merge(read_limited)
        .layer(middleware::from_fn_with_state(
            state.auth.clone(),
            require_bearer,
        ));

    let health = Router::new()
        .route("/v1/health", get(health_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            throttle_health,
        ));

    let v1 = Router::new()
        .merge(health)
        .merge(authed)
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            audit_auth_middleware,
        ))
        .layer(middleware::from_fn(security_headers))
        .with_state(state);

    if base_path.is_empty() {
        v1
    } else {
        Router::new().nest(base_path, v1)
    }
}

pub struct ApiError(StoreError);

impl From<StoreError> for ApiError {
    fn from(value: StoreError) -> Self {
        Self(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let is_quota = matches!(self.0, StoreError::QuotaExceeded(_));
        let (status, msg) = match self.0 {
            StoreError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            StoreError::Forbidden(m) => (StatusCode::FORBIDDEN, m),
            StoreError::NotFound(m) => (StatusCode::NOT_FOUND, m),
            StoreError::Conflict(m) => (StatusCode::CONFLICT, m),
            StoreError::QuotaExceeded(m) => (StatusCode::TOO_MANY_REQUESTS, m),
            StoreError::StorageFull(m) => (StatusCode::INSUFFICIENT_STORAGE, m),
            StoreError::Internal(m) => {
                eprintln!("aim-server: internal error: {m}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal server error".into(),
                )
            }
        };
        let mut resp = (status, Json(json!({ "error": msg }))).into_response();
        if is_quota {
            resp.extensions_mut().insert(QuotaExceededAudit);
        }
        resp
    }
}

async fn blocking<F, T>(f: F) -> Result<T, ApiError>
where
    F: FnOnce() -> Result<T, StoreError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ApiError(StoreError::Internal(format!("worker panicked: {e}"))))?
        .map_err(ApiError)
}

async fn health_handler() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".into(),
        protocol: PROTOCOL.into(),
    })
}

async fn version_handler() -> Json<BuildInfo> {
    Json(aim_proto::local_build_info(false))
}

async fn wake_presence_handler(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    Json(req): Json<aim_proto::wire::WakePresence>,
) -> Result<Json<aim_proto::wire::WakePresenceResponse>, ApiError> {
    let store = state.store.clone();
    let caller = host.clone();
    let result = blocking(move || store.wake_presence(&caller, req)).await;
    if let Err(ApiError(err)) = &result {
        if is_authz_denial(err) {
            state
                .audit
                .record_authz_deny(&host, "wake_presence", store_error_reason(err));
        }
    }
    result.map(Json)
}

async fn register_handler(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    Json(req): Json<RegisterRequest>,
) -> Result<Json<aim_proto::wire::RegisterResponse>, ApiError> {
    let validated_agent = AgentId::from_local(&host, &req.agent)
        .ok()
        .map(|id| id.to_string());
    let store = state.store.clone();
    let audit_host = host.clone();
    match blocking(move || store.register(&host, req)).await {
        Ok(res) => {
            state
                .audit
                .record_register(&audit_host, Some(&res.agent), "allow", None);
            Ok(Json(res))
        }
        Err(ApiError(err)) => {
            let reason = store_error_reason(&err);
            state.audit.record_register(
                &audit_host,
                validated_agent.as_deref(),
                "deny",
                Some(reason),
            );
            if is_authz_denial(&err) {
                state
                    .audit
                    .record_authz_deny(&audit_host, "register", reason);
            }
            Err(ApiError(err))
        }
    }
}

async fn deregister_handler(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    Json(req): Json<DeregisterRequest>,
) -> Result<Json<aim_proto::wire::DeregisterResponse>, ApiError> {
    let validated_agent = AgentId::from_local(&host, &req.agent)
        .ok()
        .map(|id| id.to_string());
    let store = state.store.clone();
    let audit_host = host.clone();
    match blocking(move || store.deregister(&host, req)).await {
        Ok(res) => {
            state
                .audit
                .record_deregister(&audit_host, Some(&res.agent), "allow", None);
            Ok(Json(res))
        }
        Err(ApiError(err)) => {
            let reason = store_error_reason(&err);
            state.audit.record_deregister(
                &audit_host,
                validated_agent.as_deref(),
                "deny",
                Some(reason),
            );
            if is_authz_denial(&err) {
                state
                    .audit
                    .record_authz_deny(&audit_host, "deregister", reason);
            }
            Err(ApiError(err))
        }
    }
}

async fn send_handler(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    Json(req): Json<SendRequest>,
) -> Result<Json<aim_proto::wire::SendResponse>, ApiError> {
    let perf = req.performative.as_str().to_string();
    let validated_agent = AgentId::from_local(&host, &req.agent)
        .ok()
        .map(|id| id.to_string());
    let store = state.store.clone();
    let audit_host = host.clone();
    match blocking(move || store.send(&host, req)).await {
        Ok((res, notify)) => {
            state.audit.record_send(
                &audit_host,
                validated_agent.as_deref(),
                &perf,
                Some(res.seq),
                Some(&res.thread),
                Some(res.duplicate),
                "allow",
                None,
            );
            if let Some(event) = notify {
                state.notifier.notify(&event);
            }
            Ok(Json(res))
        }
        Err(ApiError(err)) => {
            let reason = store_error_reason(&err);
            state.audit.record_send(
                &audit_host,
                validated_agent.as_deref(),
                &perf,
                None,
                None,
                None,
                "deny",
                Some(reason),
            );
            if is_authz_denial(&err) || matches!(err, StoreError::Conflict(_)) {
                state.audit.record_authz_deny(&audit_host, "send", reason);
            }
            Err(ApiError(err))
        }
    }
}

#[derive(Deserialize)]
pub struct InboxQuery {
    pub agent: String,
    pub after: Option<u64>,
    pub limit: Option<u32>,
    pub wait: Option<u64>,
    pub thread: Option<String>,
    pub include_self: Option<bool>,
    pub passive: Option<bool>,
}

#[allow(clippy::too_many_arguments)]
async fn run_query(
    store: Store,
    host: String,
    agent: String,
    after: Option<u64>,
    limit: Option<u32>,
    thread: Option<String>,
    include_self: bool,
    passive: bool,
) -> Result<aim_proto::wire::InboxResponse, ApiError> {
    blocking(move || {
        store.inbox_with_options(
            &host,
            &agent,
            after,
            limit,
            thread.as_deref(),
            include_self,
            passive,
        )
    })
    .await
}

async fn run_multi_query(
    store: Store,
    host: String,
    req: MultiInboxRequest,
) -> Result<MultiInboxResponse, ApiError> {
    blocking(move || store.inbox_multi(&host, &req)).await
}

async fn inbox_handler(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    Query(q): Query<InboxQuery>,
) -> Result<Json<aim_proto::wire::InboxResponse>, ApiError> {
    let wait_secs = q.wait.unwrap_or(0).min(MAX_WAIT_SECS);
    let include_self = q.include_self.unwrap_or(false);
    let passive = q.passive.unwrap_or(false);
    let (mut broadcast_rx, mut host_rx) = state.notifier.subscribe(&host);
    broadcast_rx.borrow_and_update();
    host_rx.borrow_and_update();

    let first = run_query(
        state.store.clone(),
        host.clone(),
        q.agent.clone(),
        q.after,
        q.limit,
        q.thread.clone(),
        include_self,
        passive,
    )
    .await?;

    if !first.messages.is_empty() || wait_secs == 0 {
        return Ok(Json(first));
    }

    let _waiter_guard = state
        .waiter_tracker
        .try_acquire(&host)
        .map_err(|e| ApiError(StoreError::QuotaExceeded(e)))?;

    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    let mut latest = first;
    let mut scan_after = if q.thread.is_none() && latest.next_after > 0 {
        Some(latest.next_after)
    } else {
        q.after
    };

    loop {
        tokio::select! {
            changed = broadcast_rx.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            changed = host_rx.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            _ = sleep_until(deadline) => {
                break;
            }
        }
        latest = run_query(
            state.store.clone(),
            host.clone(),
            q.agent.clone(),
            scan_after,
            q.limit,
            q.thread.clone(),
            include_self,
            passive,
        )
        .await?;
        if !latest.messages.is_empty() {
            break;
        }
        if q.thread.is_none() && latest.next_after > 0 {
            scan_after = Some(latest.next_after);
        }
    }
    Ok(Json(latest))
}

async fn inbox_multi_handler(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    Json(req): Json<MultiInboxRequest>,
) -> Result<Json<MultiInboxResponse>, ApiError> {
    req.validate()
        .map_err(|e| ApiError(StoreError::BadRequest(e)))?;
    let wait_secs = req.wait_secs.unwrap_or(0).min(MAX_WAIT_SECS);
    let (mut broadcast_rx, mut host_rx) = state.notifier.subscribe(&host);
    broadcast_rx.borrow_and_update();
    host_rx.borrow_and_update();

    let first = run_multi_query(state.store.clone(), host.clone(), req.clone()).await?;
    if first.inboxes.iter().any(|entry| !entry.messages.is_empty()) || wait_secs == 0 {
        return Ok(Json(first));
    }

    let _waiter_guard = state
        .waiter_tracker
        .try_acquire(&host)
        .map_err(|e| ApiError(StoreError::QuotaExceeded(e)))?;

    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    let mut latest = first;
    let mut scan_req = req;
    for (entry, query) in latest.inboxes.iter().zip(scan_req.agents.iter_mut()) {
        if query.thread.is_none() && entry.next_after > 0 {
            query.after = Some(entry.next_after);
        }
    }

    loop {
        tokio::select! {
            changed = broadcast_rx.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            changed = host_rx.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            _ = sleep_until(deadline) => {
                break;
            }
        }
        latest = run_multi_query(state.store.clone(), host.clone(), scan_req.clone()).await?;
        if latest
            .inboxes
            .iter()
            .any(|entry| !entry.messages.is_empty())
        {
            break;
        }
        for (entry, query) in latest.inboxes.iter().zip(scan_req.agents.iter_mut()) {
            if query.thread.is_none() && entry.next_after > 0 {
                query.after = Some(entry.next_after);
            }
        }
    }
    Ok(Json(latest))
}

async fn ack_handler(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    Json(req): Json<AckRequest>,
) -> Result<Json<aim_proto::wire::AckResponse>, ApiError> {
    let store = state.store.clone();
    let res = blocking(move || store.ack(&host, req)).await?;
    Ok(Json(res))
}

async fn claim_handler(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    Json(req): Json<ClaimRequest>,
) -> Result<Json<aim_proto::wire::ClaimResponse>, ApiError> {
    let store = state.store.clone();
    let res = blocking(move || store.claim(&host, req)).await?;
    Ok(Json(res))
}

async fn release_handler(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    Json(req): Json<ReleaseRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let store = state.store.clone();
    let (released, remaining) = blocking(move || store.release(&host, req)).await?;
    Ok(Json(
        json!({ "released": released, "remaining": remaining }),
    ))
}

async fn claim_heartbeat_handler(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    Json(req): Json<ClaimHeartbeatRequest>,
) -> Result<Json<aim_proto::wire::ClaimHeartbeatResponse>, ApiError> {
    let store = state.store.clone();
    let res = blocking(move || store.claim_heartbeat(&host, req)).await?;
    Ok(Json(res))
}

#[derive(Deserialize)]
pub struct StatusQuery {
    pub live_only: Option<bool>,
}

async fn status_handler(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    Query(q): Query<StatusQuery>,
) -> Result<Json<aim_proto::wire::StatusResponse>, ApiError> {
    let live_only = q.live_only.unwrap_or(false);
    let store = state.store.clone();
    let res = blocking(move || store.status_filtered(&host, live_only)).await?;
    Ok(Json(res))
}

#[derive(Deserialize)]
pub struct ThreadQuery {
    pub after: Option<u64>,
}

async fn thread_handler(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    Path(thread): Path<String>,
    Query(q): Query<ThreadQuery>,
) -> Result<Json<aim_proto::wire::ThreadResponse>, ApiError> {
    let store = state.store.clone();
    let audit_host = host.clone();
    match blocking(move || store.thread_after(&host, &thread, q.after)).await {
        Ok(res) => Ok(Json(res)),
        Err(ApiError(err)) => {
            if is_authz_denial(&err) {
                state
                    .audit
                    .record_authz_deny(&audit_host, "thread_get", store_error_reason(&err));
            }
            Err(ApiError(err))
        }
    }
}

async fn put_artifact_handler(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    Path(sha256): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<aim_proto::wire::ArtifactInfo>, ApiError> {
    let safe_sha = check_sha256(&sha256).ok().map(|_| sha256.clone());
    let Some(agent) = headers
        .get("X-Aim-Agent")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
    else {
        state.audit.record_artifact_put(
            &host,
            None,
            safe_sha.as_deref(),
            "deny",
            Some("missing_agent_header"),
        );
        return Err(ApiError(StoreError::BadRequest(
            "missing X-Aim-Agent header".into(),
        )));
    };
    let validated_agent = AgentId::from_local(&host, &agent)
        .ok()
        .map(|id| id.to_string());
    let Some(name) = headers
        .get("X-Aim-Name")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
    else {
        state.audit.record_artifact_put(
            &host,
            validated_agent.as_deref(),
            safe_sha.as_deref(),
            "deny",
            Some("missing_name_header"),
        );
        return Err(ApiError(StoreError::BadRequest(
            "missing X-Aim-Name header".into(),
        )));
    };
    let encoding = headers
        .get("X-Aim-Encoding")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("br-q6");
    if encoding != "br-q6" {
        state.audit.record_artifact_put(
            &host,
            validated_agent.as_deref(),
            safe_sha.as_deref(),
            "deny",
            Some("invalid_encoding"),
        );
        return Err(ApiError(StoreError::BadRequest(
            "X-Aim-Encoding must be br-q6".into(),
        )));
    }
    let expected_sha384 = match headers.get("X-Aim-Sha384") {
        Some(val) => {
            let s = val.to_str().map_err(|_| {
                ApiError(StoreError::BadRequest(
                    "X-Aim-Sha384 header is not valid ASCII".into(),
                ))
            })?;
            aim_proto::crypto::check_sha384(s).map_err(StoreError::BadRequest)?;
            Some(s.to_string())
        }
        None => None,
    };
    let store = state.store.clone();
    let audit_host = host.clone();
    match blocking(move || {
        store.put_artifact_verified(
            &host,
            &agent,
            &sha256,
            expected_sha384.as_deref(),
            &name,
            &body,
        )
    })
    .await
    {
        Ok(info) => {
            state.audit.record_artifact_put(
                &audit_host,
                Some(&info.sender),
                Some(&info.sha256),
                "allow",
                None,
            );
            Ok(Json(info))
        }
        Err(ApiError(err)) => {
            let reason = store_error_reason(&err);
            state.audit.record_artifact_put(
                &audit_host,
                validated_agent.as_deref(),
                safe_sha.as_deref(),
                "deny",
                Some(reason),
            );
            if is_authz_denial(&err) {
                state
                    .audit
                    .record_authz_deny(&audit_host, "artifact_put", reason);
            }
            Err(ApiError(err))
        }
    }
}

#[derive(Deserialize)]
pub struct ArtifactQuery {
    pub encoding: Option<String>,
}

async fn get_artifact_handler(
    State(state): State<HubState>,
    Extension(AuthenticatedHost(host)): Extension<AuthenticatedHost>,
    Path(sha256): Path<String>,
    Query(q): Query<ArtifactQuery>,
) -> Result<Response, ApiError> {
    let as_br = q.encoding.as_deref() == Some("br");
    let safe_sha = check_sha256(&sha256).ok().map(|_| sha256.clone());
    let store = state.store.clone();
    let audit_host = host.clone();
    let (name, sha384, data) = match blocking(move || {
        store.get_artifact_with_digest(&host, &sha256, as_br)
    })
    .await
    {
        Ok(res) => {
            state
                .audit
                .record_artifact_get(&audit_host, safe_sha.as_deref(), "allow", None);
            res
        }
        Err(ApiError(err)) => {
            let reason = store_error_reason(&err);
            state
                .audit
                .record_artifact_get(&audit_host, safe_sha.as_deref(), "deny", Some(reason));
            if is_authz_denial(&err) {
                state
                    .audit
                    .record_authz_deny(&audit_host, "artifact_get", reason);
            }
            return Err(ApiError(err));
        }
    };

    let mut resp = Response::new(axum::body::Body::from(data));
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Some(sha384) = sha384 {
        if let Ok(val) = HeaderValue::from_str(&sha384) {
            resp.headers_mut().insert("X-Aim-Sha384", val);
        }
    }
    if as_br {
        resp.headers_mut()
            .insert("X-Aim-Encoding", HeaderValue::from_static("br-q6"));
    }
    let mut safe_name: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    if safe_name.is_empty() {
        safe_name = "artifact.bin".to_string();
    }
    if let Ok(val) = HeaderValue::from_str(&format!("attachment; filename=\"{safe_name}\"")) {
        resp.headers_mut().insert(CONTENT_DISPOSITION, val);
    }
    Ok(resp)
}

#[cfg(test)]
mod waiter_tracker_tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;

    #[test]
    fn simultaneous_admissions_respect_global_limit() {
        let tracker = Arc::new(WaiterTracker::new(2, 16));
        let barrier = Arc::new(Barrier::new(16));
        let workers: Vec<_> = (0..16)
            .map(|_| {
                let tracker = tracker.clone();
                let barrier = barrier.clone();
                thread::spawn(move || {
                    barrier.wait();
                    tracker.try_acquire("workstation")
                })
            })
            .collect();

        let guards: Vec<_> = workers
            .into_iter()
            .filter_map(|worker| worker.join().unwrap().ok())
            .collect();
        assert_eq!(guards.len(), 2);
        {
            let state = tracker.state.lock().unwrap();
            assert_eq!(state.active_global, 2);
            assert_eq!(state.active_per_host.get("workstation"), Some(&2));
        }

        drop(guards);
        let state = tracker.state.lock().unwrap();
        assert_eq!(state.active_global, 0);
        assert!(state.active_per_host.is_empty());
    }

    #[test]
    fn per_host_limit_is_enforced_and_released() {
        let tracker = Arc::new(WaiterTracker::new(2, 1));
        let first = tracker.try_acquire("workstation").unwrap();
        assert!(tracker.try_acquire("workstation").is_err());
        let other_host = tracker.try_acquire("macbook").unwrap();

        drop(first);
        let replacement = tracker.try_acquire("workstation").unwrap();
        drop((other_host, replacement));
        assert_eq!(tracker.state.lock().unwrap().active_global, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partitioned_notifier_wakes_only_target_host() {
        let notifier = SeqNotifier::new();
        let (b1, mut mac_rx) = notifier.subscribe("mac");
        let (b2, win_rx) = notifier.subscribe("win");
        assert!(!b1.has_changed().unwrap());
        assert!(!b2.has_changed().unwrap());

        notifier.notify(&SendNotify {
            seq: 10,
            target_hosts: Some(vec!["mac".into()]),
        });
        assert!(mac_rx.has_changed().unwrap());
        assert_eq!(*mac_rx.borrow_and_update(), 10);
        assert!(!win_rx.has_changed().unwrap());
        assert!(!b1.has_changed().unwrap());

        notifier.notify(&SendNotify {
            seq: 11,
            target_hosts: None,
        });
        assert!(b1.has_changed().unwrap());
        assert!(b2.has_changed().unwrap());
    }

    #[test]
    fn write_rate_limiter_enforces_per_host_window_and_recovers() {
        let limiter = WriteRateLimiter::new(2);
        let t0 = std::time::Instant::now();
        assert!(limiter.check_and_record_at("host-a", t0).is_ok());
        assert!(limiter
            .check_and_record_at("host-a", t0 + Duration::from_secs(10))
            .is_ok());
        let retry = limiter
            .check_and_record_at("host-a", t0 + Duration::from_secs(20))
            .unwrap_err();
        assert!(retry >= 1);
        assert!(limiter
            .check_and_record_at("host-b", t0 + Duration::from_secs(20))
            .is_ok());
        assert!(limiter
            .check_and_record_at("host-a", t0 + Duration::from_secs(61))
            .is_ok());
    }

    #[test]
    fn host_rate_limiter_handles_fresh_instants_without_underflow_panic() {
        let limiter = HostRateLimiter::new(2);
        let now = std::time::Instant::now();
        assert!(limiter.check_and_record_at("host-a", now).is_ok());
        assert!(limiter.check_and_record_at("host-a", now).is_ok());
        assert!(limiter.check_and_record_at("host-a", now).is_err());
    }
}
