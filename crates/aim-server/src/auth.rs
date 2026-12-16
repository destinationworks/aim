use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use aim_proto::crypto::{decode_hex_48, sha384_hex, CryptoPolicy};
use arc_swap::ArcSwap;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{AUTHORIZATION, CONNECTION, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde_json::json;
use sha2::{Digest, Sha256, Sha384};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{canonical_ip, GroupConfig, IpCidr, KeyEntry};

#[derive(Clone, Debug)]
pub struct AuthenticatedHost(pub String);

#[derive(Clone)]
struct HashedKey {
    host: String,
    sha384: Option<[u8; 48]>,
    sha256: Option<[u8; 32]>,
}

#[derive(Clone)]
pub struct KeyRing {
    snapshot: Arc<ArcSwap<AuthSnapshot>>,
}

struct AuthSnapshot {
    entries: Vec<HashedKey>,
    groups: Vec<GroupConfig>,
    requires_sha384_keys: bool,
}

impl KeyRing {
    pub fn from_entries(entries: &[KeyEntry]) -> Result<Self, String> {
        Self::from_config_with_policy(entries, &[], CryptoPolicy::Pqc)
    }

    pub fn from_config(entries: &[KeyEntry], groups: &[GroupConfig]) -> Result<Self, String> {
        Self::from_config_with_policy(entries, groups, CryptoPolicy::Pqc)
    }

    pub fn from_config_with_policy(
        entries: &[KeyEntry],
        groups: &[GroupConfig],
        policy: CryptoPolicy,
    ) -> Result<Self, String> {
        let requires_sha384_keys = policy.requires_sha384_keys();
        let parsed = AuthSnapshot {
            entries: parse_entries(entries, requires_sha384_keys)?,
            groups: groups.to_vec(),
            requires_sha384_keys,
        };
        Ok(Self {
            snapshot: Arc::new(ArcSwap::from_pointee(parsed)),
        })
    }

    /// Hot-reload keys from a new config. Returns the number of enabled keys.
    pub fn reload(&self, entries: &[KeyEntry]) -> Result<usize, String> {
        let snap = self.snapshot.load();
        let groups = snap.groups.clone();
        let requires_sha384_keys = snap.requires_sha384_keys;
        self.reload_config_internal(entries, &groups, requires_sha384_keys)
    }

    /// Atomically reload keys and group policy from one validated server config.
    pub fn reload_config(
        &self,
        entries: &[KeyEntry],
        groups: &[GroupConfig],
    ) -> Result<usize, String> {
        let requires_sha384_keys = self.snapshot.load().requires_sha384_keys;
        self.reload_config_internal(entries, groups, requires_sha384_keys)
    }

    pub fn reload_config_with_policy(
        &self,
        entries: &[KeyEntry],
        groups: &[GroupConfig],
        policy: CryptoPolicy,
    ) -> Result<usize, String> {
        self.reload_config_internal(entries, groups, policy.requires_sha384_keys())
    }

    fn reload_config_internal(
        &self,
        entries: &[KeyEntry],
        groups: &[GroupConfig],
        requires_sha384_keys: bool,
    ) -> Result<usize, String> {
        let parsed = AuthSnapshot {
            entries: parse_entries(entries, requires_sha384_keys)?,
            groups: groups.to_vec(),
            requires_sha384_keys,
        };
        let count = parsed.entries.len();
        self.snapshot.store(Arc::new(parsed));
        Ok(count)
    }

    pub fn group_policy(&self, name: &str) -> Option<(GroupConfig, HashSet<String>)> {
        let snapshot = self.snapshot.load();
        let group = snapshot
            .groups
            .iter()
            .find(|group| group.name == name)?
            .clone();
        let enabled_hosts = snapshot
            .entries
            .iter()
            .map(|entry| entry.host.clone())
            .collect();
        Some((group, enabled_hosts))
    }

    /// Constant-time lookup across every enabled key hash. Returns the host
    /// bound to the matching key.
    pub fn authenticate(&self, token: &str) -> Option<String> {
        let bytes = token.as_bytes();
        if bytes.is_empty() || bytes.len() > 256 {
            return None;
        }
        if !bytes.iter().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        let cand_384: [u8; 48] = Sha384::digest(bytes).into();
        let cand_256: [u8; 32] = Sha256::digest(bytes).into();
        let guard = self.snapshot.load();
        let entries = &guard.entries;
        let allow_sha256 = !guard.requires_sha384_keys;
        let mut matched_idx: usize = 0;
        let mut found: u8 = 0;
        for (idx, entry) in entries.iter().enumerate() {
            let eq_384 = entry
                .sha384
                .as_ref()
                .map_or(0u8, |digest| cand_384.ct_eq(digest).unwrap_u8());
            let eq_256 = if allow_sha256 {
                entry
                    .sha256
                    .as_ref()
                    .map_or(0u8, |digest| cand_256.ct_eq(digest).unwrap_u8())
            } else {
                0u8
            };
            let eq = eq_384 | eq_256;
            let mask = (eq as usize).wrapping_neg();
            matched_idx = (matched_idx & !mask) | (idx & mask);
            found |= eq;
        }
        if found == 1 {
            entries.get(matched_idx).map(|e| e.host.clone())
        } else {
            None
        }
    }
}

fn parse_entries(
    entries: &[KeyEntry],
    requires_sha384_keys: bool,
) -> Result<Vec<HashedKey>, String> {
    let mut parsed = Vec::new();
    for entry in entries {
        if !entry.enabled {
            continue;
        }
        let sha384 = entry.sha384.as_deref().map(decode_hex_48).transpose()?;
        let sha256 = entry.sha256.as_deref().map(decode_hex_32).transpose()?;
        if sha384.is_none() && sha256.is_none() {
            return Err(format!(
                "enabled key for host '{}' has neither sha384 nor sha256",
                entry.host
            ));
        }
        if requires_sha384_keys && sha384.is_none() {
            return Err(format!(
                "enabled key for host '{}' requires sha384 under cnsa2-strict",
                entry.host
            ));
        }
        parsed.push(HashedKey {
            host: entry.host.clone(),
            sha384,
            sha256,
        });
    }
    Ok(parsed)
}

/// Generates a CNSA 2.0 384-bit CSPRNG bearer token (`aim2_...`).
pub fn generate_token() -> String {
    let mut raw = Zeroizing::new([0u8; 48]);
    rand::rngs::OsRng.fill_bytes(&mut *raw);
    let encoded = URL_SAFE_NO_PAD.encode(*raw);
    raw.zeroize();
    format!("aim2_{encoded}")
}

/// Generates a legacy 256-bit v1 bearer token (`aim1_...`).
pub fn generate_token_v1() -> String {
    let mut raw = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *raw);
    let encoded = URL_SAFE_NO_PAD.encode(*raw);
    raw.zeroize();
    format!("aim1_{encoded}")
}

pub fn hash_token_sha384_hex(token: &str) -> String {
    sha384_hex(token.as_bytes())
}

pub fn hash_token_hex(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 {
        return Err("key sha256 must be 64 hex characters".into());
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex character in sha256".into()),
    }
}

// ---------------------------------------------------------------------------
// Auth rate limiter
// ---------------------------------------------------------------------------

const RATE_WINDOW_SECS: u64 = 60;
const MAX_LIMITER_ENTRIES: usize = 4096;
const MAX_BLOCKED_ENTRIES: usize = 16384;
const MAX_AUTH_LOG_LINES_PER_WINDOW: u32 = 10;

#[derive(Clone, Default)]
pub struct TrustedProxies {
    cidrs: Arc<ArcSwap<Vec<IpCidr>>>,
}

impl TrustedProxies {
    pub fn from_strings(entries: &[String]) -> Result<Self, String> {
        let parsed = parse_trusted_proxies(entries)?;
        Ok(Self {
            cidrs: Arc::new(ArcSwap::from_pointee(parsed)),
        })
    }

    pub fn reload(&self, entries: &[String]) -> Result<(), String> {
        let parsed = parse_trusted_proxies(entries)?;
        self.cidrs.store(Arc::new(parsed));
        Ok(())
    }

    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        let guard = self.cidrs.load();
        guard.iter().any(|cidr| cidr.contains(ip))
    }
}

fn parse_trusted_proxies(entries: &[String]) -> Result<Vec<IpCidr>, String> {
    entries.iter().map(|s| IpCidr::parse(s)).collect()
}

/// Resolves the effective client IP for rate-limiting. Ignores `X-Forwarded-For`
/// unless the direct TCP peer IP matches an explicitly configured trusted proxy,
/// and walks right-to-left so spoofed leftmost entries are ignored.
pub fn resolve_client_ip(req: &Request, trusted_proxies: &TrustedProxies) -> Option<IpAddr> {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| canonical_ip(ci.0.ip()))?;

    if !trusted_proxies.is_trusted(peer_ip) {
        return Some(peer_ip);
    }

    for header in req.headers().get_all("x-forwarded-for").iter().rev() {
        let Ok(raw) = header.to_str() else {
            return Some(peer_ip);
        };
        for part in raw.rsplit(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(parsed) = trimmed.parse::<IpAddr>() else {
                return Some(peer_ip);
            };
            let ip = canonical_ip(parsed);
            if !trusted_proxies.is_trusted(ip) {
                return Some(ip);
            }
        }
    }

    Some(peer_ip)
}

struct AuthLimiterState {
    failures: HashMap<IpAddr, (Instant, u32)>,
    blocked: HashMap<IpAddr, Instant>,
    log_window_start: Instant,
    log_emitted: u32,
    log_suppressed: u64,
}

#[derive(Clone)]
pub struct AuthRateLimiter {
    state: Arc<Mutex<AuthLimiterState>>,
    max_failures: u32,
}

impl AuthRateLimiter {
    pub fn new(max_failures_per_minute: u32) -> Self {
        Self {
            state: Arc::new(Mutex::new(AuthLimiterState {
                failures: HashMap::new(),
                blocked: HashMap::new(),
                log_window_start: Instant::now(),
                log_emitted: 0,
                log_suppressed: 0,
            })),
            max_failures: max_failures_per_minute.max(1),
        }
    }

    /// Returns `true` if the IP has exceeded the failure budget.
    fn is_blocked(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .blocked
            .get(&ip)
            .is_some_and(|ts| ts.elapsed().as_secs() < RATE_WINDOW_SECS)
    }

    fn record_failure(&self, ip: IpAddr) {
        let ip = canonical_ip(ip);
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(ts) = state.blocked.get(&ip) {
            if ts.elapsed().as_secs() < RATE_WINDOW_SECS {
                return;
            }
        }
        state.blocked.remove(&ip);

        // Keep unblocked decoy IPs strictly separated from blocked IPs so a
        // distributed unblocked flood can never evict an active block entry.
        if !state.failures.contains_key(&ip) && state.failures.len() >= MAX_LIMITER_ENTRIES {
            state
                .failures
                .retain(|_, (ts, _)| ts.elapsed().as_secs() < RATE_WINDOW_SECS);
            if state.failures.len() >= MAX_LIMITER_ENTRIES {
                if let Some(victim) = state
                    .failures
                    .iter()
                    .min_by_key(|(_, (ts, _))| *ts)
                    .map(|(k, _)| *k)
                {
                    state.failures.remove(&victim);
                }
            }
        }

        let new_count = {
            let entry = state.failures.entry(ip).or_insert((now, 0));
            if entry.0.elapsed().as_secs() >= RATE_WINDOW_SECS {
                *entry = (now, 1);
            } else {
                entry.1 = entry.1.saturating_add(1);
            }
            entry.1
        };

        if new_count >= self.max_failures {
            state.failures.remove(&ip);
            if !state.blocked.contains_key(&ip) && state.blocked.len() >= MAX_BLOCKED_ENTRIES {
                state
                    .blocked
                    .retain(|_, ts| ts.elapsed().as_secs() < RATE_WINDOW_SECS);
                if state.blocked.len() >= MAX_BLOCKED_ENTRIES {
                    if let Some(victim) = state
                        .blocked
                        .iter()
                        .min_by_key(|(_, ts)| *ts)
                        .map(|(k, _)| *k)
                    {
                        state.blocked.remove(&victim);
                    }
                }
            }
            state.blocked.insert(ip, now);
        }
    }

    fn record_log_attempt(&self) -> Option<u64> {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.log_window_start.elapsed().as_secs() >= RATE_WINDOW_SECS {
            let prev_suppressed = state.log_suppressed;
            state.log_window_start = now;
            state.log_emitted = 1;
            state.log_suppressed = 0;
            return Some(prev_suppressed);
        }
        if state.log_emitted < MAX_AUTH_LOG_LINES_PER_WINDOW {
            state.log_emitted += 1;
            return Some(0);
        }
        state.log_suppressed = state.log_suppressed.saturating_add(1);
        None
    }
}

#[derive(Clone)]
pub struct IpRateLimiter {
    state: Arc<Mutex<HashMap<IpAddr, (Instant, u32)>>>,
    max_per_minute: u32,
}

impl IpRateLimiter {
    pub fn new(max_per_minute: u32) -> Self {
        Self {
            state: Arc::new(Mutex::new(HashMap::new())),
            max_per_minute: max_per_minute.max(1),
        }
    }

    pub fn check_and_record(&self, ip: IpAddr) -> Result<(), u64> {
        let ip = canonical_ip(ip);
        let now = Instant::now();
        let mut map = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(&ip) && map.len() >= MAX_LIMITER_ENTRIES {
            map.retain(|_, (ts, _)| ts.elapsed().as_secs() < RATE_WINDOW_SECS);
            if map.len() >= MAX_LIMITER_ENTRIES {
                if let Some(victim) = map.iter().min_by_key(|(_, (ts, _))| *ts).map(|(k, _)| *k) {
                    map.remove(&victim);
                }
            }
        }
        let entry = map.entry(ip).or_insert((now, 0));
        let elapsed = entry.0.elapsed().as_secs();
        if elapsed >= RATE_WINDOW_SECS {
            *entry = (now, 1);
            return Ok(());
        }
        if entry.1 >= self.max_per_minute {
            return Err(RATE_WINDOW_SECS.saturating_sub(elapsed).max(1));
        }
        entry.1 = entry.1.saturating_add(1);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Auth state & middleware
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct AuthState {
    pub keyring: KeyRing,
    pub limiter: AuthRateLimiter,
    pub trusted_proxies: TrustedProxies,
}

pub async fn require_bearer(
    State(auth): State<AuthState>,
    mut req: Request,
    next: Next,
) -> Response {
    let peer_ip = resolve_client_ip(&req, &auth.trusted_proxies);

    // Rate-limit check first (before any crypto).
    if let Some(ip) = peer_ip {
        if auth.limiter.is_blocked(ip) {
            return too_many_requests();
        }
    }

    // Exactly one Authorization header.
    let auth_count = req.headers().get_all(AUTHORIZATION).iter().count();
    if auth_count != 1 {
        log_auth_failure(peer_ip, &req, &auth.limiter);
        if let Some(ip) = peer_ip {
            auth.limiter.record_failure(ip);
        }
        return unauthorized();
    }

    let header_val = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let Some(raw) = header_val else {
        log_auth_failure(peer_ip, &req, &auth.limiter);
        if let Some(ip) = peer_ip {
            auth.limiter.record_failure(ip);
        }
        return unauthorized();
    };

    // Expect "Bearer <token>" with exactly one space.
    let Some((scheme, token)) = raw.split_once(' ') else {
        log_auth_failure(peer_ip, &req, &auth.limiter);
        if let Some(ip) = peer_ip {
            auth.limiter.record_failure(ip);
        }
        return unauthorized();
    };
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() || token.contains(' ') {
        log_auth_failure(peer_ip, &req, &auth.limiter);
        if let Some(ip) = peer_ip {
            auth.limiter.record_failure(ip);
        }
        return unauthorized();
    }

    let Some(host) = auth.keyring.authenticate(token) else {
        log_auth_failure(peer_ip, &req, &auth.limiter);
        if let Some(ip) = peer_ip {
            auth.limiter.record_failure(ip);
        }
        return unauthorized();
    };
    if let Some(tls_info) = req.extensions().get::<Arc<axum_server::tls::TlsInfo>>() {
        if !tls_info.peer_certificates.is_empty()
            && !client_cert_matches_host(&tls_info.peer_certificates[0], &host)
        {
            log_auth_failure(peer_ip, &req, &auth.limiter);
            if let Some(ip) = peer_ip {
                auth.limiter.record_failure(ip);
            }
            return unauthorized();
        }
    }
    req.extensions_mut().insert(AuthenticatedHost(host));
    next.run(req).await
}

fn client_cert_matches_host(leaf_der: &[u8], host: &str) -> bool {
    use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
    let Ok((_, cert)) = X509Certificate::from_der(leaf_der) else {
        return false;
    };
    if cert
        .subject()
        .iter_common_name()
        .any(|cn| cn.as_str().is_ok_and(|val| val == host))
    {
        return true;
    }
    cert.subject_alternative_name()
        .ok()
        .flatten()
        .is_some_and(|san| {
            san.value.general_names.iter().any(|name| match name {
                GeneralName::DNSName(dns) => *dns == host,
                _ => false,
            })
        })
}

fn log_auth_failure(peer_ip: Option<IpAddr>, req: &Request, limiter: &AuthRateLimiter) {
    let Some(suppressed_prev) = limiter.record_log_attempt() else {
        return;
    };
    let ip_str = peer_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".into());
    let method = req.method();
    // Raw paths can contain credentials pasted into a URL, so do not log the
    // client-supplied URI or query string.
    if suppressed_prev > 0 {
        eprintln!(
            "aim-server: auth failed peer={ip_str} method={method} (suppressed {suppressed_prev} prior auth failure logs)"
        );
    } else {
        eprintln!("aim-server: auth failed peer={ip_str} method={method}");
    }
}

fn unauthorized() -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "unauthorized"})),
    )
        .into_response();
    resp.headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    resp.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    resp
}

fn too_many_requests() -> Response {
    let mut resp = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({"error": "too many authentication failures"})),
    )
        .into_response();
    resp.headers_mut()
        .insert("Retry-After", HeaderValue::from_static("60"));
    resp.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{GroupMemberConfig, GroupPostingPermission, GroupRole};

    #[test]
    fn token_generation_and_constant_time_auth() {
        let tok_a = generate_token();
        let tok_b = generate_token();
        let tok_legacy = generate_token_v1();
        assert!(tok_a.starts_with("aim2_"));
        assert!(tok_legacy.starts_with("aim1_"));
        assert_ne!(tok_a, tok_b);

        let ring = KeyRing::from_entries(&[
            KeyEntry::with_sha384("host-a", hash_token_sha384_hex(&tok_a), true),
            KeyEntry::with_sha384("host-b", hash_token_sha384_hex(&tok_b), false),
            KeyEntry::with_sha256("host-legacy", hash_token_hex(&tok_legacy), true),
        ])
        .unwrap();

        assert_eq!(ring.authenticate(&tok_a).as_deref(), Some("host-a"));
        assert_eq!(ring.authenticate(&tok_b), None); // disabled
        assert_eq!(
            ring.authenticate(&tok_legacy).as_deref(),
            Some("host-legacy")
        );
        assert_eq!(ring.authenticate("aim2_wrong"), None);
        assert_eq!(ring.authenticate(""), None);

        // cnsa2-strict refuses sha256-only legacy keys fail-closed.
        assert!(KeyRing::from_config_with_policy(
            &[KeyEntry::with_sha256(
                "host-legacy",
                hash_token_hex(&tok_legacy),
                true
            )],
            &[],
            CryptoPolicy::Cnsa2Strict,
        )
        .is_err());
    }

    #[test]
    fn reload_adds_and_removes_keys() {
        let tok_a = generate_token();
        let tok_b = generate_token();
        let ring = KeyRing::from_entries(&[KeyEntry::with_sha384(
            "host-a",
            hash_token_sha384_hex(&tok_a),
            true,
        )])
        .unwrap();
        assert_eq!(ring.authenticate(&tok_a).as_deref(), Some("host-a"));
        assert_eq!(ring.authenticate(&tok_b), None);

        // Reload: revoke A, add B.
        let count = ring
            .reload(&[
                KeyEntry::with_sha384("host-a", hash_token_sha384_hex(&tok_a), false),
                KeyEntry::with_sha384("host-b", hash_token_sha384_hex(&tok_b), true),
            ])
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(ring.authenticate(&tok_a), None);
        assert_eq!(ring.authenticate(&tok_b).as_deref(), Some("host-b"));
    }

    #[test]
    fn reload_config_switches_keys_and_group_membership_together() {
        let tok_a = generate_token();
        let tok_b = generate_token();
        let first_group = GroupConfig {
            name: "reviewers".into(),
            members: vec![GroupMemberConfig {
                agent: "host-a:codex:reviewer".into(),
                role: GroupRole::Reviewer,
                responsibilities: vec!["platform-verification".into()],
            }],
            posting_permissions: vec![GroupPostingPermission {
                host: "host-a".into(),
                task_categories: vec!["platform-verification".into()],
                max_expires_in_secs: 3600,
                max_schedule_delay_secs: 0,
            }],
        };
        let ring = KeyRing::from_config(
            &[KeyEntry::with_sha384(
                "host-a",
                hash_token_sha384_hex(&tok_a),
                true,
            )],
            &[first_group],
        )
        .unwrap();

        let second_group = GroupConfig {
            name: "reviewers".into(),
            members: vec![GroupMemberConfig {
                agent: "host-b:codex:reviewer".into(),
                role: GroupRole::Reviewer,
                responsibilities: vec!["platform-verification".into()],
            }],
            posting_permissions: vec![GroupPostingPermission {
                host: "host-b".into(),
                task_categories: vec!["platform-verification".into()],
                max_expires_in_secs: 3600,
                max_schedule_delay_secs: 0,
            }],
        };
        ring.reload_config(
            &[KeyEntry::with_sha384(
                "host-b",
                hash_token_sha384_hex(&tok_b),
                true,
            )],
            &[second_group],
        )
        .unwrap();

        assert_eq!(ring.authenticate(&tok_a), None);
        assert_eq!(ring.authenticate(&tok_b).as_deref(), Some("host-b"));
        let (group, enabled_hosts) = ring.group_policy("reviewers").unwrap();
        assert!(!enabled_hosts.contains("host-a"));
        assert!(enabled_hosts.contains("host-b"));
        assert_eq!(group.members[0].agent, "host-b:codex:reviewer");
    }

    #[test]
    fn rejects_oversized_and_non_graphic_tokens() {
        let tok = generate_token();
        let ring = KeyRing::from_entries(&[KeyEntry::with_sha384(
            "host-a",
            hash_token_sha384_hex(&tok),
            true,
        )])
        .unwrap();
        // Token with control char.
        assert_eq!(ring.authenticate("aim2_good\x01bad"), None);
        // Token with space.
        assert_eq!(ring.authenticate("aim2 bad"), None);
        // Over 256 bytes.
        let long = "a".repeat(257);
        assert_eq!(ring.authenticate(&long), None);
    }

    #[test]
    fn rate_limiter_blocks_after_threshold() {
        let limiter = AuthRateLimiter::new(3);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(!limiter.is_blocked(ip));
        limiter.record_failure(ip);
        limiter.record_failure(ip);
        assert!(!limiter.is_blocked(ip));
        limiter.record_failure(ip);
        assert!(limiter.is_blocked(ip));
    }

    #[test]
    fn decoy_flood_cannot_evict_blocked_ip_and_logs_are_throttled() {
        let limiter = AuthRateLimiter::new(2);
        let attacker: IpAddr = "198.51.100.1".parse().unwrap();
        limiter.record_failure(attacker);
        limiter.record_failure(attacker);
        assert!(limiter.is_blocked(attacker));

        // Flood more than MAX_LIMITER_ENTRIES distinct unblocked decoy IPs.
        for i in 0..(MAX_LIMITER_ENTRIES + 500) {
            let octets = [
                10u8,
                ((i >> 16) & 0xff) as u8,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ];
            limiter.record_failure(IpAddr::from(octets));
        }
        assert!(limiter.is_blocked(attacker));

        let mut emitted = 0;
        for _ in 0..50 {
            if limiter.record_log_attempt().is_some() {
                emitted += 1;
            }
        }
        assert_eq!(emitted, MAX_AUTH_LOG_LINES_PER_WINDOW);
    }

    #[test]
    fn resolve_client_ip_respects_trusted_proxies_only() {
        use axum::body::Body;
        let untrusted = TrustedProxies::default();
        let trusted =
            TrustedProxies::from_strings(&["127.0.0.1".into(), "10.0.0.0/8".into()]).unwrap();

        let make_req = |peer: SocketAddr, xff: Option<&str>| {
            let mut req = Request::builder()
                .uri("/v1/health")
                .body(Body::empty())
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            if let Some(val) = xff {
                req.headers_mut()
                    .insert("x-forwarded-for", HeaderValue::from_str(val).unwrap());
            }
            req
        };

        // Untrusted peer: ignore X-Forwarded-For completely.
        let req1 = make_req("203.0.113.9:4000".parse().unwrap(), Some("198.51.100.1"));
        assert_eq!(
            resolve_client_ip(&req1, &trusted),
            Some("203.0.113.9".parse().unwrap())
        );
        assert_eq!(
            resolve_client_ip(&req1, &untrusted),
            Some("203.0.113.9".parse().unwrap())
        );

        // Trusted proxy with spoofed leftmost XFF: takes rightmost non-trusted IP.
        let req2 = make_req(
            "127.0.0.1:4000".parse().unwrap(),
            Some("1.1.1.1, 198.51.100.42, 10.1.2.3"),
        );
        assert_eq!(
            resolve_client_ip(&req2, &trusted),
            Some("198.51.100.42".parse().unwrap())
        );

        // Dual-stack IPv4-mapped trusted proxy address also matches 127.0.0.1.
        let req3 = make_req(
            "[::ffff:127.0.0.1]:4000".parse().unwrap(),
            Some("198.51.100.7"),
        );
        assert_eq!(
            resolve_client_ip(&req3, &trusted),
            Some("198.51.100.7".parse().unwrap())
        );
    }
}
