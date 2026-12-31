use std::fmt;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aim_proto::artifact::{compress_q6, decompress_verified_with_sha384};
use aim_proto::crypto::{
    sha384_hex, tls_crypto_provider, validate_cnsa2_certificate_der, CryptoPolicy,
    PolicyServerCertVerifier,
};
use aim_proto::guard::artifact_content_issue;
use aim_proto::names::{check_name, sanitize_display};
use aim_proto::wire::{
    check_artifact_name, check_sha256, AckRequest, AckResponse, ArtifactInfo, BuildInfo,
    ClaimRequest, ClaimResponse, DeregisterRequest, DeregisterResponse, HealthResponse,
    InboxResponse, MultiInboxRequest, MultiInboxResponse, RegisterRequest, RegisterResponse,
    ReleaseRequest, SendRequest, SendResponse, StatusResponse, ThreadResponse,
};
use aim_proto::{MAX_ARTIFACT_BR_BYTES, MAX_ARTIFACT_RAW_BYTES, MAX_WAIT_SECS};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use ureq::config::Config;
use ureq::http::Response;
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, TcpConnector,
    Transport, TransportAdapter,
};
use ureq::{Agent, Body};
use url::Url;
use zeroize::Zeroizing;

use crate::config::{load_agent_auth_key, sign_send_request, ResolvedConfig, SecretKey};

pub(crate) const RESPONSE_LIMIT_ERROR: &str = "AIM response exceeds JSON byte limit";

fn validate_agent(agent: &str) -> Result<(), String> {
    aim_proto::AgentId::validate_identity(agent)
}

#[derive(Clone)]
pub struct AimClient {
    agent: Agent,
    base_url: Url,
    key: SecretKey,
    timeout: Duration,
    crypto_policy: CryptoPolicy,
    agent_signer: Option<(String, Zeroizing<Vec<u8>>)>,
}

pub(crate) struct PreparedArtifact {
    pub name: String,
    pub sha256: String,
    pub sha384: String,
    pub raw_bytes: u64,
    pub br_bytes: u64,
    compressed_br: Vec<u8>,
}

impl AimClient {
    pub fn from_config(cfg: &ResolvedConfig) -> Result<Self, String> {
        let key = cfg.load_key()?;
        let mtls = match (&cfg.client_cert, &cfg.client_key) {
            (Some(c), Some(k)) => Some((c.as_path(), k.as_path())),
            _ => None,
        };
        let agent = build_https_agent(
            &cfg.ca_cert,
            mtls,
            cfg.crypto_policy,
            Duration::from_secs(cfg.timeout_secs),
        )?;
        let auth_policy = cfg.agent_auth_policy()?;
        let agent_signer = match (auth_policy.signing_id, auth_policy.signing_key_file) {
            (Some(id), Some(path)) => Some((id, load_agent_auth_key(&path)?)),
            _ => None,
        };
        Ok(Self {
            agent,
            base_url: cfg.url.clone(),
            key,
            timeout: Duration::from_secs(cfg.timeout_secs),
            crypto_policy: cfg.crypto_policy,
            agent_signer,
        })
    }

    pub fn health_unauth(
        base_url: &Url,
        ca_cert: &Path,
        timeout_secs: u64,
    ) -> Result<HealthResponse, String> {
        Self::health_unauth_with_policy(base_url, ca_cert, None, CryptoPolicy::Pqc, timeout_secs)
    }

    pub fn health_unauth_with_policy(
        base_url: &Url,
        ca_cert: &Path,
        client_cert: Option<(&Path, &Path)>,
        policy: CryptoPolicy,
        timeout_secs: u64,
    ) -> Result<HealthResponse, String> {
        let agent = build_https_agent(
            ca_cert,
            client_cert,
            policy,
            Duration::from_secs(timeout_secs),
        )?;
        let url = endpoint_url(base_url, "/v1/health")?;
        let resp = agent
            .get(url.as_str())
            .call()
            .map_err(|e| format!("HTTPS request failed: {e}"))?;
        parse_json_response(resp)
    }

    pub fn health(&self) -> Result<HealthResponse, String> {
        let url = self.endpoint("/v1/health")?;
        let resp = self
            .agent
            .get(url.as_str())
            .call()
            .map_err(|e| format!("HTTPS request failed: {e}"))?;
        parse_json_response(resp)
    }

    /// Query authenticated `/v1/version`; returns `Ok(None)` on older hubs returning 404.
    pub fn hub_version(&self) -> Result<Option<BuildInfo>, String> {
        let url = self.endpoint("/v1/version")?;
        let auth = self.key.bearer_header();
        let resp = self
            .agent
            .get(url.as_str())
            .header("Authorization", auth.as_str())
            .call()
            .map_err(|e| format!("HTTPS version request failed: {e}"))?;
        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        parse_json_response(resp).map(Some)
    }

    /// Probe hub version metadata with `/v1/health` fallback for older hubs.
    pub fn probe_hub_version(&self) -> (Option<Value>, Option<String>) {
        match self.hub_version() {
            Ok(Some(info)) => match serde_json::to_value(info) {
                Ok(mut val) => {
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("status".into(), Value::String("ok".into()));
                        obj.insert("version_supported".into(), Value::Bool(true));
                    }
                    (Some(val), None)
                }
                Err(e) => (None, Some(e.to_string())),
            },
            Ok(None) => match self.health() {
                Ok(h) => (
                    Some(json!({
                        "status": h.status,
                        "protocol": h.protocol,
                        "version_supported": false,
                    })),
                    None,
                ),
                Err(e) => (None, Some(e)),
            },
            Err(e) => (None, Some(e)),
        }
    }

    pub fn register(&self, req: &RegisterRequest) -> Result<RegisterResponse, String> {
        req.validate()?;
        self.post_json("/v1/register", req)
    }

    /// Unsupported endpoints are distinct from registration denial or a transport failure.
    /// Never replace a presence update with a metadata-overwriting register call.
    pub fn wake_presence_if_supported(
        &self,
        req: &aim_proto::wire::WakePresence,
    ) -> Result<Option<aim_proto::wire::WakePresenceResponse>, String> {
        req.validate()?;
        let resp = self.post_response("/v1/wake/presence", req)?;
        if matches!(resp.status().as_u16(), 404 | 405 | 501) {
            return Ok(None);
        }
        parse_json_response(resp).map(Some)
    }

    pub fn deregister(&self, req: &DeregisterRequest) -> Result<DeregisterResponse, String> {
        req.validate()?;
        self.post_json("/v1/deregister", req)
    }

    pub fn send(&self, req: &SendRequest) -> Result<SendResponse, String> {
        req.validate()?;
        if let Some((signer_id, signing_key)) = &self.agent_signer {
            if agent_matches_signer(&req.agent, signer_id) {
                let mut signed = req.clone();
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .ok()
                    .and_then(|d| i64::try_from(d.as_millis()).ok())
                    .unwrap_or(0);
                sign_send_request(&mut signed, signer_id, signing_key, now_ms)?;
                signed.validate()?;
                return self.post_json("/v1/send", &signed);
            }
        }
        self.post_json("/v1/send", req)
    }

    pub fn inbox(
        &self,
        agent: &str,
        after: Option<u64>,
        wait_secs: Option<u64>,
        limit: Option<u32>,
        thread: Option<&str>,
        include_self: bool,
    ) -> Result<InboxResponse, String> {
        self.inbox_with_options(agent, after, wait_secs, limit, thread, include_self, false)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn inbox_with_options(
        &self,
        agent: &str,
        after: Option<u64>,
        wait_secs: Option<u64>,
        limit: Option<u32>,
        thread: Option<&str>,
        include_self: bool,
        passive: bool,
    ) -> Result<InboxResponse, String> {
        validate_agent(agent)?;
        if let Some(t) = thread {
            check_name("thread", t)?;
        }
        let mut url = self.endpoint("/v1/inbox")?;
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("agent", agent);
            if let Some(a) = after {
                qp.append_pair("after", &a.to_string());
            }
            if let Some(w) = wait_secs {
                let bounded = w.min(MAX_WAIT_SECS);
                qp.append_pair("wait", &bounded.to_string());
            }
            if let Some(l) = limit {
                qp.append_pair("limit", &l.to_string());
            }
            if let Some(t) = thread {
                qp.append_pair("thread", t);
            }
            if include_self {
                qp.append_pair("include_self", "true");
            }
            if passive {
                qp.append_pair("passive", "true");
            }
        }
        let call_timeout = wait_secs
            .map(|w| Duration::from_secs(w.min(MAX_WAIT_SECS) + 10))
            .unwrap_or(self.timeout)
            .max(self.timeout);

        let auth = self.key.bearer_header();
        let resp = self
            .agent
            .get(url.as_str())
            .header("Authorization", auth.as_str())
            .config()
            .timeout_global(Some(call_timeout))
            .build()
            .call()
            .map_err(|e| format!("HTTPS inbox request failed: {e}"))?;
        parse_json_response(resp)
    }

    pub fn inbox_multi(&self, req: &MultiInboxRequest) -> Result<MultiInboxResponse, String> {
        match self.inbox_multi_if_supported(req)? {
            Some(res) => Ok(res),
            None => Err("AIM hub does not support /v1/inbox/multi".into()),
        }
    }

    /// Queries `POST /v1/inbox/multi`, returning `Ok(None)` when the hub reports
    /// `404`, `405`, or `501` so callers can fall back cleanly to `/v1/inbox`.
    pub fn inbox_multi_if_supported(
        &self,
        req: &MultiInboxRequest,
    ) -> Result<Option<MultiInboxResponse>, String> {
        req.validate()?;
        let url = self.endpoint("/v1/inbox/multi")?;
        let call_timeout = req
            .wait_secs
            .map(|w| Duration::from_secs(w.min(MAX_WAIT_SECS) + 10))
            .unwrap_or(self.timeout)
            .max(self.timeout);
        let auth = self.key.bearer_header();
        let resp = self
            .agent
            .post(url.as_str())
            .header("Authorization", auth.as_str())
            .config()
            .timeout_global(Some(call_timeout))
            .build()
            .send_json(req)
            .map_err(|e| format!("HTTPS multi-inbox request failed: {e}"))?;
        if matches!(resp.status().as_u16(), 404 | 405 | 501) {
            return Ok(None);
        }
        parse_json_response(resp).map(Some)
    }

    pub fn ack(&self, req: &AckRequest) -> Result<AckResponse, String> {
        req.validate()?;
        self.post_json("/v1/ack", req)
    }

    pub fn claim(&self, req: &ClaimRequest) -> Result<ClaimResponse, String> {
        req.validate()?;
        self.post_json("/v1/claim", req)
    }

    pub fn release(&self, req: &ReleaseRequest) -> Result<serde_json::Value, String> {
        req.validate()?;
        self.post_json("/v1/release", req)
    }

    pub fn claim_heartbeat(
        &self,
        req: &aim_proto::wire::ClaimHeartbeatRequest,
    ) -> Result<aim_proto::wire::ClaimHeartbeatResponse, String> {
        match self.claim_heartbeat_if_supported(req)? {
            Some(res) => Ok(res),
            None => Err("AIM hub does not support /v1/claim/heartbeat".into()),
        }
    }

    /// Posts `POST /v1/claim/heartbeat`, returning `Ok(None)` when an older hub
    /// reports `404`, `405`, or `501`.
    pub fn claim_heartbeat_if_supported(
        &self,
        req: &aim_proto::wire::ClaimHeartbeatRequest,
    ) -> Result<Option<aim_proto::wire::ClaimHeartbeatResponse>, String> {
        req.validate()?;
        let resp = self.post_response("/v1/claim/heartbeat", req)?;
        if matches!(resp.status().as_u16(), 404 | 405 | 501) {
            return Ok(None);
        }
        parse_json_response(resp).map(Some)
    }

    pub fn status(&self) -> Result<StatusResponse, String> {
        self.status_filtered(false)
    }

    pub fn status_filtered(&self, live_only: bool) -> Result<StatusResponse, String> {
        let mut url = self.endpoint("/v1/status")?;
        if live_only {
            url.query_pairs_mut().append_pair("live_only", "true");
        }
        let auth = self.key.bearer_header();
        let resp = self
            .agent
            .get(url.as_str())
            .header("Authorization", auth.as_str())
            .call()
            .map_err(|e| format!("HTTPS status request failed: {e}"))?;
        parse_json_response(resp)
    }

    pub fn thread(&self, thread: &str) -> Result<ThreadResponse, String> {
        self.thread_after(thread, None)
    }

    pub fn thread_after(&self, thread: &str, after: Option<u64>) -> Result<ThreadResponse, String> {
        check_name("thread", thread)?;
        if let Some(a) = after {
            if i64::try_from(a).is_err() {
                return Err("after sequence number is out of range".into());
            }
        }
        let mut url = self.endpoint(&format!("/v1/thread/{thread}"))?;
        if let Some(a) = after {
            url.query_pairs_mut().append_pair("after", &a.to_string());
        }
        let auth = self.key.bearer_header();
        let resp = self
            .agent
            .get(url.as_str())
            .header("Authorization", auth.as_str())
            .call()
            .map_err(|e| format!("HTTPS thread request failed: {e}"))?;
        parse_json_response(resp)
    }

    pub fn put_artifact(
        &self,
        agent: &str,
        name: &str,
        raw: &[u8],
    ) -> Result<ArtifactInfo, String> {
        let prepared = self.prepare_artifact(name.to_string(), raw)?;
        self.put_prepared_artifact(agent, &prepared)
    }

    pub(crate) fn prepare_artifact(
        &self,
        name: String,
        raw: &[u8],
    ) -> Result<PreparedArtifact, String> {
        check_artifact_name(&name)?;
        if let Some(rule) = artifact_content_issue(raw) {
            return Err(format!("artifact contains disallowed content ({rule})"));
        }
        let sha384 = sha384_hex(raw);
        let (sha256, compressed_br) = compress_q6(raw)?;
        Ok(PreparedArtifact {
            name,
            sha256,
            sha384,
            raw_bytes: raw.len() as u64,
            br_bytes: compressed_br.len() as u64,
            compressed_br,
        })
    }

    pub(crate) fn put_prepared_artifact(
        &self,
        agent: &str,
        artifact: &PreparedArtifact,
    ) -> Result<ArtifactInfo, String> {
        validate_agent(agent)?;
        let url = self.endpoint(&format!("/v1/artifacts/{}", artifact.sha256))?;
        let auth = self.key.bearer_header();
        let resp = self
            .agent
            .put(url.as_str())
            .header("Authorization", auth.as_str())
            .header("Content-Type", "application/octet-stream")
            .header("X-Aim-Agent", agent)
            .header("X-Aim-Name", artifact.name.as_str())
            .header("X-Aim-Encoding", "br-q6")
            .header("X-Aim-Sha384", artifact.sha384.as_str())
            .send(&artifact.compressed_br[..])
            .map_err(|e| format!("HTTPS artifact upload failed: {e}"))?;
        parse_json_response(resp)
    }

    pub fn get_artifact(&self, sha256: &str) -> Result<Vec<u8>, String> {
        self.get_artifact_verified(sha256, None)
    }

    pub fn get_artifact_verified(
        &self,
        sha256: &str,
        expected_sha384: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        check_sha256(sha256)?;
        if let Some(exp) = expected_sha384 {
            if exp.len() != 96 || !exp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err("expected sha384 must be 96 lowercase hex characters".into());
            }
        }
        let mut url = self.endpoint(&format!("/v1/artifacts/{sha256}"))?;
        url.query_pairs_mut().append_pair("encoding", "br");
        let auth = self.key.bearer_header();
        let mut resp = self
            .agent
            .get(url.as_str())
            .header("Authorization", auth.as_str())
            .call()
            .map_err(|e| format!("HTTPS artifact download failed: {e}"))?;
        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            return Err(format!(
                "server returned unexpected redirect ({status}); refusing"
            ));
        }
        if status >= 400 {
            return Err(extract_error_message(status, &mut resp));
        }
        let header_sha384 = resp
            .headers()
            .get("X-Aim-Sha384")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if let Some(exp) = expected_sha384 {
            let actual_hdr = header_sha384.as_deref().ok_or_else(|| {
                "server omitted required X-Aim-Sha384 header on verified artifact download"
                    .to_string()
            })?;
            if actual_hdr != exp {
                return Err(format!(
                    "artifact X-Aim-Sha384 header mismatch: expected {exp}, got {actual_hdr}"
                ));
            }
        } else if self.crypto_policy != CryptoPolicy::LegacyCompat && header_sha384.is_none() {
            return Err(format!(
                "server omitted required X-Aim-Sha384 header under '{}' policy",
                self.crypto_policy.as_str()
            ));
        }
        let br = resp
            .body_mut()
            .with_config()
            .limit(MAX_ARTIFACT_BR_BYTES as u64)
            .read_to_vec()
            .map_err(|e| format!("failed reading artifact body: {e}"))?;
        let sha384_to_check = expected_sha384.or(header_sha384.as_deref());
        let (raw, _) = decompress_verified_with_sha384(&br, sha256, sha384_to_check)?;
        Ok(raw)
    }

    fn endpoint(&self, suffix: &str) -> Result<Url, String> {
        endpoint_url(&self.base_url, suffix)
    }

    fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        suffix: &str,
        body: &Req,
    ) -> Result<Resp, String> {
        parse_json_response(self.post_response(suffix, body)?)
    }

    fn post_response(&self, suffix: &str, body: &impl Serialize) -> Result<Response<Body>, String> {
        let url = self.endpoint(suffix)?;
        let auth = self.key.bearer_header();
        self.agent
            .post(url.as_str())
            .header("Authorization", auth.as_str())
            .send_json(body)
            .map_err(|e| format!("HTTPS request failed: {e}"))
    }
}

pub(crate) fn read_attachment_file(path: &Path) -> Result<(String, Vec<u8>), String> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("cannot determine filename for {}", path.display()))?
        .to_string();
    check_artifact_name(&name)?;
    let raw = aim_fs::read_public_bytes(path, MAX_ARTIFACT_RAW_BYTES)?;
    Ok((name, raw))
}

fn agent_matches_signer(req_agent: &str, signer_id: &str) -> bool {
    if req_agent == signer_id {
        return true;
    }
    if let Ok(parsed) = aim_proto::AgentId::parse_full(signer_id) {
        return format!("{}:{}", parsed.harness, parsed.session) == req_agent;
    }
    false
}

fn endpoint_url(base: &Url, suffix: &str) -> Result<Url, String> {
    let mut url = base.clone();
    let base_path = url.path().trim_end_matches('/');
    let next_path = format!("{base_path}{suffix}");
    url.set_path(&next_path);
    url.set_query(None);
    url.set_fragment(None);
    Ok(url)
}

fn build_https_agent(
    ca_cert_path: &Path,
    client_cert: Option<(&Path, &Path)>,
    policy: CryptoPolicy,
    timeout: Duration,
) -> Result<Agent, String> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let pem = aim_fs::read_trusted_config_bytes(ca_cert_path, 1024 * 1024)?;
    use rustls::pki_types::pem::PemObject;
    let raw_certs = rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid CA certificate PEM {}: {e}", ca_cert_path.display()))?;
    if raw_certs.is_empty() {
        return Err(format!(
            "CA certificate file {} contains no certificates",
            ca_cert_path.display()
        ));
    }
    let manifest_path = ca_cert_path.with_file_name("ca-trust-manifest.json");
    let pub_path = ca_cert_path.with_file_name("ca-trust-signing.pub.json");
    let has_manifest = std::fs::symlink_metadata(&manifest_path).is_ok();
    let has_pub = std::fs::symlink_metadata(&pub_path).is_ok();
    match (has_manifest, has_pub) {
        (true, true) => {
            let man_bytes = aim_fs::read_trusted_config_bytes(&manifest_path, 512 * 1024)?;
            let pub_bytes = aim_fs::read_trusted_config_bytes(&pub_path, 128 * 1024)?;
            for der in &raw_certs {
                aim_proto::crypto::verify_trust_manifest_der(
                    &man_bytes,
                    &pub_bytes,
                    der.as_ref(),
                    None,
                    policy,
                )?;
            }
        }
        (false, false) => {
            if policy.requires_cnsa2_certs() {
                return Err(format!(
                    "{} policy requires dual-signed trust manifest companion files ({} and {}) next to {}",
                    policy.as_str(),
                    manifest_path.display(),
                    pub_path.display(),
                    ca_cert_path.display()
                ));
            }
        }
        _ => {
            return Err(format!(
                "incomplete dual-signed trust manifest companion files next to {}",
                ca_cert_path.display()
            ));
        }
    }

    let mut store = rustls::RootCertStore::empty();
    for der in raw_certs {
        if policy.requires_cnsa2_certs() {
            validate_cnsa2_certificate_der(der.as_ref()).map_err(|e| {
                format!(
                    "CA certificate {} rejected by {} policy: {e}",
                    ca_cert_path.display(),
                    policy.as_str()
                )
            })?;
        }
        store
            .add(der)
            .map_err(|e| format!("invalid CA certificate in {}: {e}", ca_cert_path.display()))?;
    }

    let provider = Arc::new(tls_crypto_provider(policy));
    let verifier = Arc::new(PolicyServerCertVerifier::new(Arc::new(store), policy)?);
    let versions: &[&rustls::SupportedProtocolVersion] = if policy.requires_tls13_only() {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };

    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| format!("invalid TLS protocol version configuration: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier);

    let tls_config = if let Some((cert_path, key_path)) = client_cert {
        let cert_pem = aim_fs::read_trusted_config_bytes(cert_path, 1024 * 1024)?;
        let raw_client_certs = rustls::pki_types::CertificateDer::pem_slice_iter(&cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid client cert PEM {}: {e}", cert_path.display()))?;
        if raw_client_certs.is_empty() {
            return Err(format!(
                "client cert file {} contains no certificates",
                cert_path.display()
            ));
        }
        for der in &raw_client_certs {
            if policy.requires_cnsa2_certs() {
                validate_cnsa2_certificate_der(der.as_ref()).map_err(|e| {
                    format!(
                        "client certificate {} rejected by {} policy: {e}",
                        cert_path.display(),
                        policy.as_str()
                    )
                })?;
            }
        }
        let key_pem = Zeroizing::new(aim_fs::read_private_bytes(key_path, 1024 * 1024)?);
        let key_der = rustls::pki_types::PrivateKeyDer::from_pem_slice(&key_pem)
            .map_err(|e| format!("invalid client key PEM {}: {e}", key_path.display()))?;
        builder
            .with_client_auth_cert(raw_client_certs, key_der)
            .map_err(|e| format!("invalid client TLS auth configuration: {e}"))?
    } else {
        builder.with_no_client_auth()
    };

    let cfg = Config::builder()
        .https_only(true)
        .max_redirects(0)
        .proxy(None)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(5)))
        .timeout_global(Some(timeout))
        .user_agent(concat!("aim/", env!("CARGO_PKG_VERSION")))
        .build();

    let connector =
        ().chain(TcpConnector::default())
            .chain(PolicyRustlsConnector {
                tls_config: Arc::new(tls_config),
            });

    Ok(Agent::with_parts(
        cfg,
        connector,
        DefaultResolver::default(),
    ))
}

struct PolicyRustlsConnector {
    tls_config: Arc<rustls::ClientConfig>,
}

impl fmt::Debug for PolicyRustlsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyRustlsConnector").finish()
    }
}

impl<In: Transport> Connector<In> for PolicyRustlsConnector {
    type Out = Either<In, PolicyRustlsTransport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let Some(transport) = chained else {
            return Ok(None);
        };
        if !details.needs_tls() {
            return Ok(Some(Either::A(transport)));
        }
        let host = details
            .uri
            .host()
            .ok_or(ureq::Error::Tls("Missing host in URI"))?;
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| ureq::Error::Tls("Invalid server name"))?;
        let conn = rustls::ClientConnection::new(self.tls_config.clone(), server_name)
            .map_err(|e| ureq::Error::Io(std::io::Error::other(e)))?;
        let adapter = TransportAdapter::new(
            Box::new(transport) as Box<dyn Transport>,
            details.current_time.clone(),
        );
        let stream = rustls::StreamOwned::new(conn, adapter);
        let buffers = LazyBuffers::new(
            details.config.input_buffer_size(),
            details.config.output_buffer_size(),
        );
        Ok(Some(Either::B(PolicyRustlsTransport { buffers, stream })))
    }
}

struct PolicyRustlsTransport {
    buffers: LazyBuffers,
    stream: rustls::StreamOwned<rustls::ClientConnection, TransportAdapter>,
}

impl fmt::Debug for PolicyRustlsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyRustlsTransport")
            .field("chained", &self.stream.sock.inner())
            .finish()
    }
}

impl Transport for PolicyRustlsTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let output = &self.buffers.output()[..amount];
        self.stream.write_all(output)?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let input = self.buffers.input_append_buf();
        let amount = self.stream.read(input)?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

fn parse_json_response<T: DeserializeOwned>(mut resp: Response<Body>) -> Result<T, String> {
    let status = resp.status().as_u16();
    if (300..400).contains(&status) {
        return Err(format!(
            "server returned unexpected redirect ({status}); refusing to follow"
        ));
    }
    if status >= 400 {
        return Err(extract_error_message(status, &mut resp));
    }
    // Keep the transport size signal distinct from a JSON syntax error. Streaming
    // through serde_json first can wrap a read-limit error as a parse failure.
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(aim_proto::MAX_JSON_RESPONSE_BYTES as u64 + 1)
        .read_to_vec()
        .map_err(|e| match e {
            ureq::Error::BodyExceedsLimit(_) => RESPONSE_LIMIT_ERROR.to_owned(),
            _ => format!("failed to read AIM response: {e}"),
        })?;
    if bytes.len() > aim_proto::MAX_JSON_RESPONSE_BYTES {
        return Err(RESPONSE_LIMIT_ERROR.to_owned());
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| format!("invalid JSON response from AIM server: {e}"))
}

fn extract_error_message(status: u16, resp: &mut Response<Body>) -> String {
    let raw = resp
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_to_string()
        .unwrap_or_default();
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
        if let Some(msg) = val.get("error").and_then(|v| v.as_str()) {
            let safe = sanitize_display(msg, 240);
            return format!("AIM server error ({status}): {safe}");
        }
    }
    let snippet = sanitize_display(raw.trim(), 240);
    if snippet.is_empty() {
        format!("AIM server error ({status})")
    } else {
        format!("AIM server error ({status}): {snippet}")
    }
}

#[cfg(test)]
mod response_tests {
    use super::*;

    #[test]
    fn response_limit_is_distinct_from_bad_json_and_accepts_exact_budget() {
        let parse = |size| {
            let mut bytes = vec![b' '; size];
            bytes[0] = b'7';
            parse_json_response::<u8>(Response::new(Body::builder().data(bytes)))
        };
        let max = aim_proto::MAX_JSON_RESPONSE_BYTES;
        assert_eq!(parse(max).unwrap(), 7);
        for size in [max + 1, max + 1024] {
            assert_eq!(parse(size).unwrap_err(), RESPONSE_LIMIT_ERROR);
        }
        let invalid = Response::new(Body::builder().data(b"{".to_vec()));
        assert_ne!(
            parse_json_response::<Value>(invalid).unwrap_err(),
            RESPONSE_LIMIT_ERROR
        );
    }
}
