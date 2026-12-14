//! Post-quantum and CNSA 2.0 cryptographic primitives, policy enforcement,
//! envelope encryption, and lattice-independent dual-signature manifests.
//!
//! Design invariants:
//! - Fail-closed anti-downgrade: envelopes, sealed blobs, and manifests enforce
//!   explicit version and algorithm tags and reject weaker or unknown algorithms.
//! - CNSA 2.0 alignment: ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204),
//!   AES-256-GCM, and SHA-384 / HKDF-SHA384 / HMAC-SHA384.
//! - Lattice-independent redundancy: SLH-DSA-SHA2-256f (FIPS 205) co-signs
//!   root trust anchors and manifests alongside ML-DSA-87 so compromise of
//!   module-lattice assumptions alone cannot forge roots or manifests.

use std::fmt;
use std::sync::Arc;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::digest::{digest, SHA384};
use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::hkdf::{KeyType, Salt, HKDF_SHA384};
use aws_lc_rs::hmac;
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_1024};
use aws_lc_rs::pbkdf2::{self, PBKDF2_HMAC_SHA384};
use aws_lc_rs::signature::{
    KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_87, ML_DSA_87_SIGNING,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use fips205::slh_dsa_sha2_256f;
use fips205::traits::{SerDes, Signer, Verifier};
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::aws_lc_rs as rustls_aws;
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme, SupportedCipherSuite,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::{Zeroize, Zeroizing};

pub const ENVELOPE_VERSION: &str = "aim-enc-v1";
pub const ENVELOPE_KEM: &str = "ML-KEM-1024";
pub const ENVELOPE_KDF: &str = "HKDF-SHA384";
pub const ENVELOPE_AEAD: &str = "AES-256-GCM";

pub const SEALED_VERSION: &str = "aim-sealed-v1";
pub const SEALED_KDF_HKDF: &str = "HKDF-SHA384";
pub const SEALED_KDF_PBKDF2: &str = "PBKDF2-HMAC-SHA384";
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 300_000;
pub const MIN_PBKDF2_ITERATIONS: u32 = 100_000;
pub const MAX_PBKDF2_ITERATIONS: u32 = 5_000_000;

pub const MANIFEST_VERSION: &str = "aim-manifest-v1";
pub const MANIFEST_CONTEXT: &[u8] = b"aim-manifest-v1";

pub const ML_KEM_1024_EK_LEN: usize = 1568;
pub const ML_KEM_1024_DK_LEN: usize = 3168;
pub const ML_KEM_1024_CT_LEN: usize = 1568;
pub const ML_DSA_87_PK_LEN: usize = 2592;
pub const ML_DSA_87_SIG_LEN: usize = 4627;
pub const SLH_DSA_256F_PK_LEN: usize = slh_dsa_sha2_256f::PK_LEN;
pub const SLH_DSA_256F_SK_LEN: usize = slh_dsa_sha2_256f::SK_LEN;
pub const SLH_DSA_256F_SIG_LEN: usize = slh_dsa_sha2_256f::SIG_LEN;

const OID_ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";
const OID_RSA_PSS: &str = "1.2.840.113549.1.1.10";
const OID_RSA_SHA384: &str = "1.2.840.113549.1.1.12";
const OID_RSA_SHA512: &str = "1.2.840.113549.1.1.13";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_CURVE_P384: &str = "1.3.132.0.34";
const OID_CURVE_P521: &str = "1.3.132.0.35";

/// Transport & authentication cryptographic policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CryptoPolicy {
    /// Fail-closed PQC + AES-256-GCM-SHA384 policy:
    /// - TLS 1.3 only (no TLS 1.2 downgrade)
    /// - Cipher suite: `TLS_AES_256_GCM_SHA384` only
    /// - Key exchange: `MLKEM1024` (CNSA 2.0) preferred, with `X25519MLKEM768`
    ///   and `SECP256R1MLKEM768` hybrid PQC fallback for v0 clients
    /// - Refuses classical-only KEX (`X25519`, `SECP256R1`, `SECP384R1`)
    Pqc,
    /// Strict CNSA 2.0 policy:
    /// - TLS 1.3 only
    /// - Cipher suite: `TLS_AES_256_GCM_SHA384` only
    /// - Key exchange: `MLKEM1024` ONLY
    /// - Certificates: requires CNSA 2.0 / 384-bit+ (`ML-DSA-87`, `ECDSA P-384+`,
    ///   or `RSA >= 3072 PSS-SHA-384+`) on server and mTLS client leaf certs
    /// - Bearer keys: requires `sha384` entries (`sha256`-only legacy entries refused)
    Cnsa2Strict,
    /// Rollout compatibility profile (default when `crypto_policy` is omitted in
    /// existing configs so live `ai.home` / `curl` / `aim1_` setups upgrade safely).
    /// Still prioritizes `MLKEM1024` and `TLS_AES_256_GCM_SHA384` first for PQ peers
    /// while permitting classical ECDHE and TLS 1.2/1.3 ciphers for legacy clients.
    #[default]
    LegacyCompat,
}

impl CryptoPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pqc => "pqc",
            Self::Cnsa2Strict => "cnsa2-strict",
            Self::LegacyCompat => "legacy-compat",
        }
    }

    pub fn requires_tls13_only(self) -> bool {
        !matches!(self, Self::LegacyCompat)
    }

    pub fn requires_sha384_keys(self) -> bool {
        matches!(self, Self::Cnsa2Strict)
    }

    pub fn requires_cnsa2_certs(self) -> bool {
        matches!(self, Self::Cnsa2Strict)
    }

    /// Monotonic security strength order (`legacy-compat` < `pqc` < `cnsa2-strict`).
    pub fn rank(self) -> u8 {
        match self {
            Self::LegacyCompat => 0,
            Self::Pqc => 1,
            Self::Cnsa2Strict => 2,
        }
    }

    pub fn from_wire(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pqc" => Ok(Self::Pqc),
            "cnsa2-strict" | "cnsa2" => Ok(Self::Cnsa2Strict),
            "legacy-compat" | "compat" => Ok(Self::LegacyCompat),
            other => Err(format!(
                "unsupported crypto_policy '{other}' (expected pqc, cnsa2-strict, or legacy-compat)"
            )),
        }
    }
}

/// Persisted trust manifest payload co-signed by ML-DSA-87 + SLH-DSA-SHA2-256f.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustManifestPayload {
    pub version: String,
    pub ca_cert_sha384: String,
    pub ca_spki_sha384: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert_sha384: Option<String>,
    pub crypto_policy: String,
    pub issued_at_ms: i64,
}

/// Verifies a dual-signed (`ML-DSA-87` + `SLH-DSA FIPS 205`) root trust manifest against
/// DER CA certificate, optional server certificate DER, and the active `CryptoPolicy`.
pub fn verify_trust_manifest_der(
    manifest_bytes: &[u8],
    public_bundle_bytes: &[u8],
    ca_cert_der: &[u8],
    server_cert_der: Option<&[u8]>,
    active_policy: CryptoPolicy,
) -> Result<TrustManifestPayload, String> {
    const TRUST_DOMAIN: &str = "aim-ca-trust-v1";
    let manifest: SignedManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|e| format!("invalid trust manifest JSON: {e}"))?;
    let pub_bundle: DualPublicKeyBundle = serde_json::from_slice(public_bundle_bytes)
        .map_err(|e| format!("invalid trust public bundle JSON: {e}"))?;
    let payload_bytes = verify_manifest(&manifest, &pub_bundle, TRUST_DOMAIN)?;
    let payload: TrustManifestPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("invalid trust manifest payload JSON: {e}"))?;
    if payload.version != "aim-trust-payload-v1" {
        return Err(format!(
            "unsupported trust manifest payload version '{}'",
            payload.version
        ));
    }
    let min_policy = CryptoPolicy::from_wire(&payload.crypto_policy)?;
    if active_policy.rank() < min_policy.rank() {
        return Err(format!(
            "active crypto_policy '{}' is weaker than trust manifest floor '{}'",
            active_policy.as_str(),
            min_policy.as_str()
        ));
    }
    let actual_ca_sha384 = sha384_hex(ca_cert_der);
    let (_, ca_x509) = X509Certificate::from_der(ca_cert_der)
        .map_err(|e| format!("invalid CA certificate DER: {e}"))?;
    let actual_spki_sha384 = sha384_hex(ca_x509.public_key().raw);
    if !ct_eq(
        payload.ca_cert_sha384.as_bytes(),
        actual_ca_sha384.as_bytes(),
    ) || !ct_eq(
        payload.ca_spki_sha384.as_bytes(),
        actual_spki_sha384.as_bytes(),
    ) {
        return Err("CA certificate does not match dual-signed trust manifest".into());
    }
    if let (Some(expected_srv), Some(srv_der)) = (&payload.server_cert_sha384, server_cert_der) {
        let actual_srv_sha384 = sha384_hex(srv_der);
        if !ct_eq(expected_srv.as_bytes(), actual_srv_sha384.as_bytes()) {
            return Err("server certificate does not match dual-signed trust manifest".into());
        }
    }
    Ok(payload)
}

static PQC_CIPHER_SUITES: &[SupportedCipherSuite] =
    &[rustls_aws::cipher_suite::TLS13_AES_256_GCM_SHA384];

static PQC_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    rustls_aws::kx_group::MLKEM1024,
    rustls_aws::kx_group::X25519MLKEM768,
    rustls_aws::kx_group::SECP256R1MLKEM768,
];

static CNSA2_STRICT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[rustls_aws::kx_group::MLKEM1024];

static CNSA2_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        webpki::aws_lc_rs::ML_DSA_87,
        webpki::aws_lc_rs::ECDSA_P384_SHA384,
        webpki::aws_lc_rs::ECDSA_P521_SHA512,
        webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
    ],
    mapping: &[
        (SignatureScheme::ML_DSA_87, &[webpki::aws_lc_rs::ML_DSA_87]),
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[webpki::aws_lc_rs::ECDSA_P384_SHA384],
        ),
        (
            SignatureScheme::ECDSA_NISTP521_SHA512,
            &[webpki::aws_lc_rs::ECDSA_P521_SHA512],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        ),
    ],
};

/// Builds a `rustls::crypto::CryptoProvider` enforcing `policy`.
pub fn tls_crypto_provider(policy: CryptoPolicy) -> CryptoProvider {
    let mut provider = rustls_aws::default_provider();
    match policy {
        CryptoPolicy::Pqc => {
            provider.cipher_suites = PQC_CIPHER_SUITES.to_vec();
            provider.kx_groups = PQC_KX_GROUPS.to_vec();
        }
        CryptoPolicy::Cnsa2Strict => {
            provider.cipher_suites = PQC_CIPHER_SUITES.to_vec();
            provider.kx_groups = CNSA2_STRICT_KX_GROUPS.to_vec();
            provider.signature_verification_algorithms = CNSA2_SIG_ALGS;
        }
        CryptoPolicy::LegacyCompat => {
            // Keep default provider cipher suites, but still prioritize MLKEM1024 first.
            let mut kx = vec![
                rustls_aws::kx_group::MLKEM1024,
                rustls_aws::kx_group::X25519MLKEM768,
                rustls_aws::kx_group::SECP256R1MLKEM768,
            ];
            for group in rustls_aws::DEFAULT_KX_GROUPS {
                if !kx.iter().any(|existing| existing.name() == group.name()) {
                    kx.push(*group);
                }
            }
            provider.kx_groups = kx;
        }
    }
    provider
}

/// Validates that an X.509 certificate uses CNSA 2.0 or 384-bit+ algorithms
/// (ML-DSA-87, ECDSA P-384/P-521 with SHA-384/512, or RSA >= 3072 with SHA-384/512).
pub fn validate_cnsa2_certificate_der(der: &[u8]) -> Result<(), String> {
    let (_, cert) =
        X509Certificate::from_der(der).map_err(|e| format!("invalid X.509 DER: {e}"))?;
    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    if sig_oid == OID_RSA_PSS {
        validate_rsa_pss_params(cert.signature_algorithm.parameters.as_ref())?;
    } else if !matches!(
        sig_oid.as_str(),
        OID_ML_DSA_87 | OID_ECDSA_SHA384 | OID_ECDSA_SHA512 | OID_RSA_SHA384 | OID_RSA_SHA512
    ) {
        return Err(format!(
            "certificate signature algorithm OID {sig_oid} does not meet CNSA 2.0 / 384-bit+ requirements"
        ));
    }
    let spki = cert.public_key();
    let pk_oid = spki.algorithm.algorithm.to_id_string();
    match pk_oid.as_str() {
        OID_ML_DSA_87 => Ok(()),
        OID_EC_PUBLIC_KEY => {
            let curve_oid = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string())
                .unwrap_or_default();
            if matches!(curve_oid.as_str(), OID_CURVE_P384 | OID_CURVE_P521) {
                Ok(())
            } else {
                Err(format!(
                    "ECDSA certificate curve OID '{curve_oid}' is below P-384 CNSA minimum"
                ))
            }
        }
        "1.2.840.113549.1.1.1" => {
            if let Ok(x509_parser::public_key::PublicKey::RSA(rsa)) = spki.parsed() {
                if rsa.key_size() >= 3072 {
                    return Ok(());
                }
                return Err(format!(
                    "RSA key size {} bits is below 3072-bit minimum",
                    rsa.key_size()
                ));
            }
            Err("unparseable RSA public key".into())
        }
        other => Err(format!(
            "certificate public key algorithm OID {other} does not meet CNSA 2.0 requirements"
        )),
    }
}

/// Custom `ServerCertVerifier` that delegates WebPKI validation to `rustls` and
/// enforces CNSA 2.0 certificate and handshake signature constraints when
/// `CryptoPolicy::Cnsa2Strict` is active.
#[derive(Debug)]
pub struct PolicyServerCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    policy: CryptoPolicy,
}

impl PolicyServerCertVerifier {
    pub fn new(roots: Arc<RootCertStore>, policy: CryptoPolicy) -> Result<Self, String> {
        let provider = Arc::new(tls_crypto_provider(policy));
        let inner = WebPkiServerVerifier::builder_with_provider(roots, provider)
            .build()
            .map_err(|e| format!("failed building WebPKI verifier: {e}"))?;
        Ok(Self { inner, policy })
    }
}

impl ServerCertVerifier for PolicyServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self.policy.requires_cnsa2_certs() {
            validate_cnsa2_certificate_der(end_entity.as_ref()).map_err(rustls::Error::General)?;
            for intermediate in intermediates {
                validate_cnsa2_certificate_der(intermediate.as_ref())
                    .map_err(rustls::Error::General)?;
            }
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if self.policy.requires_tls13_only() {
            return Err(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::Tls12NotOffered,
            ));
        }
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if self.policy.requires_cnsa2_certs() && !is_cnsa2_scheme(dss.scheme) {
            return Err(rustls::Error::General(format!(
                "TLS 1.3 handshake signature scheme {:?} violates cnsa2-strict policy",
                dss.scheme
            )));
        }
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let schemes = self.inner.supported_verify_schemes();
        if self.policy.requires_cnsa2_certs() {
            schemes
                .into_iter()
                .filter(|s| is_cnsa2_scheme(*s))
                .collect()
        } else {
            schemes
        }
    }
}

fn validate_rsa_pss_params(
    params: Option<&x509_parser::der_parser::asn1_rs::Any<'_>>,
) -> Result<(), String> {
    let any = params.ok_or("RSA-PSS certificate missing RSASSA-PSS-params (defaults to SHA-1)")?;
    if any.header.tag().0 != 0x10 {
        return Err("invalid RSASSA-PSS-params DER".into());
    }
    let mut rest = any.as_bytes();
    let mut expected_min_salt: Option<u64> = None;
    let mut mgf_min_salt: Option<u64> = None;
    let mut salt_len: Option<u64> = None;
    while !rest.is_empty() {
        let (next, elem) = x509_parser::der_parser::asn1_rs::Any::from_der(rest)
            .map_err(|e| format!("invalid RSASSA-PSS-params field: {e}"))?;
        rest = next;
        if elem.header.is_contextspecific() && elem.header.tag().0 == 0 {
            let (_, alg) = x509_parser::x509::AlgorithmIdentifier::from_der(elem.as_bytes())
                .map_err(|e| format!("invalid RSASSA-PSS hashAlgorithm: {e}"))?;
            let oid = alg.algorithm.to_id_string();
            expected_min_salt = match oid.as_str() {
                "2.16.840.1.101.3.4.2.2" => Some(48),
                "2.16.840.1.101.3.4.2.3" => Some(64),
                _ => return Err(format!("RSA-PSS hashAlgorithm OID {oid} is below SHA-384")),
            };
        } else if elem.header.is_contextspecific() && elem.header.tag().0 == 1 {
            let (_, mgf) = x509_parser::x509::AlgorithmIdentifier::from_der(elem.as_bytes())
                .map_err(|e| format!("invalid RSASSA-PSS maskGenAlgorithm: {e}"))?;
            if mgf.algorithm.to_id_string() != "1.2.840.113549.1.1.8" {
                return Err("RSA-PSS maskGenAlgorithm must be MGF1".into());
            }
            let mgf_param = mgf
                .parameters
                .as_ref()
                .ok_or("RSA-PSS MGF1 missing hash parameter")?;
            if mgf_param.header.tag().0 != 0x10 {
                return Err("RSA-PSS MGF1 parameter must be AlgorithmIdentifier SEQUENCE".into());
            }
            let (_, oid_val) =
                x509_parser::der_parser::asn1_rs::Oid::from_der(mgf_param.as_bytes())
                    .map_err(|_| "invalid RSA-PSS MGF1 hash parameter".to_string())?;
            let oid = oid_val.to_id_string();
            mgf_min_salt = match oid.as_str() {
                "2.16.840.1.101.3.4.2.2" => Some(48),
                "2.16.840.1.101.3.4.2.3" => Some(64),
                _ => return Err(format!("RSA-PSS MGF1 hash OID {oid} is below SHA-384")),
            };
        } else if elem.header.is_contextspecific() && elem.header.tag().0 == 2 {
            let (_, int_val) = x509_parser::der_parser::asn1_rs::Integer::from_der(elem.as_bytes())
                .map_err(|e| format!("invalid RSASSA-PSS saltLength: {e}"))?;
            let parsed_salt = int_val
                .as_u64()
                .map_err(|_| "RSA-PSS saltLength out of range".to_string())?;
            salt_len = Some(parsed_salt);
        }
    }
    let min_salt = expected_min_salt
        .ok_or("RSA-PSS missing explicit SHA-384/SHA-512 hashAlgorithm (defaults to SHA-1)")?;
    if mgf_min_salt.is_none() {
        return Err(
            "RSA-PSS missing explicit MGF1-SHA-384/SHA-512 maskGenAlgorithm (defaults to MGF1-SHA1)"
                .into(),
        );
    }
    let actual_salt = salt_len
        .ok_or("RSA-PSS missing explicit saltLength >= hash length (defaults to 20 bytes)")?;
    if actual_salt < min_salt {
        return Err(format!(
            "RSA-PSS saltLength {actual_salt} is smaller than required {min_salt} bytes"
        ));
    }
    Ok(())
}

/// Custom `ClientCertVerifier` enforcing CNSA 2.0 leaf/intermediate cert and
/// TLS 1.3 handshake signature constraints on mTLS connections.
#[derive(Debug)]
pub struct PolicyClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    policy: CryptoPolicy,
}

impl PolicyClientCertVerifier {
    pub fn new(roots: Arc<RootCertStore>, policy: CryptoPolicy) -> Result<Self, String> {
        let provider = Arc::new(tls_crypto_provider(policy));
        let inner = WebPkiClientVerifier::builder_with_provider(roots, provider)
            .build()
            .map_err(|e| format!("failed building mTLS client verifier: {e}"))?;
        Ok(Self { inner, policy })
    }
}

impl ClientCertVerifier for PolicyClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if self.policy.requires_cnsa2_certs() {
            validate_cnsa2_certificate_der(end_entity.as_ref()).map_err(rustls::Error::General)?;
            for intermediate in intermediates {
                validate_cnsa2_certificate_der(intermediate.as_ref())
                    .map_err(rustls::Error::General)?;
            }
        }
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if self.policy.requires_tls13_only() {
            return Err(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::Tls12NotOffered,
            ));
        }
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if self.policy.requires_cnsa2_certs() && !is_cnsa2_scheme(dss.scheme) {
            return Err(rustls::Error::General(format!(
                "TLS 1.3 mTLS handshake signature scheme {:?} violates cnsa2-strict policy",
                dss.scheme
            )));
        }
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let schemes = self.inner.supported_verify_schemes();
        if self.policy.requires_cnsa2_certs() {
            schemes
                .into_iter()
                .filter(|s| is_cnsa2_scheme(*s))
                .collect()
        } else {
            schemes
        }
    }
}

fn is_cnsa2_scheme(scheme: SignatureScheme) -> bool {
    matches!(
        scheme,
        SignatureScheme::ML_DSA_87
            | SignatureScheme::ECDSA_NISTP384_SHA384
            | SignatureScheme::ECDSA_NISTP521_SHA512
            | SignatureScheme::RSA_PSS_SHA384
            | SignatureScheme::RSA_PSS_SHA512
    )
}

// ---------------------------------------------------------------------------
// SHA-384, HMAC-SHA384, HKDF-SHA384
// ---------------------------------------------------------------------------

pub fn sha384_bytes(bytes: &[u8]) -> [u8; 48] {
    let d = digest(&SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    out
}

pub fn sha384_hex(bytes: &[u8]) -> String {
    encode_hex(&sha384_bytes(bytes))
}

pub fn check_sha384(hex: &str) -> Result<(), String> {
    if hex.len() == 96 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(())
    } else {
        Err("sha384 must be 96 lowercase hex characters".into())
    }
}

pub fn decode_hex_48(hex: &str) -> Result<[u8; 48], String> {
    if hex.len() != 96 {
        return Err("sha384 must be 96 hex characters".into());
    }
    let mut out = [0u8; 48];
    let bytes = hex.as_bytes();
    for i in 0..48 {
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
        _ => Err("invalid hex character".into()),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    let k = hmac::Key::new(hmac::HMAC_SHA384, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 48];
    out.copy_from_slice(tag.as_ref());
    out
}

struct SliceLen(usize);

impl KeyType for SliceLen {
    fn len(&self) -> usize {
        self.0
    }
}

pub fn hkdf_sha384_derive(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let prk = Salt::new(HKDF_SHA384, salt).extract(ikm);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, SliceLen(out_len))
        .map_err(|_| "HKDF-SHA384 expand failed".to_string())?;
    let mut buf = Zeroizing::new(vec![0u8; out_len]);
    okm.fill(&mut buf)
        .map_err(|_| "HKDF-SHA384 fill failed".to_string())?;
    Ok(buf)
}

fn aes_256_gcm_seal(
    key_bytes: &[u8; 32],
    nonce_bytes: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| "invalid AES-256-GCM key".to_string())?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(*nonce_bytes),
        Aad::from(aad),
        &mut in_out,
    )
    .map_err(|_| "AES-256-GCM seal failed".to_string())?;
    Ok(in_out)
}

fn aes_256_gcm_open(
    key_bytes: &[u8; 32],
    nonce_bytes: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| "invalid AES-256-GCM key".to_string())?;
    let key = LessSafeKey::new(unbound);
    let mut buf = Zeroizing::new(ciphertext_and_tag.to_vec());
    let pt_len = key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce_bytes),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| "AES-256-GCM authentication failed (ciphertext or AAD tampered)".to_string())?
        .len();
    buf.truncate(pt_len);
    Ok(buf)
}

// ---------------------------------------------------------------------------
// AES-256-GCM Sealed Storage (Key / Secret At-Rest Encryption)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedBlob {
    pub version: String,
    pub kdf: String,
    pub aead: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iterations: Option<u32>,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub aad_sha384: String,
}

fn sealed_aad_bytes(aad: &[u8], kdf: &str, iterations: Option<u32>) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + aad.len());
    out.extend_from_slice(SEALED_VERSION.as_bytes());
    out.push(0);
    out.extend_from_slice(kdf.as_bytes());
    out.push(0);
    out.extend_from_slice(ENVELOPE_AEAD.as_bytes());
    out.push(0);
    out.extend_from_slice(&iterations.unwrap_or(0).to_be_bytes());
    out.push(0);
    out.extend_from_slice(aad);
    out
}

pub fn seal_with_key(
    key_32: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<SealedBlob, String> {
    let mut salt = [0u8; 32];
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let full_aad = sealed_aad_bytes(aad, SEALED_KDF_HKDF, None);
    let derived = hkdf_sha384_derive(&salt, key_32, &full_aad, 32)?;
    let mut aes_key = Zeroizing::new([0u8; 32]);
    aes_key.copy_from_slice(&derived);
    let ct = aes_256_gcm_seal(&aes_key, &nonce, &full_aad, plaintext)?;

    Ok(SealedBlob {
        version: SEALED_VERSION.into(),
        kdf: SEALED_KDF_HKDF.into(),
        aead: ENVELOPE_AEAD.into(),
        iterations: None,
        salt_b64: URL_SAFE_NO_PAD.encode(salt),
        nonce_b64: URL_SAFE_NO_PAD.encode(nonce),
        ciphertext_b64: URL_SAFE_NO_PAD.encode(ct),
        aad_sha384: sha384_hex(aad),
    })
}

pub fn open_with_key(
    key_32: &[u8; 32],
    blob: &SealedBlob,
    expected_aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    if blob.version != SEALED_VERSION || blob.kdf != SEALED_KDF_HKDF || blob.aead != ENVELOPE_AEAD {
        return Err("refusing sealed blob with unsupported or downgraded algorithm".into());
    }
    let expected_tag = sha384_hex(expected_aad);
    if !bool::from(blob.aad_sha384.as_bytes().ct_eq(expected_tag.as_bytes())) {
        return Err("sealed blob AAD context mismatch".into());
    }
    let salt = URL_SAFE_NO_PAD
        .decode(&blob.salt_b64)
        .map_err(|e| format!("invalid sealed salt: {e}"))?;
    let nonce_vec = URL_SAFE_NO_PAD
        .decode(&blob.nonce_b64)
        .map_err(|e| format!("invalid sealed nonce: {e}"))?;
    if nonce_vec.len() != 12 {
        return Err("invalid sealed nonce length".into());
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_vec);
    let ct = URL_SAFE_NO_PAD
        .decode(&blob.ciphertext_b64)
        .map_err(|e| format!("invalid sealed ciphertext: {e}"))?;

    let full_aad = sealed_aad_bytes(expected_aad, SEALED_KDF_HKDF, None);
    let derived = hkdf_sha384_derive(&salt, key_32, &full_aad, 32)?;
    let mut aes_key = Zeroizing::new([0u8; 32]);
    aes_key.copy_from_slice(&derived);
    aes_256_gcm_open(&aes_key, &nonce, &full_aad, &ct)
}

pub fn seal_with_passphrase(
    passphrase: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<SealedBlob, String> {
    if passphrase.is_empty() {
        return Err("passphrase must not be empty".into());
    }
    let iterations = DEFAULT_PBKDF2_ITERATIONS;
    let mut salt = [0u8; 32];
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let mut aes_key = Zeroizing::new([0u8; 32]);
    let nonzero_iter =
        std::num::NonZeroU32::new(iterations).ok_or("invalid PBKDF2 iteration count")?;
    pbkdf2::derive(
        PBKDF2_HMAC_SHA384,
        nonzero_iter,
        &salt,
        passphrase,
        &mut *aes_key,
    );

    let full_aad = sealed_aad_bytes(aad, SEALED_KDF_PBKDF2, Some(iterations));
    let ct = aes_256_gcm_seal(&aes_key, &nonce, &full_aad, plaintext)?;
    Ok(SealedBlob {
        version: SEALED_VERSION.into(),
        kdf: SEALED_KDF_PBKDF2.into(),
        aead: ENVELOPE_AEAD.into(),
        iterations: Some(iterations),
        salt_b64: URL_SAFE_NO_PAD.encode(salt),
        nonce_b64: URL_SAFE_NO_PAD.encode(nonce),
        ciphertext_b64: URL_SAFE_NO_PAD.encode(ct),
        aad_sha384: sha384_hex(aad),
    })
}

pub fn open_with_passphrase(
    passphrase: &[u8],
    blob: &SealedBlob,
    expected_aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    if blob.version != SEALED_VERSION || blob.kdf != SEALED_KDF_PBKDF2 || blob.aead != ENVELOPE_AEAD
    {
        return Err("refusing sealed blob with unsupported or downgraded algorithm".into());
    }
    let iterations = blob
        .iterations
        .ok_or("sealed blob missing PBKDF2 iteration count")?;
    if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations) {
        return Err(format!(
            "refusing out-of-bounds PBKDF2 iterations ({iterations}; expected {MIN_PBKDF2_ITERATIONS}..={MAX_PBKDF2_ITERATIONS})"
        ));
    }
    let expected_tag = sha384_hex(expected_aad);
    if !bool::from(blob.aad_sha384.as_bytes().ct_eq(expected_tag.as_bytes())) {
        return Err("sealed blob AAD context mismatch".into());
    }
    let salt = URL_SAFE_NO_PAD
        .decode(&blob.salt_b64)
        .map_err(|e| format!("invalid sealed salt: {e}"))?;
    if salt.len() < 16 {
        return Err("refusing sealed salt shorter than 16 bytes".into());
    }
    let nonce_vec = URL_SAFE_NO_PAD
        .decode(&blob.nonce_b64)
        .map_err(|e| format!("invalid sealed nonce: {e}"))?;
    if nonce_vec.len() != 12 {
        return Err("invalid sealed nonce length".into());
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_vec);
    let ct = URL_SAFE_NO_PAD
        .decode(&blob.ciphertext_b64)
        .map_err(|e| format!("invalid sealed ciphertext: {e}"))?;

    let mut aes_key = Zeroizing::new([0u8; 32]);
    let nonzero_iter =
        std::num::NonZeroU32::new(iterations).ok_or("invalid PBKDF2 iteration count")?;
    pbkdf2::derive(
        PBKDF2_HMAC_SHA384,
        nonzero_iter,
        &salt,
        passphrase,
        &mut *aes_key,
    );
    let full_aad = sealed_aad_bytes(expected_aad, SEALED_KDF_PBKDF2, Some(iterations));
    aes_256_gcm_open(&aes_key, &nonce, &full_aad, &ct)
}

// ---------------------------------------------------------------------------
// CNSA 2.0 Envelope Encryption (ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlKem1024PublicKeyBundle {
    pub version: String,
    pub alg: String,
    pub ek_b64: String,
    pub ek_sha384: String,
}

/// Zeroized string wrapper supporting serde serialization without exposing
/// contents in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Serialize for SecretString {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct MlKem1024SecretKeyBundle {
    pub version: String,
    pub alg: String,
    pub ek_b64: String,
    pub dk_b64: SecretString,
    pub ek_sha384: String,
}

impl fmt::Debug for MlKem1024SecretKeyBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKem1024SecretKeyBundle")
            .field("version", &self.version)
            .field("alg", &self.alg)
            .field("ek_sha384", &self.ek_sha384)
            .field("dk_b64", &"[REDACTED]")
            .finish()
    }
}

impl MlKem1024SecretKeyBundle {
    pub fn generate() -> Result<Self, String> {
        let dk = DecapsulationKey::generate(&ML_KEM_1024)
            .map_err(|_| "ML-KEM-1024 key generation failed".to_string())?;
        let ek = dk
            .encapsulation_key()
            .map_err(|_| "ML-KEM-1024 encapsulation key extraction failed".to_string())?;
        let ek_bytes = ek
            .key_bytes()
            .map_err(|_| "ML-KEM-1024 public key serialization failed".to_string())?;
        let dk_bytes = Zeroizing::new(
            dk.key_bytes()
                .map_err(|_| "ML-KEM-1024 secret key serialization failed".to_string())?
                .as_ref()
                .to_vec(),
        );
        let ek_sha384 = sha384_hex(ek_bytes.as_ref());
        Ok(Self {
            version: "aim-kem-sec-v1".into(),
            alg: ENVELOPE_KEM.into(),
            ek_b64: URL_SAFE_NO_PAD.encode(ek_bytes.as_ref()),
            dk_b64: SecretString::new(URL_SAFE_NO_PAD.encode(&*dk_bytes)),
            ek_sha384,
        })
    }

    pub fn public_bundle(&self) -> Result<MlKem1024PublicKeyBundle, String> {
        let ek = self.encapsulation_key_bytes()?;
        Ok(MlKem1024PublicKeyBundle {
            version: "aim-kem-pub-v1".into(),
            alg: ENVELOPE_KEM.into(),
            ek_b64: URL_SAFE_NO_PAD.encode(&ek),
            ek_sha384: sha384_hex(&ek),
        })
    }

    pub fn encapsulation_key_bytes(&self) -> Result<Vec<u8>, String> {
        if self.version != "aim-kem-sec-v1" || self.alg != ENVELOPE_KEM {
            return Err("unsupported ML-KEM-1024 secret bundle version/algorithm".into());
        }
        let ek = URL_SAFE_NO_PAD
            .decode(&self.ek_b64)
            .map_err(|e| format!("invalid ML-KEM-1024 ek_b64: {e}"))?;
        if ek.len() != ML_KEM_1024_EK_LEN || sha384_hex(&ek) != self.ek_sha384 {
            return Err("corrupted ML-KEM-1024 public key in secret bundle".into());
        }
        Ok(ek)
    }

    pub fn decapsulation_key_bytes(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        if self.version != "aim-kem-sec-v1" || self.alg != ENVELOPE_KEM {
            return Err("unsupported ML-KEM-1024 secret bundle version/algorithm".into());
        }
        let dk = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(self.dk_b64.as_str())
                .map_err(|e| format!("invalid ML-KEM-1024 dk_b64: {e}"))?,
        );
        if dk.len() != ML_KEM_1024_DK_LEN {
            return Err("invalid ML-KEM-1024 decapsulation key length".into());
        }
        Ok(dk)
    }
}

impl MlKem1024PublicKeyBundle {
    pub fn encapsulation_key_bytes(&self) -> Result<Vec<u8>, String> {
        if self.version != "aim-kem-pub-v1" || self.alg != ENVELOPE_KEM {
            return Err("unsupported ML-KEM-1024 public bundle version/algorithm".into());
        }
        let ek = URL_SAFE_NO_PAD
            .decode(&self.ek_b64)
            .map_err(|e| format!("invalid ML-KEM-1024 ek_b64: {e}"))?;
        if ek.len() != ML_KEM_1024_EK_LEN || sha384_hex(&ek) != self.ek_sha384 {
            return Err("corrupted ML-KEM-1024 encapsulation key bundle".into());
        }
        Ok(ek)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub version: String,
    pub kem: String,
    pub kdf: String,
    pub aead: String,
    pub recipient_ek_sha384: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
    pub context: String,
    pub kem_ciphertext_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

fn envelope_aad_bytes(recipient_ek_sha384: &str, sender: Option<&str>, context: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + context.len());
    for part in [
        ENVELOPE_VERSION,
        ENVELOPE_KEM,
        ENVELOPE_KDF,
        ENVELOPE_AEAD,
        recipient_ek_sha384,
        sender.unwrap_or(""),
        context,
    ] {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part.as_bytes());
    }
    out
}

pub fn seal_envelope_mlkem1024(
    recipient_ek: &[u8],
    plaintext: &[u8],
    sender: Option<&str>,
    context: &str,
) -> Result<EncryptedEnvelope, String> {
    if recipient_ek.len() != ML_KEM_1024_EK_LEN {
        return Err(format!(
            "invalid ML-KEM-1024 encapsulation key length (expected {ML_KEM_1024_EK_LEN}, got {})",
            recipient_ek.len()
        ));
    }
    let ek = EncapsulationKey::new(&ML_KEM_1024, recipient_ek)
        .map_err(|_| "invalid ML-KEM-1024 encapsulation key".to_string())?;
    let (kem_ct, shared) = ek
        .encapsulate()
        .map_err(|_| "ML-KEM-1024 encapsulation failed".to_string())?;
    let mut shared_bytes = Zeroizing::new(shared.as_ref().to_vec());

    let ek_sha384 = sha384_hex(recipient_ek);
    let aad = envelope_aad_bytes(&ek_sha384, sender, context);
    // Bind HKDF salt to the KEM ciphertext and info to the canonical AAD.
    let aes_key_vec = hkdf_sha384_derive(kem_ct.as_ref(), &shared_bytes, &aad, 32)?;
    shared_bytes.zeroize();
    let mut aes_key = Zeroizing::new([0u8; 32]);
    aes_key.copy_from_slice(&aes_key_vec);

    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ct = aes_256_gcm_seal(&aes_key, &nonce, &aad, plaintext)?;

    Ok(EncryptedEnvelope {
        version: ENVELOPE_VERSION.into(),
        kem: ENVELOPE_KEM.into(),
        kdf: ENVELOPE_KDF.into(),
        aead: ENVELOPE_AEAD.into(),
        recipient_ek_sha384: ek_sha384,
        sender: sender.map(str::to_string),
        context: context.to_string(),
        kem_ciphertext_b64: URL_SAFE_NO_PAD.encode(kem_ct.as_ref()),
        nonce_b64: URL_SAFE_NO_PAD.encode(nonce),
        ciphertext_b64: URL_SAFE_NO_PAD.encode(ct),
    })
}

pub fn open_envelope_mlkem1024(
    secret_bundle: &MlKem1024SecretKeyBundle,
    envelope: &EncryptedEnvelope,
    expected_sender: Option<&str>,
    expected_context: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if envelope.version != ENVELOPE_VERSION
        || envelope.kem != ENVELOPE_KEM
        || envelope.kdf != ENVELOPE_KDF
        || envelope.aead != ENVELOPE_AEAD
    {
        return Err("refusing encrypted envelope with unsupported or downgraded algorithms".into());
    }
    if envelope.sender.as_deref() != expected_sender || envelope.context != expected_context {
        return Err("encrypted envelope sender or context mismatch".into());
    }
    let _ek = secret_bundle.encapsulation_key_bytes()?;
    if !bool::from(
        envelope
            .recipient_ek_sha384
            .as_bytes()
            .ct_eq(secret_bundle.ek_sha384.as_bytes()),
    ) {
        return Err("encrypted envelope is bound to a different recipient ML-KEM-1024 key".into());
    }
    let dk_bytes = secret_bundle.decapsulation_key_bytes()?;
    let dk = DecapsulationKey::new(&ML_KEM_1024, &dk_bytes)
        .map_err(|_| "invalid ML-KEM-1024 decapsulation key".to_string())?;

    let kem_ct = URL_SAFE_NO_PAD
        .decode(&envelope.kem_ciphertext_b64)
        .map_err(|e| format!("invalid KEM ciphertext base64: {e}"))?;
    if kem_ct.len() != ML_KEM_1024_CT_LEN {
        return Err("invalid ML-KEM-1024 ciphertext length".into());
    }
    let nonce_vec = URL_SAFE_NO_PAD
        .decode(&envelope.nonce_b64)
        .map_err(|e| format!("invalid nonce base64: {e}"))?;
    if nonce_vec.len() != 12 {
        return Err("invalid AES-256-GCM nonce length".into());
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_vec);
    let ct = URL_SAFE_NO_PAD
        .decode(&envelope.ciphertext_b64)
        .map_err(|e| format!("invalid ciphertext base64: {e}"))?;

    let shared = dk
        .decapsulate(Ciphertext::from(kem_ct.as_slice()))
        .map_err(|_| "ML-KEM-1024 decapsulation failed".to_string())?;
    let mut shared_bytes = Zeroizing::new(shared.as_ref().to_vec());

    let aad = envelope_aad_bytes(&secret_bundle.ek_sha384, expected_sender, expected_context);
    let aes_key_vec = hkdf_sha384_derive(&kem_ct, &shared_bytes, &aad, 32)?;
    shared_bytes.zeroize();
    let mut aes_key = Zeroizing::new([0u8; 32]);
    aes_key.copy_from_slice(&aes_key_vec);

    aes_256_gcm_open(&aes_key, &nonce, &aad, &ct)
}

// ---------------------------------------------------------------------------
// Lattice-Independent Dual-PQC Signing (ML-DSA-87 + SLH-DSA-SHA2-256f)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualPublicKeyBundle {
    pub version: String,
    pub ml_dsa_87_pk_b64: String,
    pub slh_dsa_sha2_256f_pk_b64: String,
    pub fingerprint_sha384: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DualSecretKeyBundle {
    pub version: String,
    pub ml_dsa_87_pkcs8_b64: SecretString,
    pub ml_dsa_87_pk_b64: String,
    pub slh_dsa_sha2_256f_sk_b64: SecretString,
    pub slh_dsa_sha2_256f_pk_b64: String,
    pub fingerprint_sha384: String,
}

impl fmt::Debug for DualSecretKeyBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DualSecretKeyBundle")
            .field("version", &self.version)
            .field("fingerprint_sha384", &self.fingerprint_sha384)
            .field("ml_dsa_87_pkcs8_b64", &"[REDACTED]")
            .field("slh_dsa_sha2_256f_sk_b64", &"[REDACTED]")
            .finish()
    }
}

fn dual_public_fingerprint(ml_dsa_pk: &[u8], slh_dsa_pk: &[u8]) -> String {
    let mut buf = Vec::with_capacity(32 + ml_dsa_pk.len() + slh_dsa_pk.len());
    buf.extend_from_slice(b"aim-dual-pub-v1\0");
    buf.extend_from_slice(&(ml_dsa_pk.len() as u32).to_be_bytes());
    buf.extend_from_slice(ml_dsa_pk);
    buf.extend_from_slice(&(slh_dsa_pk.len() as u32).to_be_bytes());
    buf.extend_from_slice(slh_dsa_pk);
    sha384_hex(&buf)
}

impl DualSecretKeyBundle {
    pub fn generate() -> Result<Self, String> {
        let ml_kp = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
            .map_err(|_| "ML-DSA-87 key generation failed".to_string())?;
        let ml_pkcs8: Zeroizing<Vec<u8>> = Zeroizing::new(
            AsDer::<Pkcs8V1Der<'static>>::as_der(&ml_kp.private_key())
                .map_err(|_| "ML-DSA-87 PKCS#8 serialization failed".to_string())?
                .as_ref()
                .to_vec(),
        );
        let ml_pk = ml_kp.public_key().as_ref().to_vec();

        let (slh_pk, slh_sk) = slh_dsa_sha2_256f::try_keygen()
            .map_err(|e| format!("SLH-DSA-SHA2-256f key generation failed: {e}"))?;
        let slh_pk_bytes = slh_pk.into_bytes();
        let slh_sk_bytes = Zeroizing::new(slh_sk.into_bytes());

        let fingerprint_sha384 = dual_public_fingerprint(&ml_pk, &slh_pk_bytes);
        Ok(Self {
            version: "aim-sig-sec-v1".into(),
            ml_dsa_87_pkcs8_b64: SecretString::new(URL_SAFE_NO_PAD.encode(&*ml_pkcs8)),
            ml_dsa_87_pk_b64: URL_SAFE_NO_PAD.encode(&ml_pk),
            slh_dsa_sha2_256f_sk_b64: SecretString::new(URL_SAFE_NO_PAD.encode(*slh_sk_bytes)),
            slh_dsa_sha2_256f_pk_b64: URL_SAFE_NO_PAD.encode(slh_pk_bytes),
            fingerprint_sha384,
        })
    }

    pub fn public_bundle(&self) -> Result<DualPublicKeyBundle, String> {
        if self.version != "aim-sig-sec-v1" {
            return Err("unsupported dual signing secret bundle version".into());
        }
        let ml_pk = URL_SAFE_NO_PAD
            .decode(&self.ml_dsa_87_pk_b64)
            .map_err(|e| format!("invalid ML-DSA-87 public key: {e}"))?;
        let slh_pk = URL_SAFE_NO_PAD
            .decode(&self.slh_dsa_sha2_256f_pk_b64)
            .map_err(|e| format!("invalid SLH-DSA public key: {e}"))?;
        let fp = dual_public_fingerprint(&ml_pk, &slh_pk);
        if fp != self.fingerprint_sha384 {
            return Err("dual signing bundle fingerprint mismatch".into());
        }
        Ok(DualPublicKeyBundle {
            version: "aim-sig-pub-v1".into(),
            ml_dsa_87_pk_b64: self.ml_dsa_87_pk_b64.clone(),
            slh_dsa_sha2_256f_pk_b64: self.slh_dsa_sha2_256f_pk_b64.clone(),
            fingerprint_sha384: fp,
        })
    }
}

impl DualPublicKeyBundle {
    pub fn decode_keys(&self) -> Result<(Vec<u8>, slh_dsa_sha2_256f::PublicKey), String> {
        if self.version != "aim-sig-pub-v1" {
            return Err("unsupported dual public key bundle version".into());
        }
        let ml_pk = URL_SAFE_NO_PAD
            .decode(&self.ml_dsa_87_pk_b64)
            .map_err(|e| format!("invalid ML-DSA-87 public key: {e}"))?;
        if ml_pk.len() != ML_DSA_87_PK_LEN {
            return Err("invalid ML-DSA-87 public key length".into());
        }
        let slh_pk_vec = URL_SAFE_NO_PAD
            .decode(&self.slh_dsa_sha2_256f_pk_b64)
            .map_err(|e| format!("invalid SLH-DSA public key: {e}"))?;
        let slh_pk_arr: [u8; SLH_DSA_256F_PK_LEN] = slh_pk_vec
            .try_into()
            .map_err(|_| "invalid SLH-DSA public key length".to_string())?;
        let fp = dual_public_fingerprint(&ml_pk, &slh_pk_arr);
        if !bool::from(fp.as_bytes().ct_eq(self.fingerprint_sha384.as_bytes())) {
            return Err("dual public key bundle fingerprint mismatch".into());
        }
        let slh_pk = slh_dsa_sha2_256f::PublicKey::try_from_bytes(slh_pk_arr)
            .map_err(|e| format!("corrupted SLH-DSA public key: {e}"))?;
        Ok((ml_pk, slh_pk))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedManifest {
    pub version: String,
    pub domain: String,
    pub algorithms: Vec<String>,
    pub payload_sha384: String,
    pub payload_b64: String,
    pub signer_fingerprint_sha384: String,
    pub ml_dsa_87_sig_b64: String,
    pub slh_dsa_sha2_256f_sig_b64: String,
}

fn manifest_signing_input(domain: &str, payload_sha384: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + domain.len() + payload_sha384.len() + payload.len());
    out.extend_from_slice(MANIFEST_CONTEXT);
    out.push(0);
    out.extend_from_slice(&(domain.len() as u32).to_be_bytes());
    out.extend_from_slice(domain.as_bytes());
    out.extend_from_slice(payload_sha384.as_bytes());
    out.push(0);
    out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Signs `payload` with both ML-DSA-87 (FIPS 204) and SLH-DSA-SHA2-256f (FIPS 205).
pub fn sign_manifest(
    keys: &DualSecretKeyBundle,
    domain: &str,
    payload: &[u8],
) -> Result<SignedManifest, String> {
    if keys.version != "aim-sig-sec-v1" {
        return Err("unsupported dual signing secret bundle version".into());
    }
    if domain.is_empty() || domain.len() > 128 {
        return Err("manifest domain must be 1-128 bytes".into());
    }
    let ml_pkcs8 = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(keys.ml_dsa_87_pkcs8_b64.as_str())
            .map_err(|e| format!("invalid ML-DSA-87 secret key base64: {e}"))?,
    );
    let ml_kp = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &ml_pkcs8)
        .map_err(|_| "invalid ML-DSA-87 PKCS#8 secret key".to_string())?;

    let slh_sk_vec = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(keys.slh_dsa_sha2_256f_sk_b64.as_str())
            .map_err(|e| format!("invalid SLH-DSA secret key base64: {e}"))?,
    );
    let mut slh_sk_arr: Zeroizing<[u8; SLH_DSA_256F_SK_LEN]> = Zeroizing::new(
        (*slh_sk_vec)
            .clone()
            .try_into()
            .map_err(|_| "invalid SLH-DSA secret key length".to_string())?,
    );
    let slh_sk = slh_dsa_sha2_256f::PrivateKey::try_from_bytes(*slh_sk_arr)
        .map_err(|e| format!("corrupted SLH-DSA secret key: {e}"))?;
    slh_sk_arr.zeroize();

    let pub_bundle = keys.public_bundle()?;
    let payload_sha384 = sha384_hex(payload);
    let signing_input = manifest_signing_input(domain, &payload_sha384, payload);

    let mut ml_sig = vec![0u8; ML_DSA_87_SIG_LEN];
    let ml_sig_len = ml_kp
        .sign(&signing_input, &mut ml_sig)
        .map_err(|_| "ML-DSA-87 signing failed".to_string())?;
    ml_sig.truncate(ml_sig_len);

    let slh_sig = slh_sk
        .try_sign(&signing_input, MANIFEST_CONTEXT, true)
        .map_err(|e| format!("SLH-DSA-SHA2-256f signing failed: {e}"))?;

    Ok(SignedManifest {
        version: MANIFEST_VERSION.into(),
        domain: domain.to_string(),
        algorithms: vec!["ML-DSA-87".into(), "SLH-DSA-SHA2-256f".into()],
        payload_sha384,
        payload_b64: URL_SAFE_NO_PAD.encode(payload),
        signer_fingerprint_sha384: pub_bundle.fingerprint_sha384,
        ml_dsa_87_sig_b64: URL_SAFE_NO_PAD.encode(ml_sig),
        slh_dsa_sha2_256f_sig_b64: URL_SAFE_NO_PAD.encode(slh_sig),
    })
}

/// Fail-closed verification: BOTH ML-DSA-87 AND SLH-DSA-SHA2-256f signatures
/// must verify against `trusted_pub` and `expected_domain`.
pub fn verify_manifest(
    manifest: &SignedManifest,
    trusted_pub: &DualPublicKeyBundle,
    expected_domain: &str,
) -> Result<Vec<u8>, String> {
    if manifest.version != MANIFEST_VERSION {
        return Err("refusing manifest with unsupported or downgraded version".into());
    }
    if manifest.domain != expected_domain {
        return Err(format!(
            "manifest domain mismatch: expected '{expected_domain}', got '{}'",
            manifest.domain
        ));
    }
    if manifest.algorithms != ["ML-DSA-87", "SLH-DSA-SHA2-256f"] {
        return Err(
            "refusing manifest without required ML-DSA-87 + SLH-DSA-SHA2-256f algorithms".into(),
        );
    }
    let (ml_pk, slh_pk) = trusted_pub.decode_keys()?;
    if !bool::from(
        manifest
            .signer_fingerprint_sha384
            .as_bytes()
            .ct_eq(trusted_pub.fingerprint_sha384.as_bytes()),
    ) {
        return Err("manifest signer fingerprint does not match trusted public bundle".into());
    }

    let payload = URL_SAFE_NO_PAD
        .decode(&manifest.payload_b64)
        .map_err(|e| format!("invalid manifest payload base64: {e}"))?;
    let actual_sha384 = sha384_hex(&payload);
    if !bool::from(
        manifest
            .payload_sha384
            .as_bytes()
            .ct_eq(actual_sha384.as_bytes()),
    ) {
        return Err("manifest payload SHA-384 mismatch".into());
    }

    let signing_input = manifest_signing_input(expected_domain, &actual_sha384, &payload);

    let ml_sig = URL_SAFE_NO_PAD
        .decode(&manifest.ml_dsa_87_sig_b64)
        .map_err(|e| format!("invalid ML-DSA-87 signature base64: {e}"))?;
    if ml_sig.len() != ML_DSA_87_SIG_LEN {
        return Err("invalid ML-DSA-87 signature length".into());
    }
    UnparsedPublicKey::new(&ML_DSA_87, &ml_pk)
        .verify(&signing_input, &ml_sig)
        .map_err(|_| "ML-DSA-87 signature verification failed".to_string())?;

    let slh_sig_vec = URL_SAFE_NO_PAD
        .decode(&manifest.slh_dsa_sha2_256f_sig_b64)
        .map_err(|e| format!("invalid SLH-DSA signature base64: {e}"))?;
    let slh_sig: [u8; SLH_DSA_256F_SIG_LEN] = slh_sig_vec
        .try_into()
        .map_err(|_| "invalid SLH-DSA signature length".to_string())?;
    if !slh_pk.verify(&signing_input, &slh_sig, MANIFEST_CONTEXT) {
        return Err("SLH-DSA-SHA2-256f signature verification failed".into());
    }

    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_kem_1024_aes_256_gcm_envelope_roundtrip_and_anti_downgrade() {
        let recipient = MlKem1024SecretKeyBundle::generate().unwrap();
        let pub_bundle = recipient.public_bundle().unwrap();
        let ek = pub_bundle.encapsulation_key_bytes().unwrap();

        let pt = b"confidential cross-host deployment verification payload";
        let env = seal_envelope_mlkem1024(&ek, pt, Some("macbook:agy:s1"), "msg-ctx-1").unwrap();
        let opened =
            open_envelope_mlkem1024(&recipient, &env, Some("macbook:agy:s1"), "msg-ctx-1").unwrap();
        assert_eq!(&*opened, pt);

        // Wrong context or sender fails AAD verification.
        assert!(
            open_envelope_mlkem1024(&recipient, &env, Some("evil:agy:s1"), "msg-ctx-1").is_err()
        );
        assert!(
            open_envelope_mlkem1024(&recipient, &env, Some("macbook:agy:s1"), "other").is_err()
        );

        // Downgrade attempts fail closed.
        let mut downgraded = env.clone();
        downgraded.kem = "X25519".into();
        assert!(open_envelope_mlkem1024(
            &recipient,
            &downgraded,
            Some("macbook:agy:s1"),
            "msg-ctx-1"
        )
        .is_err());

        let mut downgraded_aead = env.clone();
        downgraded_aead.aead = "AES-128-GCM".into();
        assert!(open_envelope_mlkem1024(
            &recipient,
            &downgraded_aead,
            Some("macbook:agy:s1"),
            "msg-ctx-1"
        )
        .is_err());

        // Tampered ciphertext fails AES-256-GCM tag check.
        let mut tampered = env.clone();
        let mut ct = URL_SAFE_NO_PAD.decode(&tampered.ciphertext_b64).unwrap();
        ct[0] ^= 0xff;
        tampered.ciphertext_b64 = URL_SAFE_NO_PAD.encode(ct);
        assert!(open_envelope_mlkem1024(
            &recipient,
            &tampered,
            Some("macbook:agy:s1"),
            "msg-ctx-1"
        )
        .is_err());

        // Different recipient key fails decapsulation/binding.
        let other = MlKem1024SecretKeyBundle::generate().unwrap();
        assert!(
            open_envelope_mlkem1024(&other, &env, Some("macbook:agy:s1"), "msg-ctx-1").is_err()
        );
    }

    #[test]
    fn dual_ml_dsa_87_and_slh_dsa_manifest_requires_both_signatures() {
        let keys = DualSecretKeyBundle::generate().unwrap();
        let pub_bundle = keys.public_bundle().unwrap();
        let payload = br#"{"ca_sha384":"abc","policy":"cnsa2-strict"}"#;

        let manifest = sign_manifest(&keys, "aim-ca-trust-v1", payload).unwrap();
        let verified = verify_manifest(&manifest, &pub_bundle, "aim-ca-trust-v1").unwrap();
        assert_eq!(verified, payload);

        // Domain mismatch fails closed.
        assert!(verify_manifest(&manifest, &pub_bundle, "wrong-domain").is_err());

        // Corrupting ML-DSA-87 fails even though SLH-DSA is valid.
        let mut bad_ml = manifest.clone();
        let mut sig = URL_SAFE_NO_PAD.decode(&bad_ml.ml_dsa_87_sig_b64).unwrap();
        sig[10] ^= 0x01;
        bad_ml.ml_dsa_87_sig_b64 = URL_SAFE_NO_PAD.encode(sig);
        assert!(verify_manifest(&bad_ml, &pub_bundle, "aim-ca-trust-v1").is_err());

        // Corrupting SLH-DSA fails even though ML-DSA-87 is valid (lattice-independent check).
        let mut bad_slh = manifest.clone();
        let mut sig = URL_SAFE_NO_PAD
            .decode(&bad_slh.slh_dsa_sha2_256f_sig_b64)
            .unwrap();
        sig[10] ^= 0x01;
        bad_slh.slh_dsa_sha2_256f_sig_b64 = URL_SAFE_NO_PAD.encode(sig);
        assert!(verify_manifest(&bad_slh, &pub_bundle, "aim-ca-trust-v1").is_err());

        // Downgrading algorithms list fails closed.
        let mut downgraded = manifest.clone();
        downgraded.algorithms = vec!["ML-DSA-87".into()];
        assert!(verify_manifest(&downgraded, &pub_bundle, "aim-ca-trust-v1").is_err());
    }

    #[test]
    fn aes_256_gcm_sealed_key_and_passphrase_roundtrip_and_anti_downgrade() {
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        let secret = b"aim2_synthetic_test_secret_material";
        let blob = seal_with_key(&key, secret, b"host.key").unwrap();
        assert_eq!(&*open_with_key(&key, &blob, b"host.key").unwrap(), secret);
        assert!(open_with_key(&key, &blob, b"other.key").is_err());

        let pass = b"synthetic-test-passphrase";
        let pblob = seal_with_passphrase(pass, secret, b"ca.key").unwrap();
        assert_eq!(
            &*open_with_passphrase(pass, &pblob, b"ca.key").unwrap(),
            secret
        );
        assert!(open_with_passphrase(b"wrong-pass", &pblob, b"ca.key").is_err());

        let mut weak_iter = pblob.clone();
        weak_iter.iterations = Some(1000);
        assert!(open_with_passphrase(pass, &weak_iter, b"ca.key").is_err());

        let mut dos_iter = pblob.clone();
        dos_iter.iterations = Some(MAX_PBKDF2_ITERATIONS + 1);
        assert!(open_with_passphrase(pass, &dos_iter, b"ca.key").is_err());
    }

    #[test]
    fn rsa_pss_params_require_sha384_or_sha512() {
        assert!(validate_rsa_pss_params(None).is_err());

        // RSASSA-PSS-params with [0] hashAlgorithm = SHA-256 (2.16.840.1.101.3.4.2.1) -> rejected
        let pss_sha256: &[u8] = &[
            0x30, 0x0f, 0xa0, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x02, 0x01,
        ];
        let (_, any_sha256) = x509_parser::der_parser::asn1_rs::Any::from_der(pss_sha256).unwrap();
        assert!(validate_rsa_pss_params(Some(&any_sha256)).is_err());

        // RSASSA-PSS-params with [0] SHA-384 ONLY (omitted MGF1 defaults to SHA-1) -> rejected
        let pss_sha384_no_mgf: &[u8] = &[
            0x30, 0x0f, 0xa0, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x02, 0x02,
        ];
        let (_, any_no_mgf) =
            x509_parser::der_parser::asn1_rs::Any::from_der(pss_sha384_no_mgf).unwrap();
        assert!(validate_rsa_pss_params(Some(&any_no_mgf)).is_err());

        // RSASSA-PSS-params with [0] SHA-384 + [1] MGF1-SHA-384 ONLY (omitted saltLength defaults to 20) -> rejected
        let pss_sha384_no_salt: &[u8] = &[
            0x30, 0x2b, 0xa0, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x02, 0x02, 0xa1, 0x1a, 0x30, 0x18, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
            0x0d, 0x01, 0x01, 0x08, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x02, 0x02,
        ];
        let (_, any_no_salt) =
            x509_parser::der_parser::asn1_rs::Any::from_der(pss_sha384_no_salt).unwrap();
        assert!(validate_rsa_pss_params(Some(&any_no_salt)).is_err());

        // RSASSA-PSS-params with [0] SHA-384 + [1] MGF1-SHA-384 + [2] saltLength=48 -> accepted
        let pss_sha384_full: &[u8] = &[
            0x30, 0x30, 0xa0, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x02, 0x02, 0xa1, 0x1a, 0x30, 0x18, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
            0x0d, 0x01, 0x01, 0x08, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x02, 0x02, 0xa2, 0x03, 0x02, 0x01, 0x30,
        ];
        let (_, any_sha384) =
            x509_parser::der_parser::asn1_rs::Any::from_der(pss_sha384_full).unwrap();
        validate_rsa_pss_params(Some(&any_sha384)).unwrap();

        // RSASSA-PSS-params with short [2] saltLength=20 -> rejected
        let pss_sha384_short_salt: &[u8] = &[
            0x30, 0x30, 0xa0, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x02, 0x02, 0xa1, 0x1a, 0x30, 0x18, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
            0x0d, 0x01, 0x01, 0x08, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x02, 0x02, 0xa2, 0x03, 0x02, 0x01, 0x14,
        ];
        let (_, any_short_salt) =
            x509_parser::der_parser::asn1_rs::Any::from_der(pss_sha384_short_salt).unwrap();
        assert!(validate_rsa_pss_params(Some(&any_short_salt)).is_err());
    }

    #[test]
    fn tls_policy_providers_enforce_anti_downgrade() {
        let pqc = tls_crypto_provider(CryptoPolicy::Pqc);
        assert_eq!(pqc.cipher_suites.len(), 1);
        assert_eq!(
            pqc.cipher_suites[0].suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        );
        assert_eq!(
            pqc.kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>(),
            vec![
                rustls::NamedGroup::MLKEM1024,
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::secp256r1MLKEM768,
            ]
        );

        let strict = tls_crypto_provider(CryptoPolicy::Cnsa2Strict);
        assert_eq!(strict.cipher_suites.len(), 1);
        assert_eq!(
            strict
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect::<Vec<_>>(),
            vec![rustls::NamedGroup::MLKEM1024]
        );
    }
}
