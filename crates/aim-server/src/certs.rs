use std::net::IpAddr;
use std::path::Path;

use aim_proto::crypto::{
    sha384_bytes, sign_manifest, verify_trust_manifest_der, CryptoPolicy, DualPublicKeyBundle,
    DualSecretKeyBundle, SignedManifest, TrustManifestPayload,
};
use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, ML_DSA_87_SIGNING};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType, SerialNumber, PKCS_ECDSA_P384_SHA384,
};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime, Time};
use x509_parser::prelude::{FromDer, X509Certificate};
use yasna::models::{GeneralizedTime, ObjectIdentifier, UTCTime};
use yasna::{DERWriter, Tag};
use zeroize::Zeroizing;

pub const MAX_CA_DAYS: u32 = 7300;
pub const MAX_SERVER_DAYS: u32 = 825;
pub const TRUST_MANIFEST_DOMAIN: &str = "aim-ca-trust-v1";

const OID_ML_DSA_87: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 19];
const OID_ML_DSA_87_STR: &str = "2.16.840.1.101.3.4.3.19";
const OID_CN: &[u64] = &[2, 5, 4, 3];
const OID_ORG: &[u64] = &[2, 5, 4, 10];
const OID_SUBJECT_KEY_ID: &[u64] = &[2, 5, 29, 14];
const OID_KEY_USAGE: &[u64] = &[2, 5, 29, 15];
const OID_SUBJECT_ALT_NAME: &[u64] = &[2, 5, 29, 17];
const OID_BASIC_CONSTRAINTS: &[u64] = &[2, 5, 29, 19];
const OID_AUTHORITY_KEY_ID: &[u64] = &[2, 5, 29, 35];
const OID_EXT_KEY_USAGE: &[u64] = &[2, 5, 29, 37];
const OID_EKU_SERVER_AUTH: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 1];
const OID_EKU_CLIENT_AUTH: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 2];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CertAlgorithm {
    /// CNSA 2.0 FIPS 204 ML-DSA-87 post-quantum X.509 certificates.
    #[default]
    MlDsa87,
    /// CNSA 1.0 / transitional ECDSA P-384 with SHA-384 X.509 certificates.
    EcdsaP384,
}

impl CertAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ml-dsa-87",
            Self::EcdsaP384 => "ecdsa-p384",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ml-dsa-87" | "mldsa87" | "cnsa2" => Ok(Self::MlDsa87),
            "ecdsa-p384" | "p384" | "ecdsa" => Ok(Self::EcdsaP384),
            other => Err(format!(
                "unsupported certificate algorithm '{other}' (expected ml-dsa-87 or ecdsa-p384)"
            )),
        }
    }
}

fn random_serial_bytes() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    // Positive, non-zero, full 128-bit DER INTEGER.
    bytes[0] = (bytes[0] & 0x7f) | 0x01;
    bytes
}

fn random_serial() -> SerialNumber {
    SerialNumber::from_slice(&random_serial_bytes())
}

fn entry_exists(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok()
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = String::with_capacity(b64.len() + 80);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Writes a private key first, then its certificate. If the certificate
/// cannot be written and we created a fresh key, the key is removed so no
/// half-pair is left behind.
fn write_pair(
    cert_out: &Path,
    cert_pem: &str,
    key_out: &Path,
    key_pem: &str,
    force: bool,
) -> Result<(), String> {
    aim_fs::write_private_atomic(key_out, key_pem.as_bytes(), force)?;
    if let Err(e) = aim_fs::write_public_atomic(cert_out, cert_pem.as_bytes(), force) {
        if !force {
            let _ = std::fs::remove_file(key_out);
        }
        return Err(e);
    }
    Ok(())
}

pub fn init_ca(
    ca_cert_out: &Path,
    ca_key_out: &Path,
    common_name: &str,
    days: u32,
    force: bool,
) -> Result<(), String> {
    init_ca_with_alg(
        ca_cert_out,
        ca_key_out,
        common_name,
        days,
        force,
        CertAlgorithm::MlDsa87,
    )
}

pub fn init_ca_with_alg(
    ca_cert_out: &Path,
    ca_key_out: &Path,
    common_name: &str,
    days: u32,
    force: bool,
    alg: CertAlgorithm,
) -> Result<(), String> {
    if days == 0 || days > MAX_CA_DAYS {
        return Err(format!("CA validity days must be 1-{MAX_CA_DAYS}"));
    }
    if !force && (entry_exists(ca_cert_out) || entry_exists(ca_key_out)) {
        return Err("CA certificate or key already exists (pass --force to overwrite)".into());
    }

    match alg {
        CertAlgorithm::MlDsa87 => {
            let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
                .map_err(|_| "failed generating ML-DSA-87 CA key".to_string())?;
            let now = OffsetDateTime::now_utc();
            let not_before = now - Duration::days(1);
            let not_after = now + Duration::days(i64::from(days));
            let cert_der = build_mldsa87_ca_cert(&key, common_name, not_before, not_after)?;
            let cert_pem = encode_pem("CERTIFICATE", &cert_der);
            let pkcs8 = Zeroizing::new(
                AsDer::<Pkcs8V1Der<'static>>::as_der(&key.private_key())
                    .map_err(|_| "failed serializing ML-DSA-87 CA key".to_string())?
                    .as_ref()
                    .to_vec(),
            );
            let key_pem = Zeroizing::new(encode_pem("PRIVATE KEY", &pkcs8));
            write_pair(ca_cert_out, &cert_pem, ca_key_out, &key_pem, force)
        }
        CertAlgorithm::EcdsaP384 => {
            let mut params = CertificateParams::new(Vec::new()).map_err(|e| e.to_string())?;
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            params.serial_number = Some(random_serial());
            params
                .distinguished_name
                .push(DnType::CommonName, common_name);
            params
                .distinguished_name
                .push(DnType::OrganizationName, "AIM Private CA");
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let now = OffsetDateTime::now_utc();
            params.not_before = now - Duration::days(1);
            params.not_after = now + Duration::days(i64::from(days));

            let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
                .map_err(|e| format!("failed generating ECDSA P-384 CA key: {e}"))?;
            let cert = params
                .self_signed(&key)
                .map_err(|e| format!("failed signing CA cert: {e}"))?;
            let key_pem = Zeroizing::new(key.serialize_pem());
            write_pair(ca_cert_out, &cert.pem(), ca_key_out, &key_pem, force)
        }
    }
}

/// Validates a DNS SAN as an RFC 1123 host name (no wildcards).
pub fn validate_dns_san(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 253 {
        return Err(format!("invalid DNS SAN '{name}': length must be 1-253"));
    }
    if name.starts_with('.') || name.ends_with('.') {
        return Err(format!("invalid DNS SAN '{name}': leading/trailing dot"));
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS SAN '{name}': bad label length"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "invalid DNS SAN '{name}': label starts/ends with '-'"
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!(
                "invalid DNS SAN '{name}': only letters, digits, '-' and '.' are allowed (no wildcards)"
            ));
        }
    }
    Ok(())
}

pub fn validate_ip_san(ip: IpAddr) -> Result<(), String> {
    let bad = ip.is_unspecified()
        || ip.is_multicast()
        || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
    if bad {
        return Err(format!(
            "invalid IP SAN '{ip}': unspecified, multicast and broadcast addresses are refused"
        ));
    }
    Ok(())
}

enum LoadedCa {
    MlDsa87 {
        ca_key: PqdsaKeyPair,
        subject_raw: Vec<u8>,
        spki_raw: Vec<u8>,
    },
    Classic {
        ca_key: KeyPair,
        ca_cert_pem: String,
    },
}

fn load_and_verify_ca(ca_cert_pem: &str, ca_key_pem: &str) -> Result<LoadedCa, String> {
    use rustls::pki_types::pem::PemObject;
    let ders: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(ca_cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid CA certificate PEM: {e}"))?;
    if ders.len() != 1 {
        return Err(format!(
            "CA certificate file must contain exactly one certificate (found {})",
            ders.len()
        ));
    }
    let (_, cert) = X509Certificate::from_der(ders[0].as_ref())
        .map_err(|e| format!("invalid CA certificate DER: {e}"))?;
    match cert.basic_constraints() {
        Ok(Some(ext)) if ext.value.ca => {}
        _ => return Err("CA certificate is not marked as a CA (BasicConstraints ca=false)".into()),
    }

    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let pk_raw = cert.public_key().raw.to_vec();
    let subject_raw = cert.subject().as_raw().to_vec();
    let spki_raw = cert.public_key().raw.to_vec();

    if sig_oid == OID_ML_DSA_87_STR {
        let key_der = rustls::pki_types::PrivateKeyDer::from_pem_slice(ca_key_pem.as_bytes())
            .map_err(|e| format!("invalid ML-DSA-87 CA key PEM: {e}"))?;
        let rustls::pki_types::PrivateKeyDer::Pkcs8(pkcs8) = key_der else {
            return Err("ML-DSA-87 CA key must be PKCS#8 PEM".into());
        };
        let ca_key = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, pkcs8.secret_pkcs8_der())
            .map_err(|_| "invalid ML-DSA-87 CA private key".to_string())?;
        // Compare SPKI DER against the certificate's SubjectPublicKeyInfo.
        let expected_spki = build_mldsa87_spki(ca_key.public_key().as_ref());
        if spki_raw != expected_spki {
            return Err("CA key does not match the CA certificate".into());
        }
        return Ok(LoadedCa::MlDsa87 {
            ca_key,
            subject_raw,
            spki_raw,
        });
    }

    let ca_key = KeyPair::from_pem(ca_key_pem).map_err(|e| format!("invalid CA key: {e}"))?;
    if pk_raw != ca_key.public_key_der().as_slice() {
        return Err("CA key does not match the CA certificate".into());
    }
    Ok(LoadedCa::Classic {
        ca_key,
        ca_cert_pem: ca_cert_pem.to_string(),
    })
}

pub fn init_server_cert(
    ca_cert_path: &Path,
    ca_key_path: &Path,
    server_cert_out: &Path,
    server_key_out: &Path,
    sans: &[String],
    days: u32,
    force: bool,
) -> Result<(), String> {
    init_server_cert_with_alg(
        ca_cert_path,
        ca_key_path,
        server_cert_out,
        server_key_out,
        sans,
        days,
        force,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn init_server_cert_with_alg(
    ca_cert_path: &Path,
    ca_key_path: &Path,
    server_cert_out: &Path,
    server_key_out: &Path,
    sans: &[String],
    days: u32,
    force: bool,
    leaf_alg: Option<CertAlgorithm>,
) -> Result<(), String> {
    if sans.is_empty() {
        return Err(
            "specify at least one --san (for example --san aim.example.internal --san 10.0.0.10)"
                .into(),
        );
    }
    if days == 0 || days > MAX_SERVER_DAYS {
        return Err(format!(
            "server cert validity days must be 1-{MAX_SERVER_DAYS}"
        ));
    }
    if !force && (entry_exists(server_cert_out) || entry_exists(server_key_out)) {
        return Err("server certificate or key already exists (pass --force to overwrite)".into());
    }

    let mut san_entries = Vec::with_capacity(sans.len());
    let mut parsed_sans = Vec::with_capacity(sans.len());
    for san in sans {
        let trimmed = san.trim();
        if trimmed != san.as_str() || trimmed.is_empty() {
            return Err(format!("invalid SAN '{san}': whitespace is not allowed"));
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            validate_ip_san(ip)?;
            san_entries.push(SanType::IpAddress(ip));
            parsed_sans.push(ParsedSan::Ip(ip));
        } else {
            validate_dns_san(trimmed)?;
            let dns = trimmed
                .to_string()
                .try_into()
                .map_err(|e| format!("invalid DNS SAN '{trimmed}': {e}"))?;
            san_entries.push(SanType::DnsName(dns));
            parsed_sans.push(ParsedSan::Dns(trimmed.to_string()));
        }
    }

    let ca_cert_bytes = aim_fs::read_trusted_config_bytes(ca_cert_path, 1024 * 1024)?;
    let ca_cert_pem = String::from_utf8(ca_cert_bytes)
        .map_err(|_| format!("{} is not valid UTF-8", ca_cert_path.display()))?;
    let ca_key_pem = Zeroizing::new(aim_fs::read_private_string(ca_key_path, 1024 * 1024)?);

    let loaded_ca = load_and_verify_ca(&ca_cert_pem, &ca_key_pem)?;
    let now = OffsetDateTime::now_utc();
    let not_before = now - Duration::days(1);
    let not_after = now + Duration::days(i64::from(days));

    match loaded_ca {
        LoadedCa::MlDsa87 {
            ca_key,
            subject_raw,
            spki_raw,
        } => {
            if matches!(leaf_alg, Some(CertAlgorithm::EcdsaP384)) {
                return Err(
                    "cannot sign an ECDSA P-384 leaf certificate with an ML-DSA-87 CA".into(),
                );
            }
            let server_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
                .map_err(|_| "failed generating ML-DSA-87 server key".to_string())?;
            let cert_der = build_mldsa87_leaf_cert(
                server_key.public_key().as_ref(),
                &sans[0],
                &parsed_sans,
                LeafPurpose::ServerAuth,
                not_before,
                not_after,
                &subject_raw,
                &spki_raw,
                &ca_key,
            )?;
            let cert_pem = encode_pem("CERTIFICATE", &cert_der);
            let pkcs8 = Zeroizing::new(
                AsDer::<Pkcs8V1Der<'static>>::as_der(&server_key.private_key())
                    .map_err(|_| "failed serializing ML-DSA-87 server key".to_string())?
                    .as_ref()
                    .to_vec(),
            );
            let key_pem = Zeroizing::new(encode_pem("PRIVATE KEY", &pkcs8));
            write_pair(server_cert_out, &cert_pem, server_key_out, &key_pem, force)
        }
        LoadedCa::Classic {
            ca_key,
            ca_cert_pem,
        } => {
            if matches!(leaf_alg, Some(CertAlgorithm::MlDsa87)) {
                return Err(
                    "cannot sign an ML-DSA-87 leaf certificate with a classical ECDSA CA".into(),
                );
            }
            let ca_params = CertificateParams::from_ca_cert_pem(&ca_cert_pem)
                .map_err(|e| format!("invalid CA cert {}: {e}", ca_cert_path.display()))?;
            let ca_cert = ca_params
                .self_signed(&ca_key)
                .map_err(|e| format!("failed reconstructing CA issuer: {e}"))?;

            let mut params = CertificateParams::new(Vec::new()).map_err(|e| e.to_string())?;
            params.is_ca = IsCa::ExplicitNoCa;
            params.serial_number = Some(random_serial());
            params.use_authority_key_identifier_extension = true;
            params.distinguished_name.push(DnType::CommonName, &sans[0]);
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            params.subject_alt_names = san_entries;
            params.not_before = not_before;
            params.not_after = not_after;

            let server_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
                .map_err(|e| format!("failed generating server key: {e}"))?;
            let server_cert = params
                .signed_by(&server_key, &ca_cert, &ca_key)
                .map_err(|e| format!("failed signing server cert: {e}"))?;
            let key_pem = Zeroizing::new(server_key.serialize_pem());
            write_pair(
                server_cert_out,
                &server_cert.pem(),
                server_key_out,
                &key_pem,
                force,
            )
        }
    }
}

/// Issues an mTLS client authentication certificate signed by the AIM private CA.
pub fn init_client_cert(
    ca_cert_path: &Path,
    ca_key_path: &Path,
    client_cert_out: &Path,
    client_key_out: &Path,
    host_cn: &str,
    days: u32,
    force: bool,
) -> Result<(), String> {
    aim_proto::names::check_name("client host CN", host_cn)?;
    if days == 0 || days > MAX_SERVER_DAYS {
        return Err(format!(
            "client cert validity days must be 1-{MAX_SERVER_DAYS}"
        ));
    }
    if !force && (entry_exists(client_cert_out) || entry_exists(client_key_out)) {
        return Err("client certificate or key already exists (pass --force to overwrite)".into());
    }

    let ca_cert_bytes = aim_fs::read_trusted_config_bytes(ca_cert_path, 1024 * 1024)?;
    let ca_cert_pem = String::from_utf8(ca_cert_bytes)
        .map_err(|_| format!("{} is not valid UTF-8", ca_cert_path.display()))?;
    let ca_key_pem = Zeroizing::new(aim_fs::read_private_string(ca_key_path, 1024 * 1024)?);
    let loaded_ca = load_and_verify_ca(&ca_cert_pem, &ca_key_pem)?;

    let now = OffsetDateTime::now_utc();
    let not_before = now - Duration::days(1);
    let not_after = now + Duration::days(i64::from(days));

    match loaded_ca {
        LoadedCa::MlDsa87 {
            ca_key,
            subject_raw,
            spki_raw,
        } => {
            let client_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
                .map_err(|_| "failed generating ML-DSA-87 client key".to_string())?;
            let cert_der = build_mldsa87_leaf_cert(
                client_key.public_key().as_ref(),
                host_cn,
                &[],
                LeafPurpose::ClientAuth,
                not_before,
                not_after,
                &subject_raw,
                &spki_raw,
                &ca_key,
            )?;
            let cert_pem = encode_pem("CERTIFICATE", &cert_der);
            let pkcs8 = Zeroizing::new(
                AsDer::<Pkcs8V1Der<'static>>::as_der(&client_key.private_key())
                    .map_err(|_| "failed serializing ML-DSA-87 client key".to_string())?
                    .as_ref()
                    .to_vec(),
            );
            let key_pem = Zeroizing::new(encode_pem("PRIVATE KEY", &pkcs8));
            write_pair(client_cert_out, &cert_pem, client_key_out, &key_pem, force)
        }
        LoadedCa::Classic {
            ca_key,
            ca_cert_pem,
        } => {
            let ca_params = CertificateParams::from_ca_cert_pem(&ca_cert_pem)
                .map_err(|e| format!("invalid CA cert {}: {e}", ca_cert_path.display()))?;
            let ca_cert = ca_params
                .self_signed(&ca_key)
                .map_err(|e| format!("failed reconstructing CA issuer: {e}"))?;

            let mut params = CertificateParams::new(Vec::new()).map_err(|e| e.to_string())?;
            params.is_ca = IsCa::ExplicitNoCa;
            params.serial_number = Some(random_serial());
            params.use_authority_key_identifier_extension = true;
            params.distinguished_name.push(DnType::CommonName, host_cn);
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            params.not_before = not_before;
            params.not_after = not_after;

            let client_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
                .map_err(|e| format!("failed generating client key: {e}"))?;
            let client_cert = params
                .signed_by(&client_key, &ca_cert, &ca_key)
                .map_err(|e| format!("failed signing client cert: {e}"))?;
            let key_pem = Zeroizing::new(client_key.serialize_pem());
            write_pair(
                client_cert_out,
                &client_cert.pem(),
                client_key_out,
                &key_pem,
                force,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Lattice-Independent Root Trust Manifest (ML-DSA-87 + SLH-DSA-SHA2-256f)
// ---------------------------------------------------------------------------

pub fn init_trust_manifest(
    ca_cert_path: &Path,
    server_cert_path: Option<&Path>,
    crypto_policy: &str,
    signing_key_out: &Path,
    public_bundle_out: &Path,
    manifest_out: &Path,
    force: bool,
) -> Result<(DualPublicKeyBundle, SignedManifest), String> {
    let ca_cert_sha384 = cert_pem_sha384(ca_cert_path)?;
    let ca_spki_sha384 = cert_pem_spki_sha384(ca_cert_path)?;
    let server_cert_sha384 = server_cert_path.map(cert_pem_sha384).transpose()?;

    let payload = TrustManifestPayload {
        version: "aim-trust-payload-v1".into(),
        ca_cert_sha384,
        ca_spki_sha384,
        server_cert_sha384,
        crypto_policy: crypto_policy.to_string(),
        issued_at_ms: crate::store::now_ms(),
    };
    let payload_bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;

    let signing_keys = DualSecretKeyBundle::generate()?;
    let pub_bundle = signing_keys.public_bundle()?;
    let manifest = sign_manifest(&signing_keys, TRUST_MANIFEST_DOMAIN, &payload_bytes)?;

    let sec_json =
        Zeroizing::new(serde_json::to_string_pretty(&signing_keys).map_err(|e| e.to_string())?);
    let pub_json = serde_json::to_string_pretty(&pub_bundle).map_err(|e| e.to_string())?;
    let man_json = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;

    aim_fs::write_private_atomic(signing_key_out, sec_json.as_bytes(), force)?;
    aim_fs::write_public_atomic(public_bundle_out, pub_json.as_bytes(), force)?;
    aim_fs::write_public_atomic(manifest_out, man_json.as_bytes(), force)?;
    Ok((pub_bundle, manifest))
}

pub fn verify_trust_manifest_files(
    manifest_path: &Path,
    public_bundle_path: &Path,
    ca_cert_path: &Path,
) -> Result<TrustManifestPayload, String> {
    verify_trust_manifest_files_strict(
        manifest_path,
        public_bundle_path,
        ca_cert_path,
        None,
        CryptoPolicy::Cnsa2Strict,
    )
}

pub fn verify_trust_manifest_files_strict(
    manifest_path: &Path,
    public_bundle_path: &Path,
    ca_cert_path: &Path,
    server_cert_path: Option<&Path>,
    active_policy: CryptoPolicy,
) -> Result<TrustManifestPayload, String> {
    let man_bytes = aim_fs::read_trusted_config_bytes(manifest_path, 512 * 1024)?;
    let pub_bytes = aim_fs::read_trusted_config_bytes(public_bundle_path, 128 * 1024)?;
    let ca_der = cert_pem_der(ca_cert_path)?;
    let srv_der = server_cert_path.map(cert_pem_der).transpose()?;
    if active_policy.requires_cnsa2_certs() {
        aim_proto::crypto::validate_cnsa2_certificate_der(&ca_der).map_err(|e| {
            format!(
                "CA certificate {} rejected by {} policy: {e}",
                ca_cert_path.display(),
                active_policy.as_str()
            )
        })?;
        if let (Some(srv_path), Some(der)) = (server_cert_path, srv_der.as_deref()) {
            aim_proto::crypto::validate_cnsa2_certificate_der(der).map_err(|e| {
                format!(
                    "server certificate {} rejected by {} policy: {e}",
                    srv_path.display(),
                    active_policy.as_str()
                )
            })?;
        }
    }
    verify_trust_manifest_der(
        &man_bytes,
        &pub_bytes,
        &ca_der,
        srv_der.as_deref(),
        active_policy,
    )
}

pub fn verify_companion_trust_manifest_if_present(
    ca_cert_path: &Path,
    server_cert_path: Option<&Path>,
    active_policy: CryptoPolicy,
) -> Result<Option<TrustManifestPayload>, String> {
    let manifest_path = ca_cert_path.with_file_name("ca-trust-manifest.json");
    let pub_path = ca_cert_path.with_file_name("ca-trust-signing.pub.json");
    let has_man = std::fs::symlink_metadata(&manifest_path).is_ok();
    let has_pub = std::fs::symlink_metadata(&pub_path).is_ok();
    match (has_man, has_pub) {
        (true, true) => verify_trust_manifest_files_strict(
            &manifest_path,
            &pub_path,
            ca_cert_path,
            server_cert_path,
            active_policy,
        )
        .map(Some),
        (false, false) => Ok(None),
        _ => Err(format!(
            "incomplete dual-signed trust manifest companion files next to {}",
            ca_cert_path.display()
        )),
    }
}

fn cert_pem_der(cert_path: &Path) -> Result<Vec<u8>, String> {
    use rustls::pki_types::pem::PemObject;
    let bytes = aim_fs::read_trusted_config_bytes(cert_path, 1024 * 1024)?;
    let ders: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid certificate PEM {}: {e}", cert_path.display()))?;
    if ders.len() != 1 {
        return Err(format!(
            "expected exactly 1 certificate in {} (found {})",
            cert_path.display(),
            ders.len()
        ));
    }
    Ok(ders[0].as_ref().to_vec())
}

pub fn cert_pem_sha384(cert_path: &Path) -> Result<String, String> {
    let der = cert_pem_der(cert_path)?;
    Ok(aim_proto::crypto::sha384_hex(&der))
}

pub fn cert_pem_spki_sha384(cert_path: &Path) -> Result<String, String> {
    let der = cert_pem_der(cert_path)?;
    let (_, cert) =
        X509Certificate::from_der(&der).map_err(|e| format!("invalid certificate DER: {e}"))?;
    Ok(aim_proto::crypto::sha384_hex(cert.public_key().raw))
}

// ---------------------------------------------------------------------------
// Native ML-DSA-87 X.509 v3 DER Builder (RFC 5280 + RFC 9881)
// ---------------------------------------------------------------------------

enum ParsedSan {
    Dns(String),
    Ip(IpAddr),
}

enum LeafPurpose {
    ServerAuth,
    ClientAuth,
}

fn build_mldsa87_spki(raw_pk: &[u8]) -> Vec<u8> {
    yasna::construct_der(|writer| {
        write_mldsa87_spki(writer, raw_pk);
    })
}

fn write_mldsa87_alg_id(writer: DERWriter) {
    writer.write_sequence(|writer| {
        writer
            .next()
            .write_oid(&ObjectIdentifier::from_slice(OID_ML_DSA_87));
    });
}

fn write_mldsa87_spki(writer: DERWriter, raw_pk: &[u8]) {
    writer.write_sequence(|writer| {
        write_mldsa87_alg_id(writer.next());
        writer.next().write_bitvec_bytes(raw_pk, raw_pk.len() * 8);
    });
}

fn dt_strip_nanos(dt: OffsetDateTime) -> OffsetDateTime {
    let t = Time::from_hms(dt.hour(), dt.minute(), dt.second()).expect("valid HMS");
    dt.replace_time(t)
}

fn write_validity_time(writer: DERWriter, dt: OffsetDateTime) {
    let stripped = dt_strip_nanos(dt);
    if (1950..2050).contains(&stripped.year()) {
        writer.write_utctime(&UTCTime::from_datetime(stripped));
    } else {
        writer.write_generalized_time(&GeneralizedTime::from_datetime(stripped));
    }
}

fn write_cn_org_dn(writer: DERWriter, cn: &str, org: Option<&str>) {
    writer.write_sequence(|writer| {
        writer.next().write_set(|writer| {
            writer.next().write_sequence(|writer| {
                writer
                    .next()
                    .write_oid(&ObjectIdentifier::from_slice(OID_CN));
                writer.next().write_utf8_string(cn);
            });
        });
        if let Some(org_name) = org {
            writer.next().write_set(|writer| {
                writer.next().write_sequence(|writer| {
                    writer
                        .next()
                        .write_oid(&ObjectIdentifier::from_slice(OID_ORG));
                    writer.next().write_utf8_string(org_name);
                });
            });
        }
    });
}

fn write_extension(
    writer: DERWriter,
    oid: &[u64],
    critical: bool,
    write_val: impl FnOnce(DERWriter),
) {
    writer.write_sequence(|writer| {
        writer.next().write_oid(&ObjectIdentifier::from_slice(oid));
        if critical {
            writer.next().write_bool(true);
        }
        let inner = yasna::construct_der(write_val);
        writer.next().write_bytes(&inner);
    });
}

fn key_id_from_spki(spki_der: &[u8]) -> [u8; 20] {
    let h = sha384_bytes(spki_der);
    let mut out = [0u8; 20];
    out.copy_from_slice(&h[..20]);
    out
}

fn sign_and_wrap_mldsa87_cert(
    tbs_der: &[u8],
    signing_key: &PqdsaKeyPair,
) -> Result<Vec<u8>, String> {
    let mut sig = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
    let sig_len = signing_key
        .sign(tbs_der, &mut sig)
        .map_err(|_| "ML-DSA-87 certificate signing failed".to_string())?;
    sig.truncate(sig_len);

    Ok(yasna::construct_der(|writer| {
        writer.write_sequence(|writer| {
            writer.next().write_der(tbs_der);
            write_mldsa87_alg_id(writer.next());
            writer.next().write_bitvec_bytes(&sig, sig.len() * 8);
        });
    }))
}

fn build_mldsa87_ca_cert(
    ca_key: &PqdsaKeyPair,
    cn: &str,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
) -> Result<Vec<u8>, String> {
    let serial = random_serial_bytes();
    let spki = build_mldsa87_spki(ca_key.public_key().as_ref());
    let ski = key_id_from_spki(&spki);

    let tbs = yasna::construct_der(|writer| {
        writer.write_sequence(|writer| {
            writer.next().write_tagged(Tag::context(0), |writer| {
                writer.write_u8(2); // v3
            });
            writer.next().write_bigint_bytes(&serial, true);
            write_mldsa87_alg_id(writer.next());
            write_cn_org_dn(writer.next(), cn, Some("AIM Private CA"));
            writer.next().write_sequence(|writer| {
                write_validity_time(writer.next(), not_before);
                write_validity_time(writer.next(), not_after);
            });
            write_cn_org_dn(writer.next(), cn, Some("AIM Private CA"));
            writer.next().write_der(&spki);
            writer.next().write_tagged(Tag::context(3), |writer| {
                writer.write_sequence(|writer| {
                    write_extension(writer.next(), OID_BASIC_CONSTRAINTS, true, |writer| {
                        writer.write_sequence(|writer| {
                            writer.next().write_bool(true);
                            writer.next().write_u8(0); // pathLenConstraint = 0
                        });
                    });
                    write_extension(writer.next(), OID_KEY_USAGE, true, |writer| {
                        // keyCertSign (bit 5) | cRLSign (bit 6) => 0x06, 7 bits
                        writer.write_bitvec_bytes(&[0x06], 7);
                    });
                    write_extension(writer.next(), OID_SUBJECT_KEY_ID, false, |writer| {
                        writer.write_bytes(&ski);
                    });
                });
            });
        });
    });

    sign_and_wrap_mldsa87_cert(&tbs, ca_key)
}

#[allow(clippy::too_many_arguments)]
fn build_mldsa87_leaf_cert(
    leaf_pk: &[u8],
    cn: &str,
    sans: &[ParsedSan],
    purpose: LeafPurpose,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    issuer_dn_der: &[u8],
    issuer_spki_der: &[u8],
    ca_key: &PqdsaKeyPair,
) -> Result<Vec<u8>, String> {
    let serial = random_serial_bytes();
    let spki = build_mldsa87_spki(leaf_pk);
    let ski = key_id_from_spki(&spki);
    let aki = key_id_from_spki(issuer_spki_der);

    let tbs = yasna::construct_der(|writer| {
        writer.write_sequence(|writer| {
            writer.next().write_tagged(Tag::context(0), |writer| {
                writer.write_u8(2); // v3
            });
            writer.next().write_bigint_bytes(&serial, true);
            write_mldsa87_alg_id(writer.next());
            writer.next().write_der(issuer_dn_der);
            writer.next().write_sequence(|writer| {
                write_validity_time(writer.next(), not_before);
                write_validity_time(writer.next(), not_after);
            });
            write_cn_org_dn(writer.next(), cn, None);
            writer.next().write_der(&spki);
            writer.next().write_tagged(Tag::context(3), |writer| {
                writer.write_sequence(|writer| {
                    write_extension(writer.next(), OID_BASIC_CONSTRAINTS, true, |writer| {
                        writer.write_sequence(|writer| {
                            writer.next().write_bool(false);
                        });
                    });
                    write_extension(writer.next(), OID_KEY_USAGE, true, |writer| {
                        // digitalSignature (bit 0) => 0x80, 1 bit
                        writer.write_bitvec_bytes(&[0x80], 1);
                    });
                    write_extension(writer.next(), OID_EXT_KEY_USAGE, false, |writer| {
                        writer.write_sequence(|writer| {
                            let eku_oid = match purpose {
                                LeafPurpose::ServerAuth => OID_EKU_SERVER_AUTH,
                                LeafPurpose::ClientAuth => OID_EKU_CLIENT_AUTH,
                            };
                            writer
                                .next()
                                .write_oid(&ObjectIdentifier::from_slice(eku_oid));
                        });
                    });
                    if !sans.is_empty() {
                        write_extension(writer.next(), OID_SUBJECT_ALT_NAME, false, |writer| {
                            writer.write_sequence(|writer| {
                                for san in sans {
                                    match san {
                                        ParsedSan::Dns(name) => {
                                            writer.next().write_tagged_implicit(
                                                Tag::context(2),
                                                |writer| {
                                                    writer.write_bytes(name.as_bytes());
                                                },
                                            );
                                        }
                                        ParsedSan::Ip(ip) => {
                                            writer.next().write_tagged_implicit(
                                                Tag::context(7),
                                                |writer| match ip {
                                                    IpAddr::V4(v4) => {
                                                        writer.write_bytes(&v4.octets());
                                                    }
                                                    IpAddr::V6(v6) => {
                                                        writer.write_bytes(&v6.octets());
                                                    }
                                                },
                                            );
                                        }
                                    }
                                }
                            });
                        });
                    }
                    write_extension(writer.next(), OID_SUBJECT_KEY_ID, false, |writer| {
                        writer.write_bytes(&ski);
                    });
                    write_extension(writer.next(), OID_AUTHORITY_KEY_ID, false, |writer| {
                        writer.write_sequence(|writer| {
                            writer
                                .next()
                                .write_tagged_implicit(Tag::context(0), |writer| {
                                    writer.write_bytes(&aki);
                                });
                        });
                    });
                });
            });
        });
    });

    sign_and_wrap_mldsa87_cert(&tbs, ca_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sans() -> Vec<String> {
        vec!["localhost".into(), "127.0.0.1".into()]
    }

    #[test]
    fn generates_ca_and_signed_server_cert() {
        for alg in [CertAlgorithm::MlDsa87, CertAlgorithm::EcdsaP384] {
            let dir = tempfile::tempdir().unwrap();
            let ca_crt = dir.path().join("ca.crt");
            let ca_key = dir.path().join("ca.key");
            let srv_crt = dir.path().join("server.crt");
            let srv_key = dir.path().join("server.key");
            let cli_crt = dir.path().join("client.crt");
            let cli_key = dir.path().join("client.key");

            init_ca_with_alg(&ca_crt, &ca_key, "AIM Test CA", 365, false, alg).unwrap();
            init_server_cert(&ca_crt, &ca_key, &srv_crt, &srv_key, &sans(), 90, false).unwrap();
            init_client_cert(&ca_crt, &ca_key, &cli_crt, &cli_key, "macbook", 90, false).unwrap();

            let srv_pem = std::fs::read_to_string(&srv_crt).unwrap();
            assert!(srv_pem.contains("BEGIN CERTIFICATE"));
            aim_proto::crypto::validate_cnsa2_certificate_der(&cert_pem_der(&ca_crt).unwrap())
                .unwrap();
            aim_proto::crypto::validate_cnsa2_certificate_der(&cert_pem_der(&srv_crt).unwrap())
                .unwrap();
            aim_proto::crypto::validate_cnsa2_certificate_der(&cert_pem_der(&cli_crt).unwrap())
                .unwrap();

            // Refuses to overwrite without force.
            assert!(
                init_server_cert(&ca_crt, &ca_key, &srv_crt, &srv_key, &sans(), 90, false).is_err()
            );
        }
    }

    #[test]
    fn generates_and_verifies_dual_signed_trust_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let ca_crt = dir.path().join("ca.crt");
        let ca_key = dir.path().join("ca.key");
        let srv_crt = dir.path().join("server.crt");
        let srv_key = dir.path().join("server.key");
        let man_key = dir.path().join("manifest.sec.json");
        let man_pub = dir.path().join("manifest.pub.json");
        let man_file = dir.path().join("ca.manifest.json");

        init_ca(&ca_crt, &ca_key, "AIM Test CA", 365, false).unwrap();
        init_server_cert(&ca_crt, &ca_key, &srv_crt, &srv_key, &sans(), 90, false).unwrap();

        init_trust_manifest(
            &ca_crt,
            Some(&srv_crt),
            "cnsa2-strict",
            &man_key,
            &man_pub,
            &man_file,
            false,
        )
        .unwrap();

        let payload = verify_trust_manifest_files(&man_file, &man_pub, &ca_crt).unwrap();
        assert_eq!(payload.crypto_policy, "cnsa2-strict");
        assert_eq!(
            payload.server_cert_sha384.as_deref(),
            Some(cert_pem_sha384(&srv_crt).unwrap().as_str())
        );
        // Active policy weaker than manifest floor fails closed.
        assert!(verify_trust_manifest_files_strict(
            &man_file,
            &man_pub,
            &ca_crt,
            Some(&srv_crt),
            CryptoPolicy::Pqc,
        )
        .is_err());
        // Strict server cert binding detects swapped server cert.
        assert!(verify_trust_manifest_files_strict(
            &man_file,
            &man_pub,
            &ca_crt,
            Some(&ca_crt),
            CryptoPolicy::Cnsa2Strict,
        )
        .is_err());

        // Substituting a different CA fails verification.
        let other_crt = dir.path().join("other-ca.crt");
        let other_key = dir.path().join("other-ca.key");
        init_ca(&other_crt, &other_key, "Other CA", 365, false).unwrap();
        assert!(verify_trust_manifest_files(&man_file, &man_pub, &other_crt).is_err());
    }

    #[test]
    fn rejects_mismatched_or_non_ca_and_bad_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n);
        init_ca(&p("a.crt"), &p("a.key"), "CA A", 365, false).unwrap();
        init_ca(&p("b.crt"), &p("b.key"), "CA B", 365, false).unwrap();

        // Cert from CA A with key from CA B.
        let err = init_server_cert(
            &p("a.crt"),
            &p("b.key"),
            &p("s.crt"),
            &p("s.key"),
            &sans(),
            90,
            false,
        )
        .unwrap_err();
        assert!(err.contains("does not match"), "{err}");

        // A server (non-CA) cert used as CA.
        init_server_cert(
            &p("a.crt"),
            &p("a.key"),
            &p("s.crt"),
            &p("s.key"),
            &sans(),
            90,
            false,
        )
        .unwrap();
        let err = init_server_cert(
            &p("s.crt"),
            &p("s.key"),
            &p("t.crt"),
            &p("t.key"),
            &sans(),
            90,
            false,
        )
        .unwrap_err();
        assert!(err.contains("not marked as a CA"), "{err}");

        for bad in [
            "*.example.internal",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "bad host",
            "-x.example",
        ] {
            assert!(
                init_server_cert(
                    &p("a.crt"),
                    &p("a.key"),
                    &p("u.crt"),
                    &p("u.key"),
                    &[bad.to_string()],
                    90,
                    false
                )
                .is_err(),
                "{bad} should be rejected"
            );
        }
        assert!(init_server_cert(
            &p("a.crt"),
            &p("a.key"),
            &p("v.crt"),
            &p("v.key"),
            &sans(),
            826,
            false
        )
        .is_err());
        assert!(init_ca(&p("c.crt"), &p("c.key"), "CA C", MAX_CA_DAYS + 1, false).is_err());
    }
}
