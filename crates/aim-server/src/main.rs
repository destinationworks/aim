use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};

use aim_proto::crypto::CryptoPolicy;
use aim_proto::names::check_name;
use aim_server::auth::{generate_token, hash_token_sha384_hex};
use aim_server::certs::{
    init_ca_with_alg, init_client_cert, init_server_cert_with_alg, init_trust_manifest,
    verify_trust_manifest_files_strict, CertAlgorithm,
};
use aim_server::config::{KeyEntry, ServerConfig};
use aim_server::serve_with_config_path;
use clap::{Args, Parser, Subcommand};
use serde_json::json;

#[derive(Parser)]
#[command(
    name = "aim-server",
    version = aim_proto::BUILD_VERSION,
    about = "AIM (AI Messages) HTTPS hub server"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print build version and feature metadata as JSON
    Version,
    /// Run the AIM HTTPS hub server
    Serve {
        #[arg(long, default_value = "/etc/aim/server.toml")]
        config: PathBuf,
    },
    /// Generate a private LAN Certificate Authority (ca.crt + 0600 ca.key)
    InitCa(InitCaArgs),
    /// Issue a server certificate signed by the private CA
    InitCert(InitCertArgs),
    /// Issue an mTLS client certificate signed by the private CA
    InitClientCert(InitClientCertArgs),
    /// Generate a dual-signed (ML-DSA-87 + SLH-DSA FIPS 205) root trust manifest
    InitTrustManifest(InitTrustManifestArgs),
    /// Verify a dual-signed (ML-DSA-87 + SLH-DSA FIPS 205) root trust manifest
    VerifyTrustManifest(VerifyTrustManifestArgs),
    /// Write a default server.toml
    InitConfig(InitConfigArgs),
    /// Generate a new bearer key for one computer and record its SHA-384 hash in server.toml
    Keygen(KeygenArgs),
    /// Disable all keys belonging to a host in server.toml
    Revoke {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        host: String,
    },
    /// List configured hosts and key hashes (never prints raw keys)
    ListKeys {
        #[arg(long)]
        config: PathBuf,
    },
    /// Print the HTTPS health URL for a host using the server config
    HealthUrl(HealthUrlArgs),
}

#[derive(Args)]
struct InitCaArgs {
    #[arg(long)]
    ca_cert: PathBuf,
    #[arg(long)]
    ca_key: PathBuf,
    #[arg(long, default_value = "AIM Private LAN CA")]
    cn: String,
    #[arg(long, default_value_t = 3650)]
    days: u32,
    /// Certificate signature algorithm: ml-dsa-87 (CNSA 2.0 default) or ecdsa-p384
    #[arg(long, default_value = "ml-dsa-87")]
    alg: String,
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct InitCertArgs {
    #[arg(long)]
    ca_cert: PathBuf,
    #[arg(long)]
    ca_key: PathBuf,
    #[arg(long)]
    cert: PathBuf,
    #[arg(long)]
    key: PathBuf,
    /// DNS names or IP addresses for SANs (e.g. --san aim.example.internal --san 10.0.0.10)
    #[arg(long = "san", required = true)]
    sans: Vec<String>,
    #[arg(long, default_value_t = 398)]
    days: u32,
    /// Optional explicit algorithm override (defaults to matching the CA)
    #[arg(long)]
    alg: Option<String>,
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct InitClientCertArgs {
    #[arg(long)]
    ca_cert: PathBuf,
    #[arg(long)]
    ca_key: PathBuf,
    #[arg(long)]
    cert: PathBuf,
    #[arg(long)]
    key: PathBuf,
    /// Client host Common Name (e.g. macbook, workstation)
    #[arg(long)]
    host: String,
    #[arg(long, default_value_t = 398)]
    days: u32,
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct InitTrustManifestArgs {
    #[arg(long)]
    ca_cert: PathBuf,
    #[arg(long)]
    server_cert: Option<PathBuf>,
    #[arg(long, default_value = "pqc")]
    crypto_policy: String,
    #[arg(long)]
    signing_key: PathBuf,
    #[arg(long)]
    public_bundle: PathBuf,
    #[arg(long)]
    manifest: PathBuf,
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct VerifyTrustManifestArgs {
    #[arg(long)]
    manifest: PathBuf,
    #[arg(long)]
    public_bundle: PathBuf,
    #[arg(long)]
    ca_cert: PathBuf,
    #[arg(long)]
    server_cert: Option<PathBuf>,
    #[arg(long)]
    crypto_policy: Option<String>,
}

#[derive(Args)]
struct InitConfigArgs {
    #[arg(long)]
    config: PathBuf,
    #[arg(long, default_value = "0.0.0.0:11460")]
    listen: String,
    #[arg(long, default_value = "/aim")]
    base_path: String,
    #[arg(long)]
    data_dir: PathBuf,
    #[arg(long)]
    tls_cert: PathBuf,
    #[arg(long)]
    tls_key: PathBuf,
    #[arg(long)]
    client_ca_cert: Option<PathBuf>,
    #[arg(long, default_value = "pqc")]
    crypto_policy: String,
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct KeygenArgs {
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    host: String,
    /// Required private output file; bearer keys are never printed
    #[arg(long)]
    out_key: PathBuf,
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct HealthUrlArgs {
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    host: String,
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run_cli(cli) {
        eprintln!("aim-server: error: {err}");
        std::process::exit(1);
    }
}

fn run_cli(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Version => {
            println!("{}", json!(aim_proto::local_build_info(true)));
            Ok(())
        }
        Command::Serve { config } => run_serve(&config),
        Command::InitCa(args) => {
            let alg = CertAlgorithm::parse(&args.alg)?;
            init_ca_with_alg(
                &args.ca_cert,
                &args.ca_key,
                &args.cn,
                args.days,
                args.force,
                alg,
            )
            .map(|()| {
                println!(
                    "{}",
                    json!({
                        "ca_cert": args.ca_cert.display().to_string(),
                        "ca_key": args.ca_key.display().to_string(),
                        "alg": alg.as_str(),
                    })
                );
            })
        }
        Command::InitCert(args) => {
            let alg = args.alg.as_deref().map(CertAlgorithm::parse).transpose()?;
            init_server_cert_with_alg(
                &args.ca_cert,
                &args.ca_key,
                &args.cert,
                &args.key,
                &args.sans,
                args.days,
                args.force,
                alg,
            )
            .map(|()| {
                println!(
                    "{}",
                    json!({
                        "cert": args.cert.display().to_string(),
                        "key": args.key.display().to_string(),
                        "sans": args.sans,
                    })
                );
            })
        }
        Command::InitClientCert(args) => init_client_cert(
            &args.ca_cert,
            &args.ca_key,
            &args.cert,
            &args.key,
            &args.host,
            args.days,
            args.force,
        )
        .map(|()| {
            println!(
                "{}",
                json!({
                    "cert": args.cert.display().to_string(),
                    "key": args.key.display().to_string(),
                    "host": args.host,
                })
            );
        }),
        Command::InitTrustManifest(args) => {
            let policy = parse_crypto_policy(&args.crypto_policy)?;
            let (pub_bundle, manifest) = init_trust_manifest(
                &args.ca_cert,
                args.server_cert.as_deref(),
                policy.as_str(),
                &args.signing_key,
                &args.public_bundle,
                &args.manifest,
                args.force,
            )?;
            println!(
                "{}",
                json!({
                    "manifest": args.manifest.display().to_string(),
                    "public_bundle": args.public_bundle.display().to_string(),
                    "fingerprint_sha384": pub_bundle.fingerprint_sha384,
                    "algorithms": manifest.algorithms,
                })
            );
            Ok(())
        }
        Command::VerifyTrustManifest(args) => {
            let policy = match args.crypto_policy.as_deref() {
                Some(raw) => parse_crypto_policy(raw)?,
                None => CryptoPolicy::Cnsa2Strict,
            };
            let payload = verify_trust_manifest_files_strict(
                &args.manifest,
                &args.public_bundle,
                &args.ca_cert,
                args.server_cert.as_deref(),
                policy,
            )?;
            if args.server_cert.is_some() && payload.server_cert_sha384.is_none() {
                return Err(
                    "trust manifest does not pin server_cert_sha384 for --server-cert verification"
                        .into(),
                );
            }
            println!("{}", json!({ "verified": true, "payload": payload }));
            Ok(())
        }
        Command::InitConfig(args) => run_init_config(args),
        Command::Keygen(args) => run_keygen(args),
        Command::Revoke { config, host } => run_revoke(&config, &host),
        Command::ListKeys { config } => run_list_keys(&config),
        Command::HealthUrl(args) => run_health_url(args),
    }
}

fn parse_crypto_policy(raw: &str) -> Result<CryptoPolicy, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pqc" => Ok(CryptoPolicy::Pqc),
        "cnsa2-strict" | "cnsa2" => Ok(CryptoPolicy::Cnsa2Strict),
        "legacy-compat" | "compat" => Ok(CryptoPolicy::LegacyCompat),
        other => Err(format!(
            "unsupported crypto_policy '{other}' (expected pqc, cnsa2-strict, or legacy-compat)"
        )),
    }
}

fn run_serve(config_path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    unsafe {
        libc::umask(0o077);
    }

    let cfg = ServerConfig::load(config_path)?;
    let addr = cfg.listen_addr()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed creating async runtime: {e}"))?;
    rt.block_on(serve_with_config_path(cfg, addr, config_path.to_path_buf()))
}

fn run_health_url(args: HealthUrlArgs) -> Result<(), String> {
    let config = ServerConfig::load(&args.config)?;
    println!("{}", health_url(&config, &args.host)?);
    Ok(())
}

fn health_url(config: &ServerConfig, host: &str) -> Result<String, String> {
    let port = config.listen_addr()?.port();
    let host = if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    Ok(format!("https://{host}:{port}{}", config.base_path))
}

fn run_init_config(args: InitConfigArgs) -> Result<(), String> {
    let mut cfg = ServerConfig::defaults_for(args.data_dir, args.tls_cert, args.tls_key);
    cfg.listen = args.listen;
    cfg.base_path = aim_server::config::normalize_base_path(&args.base_path)?;
    cfg.client_ca_cert = args.client_ca_cert;
    cfg.crypto_policy = parse_crypto_policy(&args.crypto_policy)?;
    cfg.save_atomic(&args.config, args.force)?;
    println!("{}", json!({ "config": args.config.display().to_string() }));
    Ok(())
}

fn run_keygen(args: KeygenArgs) -> Result<(), String> {
    check_name("host", &args.host)?;

    // Lock around config modification
    let lock_path = args.config.with_extension("lock");
    let _lock = aim_fs::lock_file_exclusive(&lock_path)
        .map_err(|e| format!("cannot acquire config lock: {e}"))?;

    let mut cfg = ServerConfig::load(&args.config)?;
    let previous_key = if args.force {
        match std::fs::symlink_metadata(&args.out_key) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(format!(
                    "refusing to overwrite symlink {}",
                    args.out_key.display()
                ));
            }
            Ok(metadata) if !metadata.is_file() => {
                return Err(format!("{} is not a regular file", args.out_key.display()));
            }
            Ok(_) => Some(zeroize::Zeroizing::new(aim_fs::read_private_bytes(
                &args.out_key,
                4096,
            )?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("cannot inspect {}: {e}", args.out_key.display())),
        }
    } else {
        None
    };

    let token = zeroize::Zeroizing::new(generate_token());
    let sha384 = hash_token_sha384_hex(&token);

    // Store the key file first so an output-path failure cannot leave an
    // enabled hash for a token the caller never received.
    let token_line = zeroize::Zeroizing::new(format!("{}\n", *token));
    aim_fs::write_private_atomic(&args.out_key, token_line.as_bytes(), args.force)?;

    cfg.keys.push(KeyEntry::with_sha384(
        args.host.clone(),
        sha384.clone(),
        true,
    ));
    if let Err(config_error) = cfg.save_atomic(&args.config, true) {
        // Atomic config writes can report an error after rename if syncing
        // the parent directory fails. Keep the output key when its hash
        // was committed, and roll back only when the old config remains.
        let committed = ServerConfig::load(&args.config).is_ok_and(|saved| {
            saved.keys.iter().any(|key| {
                key.host == args.host
                    && key.sha384.as_deref() == Some(sha384.as_str())
                    && key.enabled
            })
        });
        if !committed {
            let rollback = if let Some(previous) = previous_key.as_ref() {
                aim_fs::write_private_atomic(&args.out_key, previous, true)
            } else {
                std::fs::remove_file(&args.out_key).map_err(|e| {
                    format!("cannot remove new key file {}: {e}", args.out_key.display())
                })
            };
            if let Err(rollback_error) = rollback {
                return Err(format!(
                    "{config_error}; key file rollback also failed: {rollback_error}"
                ));
            }
        }
        return Err(config_error);
    }

    println!(
        "{}",
        json!({
            "host": args.host,
            "sha384": sha384,
            "key_file": args.out_key.display().to_string(),
            "reload_hint": "send SIGHUP to aim-server or restart to apply changes"
        })
    );
    Ok(())
}

fn run_revoke(config_path: &Path, host: &str) -> Result<(), String> {
    check_name("host", host)?;

    let lock_path = config_path.with_extension("lock");
    let _lock = aim_fs::lock_file_exclusive(&lock_path)
        .map_err(|e| format!("cannot acquire config lock: {e}"))?;

    let mut cfg = ServerConfig::load(config_path)?;
    let mut changed = 0usize;
    for entry in &mut cfg.keys {
        if entry.host == host && entry.enabled {
            entry.enabled = false;
            changed += 1;
        }
    }
    cfg.save_atomic(config_path, true)?;
    println!(
        "{}",
        json!({
            "host": host,
            "revoked": changed,
            "reload_hint": "send SIGHUP to aim-server or restart to apply changes"
        })
    );
    Ok(())
}

fn run_list_keys(config_path: &Path) -> Result<(), String> {
    let cfg = ServerConfig::load(config_path)?;
    let rows: Vec<_> = cfg
        .keys
        .iter()
        .map(|k| {
            let sha384_prefix = k.sha384.as_deref().map(|s| &s[..12]);
            let sha256_prefix = k.sha256.as_deref().map(|s| &s[..12]);
            json!({
                "host": k.host,
                "sha384_prefix": sha384_prefix,
                "sha256_prefix": sha256_prefix,
                "enabled": k.enabled
            })
        })
        .collect();
    println!("{}", json!({ "keys": rows }));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::health_url;
    use aim_server::config::ServerConfig;
    use std::path::Path;

    #[test]
    fn health_url_uses_toml_parsed_single_quoted_values_and_ipv6() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("server.toml");
        aim_fs::write_private_atomic(
            &config_path,
            b"listen    = '[::]:11460'\nbase_path = '/aim'\ndata_dir = 'data'\ntls_cert = 'server.crt'\ntls_key = 'server.key'\n",
            false,
        )
        .unwrap();
        let config = ServerConfig::load(&config_path).unwrap();

        assert_eq!(
            health_url(&config, "2001:db8::1").unwrap(),
            "https://[2001:db8::1]:11460/aim"
        );
        assert_eq!(
            health_url(&config, "aim.example.internal").unwrap(),
            "https://aim.example.internal:11460/aim"
        );
    }

    #[test]
    fn health_url_omits_root_base_path() {
        let mut config = ServerConfig::defaults_for(
            Path::new("data").into(),
            Path::new("server.crt").into(),
            Path::new("server.key").into(),
        );
        config.listen = "127.0.0.1:11460".into();
        config.base_path.clear();

        assert_eq!(
            health_url(&config, "localhost").unwrap(),
            "https://localhost:11460"
        );
    }
}
