use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aim_proto::crypto::{
    open_envelope_mlkem1024, seal_envelope_mlkem1024, seal_with_passphrase, sign_manifest,
    verify_manifest, CryptoPolicy, DualPublicKeyBundle, DualSecretKeyBundle, EncryptedEnvelope,
    MlKem1024PublicKeyBundle, MlKem1024SecretKeyBundle, SignedManifest,
};
use aim_proto::guard::artifact_content_issue;
use aim_proto::names::check_name;
use aim_proto::wire::{
    check_sha256, AckRequest, ClaimRequest, DeregisterRequest, InboxResponse, RegisterRequest,
    ReleaseRequest, SendRequest,
};
use aim_proto::{Performative, MAX_INBOX_LIMIT, MAX_WAIT_SECS};
use clap::{Args, Parser, Subcommand};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::client::{read_attachment_file, AimClient};
use crate::config::{
    default_config_path, default_os_caps, detect_git_context, enforce_client_policy_floor,
    normalize_base_url, parse_config_toml, registration_git_context, ConfigFile, Overrides,
    ResolvedConfig,
};
use crate::mcp;
use crate::wake::{self, WakeArgs};

#[derive(Parser)]
#[command(
    name = "aim",
    version = aim_proto::BUILD_VERSION,
    about = "AIM (AI Messages) cross-computer agent messaging client"
)]
pub struct Cli {
    /// Path to config.toml (defaults to OS config dir or AIM_CONFIG)
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    /// Override AIM hub URL (https://...)
    #[arg(long, global = true)]
    pub url: Option<String>,

    /// Override private CA certificate PEM path
    #[arg(long, global = true)]
    pub ca_cert: Option<PathBuf>,

    /// Override 0600 / private key file path (never pass keys on the CLI)
    #[arg(long, global = true)]
    pub key_file: Option<PathBuf>,

    /// Agent identity as HARNESS:SESSION (e.g. agy:session1, codex:session2, claude:session3)
    #[arg(long, global = true)]
    pub agent: Option<String>,

    /// Pretty-print JSON output
    #[arg(long, global = true)]
    pub pretty: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Write AIM client config.toml and verify key_file permissions
    Init(InitArgs),
    /// Check HTTPS reachability and CA trust of the AIM hub
    Health(HealthArgs),
    /// Print client build version and optionally query the AIM hub version
    Version(VersionArgs),
    /// Register or refresh this agent on the AIM hub
    Register(RegisterArgs),
    /// Deregister an agent and optionally release its active claims
    Deregister(DeregisterArgs),
    /// Send a typed message across computers
    Send(SendArgs),
    /// Check one exact recipient's response or request a receipt without replaying the work
    Receipt(crate::receipt::ReceiptArgs),
    /// Read messages addressed to this agent (supports long-poll --wait)
    Inbox(InboxArgs),
    /// Block on a pooled connection until unread messages arrive or timeout elapses
    Watch(WatchArgs),
    /// Advance the hub-stored read position for this agent
    Ack(AckArgs),
    /// Claim repo file or directory patterns to warn remote peers of overlaps (prefer globs like 'src/dir/*')
    Claim(ClaimArgs),
    /// Release one or all path claims held by this agent
    Release(ReleaseArgs),
    /// Internal local session-liveness claim watcher
    #[command(hide = true)]
    ClaimWatch(crate::claim_watch::WatchArgs),
    /// Show agents, active path claims, and open requests across all computers
    Status(StatusArgs),
    /// Inspect every message in a thread
    Thread {
        thread: String,
        #[arg(long)]
        after: Option<u64>,
    },
    /// Upload or download Brotli Q6 compressed artifacts
    Artifact {
        #[command(subcommand)]
        action: ArtifactCommand,
    },
    /// Run a stdio MCP server exposing AIM tools to agy, codex, and claude
    Mcp(McpArgs),
    /// Wake existing agy/claude/codex/orust sessions or auto-spawn new ones from trusted AIM requests
    Wake(WakeArgs),
    /// Post-quantum CNSA 2.0 & SLH-DSA (FIPS 205) envelope/manifest/key-sealing tools
    Crypto {
        #[command(subcommand)]
        action: CryptoCommand,
    },
}

#[derive(Args, Clone, Debug)]
pub struct McpArgs {
    /// Advertise Claude Code `experimental["claude/channel"]` and push live inbox notifications
    #[arg(long)]
    pub channel: bool,

    /// Agent identity (HARNESS:SESSION) to poll for channel notifications (defaults to --agent or first aim_register)
    #[arg(long)]
    pub channel_agent: Option<String>,

    /// Also push notifications from untrusted senders (fail-closed false by default)
    #[arg(long)]
    pub channel_allow_untrusted: bool,

    /// Include message body preview in channel notifications (thin reference by default)
    #[arg(long)]
    pub channel_include_body: bool,

    /// Long-poll wait seconds for channel notifications (1-30)
    #[arg(long, default_value_t = 25)]
    pub channel_wait: u64,
}

#[derive(Subcommand)]
pub enum CryptoCommand {
    /// Generate an ML-KEM-1024 keypair for CNSA 2.0 envelope encryption
    KemKeygen {
        #[arg(long)]
        out_sec: PathBuf,
        #[arg(long)]
        out_pub: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Generate a lattice-independent ML-DSA-87 + SLH-DSA-SHA2-256f (FIPS 205) signing keypair
    SignKeygen {
        #[arg(long)]
        out_sec: PathBuf,
        #[arg(long)]
        out_pub: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Seal a file into an ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM envelope
    Seal {
        #[arg(long)]
        recipient_pub: PathBuf,
        #[arg(long, name = "in")]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        sender: Option<String>,
        #[arg(long, default_value = "aim-envelope")]
        context: String,
        #[arg(long)]
        force: bool,
    },
    /// Open and authenticate an ML-KEM-1024 + AES-256-GCM encrypted envelope
    Open {
        #[arg(long)]
        sec: PathBuf,
        #[arg(long, name = "in")]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        expected_sender: Option<String>,
        #[arg(long, default_value = "aim-envelope")]
        context: String,
        #[arg(long)]
        force: bool,
    },
    /// Sign a payload with both ML-DSA-87 (FIPS 204) and SLH-DSA-SHA2-256f (FIPS 205)
    SignManifest {
        #[arg(long)]
        sec: PathBuf,
        #[arg(long, default_value = "aim-artifact-v1")]
        domain: String,
        #[arg(long, name = "in")]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Verify a dual-signed (ML-DSA-87 + SLH-DSA FIPS 205) manifest fail-closed
    VerifyManifest {
        #[arg(long, name = "pub")]
        pub_bundle: PathBuf,
        #[arg(long, default_value = "aim-artifact-v1")]
        domain: String,
        #[arg(long, name = "in")]
        input: PathBuf,
        #[arg(long)]
        out_payload: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
    /// Encrypt an AIM host bearer key at rest using AES-256-GCM + PBKDF2-HMAC-SHA384 (reads AIM_KEY_PASSPHRASE)
    SealKey {
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Args)]
pub struct VersionArgs {
    /// Also query the configured AIM hub's version/health
    #[arg(long)]
    pub hub: bool,
}

#[derive(Args)]
pub struct HealthArgs {
    /// Override cryptographic policy: pqc, cnsa2-strict, or legacy-compat
    #[arg(long)]
    pub crypto_policy: Option<String>,
    /// Optional mTLS client certificate PEM path
    #[arg(long)]
    pub client_cert: Option<PathBuf>,
    /// Optional mTLS client private key PEM path
    #[arg(long)]
    pub client_key: Option<PathBuf>,
}

#[derive(Args)]
pub struct InitArgs {
    /// AIM hub URL (e.g. https://aim.example.internal:11460/aim)
    #[arg(long)]
    pub url: String,
    /// Path to the AIM CA certificate (ca.crt)
    #[arg(long)]
    pub ca_cert: PathBuf,
    /// Path to the owner-only (0600) key file for this computer
    #[arg(long)]
    pub key_file: PathBuf,
    /// Optional default HARNESS:SESSION
    #[arg(long)]
    pub default_agent: Option<String>,
    /// Extra capability tags (comma-separated or repeated)
    #[arg(long, value_delimiter = ',')]
    pub cap: Vec<String>,
    /// Optional mTLS client certificate PEM path
    #[arg(long)]
    pub client_cert: Option<PathBuf>,
    /// Optional mTLS client private key PEM path
    #[arg(long)]
    pub client_key: Option<PathBuf>,
    /// Cryptographic policy: pqc (default), cnsa2-strict, or legacy-compat
    #[arg(long, default_value = "pqc")]
    pub crypto_policy: String,
    /// Overwrite an existing config.toml
    #[arg(long)]
    pub force: bool,
}

#[derive(Args)]
pub struct RegisterArgs {
    #[arg(long)]
    pub repo: Option<String>,
    #[arg(long)]
    pub worktree: Option<String>,
    #[arg(long)]
    pub branch: Option<String>,
    #[arg(long)]
    pub head: Option<String>,
    #[arg(long, value_delimiter = ',')]
    pub cap: Vec<String>,
    #[arg(long)]
    pub note: Option<String>,
    /// Refresh wakeable presence (`seen_ms`) without setting/bumping `active_ms`
    /// or revoking wake ownership.
    #[arg(long)]
    pub passive: bool,
}

#[derive(Args)]
pub struct DeregisterArgs {
    /// Keep active path claims instead of releasing them on deregister
    #[arg(long)]
    pub keep_claims: bool,
}

#[derive(Args)]
pub struct SendArgs {
    /// Recipient selector(s): *, host:NAME, harness:NAME, repo:NAME, cap:NAME, group:NAME, SESSION, HOST:HARNESS:SESSION
    #[arg(long, required = true, value_delimiter = ',')]
    pub to: Vec<String>,
    /// Message type: ANNOUNCE, QUERY, REPLY, REQUEST, REQUEST_VERIFY, ACCEPT, REJECT, PROGRESS, RESULT, CANCEL, ALERT, BLOCKER, CONFLICT
    #[arg(long, default_value = "ANNOUNCE")]
    pub performative: String,
    /// Message text (omit when passing --stdin)
    #[arg(long)]
    pub message: Option<String>,
    /// Read message text from stdin
    #[arg(long)]
    pub stdin: bool,
    /// Parent message seq being answered
    #[arg(long)]
    pub reply_to: Option<u64>,
    /// Thread identifier
    #[arg(long)]
    pub thread: Option<String>,
    /// Structured JSON payload object
    #[arg(long)]
    pub payload: Option<String>,
    /// Attach file(s), compressed with Brotli Q6 and stored on the hub
    #[arg(long = "attach")]
    pub attach: Vec<PathBuf>,
    /// Idempotency key for safe retries
    #[arg(long)]
    pub idempotency_key: Option<String>,
    /// Expiry in seconds
    #[arg(long)]
    pub expires: Option<u64>,
    /// Task category required for group:NAME, optional for exact-recipient root requests
    #[arg(long)]
    pub task_category: Option<String>,
    /// Earliest wake time as a Unix timestamp in milliseconds
    #[arg(long)]
    pub not_before_ms: Option<i64>,
    /// Lease duration in seconds for ACCEPT or PROGRESS
    #[arg(long)]
    pub lease: Option<u64>,
}

#[derive(Args)]
pub struct InboxArgs {
    /// Read messages with seq > AFTER (defaults to hub-stored read_position)
    #[arg(long)]
    pub after: Option<u64>,
    /// Long-poll wait in seconds (0-30) if no matching messages exist yet
    #[arg(long)]
    pub wait: Option<u64>,
    /// Max messages to return (1-200)
    #[arg(long)]
    pub limit: Option<u32>,
    /// Filter to a single thread
    #[arg(long)]
    pub thread: Option<String>,
    /// Include broadcast messages sent by this same agent
    #[arg(long)]
    pub include_self: bool,
    /// Advance hub-stored read_position to next_after after reading
    #[arg(long)]
    pub ack: bool,
    /// Refresh wakeable presence (`seen_ms`) without bumping interactive activity (`active_ms`)
    #[arg(long)]
    pub passive: bool,
}

#[derive(Args)]
pub struct WatchArgs {
    /// Start watching after sequence number (defaults to hub-stored read_position)
    #[arg(long)]
    pub after: Option<u64>,
    /// Filter to a single thread
    #[arg(long)]
    pub thread: Option<String>,
    /// Total watch timeout in seconds (1-3600)
    #[arg(long, default_value_t = 300)]
    pub timeout: u64,
    /// Include broadcast messages sent by this same agent
    #[arg(long)]
    pub include_self: bool,
    /// Advance hub-stored read_position to next_after when messages arrive
    #[arg(long)]
    pub ack: bool,
}

#[derive(Args)]
pub struct StatusArgs {
    /// Return only live agents and claims held by live owners
    #[arg(long)]
    pub live_only: bool,
}

#[derive(Args)]
pub struct AckArgs {
    /// Sequence number to record as read
    pub read_to: u64,
}

#[derive(Args)]
pub struct ClaimArgs {
    #[arg(long)]
    pub repo: Option<String>,
    #[arg(long)]
    pub ttl: Option<u64>,
    #[arg(long)]
    pub note: Option<String>,
    #[arg(required = true)]
    pub paths: Vec<String>,
}

#[derive(Args)]
pub struct ReleaseArgs {
    #[arg(long)]
    pub claim_id: Option<i64>,
    #[arg(long)]
    pub repo: Option<String>,
}

#[derive(Subcommand)]
pub enum ArtifactCommand {
    /// Compress a file with Brotli Q6 and upload it to the hub
    Put { file: PathBuf },
    /// Download and verify an artifact by SHA-256
    Get {
        sha256: String,
        #[arg(long)]
        sha384: Option<String>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
}

pub fn run(cli: Cli) -> Result<i32, String> {
    let pretty = cli.pretty;
    if let Command::Init(args) = cli.command {
        return run_init(cli.config.as_deref(), args, pretty);
    }
    if let Command::Crypto { action } = cli.command {
        return run_crypto(action, pretty);
    }

    let overrides = Overrides {
        config_path: cli.config,
        url: cli.url,
        ca_cert: cli.ca_cert,
        key_file: cli.key_file,
    };

    if let Command::Health(args) = cli.command {
        let policy_override = args
            .crypto_policy
            .as_deref()
            .map(CryptoPolicy::from_wire)
            .transpose()?;
        let health_cfg = ResolvedConfig::load_for_health(
            &overrides,
            policy_override,
            args.client_cert.as_deref(),
            args.client_key.as_deref(),
        )?;
        let mtls = match (&health_cfg.client_cert, &health_cfg.client_key) {
            (Some(cert), Some(key)) => Some((cert.as_path(), key.as_path())),
            _ => None,
        };
        let res = AimClient::health_unauth_with_policy(
            &health_cfg.url,
            &health_cfg.ca_cert,
            mtls,
            health_cfg.crypto_policy,
            health_cfg.timeout_secs,
        )?;
        print_json(&res, pretty)?;
        return Ok(0);
    }

    if let Command::Version(args) = cli.command {
        let mut out = serde_json::Map::new();
        out.insert(
            "client".into(),
            serde_json::to_value(aim_proto::local_build_info(true)).map_err(|e| e.to_string())?,
        );
        if args.hub {
            let cfg = ResolvedConfig::load(&overrides)?;
            let client = AimClient::from_config(&cfg)?;
            let (hub, hub_error) = client.probe_hub_version();
            out.insert("hub".into(), hub.unwrap_or(Value::Null));
            if let Some(err) = hub_error {
                out.insert("hub_error".into(), Value::String(err));
            }
        }
        print_json(&Value::Object(out), pretty)?;
        return Ok(0);
    }

    if let Command::Wake(ref args) = cli.command {
        if args.status {
            return wake::run_status(args, pretty);
        }
    }

    let cfg = ResolvedConfig::load(&overrides)?;
    if let Command::Mcp(ref mcp_args) = cli.command {
        let env_channel = std::env::var("AIM_MCP_CHANNEL").is_ok_and(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        });
        let agent = mcp_args
            .channel_agent
            .clone()
            .or_else(|| cli.agent.clone())
            .or_else(|| cfg.default_agent.clone());
        let opts = mcp::McpChannelOptions {
            enabled: mcp_args.channel || env_channel,
            agent,
            allow_untrusted: mcp_args.channel_allow_untrusted,
            include_body: mcp_args.channel_include_body,
            wait_secs: mcp_args.channel_wait.clamp(1, MAX_WAIT_SECS),
        };
        return mcp::run(&cfg, &opts);
    }

    let client = AimClient::from_config(&cfg)?;
    let agent_arg = cli.agent.as_deref();

    match cli.command {
        Command::Init(_)
        | Command::Health(_)
        | Command::Version(_)
        | Command::Mcp(_)
        | Command::Crypto { .. } => unreachable!(),
        Command::Wake(args) => return wake::run(&cfg, &client, &args, pretty),
        Command::Receipt(args) => {
            let report = args.run(&client, &cfg, &cfg.resolve_agent(agent_arg)?)?;
            print_json(&report, pretty)?;
            let pending = if args.receipt_thread.is_some() {
                report["receipt_confirmed"] != true
            } else {
                report["response"].is_null()
            };
            if args.require_response && pending {
                return Ok(2);
            }
        }
        Command::Register(args) => {
            let agent = cfg.resolve_agent(agent_arg)?;
            let cwd = std::env::current_dir().unwrap_or_else(|_| ".".into());
            let git = registration_git_context(&cwd, args.repo.as_deref());
            let mut caps = if cfg.caps.is_empty() {
                default_os_caps()
            } else {
                cfg.caps.clone()
            };
            for c in args.cap {
                if !caps.contains(&c) {
                    caps.push(c);
                }
            }
            let req = RegisterRequest {
                agent,
                repo: args.repo.or(git.repo),
                worktree: args.worktree.or(git.worktree),
                branch: args.branch.or(git.branch),
                head: args.head.or(git.head),
                caps,
                note: args.note,
                passive: args.passive,
            };
            let res = client.register(&req)?;
            print_json(&res, pretty)?;
        }
        Command::Deregister(args) => {
            let agent = cfg.resolve_agent(agent_arg)?;
            let res = client.deregister(&DeregisterRequest {
                agent: agent.clone(),
                release_claims: !args.keep_claims,
            })?;
            crate::claim_watch::notify_claims_cleared(&agent);
            print_json(&res, pretty)?;
        }
        Command::Send(args) => {
            let agent = cfg.resolve_agent(agent_arg)?;
            let performative = Performative::parse(&args.performative)
                .ok_or_else(|| format!("unknown performative '{}'", args.performative))?;
            let body = read_message_body(args.message, args.stdin)?;
            let payload = match args.payload {
                Some(raw) => {
                    let val: Value = serde_json::from_str(&raw)
                        .map_err(|e| format!("invalid --payload JSON: {e}"))?;
                    if !val.is_object() {
                        return Err("--payload must be a JSON object".into());
                    }
                    Some(val)
                }
                None => None,
            };

            // Pre-validate the message request and any attached files BEFORE uploading artifacts.
            let mut req = SendRequest {
                agent: agent.clone(),
                to: args.to,
                performative,
                thread: args.thread,
                reply_to: args.reply_to,
                body,
                payload,
                idempotency_key: args.idempotency_key,
                expires_in_secs: args.expires,
                lease_secs: args.lease,
                task_category: args.task_category,
                not_before_ms: args.not_before_ms,
            };
            req.validate()?;

            if !args.attach.is_empty() {
                let mut staged = Vec::with_capacity(args.attach.len());
                for path in &args.attach {
                    let (name, raw) = read_attachment_file(path)?;
                    staged.push(client.prepare_artifact(name, &raw)?);
                }
                let references = staged
                    .iter()
                    .map(|artifact| {
                        json!({
                            "name": artifact.name,
                            "sha256": artifact.sha256,
                            "sha384": artifact.sha384,
                            "raw_bytes": artifact.raw_bytes,
                            "br_bytes": artifact.br_bytes,
                            "encoding": "br-q6"
                        })
                    })
                    .collect();
                let mut map = match req.payload.take() {
                    Some(Value::Object(m)) => m,
                    _ => serde_json::Map::new(),
                };
                map.insert("artifacts".into(), Value::Array(references));
                req.payload = Some(Value::Object(map));
                req.validate()?;
                for artifact in &staged {
                    client.put_prepared_artifact(&agent, artifact)?;
                }
            }

            let res = client.send(&req)?;
            print_json(&res, pretty)?;
        }
        Command::Inbox(args) => {
            if args.ack && args.thread.is_some() {
                return Err(
                    "--ack cannot be combined with --thread (would skip unread messages)".into(),
                );
            }
            let agent = cfg.resolve_agent(agent_arg)?;
            let res = client.inbox_with_options(
                &agent,
                args.after,
                args.wait,
                args.limit,
                args.thread.as_deref(),
                args.include_self,
                args.passive,
            )?;
            if args.ack && args.after.is_some_and(|cursor| cursor > res.read_position) {
                return Err(
                    "--ack with --after > read_position would skip unread messages; omit --after or run `aim ack` explicitly"
                        .into(),
                );
            }
            let stdout = io::stdout();
            let mut output = stdout.lock();
            write_json(&mut output, &res, pretty)?;
            if args.ack && res.next_after > res.read_position {
                let acked = client.ack(&AckRequest {
                    agent,
                    read_to: res.next_after,
                    passive: false,
                })?;
                if acked.read_position < res.next_after {
                    return Err(format!(
                        "hub acknowledged read_position {}, below requested {}",
                        acked.read_position, res.next_after
                    ));
                }
            }
        }
        Command::Watch(args) => {
            return run_watch(&cfg, &client, agent_arg, args, pretty);
        }
        Command::Ack(args) => {
            let agent = cfg.resolve_agent(agent_arg)?;
            let res = client.ack(&AckRequest {
                agent,
                read_to: args.read_to,
                passive: false,
            })?;
            print_json(&res, pretty)?;
        }
        Command::Claim(args) => {
            let agent = cfg.resolve_agent(agent_arg)?;
            let cwd = std::env::current_dir().unwrap_or_else(|_| ".".into());
            let git = detect_git_context(&cwd);
            let repo = args
                .repo
                .or(git.repo)
                .ok_or("pass --repo NAME when running outside a git repository")?;
            let res = client.claim(&ClaimRequest {
                agent: agent.clone(),
                repo,
                paths: args.paths,
                ttl_secs: args.ttl,
                note: args.note,
            })?;
            if let Some(max_exp) = res.claims.iter().map(|c| c.expires_ms).max() {
                let hub_claim_ms = res.claims.iter().filter_map(|c| c.owner_seen_ms).max();
                crate::claim_watch::record_claim_and_maybe_spawn(
                    &cfg,
                    &agent,
                    max_exp,
                    hub_claim_ms,
                    None,
                );
            }
            print_json(&res, pretty)?;
        }
        Command::Release(args) => {
            let agent = cfg.resolve_agent(agent_arg)?;
            let clear_all = args.claim_id.is_none() && args.repo.is_none();
            let res = client.release(&ReleaseRequest {
                agent: agent.clone(),
                claim_id: args.claim_id,
                repo: args.repo,
                max_created_ms: None,
            })?;
            if clear_all || res.get("remaining").and_then(Value::as_u64) == Some(0) {
                crate::claim_watch::notify_claims_cleared(&agent);
            }
            print_json(&res, pretty)?;
        }
        Command::ClaimWatch(args) => {
            let agent = cfg.resolve_agent(agent_arg)?;
            return crate::claim_watch::run(&client, &agent, &args);
        }
        Command::Status(args) => {
            let res = client.status_filtered(args.live_only)?;
            print_json(&res, pretty)?;
        }
        Command::Thread { thread, after } => {
            check_name("thread", &thread)?;
            let res = client.thread_after(&thread, after)?;
            print_json(&res, pretty)?;
        }
        Command::Artifact { action } => match action {
            ArtifactCommand::Put { file } => {
                let agent = cfg.resolve_agent(agent_arg)?;
                let (name, raw) = read_attachment_file(&file)?;
                let info = client.put_artifact(&agent, &name, &raw)?;
                print_json(&info, pretty)?;
            }
            ArtifactCommand::Get {
                sha256,
                sha384,
                out,
                force,
            } => {
                check_sha256(&sha256)?;
                let raw = client.get_artifact_verified(&sha256, sha384.as_deref())?;
                aim_fs::write_public_atomic(&out, &raw, force)?;
                print_json(
                    &json!({
                        "sha256": sha256,
                        "bytes": raw.len(),
                        "path": out.display().to_string(),
                    }),
                    pretty,
                )?;
            }
        },
    }
    Ok(0)
}

fn run_init(config_override: Option<&Path>, args: InitArgs, pretty: bool) -> Result<i32, String> {
    let cfg_path = match config_override {
        Some(p) => p.to_path_buf(),
        None => default_config_path()?,
    };
    match std::fs::symlink_metadata(&cfg_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "refusing to overwrite symlink {}",
                cfg_path.display()
            ));
        }
        Ok(_) if !args.force => {
            return Err(format!(
                "{} already exists (pass --force to overwrite)",
                cfg_path.display()
            ));
        }
        Ok(_) | Err(_) => {}
    }
    let url = normalize_base_url(&args.url)?;

    let ca_cert = std::path::absolute(&args.ca_cert).map_err(|e| {
        format!(
            "cannot resolve ca_cert path {}: {e}",
            args.ca_cert.display()
        )
    })?;
    let key_file = std::path::absolute(&args.key_file).map_err(|e| {
        format!(
            "cannot resolve key_file path {}: {e}",
            args.key_file.display()
        )
    })?;

    let ca_bytes = aim_fs::read_trusted_config_bytes(&ca_cert, 1024 * 1024)?;
    use rustls::pki_types::pem::PemObject;
    let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(&ca_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid CA certificate {}: {e}", ca_cert.display()))?;
    if certs.is_empty() {
        return Err(format!(
            "CA cert {} contains no PEM certificates",
            ca_cert.display()
        ));
    }

    // Validate key_file safety (owner-only 0600 / private DACL) before writing config,
    // supporting both plaintext tokens and AES-256-GCM *.sealed key blobs.
    crate::config::validate_key_file(&key_file)?;

    if let Some(ref agent) = args.default_agent {
        aim_proto::AgentId::validate_identity(agent)?;
    }
    for c in &args.cap {
        check_name("capability", c)?;
    }

    let crypto_policy = CryptoPolicy::from_wire(&args.crypto_policy)?;
    if args.force && std::fs::symlink_metadata(&cfg_path).is_ok() {
        if let Ok(existing_bytes) = aim_fs::read_trusted_config_bytes(&cfg_path, 64 * 1024) {
            if let Ok(existing_text) = String::from_utf8(existing_bytes) {
                if let Ok(existing_cfg) = parse_config_toml(&existing_text) {
                    enforce_client_policy_floor(&cfg_path, existing_cfg.crypto_policy)?;
                }
            }
        }
    }
    enforce_client_policy_floor(&cfg_path, crypto_policy)?;

    let (client_cert, client_key) = match (&args.client_cert, &args.client_key) {
        (Some(c), Some(k)) => (
            Some(std::path::absolute(c).map_err(|e| format!("cannot resolve client_cert: {e}"))?),
            Some(std::path::absolute(k).map_err(|e| format!("cannot resolve client_key: {e}"))?),
        ),
        (None, None) => (None, None),
        _ => {
            return Err(
                "--client-cert and --client-key must both be provided together for mTLS".into(),
            )
        }
    };

    let caps = if args.cap.is_empty() {
        default_os_caps()
    } else {
        args.cap
    };
    let file = ConfigFile {
        url: Some(url.to_string()),
        ca_cert: Some(ca_cert.clone()),
        key_file: Some(key_file.clone()),
        client_cert,
        client_key,
        crypto_policy,
        default_agent: args.default_agent,
        caps,
        timeout_secs: Some(15),
        trusted_hosts: Vec::new(),
        trusted_agents: Vec::new(),
    };
    let toml_text = toml::to_string_pretty(&file).map_err(|e| e.to_string())?;
    aim_fs::write_private_atomic(&cfg_path, toml_text.as_bytes(), args.force)?;
    print_json(
        &json!({
            "config": cfg_path.display().to_string(),
            "url": url.to_string(),
            "ca_cert": ca_cert.display().to_string(),
            "key_file": key_file.display().to_string(),
        }),
        pretty,
    )?;
    Ok(0)
}

fn read_message_body(message: Option<String>, from_stdin: bool) -> Result<String, String> {
    match (message, from_stdin) {
        (Some(_), true) => Err("pass either --message or --stdin, not both".into()),
        (Some(m), false) => Ok(m),
        (None, true) => {
            let mut buf = String::new();
            let mut limited = std::io::stdin().take((aim_proto::MAX_BODY as u64) + 1);
            limited
                .read_to_string(&mut buf)
                .map_err(|e| format!("failed reading stdin: {e}"))?;
            if buf.len() > aim_proto::MAX_BODY {
                return Err(format!(
                    "stdin message exceeds {} bytes",
                    aim_proto::MAX_BODY
                ));
            }
            Ok(buf)
        }
        (None, false) => Err("pass --message \"...\" or --stdin".into()),
    }
}

fn print_json<T: serde::Serialize>(val: &T, pretty: bool) -> Result<(), String> {
    let stdout = io::stdout();
    let mut output = stdout.lock();
    write_json(&mut output, val, pretty)
}

fn write_json<T: serde::Serialize, W: Write>(
    output: &mut W,
    val: &T,
    pretty: bool,
) -> Result<(), String> {
    let out = if pretty {
        serde_json::to_string_pretty(val)
    } else {
        serde_json::to_string(val)
    }
    .map_err(|e| e.to_string())?;
    output
        .write_all(out.as_bytes())
        .and_then(|()| output.write_all(b"\n"))
        .and_then(|()| output.flush())
        .map_err(|e| format!("stdout write failed: {e}"))
}

fn run_watch(
    cfg: &ResolvedConfig,
    client: &AimClient,
    agent_arg: Option<&str>,
    args: WatchArgs,
    pretty: bool,
) -> Result<i32, String> {
    if args.ack && args.thread.is_some() {
        return Err("--ack cannot be combined with --thread (would skip unread messages)".into());
    }
    if let Some(ref t) = args.thread {
        check_name("thread", t)?;
    }
    let agent = cfg.resolve_agent(agent_arg)?;
    let total_timeout = Duration::from_secs(args.timeout.clamp(1, 3600));
    let deadline = Instant::now() + total_timeout;
    let mut scan_after = args.after;
    let mut error_backoff = Duration::from_secs(1);
    let mut last_empty: Option<InboxResponse> = None;
    let mut last_err: Option<String> = None;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let wait = remaining.as_secs().min(MAX_WAIT_SECS);
        match client.inbox(
            &agent,
            scan_after,
            Some(wait),
            Some(MAX_INBOX_LIMIT),
            args.thread.as_deref(),
            args.include_self,
        ) {
            Ok(mut res) => {
                error_backoff = Duration::from_secs(1);
                if args.ack && args.after.is_some_and(|cursor| cursor > res.read_position) {
                    return Err(
                        "--ack with --after > read_position would skip unread messages; omit --after or run `aim ack` explicitly"
                            .into(),
                    );
                }
                if !res.messages.is_empty() {
                    if args.ack && res.next_after > res.read_position {
                        let acked = client.ack(&AckRequest {
                            agent,
                            read_to: res.next_after,
                            passive: false,
                        })?;
                        res.read_position = acked.read_position;
                    }
                    print_json(&res, pretty)?;
                    return Ok(0);
                }
                if args.thread.is_none() && res.next_after > 0 {
                    scan_after =
                        Some(scan_after.map_or(res.next_after, |prev| prev.max(res.next_after)));
                }
                last_empty = Some(res);
                if Instant::now() >= deadline {
                    break;
                }
            }
            Err(err) => {
                last_err = Some(err);
                let sleep_for =
                    error_backoff.min(deadline.saturating_duration_since(Instant::now()));
                if sleep_for.is_zero() {
                    break;
                }
                std::thread::sleep(sleep_for);
                error_backoff = (error_backoff * 2).min(Duration::from_secs(8));
            }
        }
    }

    if let Some(empty) = last_empty {
        print_json(&empty, pretty)?;
        Ok(0)
    } else {
        Err(last_err.unwrap_or_else(|| "AIM watch timed out".into()))
    }
}

fn run_crypto(action: CryptoCommand, pretty: bool) -> Result<i32, String> {
    match action {
        CryptoCommand::KemKeygen {
            out_sec,
            out_pub,
            force,
        } => {
            let sec = MlKem1024SecretKeyBundle::generate()?;
            let pub_b = sec.public_bundle()?;
            let sec_json =
                Zeroizing::new(serde_json::to_string_pretty(&sec).map_err(|e| e.to_string())?);
            let pub_json = serde_json::to_string_pretty(&pub_b).map_err(|e| e.to_string())?;
            aim_fs::write_private_atomic(&out_sec, sec_json.as_bytes(), force)?;
            aim_fs::write_public_atomic(&out_pub, pub_json.as_bytes(), force)?;
            print_json(
                &json!({
                    "alg": "ML-KEM-1024",
                    "ek_sha384": pub_b.ek_sha384,
                    "out_sec": out_sec.display().to_string(),
                    "out_pub": out_pub.display().to_string(),
                }),
                pretty,
            )?;
        }
        CryptoCommand::SignKeygen {
            out_sec,
            out_pub,
            force,
        } => {
            let sec = DualSecretKeyBundle::generate()?;
            let pub_b = sec.public_bundle()?;
            let sec_json =
                Zeroizing::new(serde_json::to_string_pretty(&sec).map_err(|e| e.to_string())?);
            let pub_json = serde_json::to_string_pretty(&pub_b).map_err(|e| e.to_string())?;
            aim_fs::write_private_atomic(&out_sec, sec_json.as_bytes(), force)?;
            aim_fs::write_public_atomic(&out_pub, pub_json.as_bytes(), force)?;
            print_json(
                &json!({
                    "algorithms": ["ML-DSA-87", "SLH-DSA-SHA2-256f"],
                    "fingerprint_sha384": pub_b.fingerprint_sha384,
                    "out_sec": out_sec.display().to_string(),
                    "out_pub": out_pub.display().to_string(),
                }),
                pretty,
            )?;
        }
        CryptoCommand::Seal {
            recipient_pub,
            input,
            out,
            sender,
            context,
            force,
        } => {
            let pub_bytes = aim_fs::read_trusted_config_bytes(&recipient_pub, 256 * 1024)?;
            let pub_b: MlKem1024PublicKeyBundle = serde_json::from_slice(&pub_bytes)
                .map_err(|e| format!("invalid KEM pub bundle: {e}"))?;
            let ek = pub_b.encapsulation_key_bytes()?;
            let pt = aim_fs::read_public_bytes(&input, aim_proto::MAX_ARTIFACT_RAW_BYTES)?;
            if let Some(rule) = artifact_content_issue(&pt) {
                return Err(format!(
                    "input rejected by secret guard before sealing ({rule})"
                ));
            }
            let env = seal_envelope_mlkem1024(&ek, &pt, sender.as_deref(), &context)?;
            let env_json = serde_json::to_string_pretty(&env).map_err(|e| e.to_string())?;
            aim_fs::write_public_atomic(&out, env_json.as_bytes(), force)?;
            print_json(
                &json!({
                    "version": env.version,
                    "kem": env.kem,
                    "aead": env.aead,
                    "recipient_ek_sha384": env.recipient_ek_sha384,
                    "out": out.display().to_string(),
                }),
                pretty,
            )?;
        }
        CryptoCommand::Open {
            sec,
            input,
            out,
            expected_sender,
            context,
            force,
        } => {
            let sec_bytes = Zeroizing::new(aim_fs::read_private_bytes(&sec, 256 * 1024)?);
            let sec_b: MlKem1024SecretKeyBundle = serde_json::from_slice(&sec_bytes)
                .map_err(|e| format!("invalid KEM sec bundle: {e}"))?;
            let env_bytes =
                aim_fs::read_public_bytes(&input, aim_proto::MAX_ARTIFACT_RAW_BYTES * 2)?;
            let env: EncryptedEnvelope = serde_json::from_slice(&env_bytes)
                .map_err(|e| format!("invalid envelope JSON: {e}"))?;
            let pt = open_envelope_mlkem1024(&sec_b, &env, expected_sender.as_deref(), &context)?;
            aim_fs::write_private_atomic(&out, &pt, force)?;
            print_json(
                &json!({
                    "opened": true,
                    "bytes": pt.len(),
                    "out": out.display().to_string(),
                }),
                pretty,
            )?;
        }
        CryptoCommand::SignManifest {
            sec,
            domain,
            input,
            out,
            force,
        } => {
            let sec_bytes = Zeroizing::new(aim_fs::read_private_bytes(&sec, 256 * 1024)?);
            let sec_b: DualSecretKeyBundle = serde_json::from_slice(&sec_bytes)
                .map_err(|e| format!("invalid signing sec bundle: {e}"))?;
            let payload = aim_fs::read_public_bytes(&input, aim_proto::MAX_ARTIFACT_RAW_BYTES)?;
            let manifest = sign_manifest(&sec_b, &domain, &payload)?;
            let man_json = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
            aim_fs::write_public_atomic(&out, man_json.as_bytes(), force)?;
            print_json(
                &json!({
                    "version": manifest.version,
                    "domain": manifest.domain,
                    "algorithms": manifest.algorithms,
                    "payload_sha384": manifest.payload_sha384,
                    "signer_fingerprint_sha384": manifest.signer_fingerprint_sha384,
                    "out": out.display().to_string(),
                }),
                pretty,
            )?;
        }
        CryptoCommand::VerifyManifest {
            pub_bundle,
            domain,
            input,
            out_payload,
            force,
        } => {
            let pub_bytes = aim_fs::read_trusted_config_bytes(&pub_bundle, 256 * 1024)?;
            let pub_b: DualPublicKeyBundle = serde_json::from_slice(&pub_bytes)
                .map_err(|e| format!("invalid signing pub bundle: {e}"))?;
            let man_bytes =
                aim_fs::read_public_bytes(&input, aim_proto::MAX_ARTIFACT_RAW_BYTES * 2)?;
            let manifest: SignedManifest = serde_json::from_slice(&man_bytes)
                .map_err(|e| format!("invalid manifest JSON: {e}"))?;
            let payload = verify_manifest(&manifest, &pub_b, &domain)?;
            if let Some(out_path) = &out_payload {
                aim_fs::write_public_atomic(out_path, &payload, force)?;
            }
            print_json(
                &json!({
                    "verified": true,
                    "domain": domain,
                    "algorithms": manifest.algorithms,
                    "payload_sha384": manifest.payload_sha384,
                    "bytes": payload.len(),
                }),
                pretty,
            )?;
        }
        CryptoCommand::SealKey {
            key_file,
            out,
            force,
        } => {
            let passphrase = Zeroizing::new(std::env::var("AIM_KEY_PASSPHRASE").map_err(|_| {
                "set AIM_KEY_PASSPHRASE environment variable to seal a key".to_string()
            })?);
            let raw = Zeroizing::new(aim_fs::read_private_string(&key_file, 4096)?);
            let secret = crate::config::SecretKey::from_raw(raw)?;
            let blob = seal_with_passphrase(
                passphrase.as_bytes(),
                secret.as_str().as_bytes(),
                b"aim-host-key-v1",
            )?;
            let blob_json = serde_json::to_string_pretty(&blob).map_err(|e| e.to_string())?;
            aim_fs::write_private_atomic(&out, blob_json.as_bytes(), force)?;
            print_json(
                &json!({
                    "sealed": true,
                    "version": blob.version,
                    "kdf": blob.kdf,
                    "aead": blob.aead,
                    "out": out.display().to_string(),
                }),
                pretty,
            )?;
        }
    }
    Ok(0)
}
