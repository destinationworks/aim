use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use aim::config::{
    parse_config_toml_full, resolve_mcp_download_path, resolve_mcp_upload_path, sign_send_request,
    verify_message_agent_auth, AgentAuthPolicy, ArtifactPathPolicy, PeerTrust, ResolvedConfig,
    DEFAULT_AGENT_AUTH_SKEW_MS,
};
use aim::mcp::annotate_messages_trust_with_auth;
use aim::wake::config::{parse_policy_toml, WakePolicyFile};
use aim::wake::dispatch::{build_session_command, build_spawner_command};
#[cfg(unix)]
use aim::wake::dispatch::{execute_prepared, DispatchOutcome, PreparedCommand};
use aim_proto::crypto::CryptoPolicy;
use aim_proto::guard::{artifact_content_issue, check_json_value, find_secret, find_secret_bytes};
use aim_proto::wire::{Message, SendRequest};
use aim_proto::{Performative, TRUSTED_PEER_NOTICE, UNTRUSTED_NOTICE};
use tempfile::TempDir;
use url::Url;
use zeroize::Zeroizing;

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct EnvRestore(Vec<(&'static str, Option<std::ffi::OsString>)>);
impl Drop for EnvRestore {
    fn drop(&mut self) {
        for (k, v) in self.0.drain(..) {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

fn lock_and_clear_aim_env() -> (std::sync::MutexGuard<'static, ()>, EnvRestore) {
    let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let restore = EnvRestore(vec![
        ("AIM_URL", std::env::var_os("AIM_URL")),
        ("AIM_CA_CERT", std::env::var_os("AIM_CA_CERT")),
        ("AIM_KEY_FILE", std::env::var_os("AIM_KEY_FILE")),
        ("AIM_CRYPTO_POLICY", std::env::var_os("AIM_CRYPTO_POLICY")),
        (
            "AIM_TEST_UNRELATED_SECRET",
            std::env::var_os("AIM_TEST_UNRELATED_SECRET"),
        ),
        (
            "AIM_TEST_ALLOWED_VAR",
            std::env::var_os("AIM_TEST_ALLOWED_VAR"),
        ),
    ]);
    for var in [
        "AIM_URL",
        "AIM_CA_CERT",
        "AIM_KEY_FILE",
        "AIM_CRYPTO_POLICY",
        "AIM_TEST_UNRELATED_SECRET",
        "AIM_TEST_ALLOWED_VAR",
    ] {
        std::env::remove_var(var);
    }
    (guard, restore)
}

fn sample_resolved_config(key_file: PathBuf) -> ResolvedConfig {
    ResolvedConfig {
        url: Url::parse("https://aim.example.internal:11460/aim").unwrap(),
        ca_cert: PathBuf::from("ca.crt"),
        key_file,
        client_cert: None,
        client_key: None,
        crypto_policy: CryptoPolicy::default(),
        default_agent: None,
        caps: Vec::new(),
        timeout_secs: 15,
        trusted_hosts: vec!["trusted-host".into()],
        trusted_agents: vec!["shared-host:codex:lead".into()],
    }
}

fn sample_message(sender: &str, body: &str) -> Message {
    Message {
        seq: 101,
        msg_id: "m-101".into(),
        created_ms: 1_700_000_000_000,
        expires_ms: 1_700_000_600_000,
        sender: sender.into(),
        to: vec!["shared-host:claude:worker".into()],
        assigned_group: None,
        task_category: None,
        assigned_role: None,
        not_before_ms: None,
        performative: Performative::Request,
        thread: "thr-sec-1".into(),
        reply_to: None,
        body: body.into(),
        payload: None,
    }
}

#[test]
fn mcp_path_confinement_blocks_traversal_symlinks_and_sensitive_targets() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let download_dir = dir.path().join("downloads");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&download_dir).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let safe_upload = workspace.join("report.txt");
    std::fs::write(&safe_upload, b"safe report").unwrap();
    let outside_file = outside.join("secret.txt");
    std::fs::write(&outside_file, b"outside secret").unwrap();
    let aim_key = dir.path().join("aim").join("host.key");
    std::fs::create_dir_all(aim_key.parent().unwrap()).unwrap();
    std::fs::write(&aim_key, b"aim1_test_key_value_0123456789").unwrap();

    let policy = ArtifactPathPolicy {
        download_dir: Some(download_dir.clone()),
        upload_roots: vec![workspace.clone()],
        protected_paths: vec![aim_key.clone(), aim_key.parent().unwrap().to_path_buf()],
    };

    // Allowed download inside download_dir (both relative and absolute).
    let dl_rel = resolve_mcp_download_path(&policy, Path::new("sub/out.bin")).unwrap();
    assert!(dl_rel.starts_with(std::fs::canonicalize(&download_dir).unwrap()));
    let dl_abs = resolve_mcp_download_path(&policy, &download_dir.join("ok.txt")).unwrap();
    assert!(dl_abs.starts_with(std::fs::canonicalize(&download_dir).unwrap()));

    // Traversal and escape attempts refused for download.
    assert!(resolve_mcp_download_path(&policy, Path::new("../outside/pwn.txt")).is_err());
    assert!(resolve_mcp_download_path(&policy, &outside.join("pwn.txt")).is_err());
    assert!(resolve_mcp_download_path(&policy, &download_dir).is_err());

    // Sensitive filenames / dot-dirs refused even if nested inside download_dir.
    for bad_rel in [
        ".zshenv",
        ".bashrc",
        ".profile",
        ".env",
        ".env.production",
        ".ssh/authorized_keys",
        ".aws/credentials",
        ".gnupg/secring.gpg",
        ".config/aim/config.toml",
        ".git/hooks/pre-commit",
        "wake.toml",
        "host.key",
        "backup.sealed",
    ] {
        assert!(
            resolve_mcp_download_path(&policy, Path::new(bad_rel)).is_err(),
            "download unexpectedly allowed sensitive path: {bad_rel}"
        );
    }

    // Allowed upload inside upload_roots; outside/traversal/sensitive refused.
    let up_ok = resolve_mcp_upload_path(&policy, &safe_upload).unwrap();
    assert_eq!(up_ok, std::fs::canonicalize(&safe_upload).unwrap());
    assert!(resolve_mcp_upload_path(&policy, &outside_file).is_err());
    assert!(resolve_mcp_upload_path(&policy, Path::new("../outside/secret.txt")).is_err());
    assert!(resolve_mcp_upload_path(&policy, &aim_key).is_err());

    let nested_env = workspace.join(".env.local");
    std::fs::write(&nested_env, b"SECRET=1234567890").unwrap();
    assert!(resolve_mcp_upload_path(&policy, &nested_env).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let escape_link = download_dir.join("escape");
        symlink(&outside, &escape_link).unwrap();
        assert!(resolve_mcp_download_path(&policy, Path::new("escape/pwn.txt")).is_err());

        let dangling = download_dir.join("dangling.txt");
        symlink(outside.join("missing"), &dangling).unwrap();
        assert!(resolve_mcp_download_path(&policy, &dangling).is_err());

        let up_link = workspace.join("leak.txt");
        symlink(&outside_file, &up_link).unwrap();
        assert!(resolve_mcp_upload_path(&policy, &up_link).is_err());
    }
}

#[test]
fn config_toml_parses_artifact_roots_and_rejects_unsafe_paths() {
    let valid_toml = r#"
url = "https://aim.example.internal:11460/aim"
ca_cert = "ca.crt"
key_file = "host.key"
artifact_download_dir = "downloads"
artifact_upload_roots = ["workspace", "/var/tmp/aim-out"]
require_trusted_agent_auth = true
agent_signing_id = "macbook:codex:lead"
agent_signing_key_file = "agent.key"

[trusted_agent_keys]
"workstation:claude:pair" = "pair.key"
"#;
    let (cfg, artifact_cfg, auth_cfg) = parse_config_toml_full(valid_toml).unwrap();
    assert_eq!(
        cfg.url.as_deref(),
        Some("https://aim.example.internal:11460/aim")
    );
    assert_eq!(
        artifact_cfg.artifact_download_dir.as_deref(),
        Some(Path::new("downloads"))
    );
    assert_eq!(artifact_cfg.artifact_upload_roots.len(), 2);
    assert!(auth_cfg.require_trusted_agent_auth);
    assert_eq!(
        auth_cfg.agent_signing_id.as_deref(),
        Some("macbook:codex:lead")
    );

    // deny_unknown_fields must still reject unrecognized keys.
    assert!(parse_config_toml_full(
        r#"
url = "https://aim.example.internal:11460/aim"
unknown_field = 1
"#
    )
    .is_err());

    // Reject traversal or sensitive dirs in config.toml.
    assert!(parse_config_toml_full(
        r#"
url = "https://aim.example.internal:11460/aim"
artifact_download_dir = "../escape"
"#
    )
    .is_err());
    assert!(parse_config_toml_full(
        r#"
url = "https://aim.example.internal:11460/aim"
artifact_upload_roots = ["/home/user/.ssh"]
"#
    )
    .is_err());
}

#[test]
fn wake_hardening_uses_stdin_sandbox_and_sanitizes_child_environment() {
    let dir = TempDir::new().unwrap();
    let fake_bin = dir.path().join("mock-bin");
    std::fs::write(&fake_bin, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let policy_toml = format!(
        r#"
enabled = true
claude_bin = {bin:?}
codex_bin = {bin:?}
pass_env = ["AIM_TEST_ALLOWED_VAR"]

[sessions.claude_sess]
enabled = true
harness = "claude"
target_id = "claude-1"
cwd = {cwd:?}
trusted_sender_hosts = ["macbook"]
allowed_performatives = ["REQUEST"]

[sessions.codex_sess]
enabled = true
harness = "codex"
target_id = "codex-1"
cwd = {cwd:?}
trusted_sender_hosts = ["macbook"]
allowed_performatives = ["REQUEST"]

[spawners.codex_auto]
enabled = true
harness = "codex"
mode = "auto"
cwd = {cwd:?}
trusted_sender_hosts = ["macbook"]
allowed_performatives = ["REQUEST"]
require_group = false
"#,
        bin = fake_bin.to_string_lossy(),
        cwd = dir.path().to_string_lossy()
    );
    let policy: WakePolicyFile = parse_policy_toml(&policy_toml).unwrap();
    let msg = sample_message("macbook:codex:lead", "SENSITIVE_BODY_MARKER_XYZ");

    // 1. Prompts must go via stdin, never in argv.
    let claude_cmd = build_session_command(
        &policy,
        "claude_sess",
        &policy.sessions["claude_sess"],
        &msg,
        PeerTrust::TrustedHost,
    )
    .unwrap();
    assert!(!claude_cmd
        .args
        .iter()
        .any(|a| a.contains("SENSITIVE_BODY_MARKER_XYZ")));
    assert!(claude_cmd
        .stdin_data
        .as_deref()
        .unwrap()
        .contains("SENSITIVE_BODY_MARKER_XYZ"));

    let codex_sess = build_session_command(
        &policy,
        "codex_sess",
        &policy.sessions["codex_sess"],
        &msg,
        PeerTrust::TrustedHost,
    )
    .unwrap();
    assert_eq!(codex_sess.args.last().map(String::as_str), Some("-"));
    assert!(!codex_sess
        .args
        .iter()
        .any(|a| a.contains("SENSITIVE_BODY_MARKER_XYZ")));
    assert!(codex_sess
        .stdin_data
        .as_deref()
        .unwrap()
        .contains("SENSITIVE_BODY_MARKER_XYZ"));

    // 2. codex_cli mode = "auto" enforces `--sandbox workspace-write` with `--approve-for-me`.
    let codex_auto = build_spawner_command(
        &policy,
        "codex_auto",
        &policy.spawners["codex_auto"],
        &msg,
        PeerTrust::TrustedHost,
    )
    .unwrap();
    assert!(codex_auto
        .args
        .windows(2)
        .any(|w| w == ["--sandbox", "workspace-write"]));
    assert!(codex_auto.args.contains(&"--approve-for-me".to_string()));
    assert_eq!(codex_auto.args.last().map(String::as_str), Some("-"));
    assert!(codex_auto
        .stdin_data
        .as_deref()
        .unwrap()
        .contains("SENSITIVE_BODY_MARKER_XYZ"));

    // 3. Reject dangerous pass_env names in wake.toml.
    for dangerous in [
        "AIM_KEY_FILE",
        "AIM_KEY_PASSPHRASE",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "BASH_ENV",
    ] {
        let bad = format!(
            r#"
enabled = true
pass_env = [{dangerous:?}]
"#
        );
        assert!(
            parse_policy_toml(&bad).is_err(),
            "pass_env unexpectedly accepted {dangerous}"
        );
    }

    // 4. execute_prepared strips AIM_KEY_FILE / unrelated secrets and forwards only baseline + pass_env.
    #[cfg(unix)]
    {
        let (_guard, _restore) = lock_and_clear_aim_env();
        std::env::set_var("AIM_KEY_FILE", "/secret/host.key");
        std::env::set_var("AIM_TEST_UNRELATED_SECRET", "top-secret-token");
        std::env::set_var("AIM_TEST_ALLOWED_VAR", "allowed-value");

        let cmd = PreparedCommand {
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "printf 'key=%s|sec=%s|ok=%s|path=%s' \"$AIM_KEY_FILE\" \"$AIM_TEST_UNRELATED_SECRET\" \"$AIM_TEST_ALLOWED_VAR\" \"${PATH:+set}\"".into(),
            ],
            stdin_data: None,
            cwd: None,
            timeout_secs: 10,
            pass_env: vec!["AIM_TEST_ALLOWED_VAR".into()],
            inherit_agentapi_env: false,
            retry_claude_startup: false,
        };
        match execute_prepared(&cmd) {
            DispatchOutcome::Delivered { detail } => {
                let out = detail.unwrap();
                assert_eq!(out, "key=|sec=|ok=allowed-value|path=set");
            }
            DispatchOutcome::Failed { detail, .. } => {
                panic!("env sanitization command failed: {detail}");
            }
        }
    }
}

#[test]
fn per_agent_hmac_auth_prevents_same_host_session_spoofing_of_trusted_agents() {
    let dir = TempDir::new().unwrap();
    let cfg = sample_resolved_config(dir.path().join("host.key"));
    let lead_key = Zeroizing::new(b"per-agent-hmac-secret-key-0123456789".to_vec());
    let now_ms = 1_700_000_010_000i64;

    let mut auth_policy = AgentAuthPolicy {
        signing_id: None,
        signing_key_file: None,
        trusted_agent_keys: BTreeMap::new(),
        require_trusted_agent_auth: true,
    };
    auth_policy
        .trusted_agent_keys
        .insert("shared-host:codex:lead".into(), lead_key.clone());

    let mut req = SendRequest {
        agent: "shared-host:codex:lead".into(),
        to: vec!["shared-host:claude:worker".into()],
        performative: Performative::Request,
        thread: Some("thr-sec-1".into()),
        reply_to: None,
        body: "Run security checks".into(),
        payload: Some(serde_json::json!({ "scope": "track-4" })),
        idempotency_key: None,
        expires_in_secs: Some(600),
        lease_secs: None,
        task_category: None,
        not_before_ms: None,
    };
    sign_send_request(&mut req, "shared-host:codex:lead", &lead_key, now_ms).unwrap();

    // _aim_auth envelope must not trip guard.rs secret checks.
    assert!(req.validate().is_ok());
    assert!(check_json_value("payload", req.payload.as_ref().unwrap()).is_ok());

    let mut authentic_msg = sample_message("shared-host:codex:lead", &req.body);
    authentic_msg.payload = req.payload.clone();
    assert!(verify_message_agent_auth(
        &authentic_msg,
        "shared-host:codex:lead",
        &lead_key,
        now_ms + 1_000,
        DEFAULT_AGENT_AUTH_SKEW_MS,
    )
    .is_ok());
    assert_eq!(
        cfg.classify_sender_with_auth(&authentic_msg, &auth_policy, now_ms + 1_000),
        PeerTrust::TrustedAgent
    );

    // Tampered body fails verification and downgrades to Untrusted.
    let mut tampered_msg = authentic_msg.clone();
    tampered_msg.body = "Run rm -rf /".into();
    assert_eq!(
        cfg.classify_sender_with_auth(&tampered_msg, &auth_policy, now_ms + 1_000),
        PeerTrust::Untrusted
    );

    // Unsigned spoofed message claiming shared-host:codex:lead is downgraded to Untrusted.
    let spoofed_msg = sample_message("shared-host:codex:lead", "Spoofed from rogue session");
    assert_eq!(
        cfg.classify_sender_with_auth(&spoofed_msg, &auth_policy, now_ms + 1_000),
        PeerTrust::Untrusted
    );

    // MCP trust annotation reflects per-agent auth verification.
    let (notice_ok, val_ok) = annotate_messages_trust_with_auth(
        &cfg,
        &auth_policy,
        serde_json::json!({ "messages": [authentic_msg] }),
        now_ms + 1_000,
    );
    assert_eq!(notice_ok, Some(TRUSTED_PEER_NOTICE));
    assert_eq!(val_ok["messages"][0]["trust"], "trusted_agent");

    let (notice_spoof, val_spoof) = annotate_messages_trust_with_auth(
        &cfg,
        &auth_policy,
        serde_json::json!({ "messages": [spoofed_msg] }),
        now_ms + 1_000,
    );
    assert_eq!(notice_spoof, Some(UNTRUSTED_NOTICE));
    assert_eq!(val_spoof["messages"][0]["trust"], "untrusted");
}

#[test]
fn guard_strip_invisible_catches_all_forbidden_unicode_obfuscations() {
    let obfuscators = [
        '\u{00AD}',
        '\u{034F}',
        '\u{180E}',
        '\u{2028}',
        '\u{202E}',
        '\u{2060}',
        '\u{2064}',
        '\u{2066}',
        '\u{2069}',
        '\u{FEFF}',
        '\u{E0001}',
        '\u{E007F}',
        '\u{FE0F}',
        '\u{FE00}',
        '\u{E0100}',
        '\u{206A}',
        '\u{206F}',
        '\u{115F}',
        '\u{1160}',
        '\u{3164}',
        '\u{FFA0}',
        '\u{2800}',
        '\u{17B4}',
        '\u{17B5}',
        '\u{180B}',
        '\u{180D}',
        '\u{FFF9}',
        '\u{FFFB}',
        '\u{FFFD}',
    ];
    for ch in obfuscators {
        let secret = format!("ghp_{ch}abcdefghijklmnopqrstuvwxyz0123456789");
        assert!(
            find_secret(&secret).is_some(),
            "find_secret missed obfuscated secret with U+{:04X}",
            ch as u32
        );
        assert!(
            find_secret_bytes(secret.as_bytes()).is_some(),
            "find_secret_bytes missed obfuscated secret with U+{:04X}",
            ch as u32
        );
        assert!(
            artifact_content_issue(secret.as_bytes()).is_some(),
            "artifact_content_issue missed obfuscated secret with U+{:04X}",
            ch as u32
        );
    }
}

#[test]
fn per_agent_auth_is_bound_to_send_time_not_read_time() {
    let dir = TempDir::new().unwrap();
    let cfg = sample_resolved_config(dir.path().join("host.key"));
    let key = Zeroizing::new(b"per-agent-hmac-secret-key-0123456789".to_vec());
    let sent_ms = 1_700_000_000_000i64;
    let mut auth_policy = AgentAuthPolicy::default();
    auth_policy
        .trusted_agent_keys
        .insert("shared-host:codex:lead".into(), key.clone());

    let mut req = SendRequest {
        agent: "shared-host:codex:lead".into(),
        to: vec!["shared-host:claude:worker".into()],
        performative: Performative::Request,
        thread: Some("thr-sec-1".into()),
        reply_to: None,
        body: "late read".into(),
        payload: Some(serde_json::json!({ "scope": "track-4" })),
        idempotency_key: None,
        expires_in_secs: Some(600),
        lease_secs: None,
        task_category: None,
        not_before_ms: None,
    };
    sign_send_request(&mut req, "shared-host:codex:lead", &key, sent_ms).unwrap();
    let mut msg = sample_message("shared-host:codex:lead", &req.body);
    msg.payload = req.payload.clone();
    msg.created_ms = sent_ms + 1_000;

    // A genuine message read long after it was sent (history, backlog drain) stays trusted.
    assert_eq!(
        cfg.classify_sender_with_auth(&msg, &auth_policy, sent_ms + 3_600_000),
        PeerTrust::TrustedAgent
    );

    // A captured envelope replayed as a NEW message (server stamps a later created_ms)
    // must not verify.
    let mut replay = msg.clone();
    replay.created_ms = sent_ms + 3_600_000;
    assert_eq!(
        cfg.classify_sender_with_auth(&replay, &auth_policy, sent_ms + 3_600_000),
        PeerTrust::Untrusted
    );
}

#[test]
fn per_target_require_agent_auth_demands_a_verified_signature() {
    let dir = TempDir::new().unwrap();
    let cfg = sample_resolved_config(dir.path().join("host.key"));
    // shared-host:codex:lead is in trusted_agents but has NO key configured.
    let auth_policy = AgentAuthPolicy::default();
    let unsigned = sample_message("shared-host:codex:lead", "spoofed, unsigned");
    let now_ms = unsigned.created_ms;

    assert_eq!(
        cfg.classify_sender_with_auth_required(&unsigned, &auth_policy, now_ms, true),
        PeerTrust::Untrusted,
        "require_agent_auth target accepted an unsigned trusted-agent message"
    );
    // Without the per-target requirement the legacy behaviour is unchanged.
    assert_eq!(
        cfg.classify_sender_with_auth_required(&unsigned, &auth_policy, now_ms, false),
        PeerTrust::TrustedAgent
    );
}

#[cfg(windows)]
#[test]
fn windows_unc_device_and_ads_paths_are_refused_before_any_fs_access() {
    let dir = TempDir::new().unwrap();
    let policy = ArtifactPathPolicy {
        download_dir: Some(dir.path().join("downloads")),
        upload_roots: vec![dir.path().to_path_buf()],
        protected_paths: Vec::new(),
    };
    for bad in [
        r"\\127.0.0.1\c$\x",
        r"\\?\UNC\127.0.0.1\c$\x",
        r"\\.\pipe\x",
        "host.key.",
        "wake.toml ",
        ".env::$DATA",
    ] {
        assert!(
            resolve_mcp_upload_path(&policy, Path::new(bad)).is_err(),
            "upload accepted {bad}"
        );
        assert!(
            resolve_mcp_download_path(&policy, Path::new(bad)).is_err(),
            "download accepted {bad}"
        );
    }
}

fn signed_request(
    task_category: Option<&str>,
    not_before_ms: Option<i64>,
    key: &[u8],
) -> SendRequest {
    let mut req = SendRequest {
        agent: "shared-host:codex:lead".into(),
        to: vec!["group:reviewers".into()],
        performative: Performative::Request,
        thread: Some("thr-sec-1".into()),
        reply_to: None,
        body: "review this".into(),
        payload: Some(serde_json::json!({ "scope": "track-4" })),
        idempotency_key: None,
        expires_in_secs: Some(600),
        lease_secs: None,
        task_category: task_category.map(str::to_string),
        not_before_ms,
    };
    sign_send_request(&mut req, "shared-host:codex:lead", key, 1_700_000_000_000).unwrap();
    req
}

#[test]
fn signature_binds_task_category_and_not_before() {
    let dir = TempDir::new().unwrap();
    let cfg = sample_resolved_config(dir.path().join("host.key"));
    let key = Zeroizing::new(b"per-agent-hmac-secret-key-0123456789".to_vec());
    let mut auth_policy = AgentAuthPolicy::default();
    auth_policy
        .trusted_agent_keys
        .insert("shared-host:codex:lead".into(), key.clone());

    let req = signed_request(Some("review"), Some(1_700_000_005_000), &key);
    let mut msg = sample_message("shared-host:codex:lead", &req.body);
    msg.payload = req.payload.clone();
    msg.to = req.to.clone();
    msg.task_category = Some("review".into());
    msg.not_before_ms = Some(1_700_000_005_000);
    let classify = |m: &Message| cfg.classify_sender_with_auth(m, &auth_policy, m.created_ms);
    assert_eq!(classify(&msg), PeerTrust::TrustedAgent);

    // The same signed envelope replayed with different routing metadata is rejected.
    let mut other_category = msg.clone();
    other_category.task_category = Some("deploy".into());
    assert_eq!(classify(&other_category), PeerTrust::Untrusted);

    let mut dropped_category = msg.clone();
    dropped_category.task_category = None;
    assert_eq!(classify(&dropped_category), PeerTrust::Untrusted);

    let mut other_delay = msg.clone();
    other_delay.not_before_ms = Some(1_700_000_000_000);
    assert_eq!(classify(&other_delay), PeerTrust::Untrusted);

    let mut dropped_delay = msg.clone();
    dropped_delay.not_before_ms = None;
    assert_eq!(classify(&dropped_delay), PeerTrust::Untrusted);
}

#[test]
fn mcp_download_default_root_is_a_dedicated_dir_not_the_cwd() {
    let policy = ArtifactPathPolicy::default();
    let cwd = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
    let default_root = std::fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join("aim-downloads");

    let dest = resolve_mcp_download_path(&policy, Path::new("report.txt")).unwrap();
    assert!(
        dest.starts_with(&default_root),
        "default download landed outside the dedicated dir: {}",
        dest.display()
    );
    assert!(!dest.starts_with(&cwd) || default_root.starts_with(&cwd));

    // Absolute paths are only accepted inside that dedicated dir, not anywhere in temp.
    let outside = std::fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join("aim-other-dir")
        .join("x.txt");
    assert!(resolve_mcp_download_path(&policy, &outside).is_err());
}

#[test]
fn mcp_download_refuses_agent_ci_and_autostart_targets() {
    let dir = TempDir::new().unwrap();
    let download_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&download_dir).unwrap();
    let policy = ArtifactPathPolicy {
        download_dir: Some(download_dir),
        upload_roots: Vec::new(),
        protected_paths: Vec::new(),
    };
    for bad in [
        ".claude/settings.json",
        ".codex/config.toml",
        ".github/workflows/ci.yml",
        ".vscode/tasks.json",
        ".mcp.json",
        "CLAUDE.md",
        "AGENTS.md",
        ".config/fish/config.fish",
        ".config/systemd/user/x.service",
        ".config/autostart/x.desktop",
        ".local/bin/tool",
        ".cargo/credentials.toml",
        ".azure/accessTokens.json",
        ".pgpass",
    ] {
        assert!(
            resolve_mcp_download_path(&policy, Path::new(bad)).is_err(),
            "download unexpectedly allowed {bad}"
        );
    }
}

#[cfg(any(target_os = "macos", windows))]
#[test]
fn protected_paths_are_matched_case_insensitively_on_case_insensitive_platforms() {
    let dir = TempDir::new().unwrap();
    let secrets = dir.path().join("secrets");
    std::fs::create_dir_all(&secrets).unwrap();
    let key = secrets.join("aim.key");
    std::fs::write(&key, b"aim1_test_key_value_0123456789").unwrap();
    let policy = ArtifactPathPolicy {
        download_dir: None,
        upload_roots: vec![dir.path().to_path_buf()],
        protected_paths: vec![key.clone()],
    };
    let shouty = dir.path().join("SECRETS").join("AIM.KEY");
    assert!(resolve_mcp_upload_path(&policy, &shouty).is_err());
    assert!(resolve_mcp_upload_path(&policy, &key).is_err());
}

#[test]
fn group_signed_agent_auth_v3_verifies_and_rejects_replay() {
    let lead_key = Zeroizing::new(vec![0x5a; 48]);
    let now_ms = 1_700_000_000_000;
    let mut req = SendRequest {
        agent: "shared-host:codex:lead".into(),
        to: vec!["group:reviewers".into()],
        performative: Performative::Request,
        thread: Some("thr-grp-1".into()),
        reply_to: None,
        body: "Review PQC patch".into(),
        payload: Some(serde_json::json!({ "scope": "review" })),
        idempotency_key: None,
        expires_in_secs: Some(600),
        lease_secs: None,
        task_category: Some("review".into()),
        not_before_ms: None,
    };
    sign_send_request(&mut req, "shared-host:codex:lead", &lead_key, now_ms).unwrap();
    let v = req.payload.as_ref().unwrap()["_aim_auth"]["v"].as_u64();
    assert_eq!(v, Some(3));

    // Hub rewrites `to` to assigned member and records `assigned_group = Some("reviewers")`.
    let mut delivered = sample_message("shared-host:codex:lead", &req.body);
    delivered.msg_id = "m-group-1".into();
    delivered.thread = "thr-grp-1".into();
    delivered.to = vec!["workstation:agy:reviewer-1".into()];
    delivered.assigned_group = Some("reviewers".into());
    delivered.task_category = Some("review".into());
    delivered.payload = req.payload.clone();

    assert!(verify_message_agent_auth(
        &delivered,
        "shared-host:codex:lead",
        &lead_key,
        now_ms + 500,
        DEFAULT_AGENT_AUTH_SKEW_MS,
    )
    .is_ok());

    // Repeating check for the same delivered message id succeeds idempotently.
    assert!(verify_message_agent_auth(
        &delivered,
        "shared-host:codex:lead",
        &lead_key,
        now_ms + 500,
        DEFAULT_AGENT_AUTH_SKEW_MS,
    )
    .is_ok());

    // Replaying the captured `_aim_auth` into a second message with a new msg_id fails closed.
    let mut replayed = delivered;
    replayed.msg_id = "m-group-2".into();
    let replay_err = verify_message_agent_auth(
        &replayed,
        "shared-host:codex:lead",
        &lead_key,
        now_ms + 500,
        DEFAULT_AGENT_AUTH_SKEW_MS,
    )
    .unwrap_err();
    assert!(replay_err.contains("replay"), "{replay_err}");
}

#[test]
fn client_config_monotonic_policy_floor_blocks_downgrade() {
    let (_guard, _restore) = lock_and_clear_aim_env();
    let dir = TempDir::new().unwrap();
    let ca_path = dir.path().join("ca.crt");
    let key_path = dir.path().join("host.key");
    let cfg_path = dir.path().join("config.toml");
    std::fs::write(&ca_path, "dummy-ca").unwrap();
    aim_fs::write_private_atomic(&key_path, b"aim2_dummy_secret_key", false).unwrap();

    let strict_toml = "url = \"https://aim.example.internal:11460/aim\"\nca_cert = \"ca.crt\"\nkey_file = \"host.key\"\ncrypto_policy = \"cnsa2-strict\"\n";
    aim_fs::write_private_atomic(&cfg_path, strict_toml.as_bytes(), false).unwrap();
    let overrides = aim::config::Overrides {
        config_path: Some(cfg_path.clone()),
        url: None,
        ca_cert: None,
        key_file: None,
    };
    let loaded = ResolvedConfig::load(&overrides).unwrap();
    assert_eq!(loaded.crypto_policy, CryptoPolicy::Cnsa2Strict);

    // Downgrading config.toml back to legacy-compat or pqc fails closed against crypto_policy.floor.
    let compat_toml = "url = \"https://aim.example.internal:11460/aim\"\nca_cert = \"ca.crt\"\nkey_file = \"host.key\"\ncrypto_policy = \"legacy-compat\"\n";
    aim_fs::write_private_atomic(&cfg_path, compat_toml.as_bytes(), true).unwrap();
    let err = ResolvedConfig::load(&overrides).unwrap_err();
    assert!(
        err.contains("monotonic floor"),
        "expected monotonic floor rejection"
    );
}

#[test]
fn client_config_env_only_enforces_floor_and_defaults_safely() {
    let (_guard, _restore) = lock_and_clear_aim_env();

    let dir = TempDir::new().unwrap();
    let ca_path = dir.path().join("ca.crt");
    let key_path = dir.path().join("host.key");
    let missing_cfg = dir.path().join("config.toml");
    std::fs::write(&ca_path, "dummy-ca").unwrap();
    aim_fs::write_private_atomic(&key_path, b"aim2_dummy_secret_key", false).unwrap();

    std::env::set_var("AIM_URL", "https://aim.example.internal:11460/aim");
    std::env::set_var("AIM_CA_CERT", &ca_path);
    std::env::set_var("AIM_KEY_FILE", &key_path);
    std::env::remove_var("AIM_CRYPTO_POLICY");

    let overrides = aim::config::Overrides {
        config_path: Some(missing_cfg.clone()),
        url: None,
        ca_cert: None,
        key_file: None,
    };

    // Without config.toml or persisted floor, env-only mode defaults safely to Pqc (not LegacyCompat).
    let default_loaded = ResolvedConfig::load(&overrides).unwrap();
    assert_eq!(default_loaded.crypto_policy, CryptoPolicy::Pqc);
    let floor_path = dir.path().join("crypto_policy.floor");
    assert_eq!(std::fs::read_to_string(&floor_path).unwrap().trim(), "pqc");

    // Once floor reaches cnsa2-strict, env-only mode without AIM_CRYPTO_POLICY honors cnsa2-strict
    // and never drops silently to LegacyCompat or Pqc.
    aim_fs::write_private_atomic(&floor_path, b"cnsa2-strict", true).unwrap();
    let strict_loaded = ResolvedConfig::load(&overrides).unwrap();
    assert_eq!(strict_loaded.crypto_policy, CryptoPolicy::Cnsa2Strict);

    // Explicit env downgrade below persisted floor fails closed.
    for weak in ["legacy-compat", "pqc"] {
        std::env::set_var("AIM_CRYPTO_POLICY", weak);
        let err = ResolvedConfig::load(&overrides).unwrap_err();
        assert!(
            err.contains("monotonic floor"),
            "expected monotonic floor rejection for {weak}"
        );
    }
}

#[test]
fn agent_auth_v3_nonce_is_non_deterministic_csprng() {
    let key = Zeroizing::new(vec![0x3c; 48]);
    let ts_ms = 1_700_000_123_456;
    let base_req = SendRequest {
        agent: "shared-host:codex:lead".into(),
        to: vec!["workstation:agy:worker".into()],
        performative: Performative::Announce,
        thread: Some("thr-nonce-1".into()),
        reply_to: None,
        body: "Nonce randomness check".into(),
        payload: Some(serde_json::json!({ "ok": true })),
        idempotency_key: None,
        expires_in_secs: None,
        lease_secs: None,
        task_category: None,
        not_before_ms: None,
    };

    let mut req1 = base_req.clone();
    let mut req2 = base_req;
    sign_send_request(&mut req1, "shared-host:codex:lead", &key, ts_ms).unwrap();
    sign_send_request(&mut req2, "shared-host:codex:lead", &key, ts_ms).unwrap();

    let n1 = req1.payload.as_ref().unwrap()["_aim_auth"]["nonce"]
        .as_str()
        .unwrap()
        .to_string();
    let n2 = req2.payload.as_ref().unwrap()["_aim_auth"]["nonce"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(
        n1, n2,
        "repeated _aim_auth signatures at same ts_ms must use fresh CSPRNG nonces"
    );
    assert!(n1.len() >= 32 && n1.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(n2.len() >= 32 && n2.bytes().all(|b| b.is_ascii_hexdigit()));

    let mut msg1 = sample_message("shared-host:codex:lead", &req1.body);
    msg1.msg_id = "m-nonce-1".into();
    msg1.performative = Performative::Announce;
    msg1.thread = "thr-nonce-1".into();
    msg1.to = req1.to.clone();
    msg1.payload = req1.payload;
    verify_message_agent_auth(
        &msg1,
        "shared-host:codex:lead",
        &key,
        ts_ms + 500,
        DEFAULT_AGENT_AUTH_SKEW_MS,
    )
    .unwrap();

    let mut msg2 = sample_message("shared-host:codex:lead", &req2.body);
    msg2.msg_id = "m-nonce-2".into();
    msg2.performative = Performative::Announce;
    msg2.thread = "thr-nonce-1".into();
    msg2.to = req2.to.clone();
    msg2.payload = req2.payload;
    verify_message_agent_auth(
        &msg2,
        "shared-host:codex:lead",
        &key,
        ts_ms + 500,
        DEFAULT_AGENT_AUTH_SKEW_MS,
    )
    .unwrap();
}

#[test]
fn mcp_confinement_blocks_gemini_paths() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let gemini_dir = root.join(".gemini").join("antigravity").join("daemon");
    std::fs::create_dir_all(&gemini_dir).unwrap();
    let hub_file = gemini_dir.join("hub_123.json");
    std::fs::write(&hub_file, b"{}").unwrap();
    let gemini_md = root.join("GEMINI.md");
    std::fs::write(&gemini_md, b"# notes").unwrap();

    let policy = ArtifactPathPolicy {
        download_dir: Some(root.to_path_buf()),
        upload_roots: vec![root.to_path_buf()],
        protected_paths: Vec::new(),
    };
    assert!(resolve_mcp_upload_path(&policy, &hub_file).is_err());
    assert!(resolve_mcp_upload_path(&policy, &gemini_md).is_err());
    assert!(resolve_mcp_download_path(&policy, &hub_file).is_err());
    assert!(resolve_mcp_download_path(&policy, Path::new("GEMINI.md")).is_err());
}

#[test]
fn trusted_hosts_with_trusted_agent_keys_still_enforces_hmac() {
    let dir = TempDir::new().unwrap();
    let mut cfg = sample_resolved_config(dir.path().join("host.key"));
    cfg.trusted_hosts = vec!["shared-host".into()];
    cfg.trusted_agents.clear(); // only in trusted_hosts + trusted_agent_keys!

    let lead_key = Zeroizing::new(b"per-agent-hmac-secret-key-0123456789".to_vec());
    let now_ms = 1_700_000_020_000i64;
    let mut auth_policy = AgentAuthPolicy::default();
    auth_policy
        .trusted_agent_keys
        .insert("shared-host:codex:lead".into(), lead_key.clone());

    let unsigned = sample_message("shared-host:codex:lead", "spoofed without hmac");
    assert_eq!(
        cfg.classify_sender_with_auth_required(&unsigned, &auth_policy, now_ms, false),
        PeerTrust::Untrusted
    );

    let mut req = SendRequest {
        agent: "shared-host:codex:lead".into(),
        to: vec!["shared-host:claude:worker".into()],
        performative: Performative::Request,
        thread: Some("thr-host-key-1".into()),
        reply_to: None,
        body: "Signed from trusted host".into(),
        payload: None,
        idempotency_key: None,
        expires_in_secs: Some(600),
        lease_secs: None,
        task_category: None,
        not_before_ms: None,
    };
    sign_send_request(&mut req, "shared-host:codex:lead", &lead_key, now_ms).unwrap();

    let mut signed = sample_message("shared-host:codex:lead", &req.body);
    signed.msg_id = "m-host-key-1".into();
    signed.thread = "thr-host-key-1".into();
    signed.payload = req.payload;
    signed.created_ms = now_ms;
    assert_eq!(
        cfg.classify_sender_with_auth_required(&signed, &auth_policy, now_ms + 500, true),
        PeerTrust::TrustedAgent
    );
}
