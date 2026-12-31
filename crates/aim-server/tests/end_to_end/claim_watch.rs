use super::*;

fn watch_command(h: &Harness, root: &Path) -> Command {
    let mut cmd = wake_command(&aim_binary(), root);
    cmd.env("AIM_CONFIG", h.isolated_config())
        .env("AIM_URL", h.base_url.as_str())
        .env("AIM_CA_CERT", &h.ca_cert)
        .env("AIM_KEY_FILE", &h.mac_key)
        .env("AIM_CLAIM_WATCH_DIR", root.join("watch"));
    cmd
}

fn claims_of(client: &AimClient, agent: &str) -> usize {
    let status = client.status().unwrap();
    status.claims.iter().filter(|c| c.agent == agent).count()
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn write_session(root: &Path, session: &str, pid: u32) {
    let dir = root.join(".claude").join("sessions");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("session.json"),
        serde_json::json!({"pid": pid, "sessionId": session, "status": "busy", "updatedAt": 1})
            .to_string(),
    )
    .unwrap();
}

/// The watcher outlives `aim claim` but must not hold its output pipe open.
#[tokio::test]
async fn claim_starts_a_watcher_without_blocking_a_capturing_caller() {
    let h = start_harness().await;
    tokio::task::spawn_blocking(move || {
        let root = h._dir.path();
        let client = h.client_for(&h.mac_key);
        write_session(root, "desk", std::process::id());
        let started = Instant::now();
        let out = watch_command(&h, root)
            .args(["--agent", "claude:desk", "claim", "--repo", "app", "src/*"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        // The watcher polls every 15 seconds, so waiting for it takes longer.
        assert!(started.elapsed() < Duration::from_secs(12));

        wait_until("watcher start", || {
            std::fs::read_dir(root.join("watch")).is_ok_and(|dir| {
                dir.flatten().any(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    name.ends_with(".lock") && !name.ends_with(".state.lock")
                })
            })
        });
        assert_eq!(claims_of(&client, "macbook:claude:desk"), 1);
        let out = watch_command(&h, root)
            .args(["--agent", "claude:desk", "release"])
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(claims_of(&client, "macbook:claude:desk"), 0);
    })
    .await
    .unwrap();
}

/// A headless session is known only by the process that hosts `aim mcp`.
#[cfg(unix)]
#[tokio::test]
async fn mcp_claim_of_a_session_without_a_file_survives_while_the_parent_lives() {
    let h = start_harness().await;
    tokio::task::spawn_blocking(move || {
        let root = h._dir.path();
        let client = h.client_for(&h.mac_key);
        let agent = "macbook:claude:headless";
        let mut mcp = watch_command(&h, root)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = mcp.stdin.take().unwrap();
        let mut stdout = BufReader::new(mcp.stdout.take().unwrap());
        let request = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "aim_claim", "arguments": {
                "agent": "claude:headless", "repo": "app", "paths": ["src/*"]
            }}
        });
        writeln!(stdin, "{request}").unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        assert!(line.contains("headless"), "{line}");

        // Baseline from the claim response itself: the watcher may already have
        // sent its first heartbeat, and the next one is a minute away.
        let reply: serde_json::Value = serde_json::from_str(&line).unwrap();
        let text = reply["result"]["content"][0]["text"].as_str().unwrap();
        let text: String = text.split_whitespace().collect();
        let first = text
            .split_once("\"owner_seen_ms\":")
            .map(|(_, rest)| {
                let end = rest
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(rest.len());
                rest[..end].parse::<i64>().unwrap()
            })
            .unwrap_or_else(|| panic!("no owner_seen_ms in {line}"));
        wait_until("watcher heartbeat instead of a release", || {
            let claims = client.status().unwrap().claims;
            assert_eq!(claims.len(), 1, "a live session lost its claim");
            claims[0].owner_seen_ms > Some(first)
        });
        assert_eq!(claims_of(&client, agent), 1);
        client
            .release(&aim_proto::wire::ReleaseRequest {
                agent: "claude:headless".into(),
                claim_id: None,
                repo: None,
                max_created_ms: None,
            })
            .unwrap();
        drop(stdin);
        assert!(mcp.wait().unwrap().success());
    })
    .await
    .unwrap();
}

/// One failed look at the session is not enough, two in a row are.
#[tokio::test]
async fn watcher_releases_a_dead_session_only_after_a_second_poll() {
    let h = start_harness().await;
    tokio::task::spawn_blocking(move || {
        let root = h._dir.path();
        let client = h.client_for(&h.mac_key);
        write_session(root, "gone", 999_999_999);
        let out = watch_command(&h, root)
            .env("AIM_CLAIM_WATCH", "0")
            .args(["--agent", "claude:gone", "claim", "--repo", "app", "src/*"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let watch = root.join("watch");
        aim_fs::ensure_private_dir(&watch).unwrap();
        let name: String = {
            use sha2::{Digest, Sha256};
            Sha256::digest(b"claude:gone")[..16]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        aim_fs::write_private_atomic(
            &watch.join(format!("{name}.json")),
            serde_json::json!({
                "agent": "claude:gone",
                "last_claim_ms": 1,
                "max_expires_ms": i64::MAX / 2,
                "seen_artifact": true
            })
            .to_string()
            .as_bytes(),
            true,
        )
        .unwrap();
        let started = Instant::now();
        let status = watch_command(&h, root)
            .args(["--agent", "claude:gone", "claim-watch", "--poll-secs", "2"])
            .status()
            .unwrap();
        assert!(status.success());
        assert!(started.elapsed() >= Duration::from_secs(2));
        assert_eq!(claims_of(&client, "macbook:claude:gone"), 0);
    })
    .await
    .unwrap();
}
