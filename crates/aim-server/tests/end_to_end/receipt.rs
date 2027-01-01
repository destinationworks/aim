use super::*;

#[tokio::test]
async fn receipt_roundtrip_over_tls_preserves_unread_work_and_requires_a_matched_reply() {
    let h = start_harness().await;
    let binary = aim_binary();
    tokio::task::spawn_blocking(move || {
        let sender = h.client_for(&h.wks_key);
        let receiver = h.client_for(&h.mac_key);
        let root = h._dir.path();
        let mock = compile_mock_cli(root);
        let policy = format!(
            r#"
enabled = true
codex_bin = {mock:?}
pass_env = ["AIM_WAKE_MOCK_LOG"]
[sessions.recipient]
enabled = true
harness = "codex"
backend = "codex_queue"
trusted_sender_hosts = ["workstation"]
allowed_performatives = ["REQUEST_VERIFY"]
allowed_task_categories = ["delivery"]
ack_on_dispatch = true
"#
        );
        aim_fs::write_private_atomic(&root.join("wake.toml"), policy.as_bytes(), false).unwrap();
        let run = || run_wake_peer(&h, &h.mac_key, root);
        assert_eq!(run()["registered"], 1);
        let original = SendRequest {
            agent: "claude:lead".into(),
            to: vec!["macbook:codex:recipient".into()],
            performative: Performative::Query,
            thread: Some("pending-question".into()),
            reply_to: None,
            body: "Confidential synthetic question".into(),
            payload: None,
            idempotency_key: None,
            expires_in_secs: None,
            lease_secs: None,
            task_category: None,
            not_before_ms: None,
        };
        let sent = sender.send(&original).unwrap();
        let inspect = |args: &[&str], code| {
            let out = wake_command(&binary, root)
                .env("AIM_CONFIG", h.isolated_config())
                .env("AIM_URL", h.base_url.as_str())
                .env("AIM_CA_CERT", &h.ca_cert)
                .env("AIM_KEY_FILE", &h.wks_key)
                .args([
                    "--agent",
                    "claude:lead",
                    "receipt",
                    &sent.thread,
                    "--seq",
                    &sent.seq.to_string(),
                    "--to",
                    &original.to[0],
                    "--require-response",
                ])
                .args(args)
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(code),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(!String::from_utf8_lossy(&out.stdout).contains("Confidential"));
            serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
        };
        assert!(inspect(&[], 2)["response"].is_null());
        let first = inspect(&["--notify", "delivery"], 2);
        let notice = first["notice"]["thread"].as_str().unwrap();
        let retry = inspect(&["--notify", "delivery"], 2);
        assert_eq!(retry["notice"]["duplicate"], true);
        let dispatched = run();
        assert_eq!(dispatched["skipped"], 1);
        assert_eq!(dispatched["succeeded"], 0);
        assert_eq!(dispatched["queued"], 1);
        assert_eq!(run()["dispatched"], 0);
        let mock_log = std::fs::read_to_string(root.join("dispatches.jsonl")).unwrap();
        assert_eq!(mock_log.lines().count(), 1);
        assert!(!mock_log.contains("Confidential"));
        let status = || {
            let out = wake_command(&binary, root)
                .args(["wake", "--status", "--policy"])
                .arg(root.join("wake.toml"))
                .arg("--state")
                .arg(root.join("wake-state.json"))
                .output()
                .unwrap();
            assert!(out.status.success());
            serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()["targets"][0].clone()
        };
        let blocked = status();
        assert_eq!(blocked["queued"], 1);
        assert_eq!(blocked["delivered"], 0);
        assert_eq!(blocked["skipped_through"], first["notice"]["seq"]);
        assert!(blocked["pending_ack"].is_null());
        assert_eq!(blocked["acked"], 0);
        let read = || {
            receiver
                .inbox("codex:recipient", None, None, None, None, false)
                .unwrap()
        };
        let inbox = read();
        assert_eq!(inbox.messages.len(), 2);
        let followup = &inbox.messages[1];
        assert_eq!(followup.thread, notice);
        assert_eq!(followup.performative, Performative::RequestVerify);
        assert!(!followup.body.contains("Confidential"));
        let check = ["--receipt-thread", notice];
        assert_eq!(inspect(&check, 2)["receipt_confirmed"], false);
        receiver
            .send(&SendRequest {
                agent: "codex:recipient".into(),
                to: vec!["workstation:claude:lead".into()],
                thread: Some(notice.into()),
                reply_to: Some(followup.seq),
                performative: Performative::Result,
                body: format!("SEEN {}", sent.seq),
                ..original.clone()
            })
            .unwrap();
        let confirmed = inspect(&check, 0);
        assert_eq!(confirmed["receipt_confirmed"], true);
        assert!(confirmed["response"].is_null());
        assert_eq!(sender.thread(&sent.thread).unwrap().messages.len(), 1);
        assert_eq!(read().read_position, 0);
        let reply = receiver
            .send(&SendRequest {
                agent: "codex:recipient".into(),
                to: vec!["workstation:claude:lead".into()],
                thread: Some(sent.thread.clone()),
                reply_to: Some(sent.seq),
                performative: Performative::Reply,
                body: "Synthetic reply".into(),
                ..original.clone()
            })
            .unwrap();
        let answered = inspect(&["--notify", "delivery"], 0);
        assert_eq!(answered["response"]["seq"], reply.seq);
        assert_eq!(answered["notice"], "already_responded");
        assert_eq!(read().messages.len(), 2);
        receiver
            .ack(&AckRequest {
                agent: "codex:recipient".into(),
                read_to: sent.seq,
                passive: false,
            })
            .unwrap();
        // Neither the receipt nor an earlier owner ACK authorizes a queue ACK.
        assert_eq!(run()["dispatched"], 0);
        assert_eq!(run()["dispatched"], 0);
        assert_eq!(read().read_position, sent.seq);
        assert_eq!(status()["skipped_through"], followup.seq);
        receiver
            .ack(&AckRequest {
                agent: "codex:recipient".into(),
                read_to: followup.seq,
                passive: false,
            })
            .unwrap();
        assert_eq!(run()["dispatched"], 0);
        assert_eq!(read().read_position, followup.seq);
        let resumed = status();
        assert!(resumed["skipped_through"].is_null());
        assert!(resumed["pending_ack"].is_null());
        assert_eq!(resumed["acked"], followup.seq);
    })
    .await
    .unwrap();
}
