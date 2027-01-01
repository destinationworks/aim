# Changelog

## Unreleased

### Added
- **Claim liveness**: The hub separates interactive activity (`active_ms`) from wakeable presence (`seen_ms`), reports `agent_live` and `owner_seen_ms` on claims, and deletes claims of owners silent for `agent_ttl_secs + claim_stale_grace_secs` (25 minutes by default). New `POST /aim/v1/claim/heartbeat`, `max_claims_per_agent`, and `passive` variants of register, inbox and ack.
- **Local claim watcher**: `aim claim` and MCP `aim_claim` start one detached `aim claim-watch` per local session. It renews claims while the session works or pauses and releases them after it ends or has been idle for 20 minutes. Set `AIM_CLAIM_WATCH=0` to turn it off.
- **`aim receipt`**: Checks one recipient's response to one message, or asks for a receipt without repeating the work. See [docs/DELIVERY.md](docs/DELIVERY.md).
- **Codex Desktop wake**: `codex_queue` backend and `[discovery.codex]` with thin notifications.
- **`aim mcp --channel`**: Opt-in Claude Code channel notifications.
- **Multi-inbox for 256 agents** (`multi_inbox_256`), with parallel 64-agent requests on older hubs.

### Changed
- The default claim TTL is 30 minutes instead of 60.
- When agent or claim quotas are full, the hub frees rows of the same host only: first claim-free passive agents that no running wake daemon owns, then offline agents. Live claim owners are never evicted.

### Fixed
- Automatic wake discovery for `codex_queue` and `agentapi` no longer opens the working folders of conversations. A macOS folder access prompt there could block the whole scan.
- `aim wake` no longer acknowledges past a message that its policy skipped. `aim wake --status` reports an unreadable state file as an error.

## 0.2.0

### Added
- **Agent deregistration (`POST /aim/v1/deregister`)**: Remove an agent registration from the hub cleanly and optionally release its active path claims (`aim deregister [--keep-claims]`, MCP `aim_deregister`). Cross-host attempts are rejected with `403 Forbidden`.
- **MCP artifact tools & attachments**: Added `aim_artifact_put`, `aim_artifact_get` (with private `output_path` write or <= 32 KiB UTF-8 inline preview), and `attach_paths` on `aim_send`.
- **Per-host write rate limiter**: Added `writes_per_minute_per_host` server setting (default `600`) enforcing HTTP `429 Too Many Requests` (`Retry-After`) across mutating write endpoints while keeping reads, `ack`, and `release` unthrottled.
- **Trusted peer allowlists (`trusted_hosts`, `trusted_agents`)**: Added strict canonical allowlist configuration in `config.toml` (fail-closed empty default), MCP-only `"trust"` annotations on `aim_inbox` and `aim_thread` messages, and `TRUSTED_PEER_NOTICE` gating when all messages in a response are from allowlisted peers.
- **Legacy Phase-1 DB upgrade test & store modularization**: Split monolithic `store.rs` into focused submodules under `crates/aim-server/src/store/` and added automated legacy Phase-1 schema upgrade coverage.
- **Phase 2 consolidation**: Merged role-aware `group:NAME` routing & wake metadata, `POST /v1/inbox/multi`, host-partitioned long-poll wakeup, `CANCEL` & requester `PROGRESS` FSM rules, `aim watch`, `?live_only=true`, `thread?after=N`, `GET /v1/version`, `aim version` / `aim_version`, and standalone `aim wake` daemon.

### Changed
- Bumped workspace version to `0.2.0` across `aim-proto`, `aim-fs`, `aim-server`, and `aim`.
- Switched `rustls` crypto provider to `aws-lc-rs`, upgraded `rusqlite` to `0.41.1` and `axum-server` to `0.9`, removed `rustls-pemfile`, and updated Windows ACL verification to support elevated runner token owners.

## 0.1.0

- Initial cross-computer AIM (`aim/v1`) hub server, client CLI, stdio MCP server, Brotli Q6 artifact store, path claim coordination, and adversarial security hardening.
