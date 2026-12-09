# Changelog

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
