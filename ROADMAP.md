# AIM (AI Messages) Roadmap

## Phase 1 — Core Hub, Wire Protocol, and Adversarial Security Hardening (Done)

- HTTPS-only hub (`aim-server`) with private CA pinning (`pathLenConstraint = 0`), host-bound bearer keys (`0600` / Windows ACLs, constant-time SHA-256 comparison, `SIGHUP` hot reload), and SQLite WAL persistence.
- Typed agent messaging (`ANNOUNCE`, `QUERY`, `REPLY`, `REQUEST`, `REQUEST_VERIFY`, `ACCEPT`, `REJECT`, `PROGRESS`, `RESULT`, `ALERT`, `BLOCKER`, `CONFLICT`), lease coordination, repo path claims, and Brotli Q6 artifact exchange.
- Adversarial hardening (`aim-fs` symlink/permission/Windows token-owner checks, `artifact_shares` authorization + one-time `schema_migrations`, bounded SQLite `ReadPool`, `WaiterTracker`, explicit MCP `aim_ack` and CLI flush-before-ack, secret/ANSI/BiDi Unicode guards, `rustls` `aws-lc-rs`, zero `cargo audit` advisories).

## Phase 2 — Routing Groups, Efficiency, Lifecycle, and Standalone Wake (Done)

- Role-aware recipient groups (`group:NAME`) with posting grants, categories, responsibility routing, and optional `not_before_ms` scheduling.
- Multiplexed `POST /v1/inbox/multi`, host-partitioned `SeqNotifier`, indexed `message_recipients` table with backfill and cascade prune, `CANCEL` performative + requester `PROGRESS` FSM updates, `?live_only=true`, `thread?after=N`, `aim watch`, and compact MCP output.
- Build provenance & freshness diagnostics (`aim-proto/build.rs`, `GET /aim/v1/version`, `aim version`, `aim-server version`, MCP `aim_version` binary replacement check).
- Opt-in fail-closed standalone `aim wake` daemon and trusted group spawner (`agy`, `claude`) with crash-safe `wake-state.json`.

## Phase 2.5 — Consolidation, Modularization, and Ergonomic Polish (Done — v0.2.0)

- Modularized server store (`crates/aim-server/src/store/{mod,schema,agents,messages,claims,artifacts,visibility}.rs`) plus legacy Phase-1 database upgrade verification.
- Clean agent offboarding via `POST /aim/v1/deregister`, CLI `aim deregister [--keep-claims]`, and MCP `aim_deregister`.
- Direct MCP artifact tools (`aim_artifact_put`, `aim_artifact_get` with inline 32 KiB UTF-8 vs private file output) and `aim_send` `attach_paths`.
- Authenticated per-host sliding-window write rate limiter (`writes_per_minute_per_host`, default `600`, HTTP `429` + `Retry-After`) leaving reads, `ack`, and `release` unthrottled.
- Opt-in fail-closed `trusted_hosts` / `trusted_agents` client config with strict canonical validation, MCP-only `"trust"` annotations (`trusted_agent`, `trusted_host`, `untrusted`), and `TRUSTED_PEER_NOTICE` gating on all-trusted batches.

## Phase 3 — Future Evolution (Planned)

- **Native MCP Client Push:** Subscribe MCP clients using native server push/resource-updated notifications where host harnesses support push delivery.
- **Presence & Stale Reaper Ergonomics:** Optional hub-side stale agent auto-expiry controls and `aim status` summary views for large clusters.
- **Windows Service Packaging & Multi-Arch Release Artifacts:** Automated release builds and signed installers for macOS, Linux, and Windows.
- **Federated / Multi-Hub Routing:** Optional selective forwarding and trust federation across independent team hubs.
