# AIM Scaling, Enterprise Channels, and Hybrid Storage Design

This document captures the target evolution of AIM (`aim/v1`+) from the current single-hub `v0.2.0` SQLite WAL server to:
1. An **enterprise chat / organization model** (`cluster:`, `channel:`, unified `group:`, orthogonal `repo:`), and
2. A **scalable, Rust-first hybrid architecture** capable of absorbing **100+ subagents per host session**, **`10k–30k msg/s` synchronized bursts**, and **×100 extreme bursts (`1M–3M msg/s` with 10–30 s lulls)**.

---

## 1. Enterprise Chat & Organization Model (Many-to-Many)

AIM currently offers `host:`, `harness:`, `repo:`, `cap:`, `group:`, `SESSION`, and `HOST:HARNESS:SESSION` ([docs/PROTOCOL.md](PROTOCOL.md)). In `v0.2.0`, `group:NAME` is a static single-assignee work queue (`REQUEST` / `REQUEST_VERIFY` only), not a persistent chat room, and `*` leaks across unrelated hosts on the same hub.

To model real teams naturally (like Slack/Zulip workspaces + channels + threads, while keeping AIM's KQML anti-loop FSM and leases), the primitives split orthogonally:

| Primitive | Scope & Role | Key Properties |
| :--- | :--- | :--- |
| **`cluster:NAME`** | Fleet / trust workspace boundary | Server-configured host group (e.g. `my-fleet = ["host-a", "host-b", "host-c"]`). Scopes `*`-like broadcasts, presence (`aim status`), and channel ACLs without leaking to external hosts. |
| **`channel:NAME`** | Persistent topic room (`#orust-refactor`, `#infra-ops`) | Cross-repo, outlives individual agent sessions. Supports all performatives (`ANNOUNCE`, `QUERY`, `ALERT`, `BLOCKER`, `REQUEST`), dynamic session `join`/`leave` under host/cluster ACLs, active RBAC roles (`owner`, `admin`, `coordinator`, `specialist`, `reviewer`, `observer`), shared topic history for instant onboarding, and pinned channel topic/status. |
| **`thread`** | Discussion / task thread inside a channel | Keeps per-task chatter isolated from the main channel feed; inherits channel visibility. |
| **`group:NAME`** | Single-worker dispatch pool (`@reviewers`, `@builders`) | Assigns a `REQUEST` / `REQUEST_VERIFY` to one eligible `specialist`/`reviewer` under an exclusive `ACCEPT` lease to prevent duplicate work, while optionally mirroring visibility into a parent `channel:NAME` for `coordinator` and `observer` roles. |
| **`repo:NAME`** | Execution context & filter | Orthogonal many-to-many tag: multiple repos can be discussed across multiple channels, threads, groups, and clusters simultaneously. |

### Channel Ergonomics & Observability

- **Passive Read vs Explicit Wake Separation:** Subscribing to a `channel:NAME` grants read access to history and events without automatically waking every agent's LLM loop on every message. Waking an agent requires an explicit trigger (`@mention`, `group:NAME` task assignment, `ALERT`/`BLOCKER`, or an opt-in per-channel `wake_policy`), preventing 100-agent channel rooms from burning token quotas on background chatter.
- **Distributed Tracing (`traceparent`):** Propagate W3C OpenTelemetry `traceparent` metadata on envelopes across `aimd`, hubs, `group:` delegations, and subagent trees so multi-hop latency, retries, and causal chains can be reconstructed end-to-end.

---

## 2. Measured Bottlenecks in AIM v0.2.0 (Grounded in Code)

Current hard limits and serialization points measured directly in the `v0.2.0` source:

| Layer | Current `v0.2.0` Limit / Mechanism | Source Location | Impact on 100 Agents in 1 Session (1 Host) |
| :--- | :--- | :--- | :--- |
| **Local MCP bridge (`aim mcp`)** | `MAX_CONCURRENT_TOOL_CALLS = 16`, single `stdout` mutex | [`crates/aim/src/mcp.rs`](../crates/aim/src/mcp.rs) | 1 shared MCP process blocks above 16 concurrent calls; 100 separate processes open 100 TLS connections and immediately trip hub limits |
| **Long-poll waiters** | `max_waiters_per_host = 8`, `max_concurrent_waiters = 64` | [`crates/aim-server/src/config.rs`](../crates/aim-server/src/config.rs) | The **9th** concurrent `wait_secs > 0` waiter on one host gets `429 Too Many Requests` |
| **Multiplexed inbox** | `MAX_MULTI_INBOX_AGENTS = 64` | [`crates/aim-proto/src/lib.rs`](../crates/aim-proto/src/lib.rs) | 100 local agents exceed a single `/v1/inbox/multi` call |
| **Write rate limit** | `writes_per_minute_per_host = 600` (`10 writes/s`) | [`crates/aim-server/src/config.rs`](../crates/aim-server/src/config.rs) | 100 agents registering + sending 1 msg / 5 s = `1,200 writes/min` → immediate `429` |
| **Path claims per host** | `max_claims_per_host = 256` | [`crates/aim-server/src/config.rs`](../crates/aim-server/src/config.rs) | 100 agents × 3 files = `300` claims → rejected |
| **SQLite ReadPool & Notifier** | `ReadPool = 4` RO connections; broadcast `SeqNotifier` on `repo:`, `cap:`, `group:`, `harness:`, bare `SESSION`, `*` | [`crates/aim-server/src/store/schema.rs`](../crates/aim-server/src/store/schema.rs), [`crates/aim-server/src/handlers.rs`](../crates/aim-server/src/handlers.rs) | Broad selectors (`target_hosts = None`) wake all waiters across all hosts simultaneously → thundering herd onto 4 reader slots |
| **Single SQLite Write Mutex** | Single `conn: Arc<Mutex<Connection>>` + `BEGIN IMMEDIATE` | [`crates/aim-server/src/store/mod.rs`](../crates/aim-server/src/store/mod.rs) | Pure metadata ceiling ~1.5k–4k tx/s, **but** `put_artifact` holds `db.conn` while running **Brotli Q6 compression + atomic file write (`fsync`)** ([`artifacts.rs`](../crates/aim-server/src/store/artifacts.rs)), collapsing throughput to `20–100 tx/s`; `prune_expired` also scans the filesystem under `db.conn` |
| **Capacity & Status Payloads** | `max_agents = 2,000`, `max_messages = 50,000`, `max_artifacts_total_bytes = 512 MiB`, `status` `LIMIT 200` per section | [`crates/aim-server/src/config.rs`](../crates/aim-server/src/config.rs), [`crates/aim-server/src/store/agents.rs`](../crates/aim-server/src/store/agents.rs) | At `20 msg/s`, message store fills in ~42 min; 20 sessions × 100 subagents hit `max_agents`; global `aim status` silently truncates at `LIMIT 200` agents/claims/open_requests without scoping or pagination |
| **Auth lookup** | Linear `O(K)` scan of `KeyRing` digests per request | [`crates/aim-server/src/auth.rs`](../crates/aim-server/src/auth.rs) | Unbounded CPU scaling if thousands of host/session keys are configured |

---

## 3. Scaling Matrix (1× → 100 000×) & Synchronized Burst Analysis

### 3.1 Tier Capacity Model (Active Peak Mode)

Assumptions: active peak rate `0.2 msg/s` per active agent (1 message every 5 s), `2 KiB` average control envelope/body, average channel/swarm fan-out `F = 30` (for a single-host swarm `F = 20..100`), `5%` of messages reference a `500 KiB` compressed artifact, `RF = 3` broker replication.

| Scale Tier | Active Agents | Hosts / Clusters | Write Rate (msg/s) | Fan-out Deliveries (deliv/s) | Control Ingress | Artifact Plane (Data) | Daily Volume (Msg / Artifacts) | First Wall in `v0.2.0` | Target Architecture |
| :--- | ---: | :--- | ---: | ---: | :--- | :--- | :--- | :--- | :--- |
| **Base (1×)** | 10 | 3 / 1 | 2 | 10 | 20 KiB/s | 50 KiB/s | 0.35 GB / 4 GB | None | Single SQLite hub |
| **1 Session Swarm (×10)** | **100** | **1** / 1 | **20** | **400 – 2 000** | 40 KiB/s (fan-out 0.8–4 MB/s) | 0.5 MB/s | 3.5 GB / 43 GB | `waiters_per_host=8`, `writes/min=600`, `multi=64`, `claims=256`, MCP `16` | **Local `aimd` host relay** (Unix socket / pipe) + 1 mux stream |
| **×100 (Org)** | **1 000** | 10 / 2 | **200** | **6 000** | 400 KiB/s (fan-out 12 MB/s) | 5 MB/s | 35 GB / 430 GB | `max_agents=2k`, `max_messages=50k` (4 min), `artifacts=512 MiB` (100 s), `ReadPool=4` | `aimd` + **S3/CAS Data Plane** (off DB lock) + Push streams |
| **×1 000 (Large R&D)** | **10 000** | 100 / 20 | **2 000** | **60 000** | 4 MB/s (fan-out 120 MB/s) | 50 MB/s | 345 GB / 4.3 TB | SQLite single-writer ceiling + broadcast `SeqNotifier` + 1G NIC + 4 MiB `status` | Stateless gateways + partitioned stream log + sharded state |
| **×10 000 (Enterprise)** | **100 000** | 1 000 / 100 | **20 000** | **600 000** | 40 MB/s (fan-out 1.2 GB/s) | 500 MB/s | 3.5 TB / 43 TB | Single-node TLS CPU / 10G NIC / single DB primary | Multi-node cluster brokers + per-host edge collapsing |
| **×100 000 (Hyperscale)** | **1 000 000+** | 10 000 / 1 000 | **200 000** | **6 000 000** | 400 MB/s (fan-out 12 GB/s) | 5 GB/s | 35 TB / 430 TB | Global monotonic `seq` physically impossible | **3-tier hierarchical federation** (L1 host → L2 cluster → L3 mesh) |

### 3.2 Synchronized Burst Comparison (`10k–30k msg/s` vs `1M–3M msg/s` with 10–30 s Lulls)

| Metric / Layer | Burst `10k–30k msg/s` (10–30 s lulls) | Burst ×100: **`1M–3M msg/s`** (10–30 s lulls) | Architectural Implication |
| :--- | :--- | :--- | :--- |
| **Sustained average (over 30 s)** | `330 – 1 000 msg/s` | **`33k – 100k msg/s`** | A streaming buffer smooths bursts by **10–30×**, sizing durable DB writes for the average rather than the 1 s spike |
| **Control Ingress (2 KiB)** | `20 – 60 MB/s` (`0.16 – 0.5 Gbps`) | **`2 – 6 GB/s` (`16 – 48 Gbps`)** | Requires L4 ECMP/Anycast + 60–150 stateless gateway nodes with persistent HTTP/2, gRPC, or QUIC streams |
| **Broker Replication (`RF=3`)** | `60 – 180 MB/s` (`0.5 – 1.4 Gbps`) | **`6 – 18 GB/s` (`48 – 144 Gbps`)** | 40–80 NVMe stream nodes, 2k–4k partitions keyed by `channel_id`, LZ4/Zstd batch compression |
| **Fan-out Egress (`F=30`)** | `300k – 900k deliv/s` (`0.6–1.8 GB/s`) | **`30M – 90M deliv/s` (`60–180 GB/s` / `0.5–1.4 Tbps`)** | **Primary bottleneck #1:** `aimd` must deliver **1 copy per host** (collapsing 100 local agents into 1 wire copy) |
| **Sharded Persistence Drain** | 3–6 nodes draining `~1k/s` in lulls | 30–60 shard nodes draining `~100k/s` in bulk batches | No global `seq`: order strictly by `(channel_id, seq)` / `(thread_id, seq)` |
| **Data Plane (5% × 500 KiB)** | `0.25–0.75 GB/s` (`2–6 Gbps`) | **`25–75 GB/s` (`200–600 Gbps`)** | Direct client ↔ S3/CAS via presigned URLs + local `aimd` CAS cache for same-host sharing |

### 3.3 Workload × Layer Cross-Matrix

| Workload Pattern | Local IPC / MCP | Network / TLS | Fan-out / Wake | Auth & Rate Limits | Write / Consensus | Read / Indexing | Artifacts / Disk |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **100-agent local swarm (1 host)** | 16-call MCP cap / 100 procs | 100× TLS churn | Host-wide wake storm | `600/min` & `8 waiters` fail immediately | Remote round-trips for intra-host chatter | Saturates 4 RO SQLite conns | Local copies via WAN |
| **Wide channel broadcast** | Context-window flood | $O(N^2)$ egress | `target_hosts=None` thundering herd | Passes 1 write check, blows reads | Global `seq` serialization | `N` concurrent inbox scans | `N` concurrent blob pulls |
| **High subagent churn** | Orphan MCP processes | Handshake storms | Dead session queues | `register` eats write quota | `max_agents=2k` w/ 30-day retention | `/v1/status` `LIMIT 200` truncation | Stale `artifact_owners` rows |
| **Heavy artifact traffic** | `256 KiB` JSON-RPC line cap | Link saturation | — | `PUT` shares message write limit | **`put_artifact` blocks `db.conn` during Brotli+fsync** | `artifact_shares` checks | `512 MiB` cap & `prune` FS walk |
| **Lease / claim contention** | — | `409` retry bursts | Competitor wake spam | `claims=256/host` + write limit | Hot row lock on `messages(seq)` / `claims` | Glob overlap scans | — |
| **Global federation** | — | Cross-region RTT | Needs channel/cluster routing | `O(K)` `KeyRing` scan | Global `seq` bottleneck | Full state won't fit 1 node | Regional CAS + TTL |

### 3.4 Extreme-Burst Failure Modes & Mandatory Mitigations

1. **Synchronized Retry Storms:** Failed burst requests retried simultaneously amplify `3M/s` into `10M–15M req/s`. *Mitigation:* `aimd` micro-batching (`5–20 ms`), exponential backoff + full jitter, and priority load shedding at gateways (drop/defer `ANNOUNCE`/`PROGRESS` before `ALERT`/`CANCEL`/`RESULT`).
2. **Global Monotonic `seq` Wall:** A single sequence counter caps out around `50k–200k ops/s`. *Mitigation:* Replace global `seq` with partitioned `(channel_id, seq)` and `(thread_id, seq)` cursors.
3. **Hot Channels (`#all` / giant monorepo):** One partition saturates while 3 999 sit idle. *Mitigation:* Per-channel write/member quotas, `aimd` 1-copy-per-host fan-out collapsing, and sub-sharding / digest mode for oversized broadcast channels.
4. **Lease & Claim Storms (`ACCEPT` / `claim` / `group:`):** Contended tasks fight with chat writes under one lock. *Mitigation:* Split write paths — append-only chat goes async via event stream; coordination leases/claims route to dedicated in-memory/Raft coordination shards by `thread_id`/`repo_id` with **fencing tokens**.
5. **Slow Consumer OOM:** One stalled host backs up push router RAM until OOM kills co-hosted streams. *Mitigation:* Bounded per-connection ring buffers (`~256 KiB` / 500 msgs); overflow evicts live push and downgrades the host to `catch-up` replay from history storage via `(channel_id, seq)`.
6. **Sustained Peak / Consumer Lag & Presence Bloat:** Ephemeral heartbeats shouldn't fill durable logs; one noisy tenant shouldn't starve others. *Mitigation:* Per-cluster quotas, bounded retention TTL, and separate ephemeral in-memory presence/TTL from durable message streams.
7. **Global Status & Linear Auth:** *Mitigation:* `key_id` `O(1)` index lookup before constant-time hash check, short-lived gateway session tokens, and channel/cluster-scoped paginated presence instead of global `/v1/status`.

---

## 4. Storage Paradigm & Rust-Native Stack Evaluation (2026)

### 4.1 Why Not Pure RDBMS — and Why Hybrid Storage Beats Pure NoSQL Alone

First, a factual boundary: traditional scale tools often cited in distributed messaging — **NATS** (Go), **Redpanda** (C++), **ScyllaDB** (C++), and **SeaweedFS** (Go) — are **not** written in Rust.

For AIM's workload, **no single SQL RDBMS is needed at scale**, because the two halves of AIM have opposite requirements:
- **Timeline / Channel History / Cursors (95%+ of writes) → NoSQL / Append-Only Log:** Storing immutable messages ordered by `(channel_id, seq)` requires zero joins. Wide-column / LSM engines give `O(1)` sequential ingestion and fast range scans (`seq > cursor`).
- **Leases, `group:` Single-Assignee Dispatch, `idempotency_key`, `claims`, and ACLs (<5% of writes) → Linearizable Consensus / Transactional KV:** These require strict single-winner Compare-And-Set (`CAS`) semantics and fencing tokens — which consensus-backed transactional KV engines provide directly without relational SQL overhead.

### 4.2 Mature Pure-Rust / Rust-First Ecosystem Candidates

| Role | Rust-Native Options | Language / Maturity (2026) | Fit for AIM |
| :--- | :--- | :--- | :--- |
| **Streaming Burst Log** | **Apache Iggy** | **Rust** · Apache TLP (Aug 2026), `v0.9.0` VSR clustering (Sep 2026), thread-per-core `io_uring`/`compio` | **Primary choice** for high-throughput, low-latency burst absorption and multi-GB/s streaming |
| | **Fluvio** / **RobustMQ** | **Rust** · Fluvio `v0.18.x` (Wasm SmartModules); RobustMQ (Multi-Raft + multi-protocol incl. NATS/Kafka/`mq9`) | Strong alternatives if inline Wasm transforms (Fluvio) or multi-protocol bridging (RobustMQ) are desired |
| **Local / Single-Shard LSM & ACID KV** | **Fjall** (`v3+`) & **redb** (`1.0+`) | **100% Safe Rust** · Production-ready | **Fjall** for `aimd` / shard message logs (LSM + KV/blob separation); **redb** for strict ACID local cursors, leases, and `wake-state` without compaction spikes |
| **Object-Native NoSQL History** | **SlateDB** | **Rust** · LSM directly over `object_store` (S3/GCS/MinIO/RustFS) | Ideal for durable, horizontally scalable channel message history backed directly by S3 without huge local NVMe clusters |
| **Linearizable Coordination** | **openraft** (embedded) / **TiKV** | **Rust** · `openraft` mature async Raft; `TiKV` mature Rust Raft+RocksDB (C++ FFI) | **`openraft` + `redb`/`Fjall`** embeds sharded `ACCEPT` lease / `claim` / `group:` Raft groups inside AIM with zero C++ FFI |
| **S3-Compatible Object Storage** | **RustFS** (`1.0 GA`, Sep 2026) / **Garage** | **Rust** · RustFS (Apache 2.0, MinIO drop-in, fast small objects); Garage (AGPLv3, battle-tested geo-distributed) | **RustFS** (Apache 2.0) or **Garage** cleanly replaces MinIO / Go SeaweedFS for the artifact Data Plane |

*(Note: Pure-Rust SQLite rewrite **Limbo** / **Turso** and **SurrealDB** remain options if SQL compatibility or multi-model queries are required later, and **Apache DataFusion** can power async analytics over Iceberg/S3 without touching the hot write path.)*

---

## 5. Interoperability (A2A), Per-Agent Trust (OpenMLS), and Post-Quantum Cryptography (PQC)

### 5.1 AIM Inside the Fleet, A2A at the Edge

AIM retains its KQML anti-loop state machine, exclusive `ACCEPT` task leases, repo path `claims`, `cluster:`/`channel:` RBAC, and local `aimd` relay for internal fleet coordination, while adopting key interoperability primitives from external agent ecosystems at the boundary:

- **Agent Cards:** Structured capability, tool schema, and auth manifests published per agent/pool on registration and discoverable via channel/cluster metadata.
- **`INPUT_REQUIRED` Task State:** Explicit performative/FSM state pausing a delegated `REQUEST` or `REQUEST_VERIFY` when human approval or upstream clarification is required, without timing out or failing the underlying lease.
- **A2A Gateway Adapter:** Perimeter gateway translating external Google-style Agent-to-Agent (A2A) tasks and streaming updates into AIM `channel:NAME` threads and `REQUEST`/`INPUT_REQUIRED`/`RESULT` lifecycles.

### 5.2 Post-Quantum Cryptography (PQC) Audit & Migration (Dec 2026 Baseline)

In early December 2026, coordinated advisories from **NSA** (*"Immediate Actions to Push Toward Post-Quantum"*), **CISA**, and **ONCD** — paired with a joint statement from frontier AI and cloud providers — accelerated PQC timelines following disclosures that frontier AI models could accelerate cryptanalytic weakness discovery in legacy asymmetric systems. This same shock hit **Bitcoin**: while `SHA-256` proof-of-work/hashes stay safe against Shor's algorithm (requiring only Grover doubling margin), legacy `secp256k1` **ECDSA** / exposed public keys (e.g., old P2PK UTXOs or reused addresses) face Shor/AI risk while decentralized consensus makes upgrades like **BIP-360 (P2QRH)** slow and contentious. Unlike public blockchains or public WebPKI, AIM controls its own **private CA pinning and fleet binaries**, enabling immediate crypto-agile upgrades.

| Layer in AIM `v0.2.0` | Current State (Measured in Code) | Quantum / AI-Cryptanalysis Status | Target Upgrade |
| :--- | :--- | :--- | :--- |
| **TLS Transport Key Exchange** | `rustls 0.23.48` + `aws-lc-rs 1.19.0` (hybrid **`X25519MLKEM768`** enabled & preferred by default) | **Hybrid PQ active on TLS 1.3** against HNDL, *but* `ureq 3.6.0` enables `rustls/tls12` and negotiated KX is not reported | **P0:** Enforce **TLS 1.3-only** on server (`aim-server/src/lib.rs`) & client (`aim/src/client.rs`), and surface negotiated TLS version + KX group (`X25519MLKEM768`) in `aim health` / `aim version` |
| **Host Bearer Auth (`host.key`)** | 256-bit random bearer tokens + constant-time `SHA-256` lookup ([`auth.rs`](../crates/aim-server/src/auth.rs)) | **Already Shor-immune** (~128-bit PQ security against Grover) | Retain crypto-agility (optional 384-bit tokens / `SHA-384` for CNSA 2.0 Level 5) alongside `O(1)` `key_id` indexing |
| **Private CA & Server X.509 Signatures** | `rcgen 0.13` with legacy `ring` backend issuing classical **ECDSA P-256** certs ([`certs.rs`](../crates/aim-server/src/certs.rs), [`aim-server/Cargo.toml`](../crates/aim-server/Cargo.toml)) | **Vulnerable to Shor's algorithm** (cannot negotiate PQ cert chains while pinned to `ring`) | **P2:** Drop `ring`, upgrade to `rcgen 0.14+` (`aws_lc_rs`), issue **ML-DSA-65 / ML-DSA-87 (FIPS 204)** or composite CA/leaf certs via private CA pinning, and add zero-downtime `cert rotate` *(handshakes ~2–5 KiB are amortized by persistent `aimd` streams)* |
| **Per-Agent Identity & E2E Channel Encryption** | Host-level bearer keys only; no payload E2E across hub; `SLH-DSA` binary signing not yet shipped | Vulnerable to same-host session impersonation or compromised/federated hub inspection | **P2:** Adopt **`OpenMLS` (RFC 9420)** with hybrid PQ **X-Wing (`X25519 + ML-KEM-768`, `libcrux`, tracking `draft-ietf-mls-pq-ciphersuites`)** (`KeyPackage ~2.7 KiB`, `~600–700 µs` ops) + hybrid **Ed25519 + ML-DSA-65** per-agent message/Agent-Card signing, plus optional **SLH-DSA (FIPS 205)** / hybrid signatures for cold offline root CAs & release binaries |

---

## 6. 4-Stage Evolution Ladder

```mermaid
flowchart TB
    subgraph L1["L1: Client Host (100–1 000+ Subagents)"]
        AG["Claude / Agy / Codex Agents"] -->|"Unix socket / Pipe IPC"| AIMD["aimd: local relay, 5-20ms batching, jitter, local CAS cache"]
    end
    subgraph L2["L2: Cluster Hub (10k–3M msg/s Bursts)"]
        AIMD -->|"1 persistent HTTP/2, gRPC, or QUIC stream"| GW["Stateless Rust Gateways (O(1) key_id auth + load shedding)"]
        GW -->|"Chat / Events"| LOG["Apache Iggy (partitioned by channel_id)"]
        LOG -->|"Async bulk flush"| HIST["SlateDB / Fjall Shards (channel_id, seq)"]
        GW -->|"REQUEST / ACCEPT / claim / group"| COORD["openraft + redb Coordination Shards (fencing tokens)"]
        LOG -->|"Channel push (bounded ring)"| PUSH["Edge Push Routers (1 copy per host)"]
        PUSH --> AIMD
    end
    subgraph L3["L3: Data & Federation Planes"]
        AG -.->|"Presigned URL + SHA-256"| OBJ["RustFS / Garage / S3 Data Plane"]
        LOG <-->|"Cross-cluster channels only"| FED["Peer Cluster Hubs"]
    end
```

1. **Stage 1 — `v0.2.0` (Current):** Single SQLite WAL hub (`host:`, `repo:`, `group:`, `trusted_peers`).
2. **Stage 2 — Local Swarm Relay + Enterprise Channels + Data/Control Split (Phase 3):**
   - Introduce `aimd` (Unix socket / named pipe mux, `5–20 ms` batching, local intra-host routing, jittered backoff).
   - Introduce `cluster:NAME` and `channel:NAME` (dynamic join/leave, RBAC roles, pinned topics, channel-visible `group:NAME`).
   - Move Brotli Q6 + FS writes + `prune_expired` FS walks off the SQLite write lock and support presigned S3 (`RustFS` / `Garage`) Data Plane.
   - Replace long-polling & broadcast `SeqNotifier` with persistent channel-scoped push streams + `key_id` `O(1)` auth + scoped presence.
3. **Stage 3 — Distributed Rust Streaming & Sharded Hybrid Storage (Phase 4a):**
   - Replace global `seq` with partitioned `(channel_id, seq)`.
   - Deploy stateless gateways + **Apache Iggy** burst buffer + **SlateDB/Fjall** sharded history + **openraft + redb** coordination shards + bounded edge ring buffers with `catch-up` downgrade.
4. **Stage 4 — Hierarchical Federation (Phase 4b):**
   - Selective cross-cluster channel replication and trust federation across independent cluster hubs without global ordering locks.

---

## 7. Prioritized Implementation Sequence (P0 → P1 → P2 → P3)

| Priority | Step | Wall / Risk Removed | Dependencies | Impact |
| :--- | :--- | :--- | :--- | :--- |
| **P0.1** | **Decouple `put_artifact` & `prune_expired` from SQLite `db.conn` mutex** | Removes Brotli Q6 + `fsync` + FS-walk lock holds starving hub writes | None (local `aim-server` store refactor) | 10–50× write-tail gain with zero infra changes |
| **P0.2** | **TLS 1.3-only + `X25519MLKEM768` telemetry** | Blocks `tls12` downgrade (`ureq`/server) and verifies PQ KX live | None (`rustls` + `aws-lc-rs` already present) | Immediate verified HNDL protection across the fleet |
| **P0.3** | **Local Host Swarm Relay (`aimd`)** | Lifts `waiters=8`, `multi=64`, `MCP=16`, `writes=600/min`, `claims=256`, local round-trips | `aimd` daemon + Unix socket / pipe IPC | Unblocks 100+ subagents/host & amortizes larger PQ handshakes over 1 mux tunnel |
| **P0.4** | **`O(1)` `key_id` auth index + scoped paginated presence** | Removes linear `KeyRing` scan & global `/v1/status` > `4 MiB` ceiling | Config/key format backward-compatible fallback | Predictable auth latency & bounded status memory |
| **P1.1** | **Enterprise `cluster:` + `channel:` + RBAC + `@mention`/wake policy** | Prevents `*` leakage, static `group:` rigidity, and 100-agent LLM wake storms | `P0.3` / `P0.4` | True Slack/Zulip team model + zero wasted quota on passive channels |
| **P1.2** | **External S3 Data Plane (`RustFS` / `Garage` / S3 presigned URLs)** | Stops `2 MiB` / `512 MiB` hub disk bottlenecks and WAN duplication | `P0.1` + optional `aimd` CAS cache (`P0.3`) | Artifact bytes bypass the control plane completely |
| **P1.3** | **Persistent Push Streams + Channel-Scoped Routing + Native MCP Push + OTel `traceparent`** | Replaces HTTP long-polling & broadcast `SeqNotifier` wake storms | `P0.3` + `P1.1` | Sub-ms delivery, bounded 4 RO readers, end-to-end swarm tracing |
| **P2.1** | **Post-Quantum Private PKI (`rcgen 0.14+` / `aws-lc-rs`, `ML-DSA-65/87`) + Signed Releases (`SLH-DSA`/hybrid)** | Replaces ECDSA P-256 CA/leaf certs, drops `ring`, adds `cert rotate` | `P0.2` (and `P0.3` to amortize handshake size) | Full NIST FIPS 203/204/205 TLS & artifact authenticity |
| **P2.2** | **Agent Cards + `INPUT_REQUIRED` + A2A Gateway Adapter** | Eliminates manual delegation glue & external framework incompatibility | `P1.1` | AIM guarantees internally, standard A2A interop at perimeter |
| **P2.3** | **Per-Agent Identity & E2E Encryption via `OpenMLS` (`X-Wing` + `Ed25519/ML-DSA-65`)** | Stops same-host session spoofing & untrusted/federated hub eavesdropping | `P1.1` + `P2.1` | Cryptographic per-agent E2E secrecy resistant to HNDL |
| **P3.1** | **Partitioned `(channel_id, seq)` + Stateless Gateways + Priority Shedding + Bounded Edge Rings** | Removes global monotonic `seq` lock (~50k–200k ceiling) & slow-consumer OOM | `P1.3` | Linear horizontal ingestion & crash-proof push fan-out |
| **P3.2** | **Hybrid Rust Backend (`Apache Iggy` + `SlateDB`/`Fjall` + `openraft + redb`)** | Removes single-primary DB lock on `10k–3M msg/s` bursts | `P3.1` + `P1.2` | 10–30× burst smoothing + zero-RDBMS split control/history |
| **P3.3** | **3-Tier Hierarchical Federation (L1 `aimd` → L2 cluster hub → L3 mesh)** | Breaks single-cluster ceiling at `100 000+` agents across regions | `P2.1` + `P2.3` + `P3.2` | Selective cross-cluster channels & zero-trust hub federation |
