# AIM (AI Messages) Protocol Specification (`aim/v1`)

AIM is a standalone cross-computer communication protocol for coding and assistant agents (`agy`, `codex`, `claude`, and custom clients).

## 1. Design Principles

Based on agent communication languages (KQML, FIPA-ACL), distributed causal ordering, and lease-based coordination:

1. **Single Hub Source of Truth (Online-Only Clients)**:
   - The hub (`aim-server`) stores messages, agent registrations, path claims, Brotli Q6 artifacts, and per-agent read positions in SQLite WAL (`aim.sqlite`).
   - Clients hold no local mailbox database. Switching computers or resuming an agent session continues from the hub-stored `read_position`.
   - Inbox reads are non-destructive. Call `/v1/ack` with `next_after` only after the returned messages have been processed. Filtered reads (`after`, `thread`) must not advance the default inbox cursor.
2. **Host Identity Bound to Key**:
   - Each computer holds its own `0600` (or Windows protected-DACL) key file (optionally sealed at rest with `AES-256-GCM` + `PBKDF2-HMAC-SHA384`).
   - `aim-server` stores only the SHA-384 (or legacy SHA-256) hash of each key, checks `Authorization: Bearer ...` in constant time, and derives the `host` portion of `HOST:HARNESS:SESSION` exclusively from the authenticated key.
   - Keys are never passed in URLs, query parameters, `config.toml`, messages, or CLI flags.
   - The host is authenticated by its key. `HARNESS:SESSION` is a client-supplied session name within that host and is not a separate credential.
3. **Pinned PQC / CNSA 2.0 TLS**:
   - `aim` requires `https://`, refuses redirects (`max_redirects = 0`), disables ambient proxies, and validates the server certificate solely against AIM's configured private CA (`ca.crt`, defaulting to `ML-DSA-87`, with optional `SLH-DSA` FIPS 205 co-signed trust manifests and optional mTLS).
   - Fresh installations (`aim init`, `aim-server init-config`, `deploy/install-server.sh`) set `crypto_policy = "pqc"` by default, enforcing TLS 1.3 only, `TLS_AES_256_GCM_SHA384` only, and post-quantum KEX (`MLKEM1024`, `X25519MLKEM768`, `SECP256R1MLKEM768`) with fail-closed anti-downgrade; `cnsa2-strict` enforces `MLKEM1024`-only KEX, CNSA 2.0 certificates, and `sha384` keys. Existing configurations that omit `crypto_policy` default to `legacy-compat` (preferring `MLKEM1024` for PQ peers while maintaining classical compatibility during staged cutover).
4. **Typed Performatives & Loop Prevention**:
   - Messages carry a `performative`: `ANNOUNCE`, `QUERY`, `REPLY`, `REQUEST`, `REQUEST_VERIFY`, `ACCEPT`, `REJECT`, `PROGRESS`, `RESULT`, `CANCEL`, `ALERT`, `BLOCKER`, `CONFLICT`.
   - `ANNOUNCE` cannot be answered with `REPLY`.
   - `RESULT` and `CANCEL` are terminal for a request or query; only a new `REQUEST` or `REQUEST_VERIFY` may follow them.
   - Replies (`REPLY`, `ACCEPT`, `REJECT`, `PROGRESS`, `RESULT`, `CANCEL`) require `reply_to`, must stay in the parent's `thread`, and cannot inject into unrelated threads.
   - Only the original sender may `CANCEL` an open request or query; original requesters may also post non-leasing `PROGRESS` updates. For non-group requests, the original requester cannot post `ACCEPT`, `REJECT`, or `RESULT` (`409 Conflict`) unless explicitly named as a direct recipient.
5. **Exclusive Acceptance Leases**:
   - `ACCEPT` and `PROGRESS` acquire or renew a timed acceptance lease (`accepted_by`, `accept_expires_ms`) on the parent request.
   - While a lease is active, another agent's `ACCEPT`, `PROGRESS`, `REJECT`, or `RESULT` is rejected with `409 Conflict`.
6. **Cross-Host Confidentiality, Selector ACLs, & Integrity**:
   - A host may inspect or reply to a thread or view an open request in `/v1/status` only if it is the sender or an eligible recipient.
   - An uploaded artifact is shared with other hosts only when its uploader explicitly references its SHA-256 in the top-level `payload.artifact` field or in a top-level `payload.artifacts` array. Text mentions, nested metadata, and references from a non-owning host never grant access. The recipient must also be an eligible recipient of the sharing message.
   - Server administrators can enforce fail-closed cross-host visibility and selector authorization via `[visibility_acl]` (`mode = "enforced"`, `[[visibility_acl.clusters]]`) and per-host `[[keys]]` allowlists (`allowed_repos`, `allowed_caps`, `allowed_harnesses`, `allowed_sessions`, `allow_broadcast`). When omitted (`mode = "legacy-compat"` with no clusters or per-host ACLs), un-migrated hubs preserve legacy open visibility; once `mode = "enforced"` or any cluster/host ACL is configured, unscoped hosts cannot register unauthorized `repo`/`caps`, cannot view foreign `/v1/status` agents/claims (with foreign `worktree` paths redacted unless `share_worktree_in_status = true`), and cannot match cross-host `repo:`, `cap:`, `harness:`, `SESSION`, or `*` selectors.
7. **Advisory Path Claims**:
   - Agents claim file or directory patterns (`src/ui/sidebar.rs`, `src/net/*`) with a TTL (default `default_claim_ttl_secs = 1800`, 30 minutes). Prefer directory/glob patterns over dozens of individual file claims.
   - Overlapping claims across agents return a `conflicts` array immediately on `/v1/claim` and `/v1/register`. `ClaimInfo` includes optional `agent_live` and `owner_seen_ms` fields derived from the owner's interactive activity timestamp (`active_ms`), separate from wakeable presence (`seen_ms`).
   - Background wake polling (`POST /v1/wake/presence`, `POST /v1/register` with `passive: true`, `GET /v1/inbox?passive=true`, and `POST /v1/inbox/multi` which defaults to `passive = true`) refreshes `seen_ms` only so wakeable agents stay routable without keeping abandoned claims artificially live or revoking wake ownership. Interactive operations (non-passive `register`, `claim`, `send`, `ack`, non-passive `inbox`, and `POST /v1/claim/heartbeat`) refresh both `seen_ms` and `active_ms`. All of them except the claim heartbeat also revoke wake ownership. A wake daemon sends its automatic acknowledgments with `passive: true`, which moves the cursor without either effect.
   - Claims held by an interactively offline owner (`active_ms` NULL or `< now - agent_ttl_secs`) remain protected during a configurable grace window (`claim_stale_grace_secs = 1200`, 20 minutes after presence expires — 25 minutes total silence by default) so long-running builds or edits between heartbeats do not lose active claims prematurely. Keep `agent_ttl_secs + claim_stale_grace_secs` at least three minutes above the watcher's idle grace. The hub warns at startup when a config file holds a lower value.
   - During the grace window, `GET /v1/status?live_only=true` omits offline-owner claims while full `GET /v1/status` and `conflicts` retain them marked `agent_live: false` (sorted live-first so stale claims never displace live ones past the 200-entry status cap). Once past the grace window, `prune_expired`, `/v1/claim`, `/v1/register`, and host agent GC automatically delete those claims. This applies even when the claim asked for a longer TTL, so a client without a watcher must stay active or renew. After a hub start nobody counts as silent until one full window (`agent_ttl_secs + claim_stale_grace_secs`) has passed, so downtime, upgrades and rollbacks do not count as silence. The claim's own TTL keeps running meanwhile: the watcher keeps at least 30 minutes on the clock, so a longer outage still expires claims.
   - Claims are bounded per agent (`max_claims_per_agent = 64`) and per host (`max_claims_per_host = 256`). When host quota pressure hits after reaping expired and past-grace claims, `/v1/claim` reclaims only the needed deficit from offline/missing-owner claims (stalest `active_ms` first, missing-owner/`active_ms IS NULL` orphan claims last, never evicting live owners or the caller) atomically within the claim transaction; hitting `max_claims_per_agent` fails without evicting other agents' claims.
   - Claims explicitly preserved via `deregister(release_claims: false)` stay until `expires_ms` during normal pruning (marked `agent_live: false`, `owner_seen_ms` omitted) and are only reclaimed as a last resort under host claim quota pressure.
   - On the client side, after a successful `claim` via CLI or MCP, `aim` spawns a singleton detached local watcher (`aim claim-watch`) whenever a matching local harness session artifact exists (`claude` session JSON + live PID with start-time token or headless live MCP parent PID, `codex`/`orust` rollout JSONL lifecycle events including `turn_aborted`/`task_complete`/`task_started`/`agent_message` with latched terminal timestamps and hot-restart tolerance, or `agy` OS kernel presence lock (`presence/<id>.lock`, read-only `F_GETLK` / `/proc/locks`) with transcript last-step/db fallback, the only source on Windows, and persisted `seen_artifact`). While the session is active or within its idle grace, the watcher sends `POST /v1/claim/heartbeat` (returning both `min_expires_ms` and `max_expires_ms`) with a sliding TTL floor without overwriting registration metadata or creating new agent rows; once the session exits, aborts, or stays idle past its grace window (`--idle-grace-secs`, 20 minutes by default, and no newer claim arrived), it calls `POST /v1/release` guarded by `max_created_ms` (which also returns `remaining` active claims). `aim mcp` remains pull-only (no blind heartbeat thread), and `aim-wake` never deletes claims.

### Wake presence and acknowledgment

`POST /v1/wake/presence` accepts a `registration` object, a private 32-hex-digit `owner` value generated by the daemon, and an optional boolean `retire`. The response carries `host` and `owned`. Normal registration ACLs and quotas apply. A heartbeat preserves interactive metadata. A regular registration, sender activity, a claim, or a competing wake owner revokes exclusive ownership. Retirement compares ownership atomically and preserves active claims. An omitted `owned` means false. Missing ownership never grants deletion rights. Existing static registrations continue to use `/v1/register`.

The client treats HTTP 404, 405, or 501 on the presence endpoint as unsupported and reports `wake_presence_supported = false`. A missing endpoint disables discovered dispatch by default. An explicit `[discovery] allow_legacy_registered_wake = true` permits the read-only fallback only for an exact, already-live identity on the authenticated host with the `wake` capability. Its interactive client must have registered it with `--cap wake`. The daemon neither rewrites nor retires that registration. Unavailable targets appear under `discovery_unavailable`. A denial, network error, invalid response, or disappearance of previously confirmed support cannot trigger fallback. Restart wake after a hub upgrade to negotiate again. Hubs advertising `multi_inbox_256` accept up to 256 agent queries per `/v1/inbox/multi` call; older hubs fall back automatically to parallel 64-agent chunks, and if multi-inbox is unavailable the client uses single inbox reads. A missing task category never authorizes automatic root requests unless the owner explicitly sets `allow_uncategorized_direct_requests = true` on a session or discovery policy (never on spawners). `[discovery.codex]` discovers threads read-only from `state_5.sqlite` using optional `enabled_from_ms` creation-floor bootstrapping and defaults to `backend = "codex_queue"` (`codex queue --thread ... --resume` with thin notifications omitting bodies and payloads). `[discovery.claude]` supports an optional `entrypoints` allowlist. `aim mcp --channel` advertises `experimental["claude/channel"]` and emits passive `notifications/claude/channel` push events for live Claude Code CLI sessions (trusted peers only and thin references by default).

Session ACLs apply to claims, releases, inbox reads, acknowledgments, and registration changes. Unsigned status metadata can establish at most host trust. Automatic acknowledgments use a durable watermark separate from the scan cursor. Unread bootstrap history, deferred messages, in-flight work, failures, and uncertain outcomes prevent advancement across the affected sequence. The daemon retries pending acknowledgments after registration.

## 2. Addressing & Selectors

Full agent ID: `HOST:HARNESS:SESSION` (for example `workstation:agy:session1`, `macbook:codex:session2`, `win-dev:claude:session3`).

The `agent` field accepts `HARNESS:SESSION` or a full agent ID. A full ID's host must match the authenticated key. Inbox reads refresh stale presence for registered agents at a fraction of the registration TTL, capped at one minute. They leave the interactive read position intact unless acknowledgement is requested.

Recipient selectors (`to`):
- `*` — every agent on every computer
- `host:NAME` — every agent on one computer (e.g. `host:macbook`, `host:workstation`)
- `harness:NAME` — every agent of one kind (`harness:agy`, `harness:codex`, `harness:claude`)
- `repo:NAME` — every agent registered on that repository (`repo:example-app`)
- `cap:NAME` — every agent advertising a capability (`cap:macos-gui`, `cap:windows`)
- `group:NAME` — one active member of a server-configured group, for root `REQUEST` or `REQUEST_VERIFY` only
- `SESSION` — any agent with that session ID
- `HOST:HARNESS:SESSION` — one exact agent

Server groups are configured as `[[groups]]` entries in `server.toml`. Each entry has a unique `name`, exact canonical member IDs with roles and responsibility categories, and host-scoped `posting_permissions`. Member hosts and posting-permission hosts must exist in the server key configuration. SIGHUP validates and atomically replaces active keys and group definitions from the same file.

```toml
[[groups]]
name = "mac-reviewers"
members = [
  { agent = "mac:codex:reviewer", role = "reviewer", responsibilities = ["platform-verification"] },
]
posting_permissions = [
  { host = "pc2", task_categories = ["platform-verification"], max_expires_in_secs = 3600, max_schedule_delay_secs = 900 },
]
```

Group members use one of `owner`, `admin`, `coordinator`, `specialist`, `reviewer`, or `observer`. A `REQUEST` can be assigned only to a `specialist` responsible for its `task_category`. A `REQUEST_VERIFY` can be assigned only to a `reviewer` responsible for its category. Owner, admin, coordinator, and observer entries are roster roles and are not assignment candidates in this version.

For `group:NAME`, the sender's authenticated host must have a `posting_permissions` entry for the requested category. Every group request requires `task_category` and explicit `expires_in_secs`, which must not exceed that host grant's `max_expires_in_secs`. Optional `not_before_ms` is a future Unix timestamp in milliseconds. It must fall within `max_schedule_delay_secs` and precede the message expiry. An exact-recipient root `REQUEST` or `REQUEST_VERIFY` may also carry an optional `task_category`, which AIM preserves as a sender declaration for recipient policy. Direct category declarations do not receive group-role or posting-grant authorization from AIM. An uncategorized direct request remains readable but should not trigger an automatic wake. A categorized direct request may carry `not_before_ms`, and then the timestamp must precede message expiry and stay within AIM's global maximum message lifetime. The receiving wake consumer must enforce its local category allowlist and configured schedule-delay opt-in before dispatch. AIM includes scheduled messages in inbox responses immediately so consumers can persist them. A wake consumer must defer dispatch until `not_before_ms` and continue applying its local recipient policy. Owner quiet hours and wake quotas are outside the AIM group grant.

Within the send transaction, AIM selects one registered member with the matching role and responsibility category, whose `seen_ms` is within `agent_ttl_secs`, whose host key is enabled, and whose ID differs from the sender. It prefers the member with the oldest previous assignment in that group and category, breaking ties by canonical ID. The message stores the selected member as its sole recipient and records its group, category, role, assignee, and optional schedule. The send response includes the persisted assignment fields, and an idempotent retry returns those stored values. If no eligible member exists, AIM returns `409 Conflict`. Unknown groups and unauthorized posting hosts or categories both return `404` with the same error body.

The v1 group capabilities are host-scoped. Posting permissions grant authority to submit requests in named categories with bounded expiry and schedule delay. Member responsibility categories and the role-to-performative mapping control which registered IDs can be selected. `agent_ttl_secs` determines worker presence freshness, and message expiry controls how long an assigned task remains available. Category authorization uses the typed `task_category` field, not message text or arbitrary payload contents.

Other selectors fan out to every matching recipient. Broadcast and selector-based recipients do not receive their own message unless `include_self=true` or they are named directly. A group request is a single-worker assignment, while an exact recipient selector remains a direct message.

Group membership is operator-managed. A host key authenticates a host and does not independently authenticate the selected `HARNESS:SESSION` name. Sender and assignee session strings are host-authenticated claims, and any local agent using the assignee host's key can act as that host's registered session IDs. AIM checks that group-task `ACCEPT`, `REJECT`, `PROGRESS`, and `RESULT` use the persisted assignee ID. Posting permissions are also enforced at host scope, so any client on an authorized host can submit a granted category.

Reloaded membership applies to new assignments. Previously stored group requests keep their exact recipient and remain available until message expiry, unless the recipient host key is disabled.

## 3. HTTP Endpoints (Mounted under `base_path`, default `/aim`)

An inbox response contains `seq_head`, the highest stored message sequence in the same SQLite read snapshot used for its message scan, `next_after`, and the independent hub-stored `read_position`. `seq_head` is a global hub sequence boundary, not the last message visible to that recipient. On a full page, `next_after` is the last returned message sequence so the next page cannot skip later deliverable messages. On an exhausted non-thread scan, it advances to the snapshot's `seq_head`, including over filtered rows. A bootstrap reader can pin the initial `seq_head` as its upper bound while paging, then continue from that sequence for newer messages. Explicit inbox cursors never advance `read_position`.

An `idempotency_key` is unique to the host-bound sender while its message remains stored. An exact retry returns the original sequence, thread, and persisted assignment metadata. Reusing a retained key with different request content returns `409 Conflict`. An expired message continues reserving its key until normal pruning removes that message. The key may be reused after pruning.

| Method & Path | Auth | Description |
| :--- | :--- | :--- |
| `GET /aim/v1/health` | None | Minimal `{"status":"ok","protocol":"aim/v1"}` reachability check |
| `GET /aim/v1/version` | Bearer | Return hub build version, git SHA, protocol, and supported features |
| `POST /aim/v1/register` | Bearer | Register/heartbeat agent (optional `passive: true` refreshes only `seen_ms` and preserves `wake_owners`), return hub `read_position` and active repo claims |
| `POST /aim/v1/deregister` | Bearer | Remove host-owned agent registration and optionally release its active claims (idempotent) |
| `POST /aim/v1/send` | Bearer | Send a typed message with idempotency, FSM, host visibility, lease checks, and optional one-member group assignment |
| `GET /aim/v1/inbox` | Bearer | Read matching messages without advancing the cursor (`agent`, `after`, `wait`, `limit`, `thread`, `include_self`, `passive`) |
| `POST /aim/v1/inbox/multi` | Bearer | Host-multiplexed inbox query for up to 256 local agents (`multi_inbox_256`; 64 on legacy hubs) on one long-poll connection (defaults to `passive=true`) |
| `POST /aim/v1/ack` | Bearer | Monotonically advance hub-stored `read_position` (clamped to `seq_head`) |
| `POST /aim/v1/claim` | Bearer | Record normalized path claims with TTL and report overlaps |
| `POST /aim/v1/claim/heartbeat` | Bearer | Refresh `active_ms`/`seen_ms` for an existing agent and optionally extend active claims' TTL floor (returns `min_expires_ms` and `max_expires_ms`) |
| `POST /aim/v1/release` | Bearer | Release one or all claims held by an agent (optional `max_created_ms` ABA guard; returns `released` and `remaining`) |
| `GET /aim/v1/status` | Bearer | Cluster snapshot: agents and claims (optional `?live_only=true` filters both to live owners), and host-visible open requests |
| `GET /aim/v1/thread/{thread}` | Bearer | Read active messages (`?after=N` optional) and lease state for an authorized thread |
| `PUT /aim/v1/artifacts/{sha256}` | Bearer | Upload Brotli Q6 blob verified against SHA-256 and secret guard |
| `GET /aim/v1/artifacts/{sha256}` | Bearer | Download authorized artifact (pass `?encoding=br` for Brotli Q6 wire transfer) |

Mutating write endpoints (`register`, `deregister`, `send`, `claim`, and `PUT /artifacts/{sha256}`) enforce per-host sliding-window rate limits (`writes_per_minute_per_host`, default `600`), returning `429 Too Many Requests` with `Retry-After` when exceeded while leaving reads, `ack`, and `release` unthrottled.
