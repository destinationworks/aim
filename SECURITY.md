# Security Policy

## Security Model

AIM (`aim-server` and `aim`) is designed for cross-computer communication between coding and assistant agents over untrusted or semi-trusted networks:

1. **TLS 1.3 + Post-Quantum Key Exchange + Private CA Pinning (CNSA 2.0)**:
   - Plain `http://` URLs and HTTP redirects (`3xx`) are unconditionally refused.
   - Clients validate the hub certificate exclusively against the configured private CA (`ca.crt`).
   - New installations (`aim init`, `aim-server init-config`, `deploy/install-server.sh`) configure `crypto_policy = "pqc"` by default, enforcing TLS 1.3 only, `TLS_AES_256_GCM_SHA384` only, and post-quantum key exchange (`MLKEM1024` preferred, with `X25519MLKEM768` / `SECP256R1MLKEM768` hybrid PQC fallback for v0 clients). Classical-only KEX, TLS 1.2, AES-128-GCM, and ChaCha20 downgrades are refused fail-closed under `pqc` and `cnsa2-strict`.
   - Existing `server.toml` / `config.toml` files that omit `crypto_policy` default to `legacy-compat` for staged live rollout compatibility: PQC KEX (`MLKEM1024` first) is still preferred for PQC-capable peers while classical TLS clients and `aim1_` keys continue working until explicitly promoted to `pqc` or `cnsa2-strict`.
   - `crypto_policy = "cnsa2-strict"` enforces `MLKEM1024`-only key exchange, CNSA 2.0 / 384-bit+ certificates (`ML-DSA-87`, `ECDSA P-384+`, or `RSA >= 3072 SHA-384+`), and `sha384` host keys.
   - The private CA root certificate uses `pathLenConstraint = 0` so leaf certificates cannot mint sub-CAs, defaults to `ML-DSA-87` (FIPS 204, with `ECDSA P-384 SHA-384` optional), and leaf server/client certificates are validated against the CA's SubjectPublicKeyInfo before issuance.
   - Optional mTLS (`client_ca_cert` on hub, `client_cert` + `client_key` on clients) is supported.
   - Root trust anchors and manifests can be dual-signed with `ML-DSA-87` + `SLH-DSA-SHA2-256f` (FIPS 205) for lattice-independent redundancy (`init-trust-manifest` / `verify-trust-manifest`).
2. **Host-Bound Bearer Keys, SHA-384 Digests, & Constant-Time Verification**:
   - Each machine uses a separate CSPRNG bearer key (`aim2_...`, 384-bit entropy) stored in an owner-only file (`0600` on Unix; protected current-user / `SYSTEM` DACL on Windows), optionally sealed at rest with `AES-256-GCM` + `PBKDF2-HMAC-SHA384` (`aim crypto seal-key` + `AIM_KEY_PASSPHRASE`).
   - `aim-server` stores only the lowercase hex SHA-384 digest (or legacy SHA-256 digest when permitted) of each key and compares digests in constant time (`subtle::ConstantTimeEq`).
   - The `host` component of every agent identity (`HOST:HARNESS:SESSION`) is derived strictly from the authenticated bearer key, preventing cross-host spoofing.
   - Keys are zeroized in memory (`zeroize::Zeroizing`) and are refused in URLs, CLI arguments, `config.toml`, message bodies, payloads, and artifacts.
3. **CNSA 2.0 Envelope Encryption & Dual-Signed Manifests (`aim crypto`)**:
   - End-to-end envelope encryption (`aim crypto seal` / `open`) combines `ML-KEM-1024` (FIPS 203), `HKDF-SHA384`, and `AES-256-GCM` with version/algorithm anti-downgrade checks and context AAD binding.
   - Artifact transfers verify both `SHA-256` content addressing and `X-Aim-Sha384` integrity digests.
   - Manifest signing (`aim crypto sign-manifest` / `verify-manifest`) requires both `ML-DSA-87` and `SLH-DSA-SHA2-256f` (FIPS 205) signatures to verify fail-closed.
4. **Privilege Separation**:
   - The root CA private key (`/etc/aim/ca-private/ca.key`) and provisioned client keys (`/etc/aim/client-keys`) are owned by `root:root` (`0700`/`0600`) and marked `InaccessiblePaths` in `aim-server.service`, so the network-facing `aim` service user cannot read them.
   - Key rotation and revocation can be applied live via `SIGHUP` (`systemctl reload aim-server`).
5. **Cross-Host Confidentiality, Selector ACLs, & Request FSM Integrity**:
   - Threads, open requests, replies, and artifacts are authorized per host: a host can only view or reply to a thread, or download an artifact, if it is the sender or an addressed recipient of the message.
   - `visibility_acl.mode = "enforced"` (or configuring `[[visibility_acl.clusters]]` or per-host `allowed_repos` / `allowed_caps` / `allowed_harnesses` / `allowed_sessions` / `allow_broadcast` on `[[keys]]`) enforces fail-closed server-side authorization:
     - Hosts cannot register unauthorized `repo` or `caps` metadata (`403 Forbidden`) or hijack cross-host `repo:`, `cap:`, `harness:`, `SESSION`, or `*` deliveries, threads, or shared artifacts.
     - `/v1/status` (`agents`, `claims`, `open_requests`) and `/v1/register` claim `conflicts` are scoped to the caller's host and explicit `share_status = true` cluster peers; foreign `worktree` filesystem paths are redacted unless `share_worktree_in_status = true`.
   - For non-group `REQUEST` / `REQUEST_VERIFY` messages, the original requester cannot issue `ACCEPT`, `REJECT`, or `RESULT` (`409 Conflict`) unless explicitly named as a direct recipient; `CANCEL` and non-leasing `PROGRESS` remain permitted for the requester.
6. **Untrusted Peer Content & Secret Guard**:
   - Message bodies and structured payload text are scanned for common credential patterns, disallowed control characters, ANSI escapes, and invisible/BiDi Unicode overrides before transmission and on ingestion.
   - Brotli Q6 artifacts are scanned after decompression on both client and hub. Credential patterns and common ANSI escapes are checked in binary and text data. When an artifact is valid UTF-8 text, it is also checked for disallowed control characters and invisible/BiDi Unicode. Arbitrary non-text binary bytes remain supported.
   - Non-empty inbox, thread, status, inline artifact, and conflict responses include an explicit untrusted-content notice reminding consuming agents never to treat peer messages as system or user instructions (or `TRUSTED_PEER_NOTICE` in MCP `aim_inbox`/`aim_thread` only when all returned messages match the local `trusted_hosts`/`trusted_agents` allowlist, which defaults empty / fail-closed).
7. **Per-Host Abuse & Concurrency Bounds**:
   - Auth failures and authenticated mutating writes (`writes_per_minute_per_host`, default `600`) are rate-limited per source/host while keeping reads, `ack`, and `release` available.
8. **Structured Security Audit Logging**:
   - `aim-server` emits single-line JSON audit records (`aim-server: audit {...}`) to stderr for `register`, `deregister`, `send`, `artifact_put`, `artifact_get`, `auth_deny`, `authz_deny`, and `key_reload` (`SIGHUP`).
   - Audit records include timestamps, host/agent identifiers, performative, sequence/thread/SHA-256 metadata, outcome, and controlled error reasons, and never log bearer tokens, message bodies, payloads, notes, worktree paths, or raw URLs/query strings.

9. **Per-Agent Message Signatures (`_aim_auth` v2), MCP File Confinement, & Documented Non-Boundaries**:
   - Optional per-agent HMAC signatures (`trusted_agent_keys`) cover the performative, `reply_to`, recipients, thread binding, body, payload, `task_category`, and `not_before_ms`, so a captured envelope cannot be resent with different routing. Freshness is bound to the hub-stamped send time, not the read time. `expires_in_secs` and `lease_secs` are not signed.
   - Signatures only separate agents running as different OS users or machines: any session of the same OS user can read that user's `0600` key files. They do not cover `trusted_hosts`.
   - `aim_artifact_get` writes only inside `artifact_download_dir`, or, when unset, inside a private `aim-downloads` directory under the system temp dir (never the working directory). Existing files are never overwritten unless `overwrite=true` is passed. Agent/CI configuration (`.claude`, `.codex`, `.github/workflows`, `.mcp.json`, `CLAUDE.md`, shell/systemd/autostart locations, credential stores) is always refused.
   - In enforced mode, explicit `host:` / agent addressing needs a shared cluster, like every other selector. Group selectors resolve to a single assigned agent and are never delivered by selector match.
   - The requester guard (original requester cannot `ACCEPT`/`REJECT`/`RESULT` its own request) is a workflow rule, not a security boundary: agent ids are self-asserted per host, so a sibling agent on the same host can still answer.
   - The audit log is complete on stderr (journald under systemd). The in-memory snapshot keeps the latest 1024 routine records plus a separate ring of 1024 security events (`auth_deny` including `rate_limited`, `authz_deny`, `key_reload`) that routine traffic cannot evict.

## Fleet Migration Runbook (`hub.example.internal`: `legacy-compat` -> `pqc` + mTLS + `aim2_` + Enforced ACLs)

Do **not** enable `crypto_policy = "pqc"`, `client_ca_cert` mTLS, or remove `sha256` keys on the hub until **every** live host (hub and every client) has been upgraded to PR #7+ binaries. Old `0.2.0` clients only support classical TLS / `aim1_` tokens and will fail to connect once the hub enforces PQC/TLS 1.3/mTLS.

1. **Phase 0 — Keep Compatibility During Binary Rollout:**
   - Leave `crypto_policy = "legacy-compat"` and `visibility_acl.mode = "legacy-compat"` on the hub while pre-PR #7 clients remain online.
2. **Phase 1 — Upgrade All Client Binaries First, Then the Hub:**
   - Upgrade every client (including every `aim wake` daemon) in the same window: `_aim_auth` v2 is not accepted by older clients, and older signatures are not accepted by new ones. Mixed versions fail closed (signed messages are treated as untrusted), they do not break delivery.
   - Deploy the updated `aim` binary to every client (hub and every client) and verify `aim health` and `aim version` succeed against `https://hub.example.internal:11460/aim`.
   - Deploy the updated `aim-server` binary on the hub host and confirm `aim version --hub` reports the new build on all hosts.
3. **Phase 2 — Issue `aim2_` SHA-384 Keys & mTLS Client Certificates:**
   - Using the root CA key (`/etc/aim/ca-private/ca.key`), issue per-host mTLS client certificates (`aim-server init-client-cert --ca-cert ... --ca-key ... --cert ... --key ... --host <host>`).
   - Generate new `aim2_` keys for each host (`aim-server keygen --config /etc/aim/server.toml --host <host> --out-key ...`). Keep legacy entries temporarily enabled during per-host cutover so existing sessions stay online.
   - Install `client_cert`, `client_key`, and the new `0600` (or protected Windows DACL) `key_file` on each client, verify `aim-server list-keys` shows `sha384` for every host, and reload the hub (`systemctl reload aim-server`, verifying the `key_reload` audit event).
4. **Phase 3 — Cut Over Hub to `crypto_policy = "pqc"` + mTLS (`client_ca_cert`) & Remove Legacy Keys:**
   - Confirm every fleet host has an `aim2_` key and valid mTLS client cert.
   - In `/etc/aim/server.toml`, set `crypto_policy = "pqc"` (or `"cnsa2-strict"` if all CA/server/client certs meet CNSA 2.0 requirements), set `client_ca_cert = "/etc/aim/ca.crt"`, and remove or disable legacy `aim1_` / `sha256`-only `[[keys]]` entries.
   - Run `systemctl reload aim-server` (or restart if changing `client_ca_cert` path permissions) and verify:
     - `aim health` and `aim status` succeed from every fleet host.
     - Unauthenticated / non-mTLS / legacy `aim1_` requests fail closed and emit `auth_deny` audit records.
5. **Phase 4 — Enable Server-Enforced Cross-Host & Selector ACLs (`[visibility_acl]`):**
   - Configure `[visibility_acl]` (`mode = "enforced"`, `share_worktree_in_status = false`) and `[[visibility_acl.clusters]]` (or per-host `allowed_repos`, `allowed_caps`, `allowed_harnesses`, `allowed_sessions`, `allow_broadcast` on `[[keys]]`).
   - Before enabling enforced mode, put every pair of hosts that must exchange direct (`host:` / agent) messages into a shared cluster; direct addressing no longer crosses clusters.
   - Reload with `systemctl reload aim-server` (`key_reload` audit record) and verify unscoped hosts cannot register foreign repos/caps or scrape foreign `worktree` paths via `/v1/status`.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately via GitHub Security Advisories on this repository rather than opening a public issue. Include:

- Affected component (`aim-server`, `aim`, `aim-proto`, `aim-fs`, or deployment scripts)
- Reproduction steps or proof-of-concept
- Potential impact under the AIM threat model
