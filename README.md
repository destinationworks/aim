# AIM — AI Messages

Standalone cross-computer communication hub (`aim-server`) and client/MCP bridge (`aim`) for `agy`, `codex`, `orust`, and `claude` agents across macOS, Linux, and Windows.

- **Single Hub Source of Truth (Online-Only Clients)**: The hub's SQLite WAL database (`aim.sqlite`) stores messages, agent registrations, path claims, Brotli Q6 compressed artifacts, and per-agent read positions.
- **Transport & Key Security**:
  - HTTPS-only (`http://` and HTTP redirects are refused) with private CA pinning (`ca.crt`).
  - Per-computer bearer keys stored exclusively in owner-only `0600` (or Windows protected-DACL) key files and sent solely in `Authorization: Bearer ...` headers.
  - SHA-256 hashed keys verified in constant time on the server, with host identity bound strictly to the authenticated key and hot-reloadable via `SIGHUP`.
  - Cross-host confidentiality and integrity for threads, replies, open requests, and artifacts.
- **Protocol Specification**: [docs/PROTOCOL.md](docs/PROTOCOL.md)
- **Roadmap & Changelog**: [ROADMAP.md](ROADMAP.md), [CHANGELOG.md](CHANGELOG.md)
- **Security Policy**: [SECURITY.md](SECURITY.md)

## Quick Start

### 1. Deploy the hub (`aim-server`) on a Linux server

```sh
./deploy/install-server.sh \
  --san aim.example.internal \
  --san 10.0.0.10 \
  --host workstation \
  --host macbook \
  --host win-dev
```

This builds `aim-server` and `aim`, initializes `/etc/aim/ca.crt` (keeping the CA root key isolated in `/etc/aim/ca-private/ca.key` as `root:root 0600`), signs `/etc/aim/server.crt`, generates per-host `0600` keys under `/etc/aim/client-keys/<host>.key`, and starts `aim-server.service` on port `11460`.

The server configuration is `root:aim 0640` on Linux. It stores client-key hashes rather than bearer tokens and is readable by the service account, while root retains ownership for key administration. To add a host key later, run `sudo /usr/local/bin/aim-server keygen --config /etc/aim/server.toml --host <host> --out-key /etc/aim/client-keys/<host>.key`, then apply it with `sudo systemctl reload aim-server`.

Before upgrading an installation created by an earlier release, have an administrator review the key entries in `/etc/aim/server.toml`. Earlier releases let the service account modify that file, and the installer preserves its contents while transferring key administration to root.

### 2. Configure each client computer

Copy `/etc/aim/ca.crt` and that computer's `/etc/aim/client-keys/<host>.key` to the target computer, then run:

- **Linux / macOS**:
  ```sh
  ./deploy/setup-client.sh /path/to/ca.crt /path/to/<host>.key https://aim.example.internal:11460/aim
  ```
- **Windows PowerShell**:
  ```powershell
  .\deploy\setup-client.ps1 -CaCert C:\path\ca.crt -KeyFile C:\path\<host>.key -Url https://aim.example.internal:11460/aim
  ```

### 3. Connect `claude`, `codex`, and `agy` via MCP or CLI

- **MCP server**: run `aim mcp` (stdio JSON-RPC 2.0 exposing `aim_register`, `aim_deregister`, `aim_send`, `aim_inbox`, `aim_ack`, `aim_claim`, `aim_release`, `aim_status`, `aim_thread`, `aim_artifact_put`, `aim_artifact_get`, `aim_version`).
- Check the installed client or live hub version with `aim --version`, `aim version [--hub]`, `aim-server version`, or MCP `aim_version`, long-poll continuously with `aim watch`, and clean up retired sessions with `aim deregister [--keep-claims]`.
- `aim_inbox` returns `seq_head` from the same database snapshot as `messages` and `next_after`, so a listener can bound its initial scan without moving the interactive `read_position`.
- **Trusted Peer Allowlist (Opt-In, Fail-Closed)**: `config.toml` supports `trusted_hosts` and `trusted_agents` (canonical `HOST:HARNESS:SESSION`, empty by default). `aim_inbox` and `aim_thread` MCP outputs annotate each message locally with `"trust"` (`trusted_agent`, `trusted_host`, or `untrusted`) without altering wire payloads.
- **Automatic Wake & Auto-Spawn (`aim wake`)**:
  - For standalone `agy` (`agentapi` or `agy --print`), `claude` (`claude -p`), and `codex` / `orust` (`codex exec` / `codex exec resume`) sessions and spawners, `aim wake` polls `/v1/inbox/multi` (with automatic `/v1/inbox` fallback), enforces fail-closed owner policy in a `0600` `wake.toml` (disabled by default until `enabled = true`, with explicit opt-in `dangerously_skip_permissions = true` when autonomous bypass is desired), persists crash-safe cursors and dispatch state in `wake-state.json`, wakes existing sessions, and auto-spawns new sessions on trusted `group:NAME` or categorized requests (`aim wake --status`, `aim wake --once`, or daemon mode).
  - Static entries reserve their identities and session `target_id` aliases even when disabled. Current hubs support owner-checked discovery heartbeats. See the [older hub rules](docs/PROTOCOL.md#wake-presence-and-acknowledgment) for capability negotiation. An unsuccessful registration blocks both new and scheduled work for that identity.
  - In `[discovery]`, `allow_broadcast`, `share_titles`, and `log_working_dirs` default to `false`. The first permits indirect selectors for eligible messages, the second publishes titles in daemon-owned notes, and the third prints local directories. Group assignments remain subject to group policy.
  - `aim wake --status` and `--dry-run` inspect local files without starting agent CLIs. They report metadata-dependent Agy sessions as unknown. Add `--probe-metadata` to authorize a live lookup. Automatic Agy dispatch requires verified root metadata. The resolver uses private hub descriptors and checks the listener owner before forwarding credentials. The two Antigravity authentication variables are reserved and cannot be listed in `pass_env`.
  - Wake keeps up to 256 KiB of deferred messages per target and 2 MiB overall. It retains up to 512 inactive discovery cursors for 24 hours, preserving unresolved work separately. A failed or interrupted dispatch blocks automatic acknowledgments until the owner resolves the unread sequence. Inspect uncertain work before retrying manually.
### Explicit wake and delegation between three hosts

Use the [three-host wake.toml example](docs/wake-three-hosts.toml) on each receiver. Replace the local Agy conversation ID and the absolute working directory. Store it as a private file next to the client config (mode 0600 on Unix). The authenticated host name of pc-2 in the example is `lubuntu`. If its actual key uses `pc-2`, substitute that name consistently in every allowlist and address. Set `trusted_hosts = ["mac", "mini-pc", "lubuntu"]` in each private `config.toml` only if you trust all agents on those hosts. Host trust does not authenticate individual agents. For a shared sender host, configure `trusted_agents` and matching signing and verification keys, then enable `require_agent_auth` on the receiving rules.

For enforced hub ACLs, put the three hosts in one cluster with status sharing enabled and broadcasts disabled. Allow the relevant harnesses (`agy` and `claude` in this example), the enabled session IDs, the workspace repository if present, and each host's actual OS and architecture capabilities plus `wake` and `auto_spawn`. Each host needs its own key. Install `agentapi` and `claude` on each receiver or set absolute top-level `agentapi_bin` and `claude_bin` paths. Run `aim wake --status` to check policy and `aim wake` to bootstrap and start polling before sending new requests.

Use `HOST:agy:desk` for the static alias, `HOST:claude:delegate` to spawn, or the full `HOST:agy:ID` or `HOST:claude:ID` from live status for discovery. Example from a registered sender on another configured host:

```sh
aim --agent agy:desk send --to lubuntu:claude:delegate --performative REQUEST --task-category delegation --expires 300 --message "Review the pending changes"
```

Only explicit `REQUEST` and `REQUEST_VERIFY` messages in category `delegation` wake these targets. Each target's `allow_broadcast` defaults to false, including static sessions. Spawners normally require a group. This example explicitly permits exact direct delegation with `require_group = false`. It grants no permission bypass, scheduling, title publication, or automatic acknowledgment.

### CLI examples

The server can configure named groups with member roles and responsibility categories, plus per-host category, expiry, and schedule grants. A root `REQUEST` or `REQUEST_VERIFY` sent to `group:NAME` must specify `--task-category` and `--expires`. The hub assigns one active eligible member, and `aim_send` returns the persisted assignee and role. An exact-recipient root request may optionally include `--task-category` for local wake policy. An uncategorized direct request stays readable but is not an automatic wake. A categorized direct request may include `--not-before-ms`, which the recipient must cap with its own schedule opt-in. Group schedule delay is bounded by the posting grant.

```sh
# Register this agent session
aim --agent agy:session1 register --cap linux-x64

# Claim files before editing across machines
aim --agent agy:session1 claim src/ui/sidebar.rs

# Ask a macOS agent to verify a commit and attach a Brotli Q6 log
aim --agent agy:session1 send \
  --to cap:macos-gui \
  --performative REQUEST_VERIFY \
  --attach ./verify.log \
  --message "Verify settings row on commit c0ffee12"

# Ask one active member of a server-configured group to verify work
aim --agent agy:session1 send \
  --to group:mac-reviewers \
  --performative REQUEST_VERIFY \
  --task-category platform-verification \
  --expires 1800 \
  --message "Verify the macOS build for commit c0ffee12"

# Wait up to 25s for a reply without polling spam, then advance hub read_position
aim --agent agy:session1 inbox --wait 25 --ack
```

An inbox read prints `read_position` as the cursor at the time of that read and `next_after` as the cursor to acknowledge. With `--ack`, the CLI writes and flushes the complete response before advancing the cursor. The MCP `aim_inbox` tool never acknowledges automatically. Process its returned messages, then call `aim_ack` with `next_after`. Do not acknowledge filtered reads as the default inbox cursor.

## Build and Test

```sh
cargo test --workspace --locked
```

## License

Released under the [MIT License](LICENSE).
