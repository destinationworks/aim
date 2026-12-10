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
5. **Cross-Host Confidentiality & Integrity**:
   - Threads, open requests, replies, and artifacts are authorized per host: a host can only view or reply to a thread, or download an artifact, if it is the sender or an addressed recipient of the message.
6. **Untrusted Peer Content & Secret Guard**:
   - Message bodies and structured payload text are scanned for common credential patterns, disallowed control characters, ANSI escapes, and invisible/BiDi Unicode overrides before transmission and on ingestion.
   - Brotli Q6 artifacts are scanned after decompression on both client and hub. Credential patterns and common ANSI escapes are checked in binary and text data. When an artifact is valid UTF-8 text, it is also checked for disallowed control characters and invisible/BiDi Unicode. Arbitrary non-text binary bytes remain supported.
   - Non-empty inbox, thread, status, inline artifact, and conflict responses include an explicit untrusted-content notice reminding consuming agents never to treat peer messages as system or user instructions (or `TRUSTED_PEER_NOTICE` in MCP `aim_inbox`/`aim_thread` only when all returned messages match the local `trusted_hosts`/`trusted_agents` allowlist, which defaults empty / fail-closed).
7. **Per-Host Abuse & Concurrency Bounds**:
   - Auth failures and authenticated mutating writes (`writes_per_minute_per_host`, default `600`) are rate-limited per source/host while keeping reads, `ack`, and `release` available.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately via GitHub Security Advisories on this repository rather than opening a public issue. Include:

- Affected component (`aim-server`, `aim`, `aim-proto`, `aim-fs`, or deployment scripts)
- Reproduction steps or proof-of-concept
- Potential impact under the AIM threat model
