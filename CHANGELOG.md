# Changelog

All notable changes to Sandbox Anywhere are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-20

Initial open-source release of **Sandbox Anywhere** — an OS-isolated host sandbox and scoped MCP Streamable HTTP library/CLI for Linux and macOS.

### Added

#### OS Isolation & Network Security (`@sandbox-anywhere/isolation`)

- **Linux** `BubblewrapDriver` **(**`bwrap`**)**: isolated mount, PID, IPC, UTS, user, and network namespaces, minimal read-only system binds, isolated temp `HOME`/`TMP` (`0o700`), dropped capabilities, and Unix socket bridge for allowlisted networking.
- **macOS** `SeatbeltDriver` **(**`sandbox-exec`**)**: in-memory deny-default SBPL profile (`-p`), symlink workspace confinement, stripped DNS/IPC mach services when network != `allow-all`, and loopback proxy routing for allowlisted domains.
- **Fail-closed preflight**: refuses to run unless native OS isolation works (dev-only opt-in `--unsafe-no-sandbox`).
- **Local anti-SSRF domain proxy (**`LocalNetworkProxy`**)**: HTTP and HTTPS `CONNECT` allowlist proxy (exact and `*.wildcard` matching, restricted to ports 80/443 by default) with DNS resolution blocking loopback, LAN, CGNAT, cloud metadata (`169.254.169.254`), and reserved IPv4/IPv6 ranges.
- **Wildcard subset validation**: prevents dynamic sandboxes from widening a host daemon's exact-domain allowlist with wildcards.
- **Remote environment scrubbing (**`sanitizeRemoteEnv`**)**: blocks dangerous overrides (`PATH`, `HOME`, `IFS`, `SHELLOPTS`, etc.) on dynamic sandbox creation and launches shells with `--noprofile --norc`.

#### Host Agent CLI & Runtime (`@sandbox-anywhere/host-agent`, `sbaw`)

- **Three** `sbaw share` **transport modes**:
  - **Relay mode** (default): outbound WebSocket reverse tunnel (`/ws/host`) for NAT/firewall traversal — automatically defaults to the free community Relay `https://relay.sandbox-anywhere.com` when `--relay` is omitted (or `SANDBOX_ANYWHERE_RELAY_URL` / custom `--relay`).
  - **Direct mode (**`--direct`**)**: in-process MCP Streamable HTTP server (`DirectShareServer`, `idleTimeout: 0`, `GET /health`) with zero Relay/WebSocket overhead, defaulting to loopback `127.0.0.1:0`, supporting `--host`, `--port`, `--public-url`, and warning on non-loopback HTTP binds without TLS.
  - **Public quick tunnel mode (**`--tunnel [provider]`**)**: pluggable tunnel provider architecture defaulting to `cloudflare` (`cloudflared tunnel --no-autoupdate --url`), supporting `--tunnel`, `--tunnel cloudflare`, `--tunnel=cloudflare`, and `--cloudflared-bin`, with loopback-only origin targeting, clean shutdown, and install hints if `cloudflared` is missing.
- **Node Daemon mode (**`sbaw daemon`**)**: persistent outbound host node registration (`--node-id`, `--allow-root`, `--max-sandboxes`) enforcing `realpath`-verified mount roots, network ceiling, and domain subset checks for dynamic sandboxes.
- **Doctor preflight (**`sbaw doctor`**)**: prints platform/arch and verifies OS isolation driver availability.
- **Explicit** `--mount` **scoping**: repeatable `<hostPath>[:/workspace/<alias>][:rw|ro]` with symlink-escape protection, FIFO named-pipe rejection, mount-root delete guard, and `ro` write enforcement at both host and OS layers.
- **Toolchain passthrough (**`--allow-bin-dir`**)**: expose host CLI directories read-only on `PATH` inside the sandbox.
- **Command policy (**`--deny-cmd` **/** `--allow-cmd`**)**: regex allow/deny evaluation before execution (`--deny-cmd` checked first).
- **Resource limits & process cleanup**: configurable `--max-timeout-ms` (default 300s), `--max-output-bytes` (default 64 KiB, 60% head / 40% tail), `--max-procs` (default 8), `--max-memory-mb` (`ulimit`), bounded ring-buffer background logs (512 KiB), and full process-group (`PGID`) kill on timeout/termination.
- **10-stage automatic secret redaction (**`SecretRedactor`**)**: enabled by default across `exec`, `fs.read`, background logs, and audit events — masks explicit `baseEnv` secrets, full `.env` files (excluding `.env.example`/templates), PEM private keys, URL credentials, Bearer/Authorization headers, provider API keys (OpenAI/Anthropic, GitHub, GitLab, AWS, Google, Slack, Stripe, npm, `sbaw_`, `sbx_`, JWTs), CLI secret flags, sensitive `KEY=VALUE` pairs, emails, and custom `--redact-pattern` rules (opt-out via `--no-redact`).
- **Cloudflared-style logging & audit (**`TunnelLogger`**,** `AuditLogger`**)**: pretty colored `key=value` or structured JSONL (`--log-format json`), `--quiet`, copy-paste-friendly MCP connection banner (never truncates URLs/tokens, includes `Mode` and `Local URL` in direct/tunnel modes), and append-only `0o600` redacted JSONL audit trail (`--audit-log`).
- **CLI parsing**: supports both `--flag value` and `--flag=value` forms, plus auto-bootstrapping non-expiring API keys from `POST /v1/keys` when `--relay-api-key` is omitted.

#### Shared MCP Layer (`@sandbox-anywhere/mcp`)

- Shared stateless MCP Streamable HTTP handler (`handleSandboxMcpHttpRequest`, `createScopedSandboxMcpServer`) decoupled via `SandboxRpcCaller`, reused across Relay, `--direct`, and `--tunnel`.
- Constant-time Bearer token comparison (`safeTokenEqual`) and header parsing (`extractBearerToken`).
- **12 scoped MCP tools**:
  - Execution & info: `sandbox_info`, `bash_exec`
  - Background processes: `process_start`, `process_list`, `process_logs`, `process_write_stdin`, `process_kill`
  - Scoped filesystem: `read_file`, `write_file`, `edit_file`, `list_files`, `remove_file`

#### Relay Server (`@sandbox-anywhere/relay`)

- Embeddable (`createRelayServer()`) and standalone (`sandbox-anywhere-relay`) Hono + Bun reverse-tunnel hub with CORS middleware (automatically skipping `/ws/host` upgrades), 4 MiB control-plane body cap, and 8 MiB WebSocket frame cap.
- **Zero-setup API-key routing**: no master key or user management — all nodes, sandboxes, and `/v1/`* endpoints are isolated strictly by SHA-256-hashed `sbaw_...` keys.
- **Non-expiring API keys by default**: `POST /v1/keys` issues non-expiring keys while preserving optional `ttlMs` / `expiresAt` support (enforced on both REST and WebSocket) and immediate revocation via `DELETE /v1/keys/me`.
- **REST & WebSocket endpoints**: `GET /health`, `WS /ws/host`, `ALL /mcp/:sandboxId`, `POST /v1/keys`, `GET /v1/keys/me`, `DELETE /v1/keys/me`, `POST /v1/pairings`, `POST /v1/nodes/tokens`, `GET /v1/nodes`, `GET /v1/sandboxes`, `POST /v1/sandboxes`, `GET /v1/sandboxes/:sandboxId`, `DELETE /v1/sandboxes/:sandboxId`, `POST /v1/sandboxes/:sandboxId/wait`, and `POST /v1/sandboxes/:sandboxId/rpc` (method allowlisted).
- **Pluggable storage**: `InMemoryRelayStore` and persistent `SqliteRelayStore` (`bun:sqlite` WAL mode, `0o600` file permissions).
- **Tunnel hardening**: handshake timeout, duplicate `host.hello` rejection, cross-socket RPC response spoof protection, live daemon hijack protection, closed sandbox resurrection guard, and orphan sandbox cleanup on persistence failure.

#### Protocol & TypeScript SDK (`@sandbox-anywhere/protocol`, `@sandbox-anywhere/sdk`)

- Shared TypeScript types, JSON-RPC 2.0 frame helpers, Zod request schemas, `RPC_ERROR_CODES` (`-32700` to `-32009`), `DEFAULT_RESOURCE_LIMITS`, and `parseMountFlag`.
- Typed `SandboxAnywhereClient` and `RemoteSandbox` covering API key management, node discovery, dynamic sandbox lifecycle, RPC calls, background processes, filesystem tools, and MCP credential retrieval.
