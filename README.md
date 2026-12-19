# Sandbox Anywhere — OS-Isolated Host Sandbox & MCP Library

Sandbox Anywhere turns any Linux or macOS machine (even behind NAT/firewall) into an isolated, bash/CLI-only sandbox exposed to AI agents over **MCP Streamable HTTP** (`/mcp/:sandboxId`) — without requiring Docker or a VM.

Repository: https://github.com/phamnghia/sandbox-anywhere

## Architecture

- **`@sandbox-anywhere/protocol`** — Shared TypeScript types, JSON-RPC 2.0 tunnel frames, Zod schemas, `--mount` parser.
- **`@sandbox-anywhere/isolation`** — Pluggable `IsolationDriver` with OS-native enforcement:
  - **Linux**: `BubblewrapDriver` (`bwrap` mount/PID/IPC/UTS/user/net namespaces + Unix socket proxy bridge for domain allowlist).
  - **macOS**: `SeatbeltDriver` (`sandbox-exec` SBPL deny-default profile + symlink workspace + loopback proxy allowlist).
  - **Fail-closed preflight**: Refuses to run unless OS isolation works (opt-in `--unsafe-no-sandbox` for dev only).
  - **Local Network Proxy**: HTTP + HTTPS `CONNECT` domain allowlist proxy with DNS resolution & private-IP SSRF blocking.
- **`@sandbox-anywhere/host-agent`** — Runs on any Linux/macOS host in **Ephemeral Share** (`sbaw share`) or **Node Daemon** (`sbaw daemon`) mode; enforces host-side guardrails (resource limits, PGID timeout kill, regex command policy, automatic secret redaction for `.env`/passwords/tokens/emails, JSONL audit log). If `--relay-api-key` is omitted, HostAgent automatically requests a non-expiring API key from Relay (`POST /v1/keys`) and initializes the sandbox/node directly. Supports `--direct` (in-process HTTP MCP server, no Relay) and `--tunnel [cloudflare]` (automatic public tunnel).
- **`@sandbox-anywhere/relay`** — Embeddable (`createRelayServer()`) or standalone (`sandbox-anywhere-relay`) **Hono + Bun** reverse-tunnel hub + scoped MCP Streamable HTTP server. No master Relay API key and no complex user management — all nodes, sandboxes, and REST endpoints are isolated and routed solely by API key (`sbaw_...`, stored as SHA-256 hash).
- **`@sandbox-anywhere/sdk`** — TypeScript client (`SandboxAnywhereClient`, `RemoteSandbox`).

## Quick Start

### 1. Preflight check on host
```bash
sbaw doctor
```

### 2. Start Relay Server (Hono + Bun, no master key required)
```bash
bun run relay --port 8787 --db ./relay.sqlite --cors "*"
```

### 3. Ephemeral Share (zero setup — auto API key!)
No pairing token or master key needed. If `--relay-api-key` is omitted, `sbaw` automatically requests a non-expiring API key from Relay, initializes the sandbox, and prints the scoped MCP URL & Token:
```bash
sbaw share \
  --relay http://127.0.0.1:8787 \
  --mount ./repo:/workspace/repo:rw \
  --mount ./docs:/workspace/docs:ro \
  --allow-domain github.com,registry.npmjs.org \
  --deny-cmd "rm\\s+-rf\\s+/" \
  --audit-log ./audit.jsonl
```
To reuse an existing key across sessions, pass `--relay-api-key sbaw_...` (or `SANDBOX_ANYWHERE_RELAY_API_KEY`).

### 4. Node Daemon (on-demand sandboxes)
```bash
sbaw daemon \
  --relay http://127.0.0.1:8787 \
  --relay-api-key sbaw_... \
  --node-id dev-mac-01 \
  --allow-root ~/projects \
  --allow-domain github.com
```
(If `--relay-api-key` is omitted, the daemon also requests an API key automatically.)

### 5. Runnable Examples
```bash
bun run examples/ephemeral-mcp.ts
bun run examples/daemon-sdk.ts
```

### 6. Website
Homepage and bilingual docs (`/en`, `/vi`) live in the separate `sandbox-anywhere-website` project.

### 7. Build Standalone Single Binaries
```bash
bun run build:bin
bun run build:relay:bin
# Cross-compile targets:
bun run build:bin:linux-x64
bun run build:bin:linux-arm64
bun run build:bin:darwin-arm64
bun run build:bin:darwin-x64
```
