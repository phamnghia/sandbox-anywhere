# Sandbox Anywhere

**Run AI agents safely on your own Linux or macOS machine — with OS-native isolation and zero Docker or VM overhead.**

Sandbox Anywhere turns any local folder or machine (even behind NAT/firewall) into an isolated, bash/CLI-only sandbox exposed to AI agents over **MCP Streamable HTTP** (`/mcp/:sandboxId`).

[![CI](https://github.com/phamnghia/sandbox-anywhere/actions/workflows/ci.yml/badge.svg)](https://github.com/phamnghia/sandbox-anywhere/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/phamnghia/sandbox-anywhere)](https://github.com/phamnghia/sandbox-anywhere/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS-lightgrey)
![Runtime](https://img.shields.io/badge/runtime-Bun%20%E2%89%A5%201.1.0-black)

[Quick Start](#quick-start) · [How It Works](#how-it-works) · [Installation](#installation) · [Common Recipes](#common-recipes) · [Browser Use](#browser-use-automation) · [MCP Tools](#available-mcp-tools) · [CLI Reference](#cli-reference) · [Self-Hosting Relay](#self-hosting-the-relay-server) · [Security](#security-overview) · [Troubleshooting](#troubleshooting)

---

## Why Sandbox Anywhere?

When you connect an AI coding agent to your computer, you usually face a trade-off:
- Give the agent direct shell access to your host machine (**fast, but risky**).
- Spin up Docker containers or VMs (**safer, but heavy and slow to configure**).

Sandbox Anywhere gives you a lightweight middle ground using your OS's built-in sandboxing:

- **OS-native isolation (no Docker/VM):** Uses `bubblewrap` (`bwrap`) namespaces on Linux and `sandbox-exec` (Seatbelt) on macOS.
- **Explicit folder access:** Only directories you pass via `--mount` are visible inside the sandbox (at `/workspace/<alias>`), with strict `ro` (read-only) or `rw` (read-write) enforcement.
- **Network deny-by-default:** Outbound network is blocked unless you opt in with `--allow-domain` (filtered by a built-in anti-SSRF proxy) or `--allow-network`.
- **Automatic secret redaction:** Masks `.env` values, API keys, tokens, PEM keys, passwords, and emails before outputs reach the AI agent or audit logs.
- **Works behind NAT/firewall:** Outbound WebSocket reverse tunnel or optional Cloudflare Quick Tunnel — no router port forwarding required.
- **Standard MCP endpoint:** Exposes 12 core scoped tools (plus up to 5 optional browser automation tools via `--browser`) over **MCP Streamable HTTP** secured with a per-sandbox Bearer token.
- **Zero-config start:** Auto-requests a non-expiring Relay API key when omitted, or runs fully locally with `--direct`.

---

## How It Works

```mermaid
flowchart LR
    Agent["AI Agent / MCP Client"]
    Transport["Relay / Direct HTTP / Cloudflare Tunnel"]
    Host["Host Agent (sbaw)"]
    Sandbox["OS Sandbox (bwrap / Seatbelt)"]
    Proxy["Local Anti-SSRF Proxy"]
    Folders["Mounted Folders (/workspace/*)"]

    Agent -- "MCP Streamable HTTP\n(Authorization: Bearer)" --> Transport
    Transport -- "Reverse WS or Local HTTP" --> Host
    Host --> Sandbox
    Sandbox --> Folders
    Sandbox -. "--allow-domain" .-> Proxy
```

### Choose a Transport Mode

| Mode | Command | Best For | External Dependency |
|---|---|---|---|
| **Relay** *(default)* | `sbaw share --mount ...` | Sharing behind NAT/firewall with any remote MCP client | Community Relay (`https://relay.sandbox-anywhere.com`) or your own |
| **Direct** | `sbaw share --direct --mount ...` | Local agents on the same machine, zero network hops | None (binds `127.0.0.1:0` by default) |
| **Tunnel** | `sbaw share --tunnel --mount ...` | Instant public HTTPS URL without using a Relay | [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) |

---

## Prerequisites

### 1. OS Isolation

- **macOS:** Uses built-in `sandbox-exec` (Seatbelt). No extra install required.
- **Linux:** Requires `bubblewrap` (`bwrap`):
  ```bash
  # Debian / Ubuntu
  sudo apt-get update && sudo apt-get install -y bubblewrap

  # Fedora
  sudo dnf install -y bubblewrap

  # Arch Linux
  sudo pacman -S bubblewrap
  ```
  > **Ubuntu 24.04+ note:** If unprivileged user namespaces are restricted by AppArmor, see [Troubleshooting](#troubleshooting) for the one-time `/etc/apparmor.d/bwrap` profile.

### 2. Runtime (if installing via Bun or building from source)

- [Bun](https://bun.sh/) `>= 1.1.0`:
  ```bash
  curl -fsSL https://bun.sh/install | bash
  ```

### 3. Optional

- **`cloudflared`** (only needed for `sbaw share --tunnel`):
  - macOS: `brew install cloudflared`
  - Linux: [Cloudflare Downloads](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)
- **Chrome / Chromium** (only needed for `--browser isolated` or `--browser cdp`):
  - Auto-detected from standard macOS/Linux install paths and `PATH`, or pass `--browser-bin <path>`.

---

## Installation

Choose whichever option fits your setup:

### Option A: Install CLI globally with Bun (recommended)

Installs both `sbaw` and `sandbox-anywhere` commands:

```bash
bun install -g @sandbox-anywhere/cli
```

Or run once without installing:

```bash
bunx @sandbox-anywhere/cli doctor
```

### Option B: Download a standalone binary (no Bun required)

Download the prebuilt binary for your platform from [GitHub Releases](https://github.com/phamnghia/sandbox-anywhere/releases):

- `sandbox-anywhere-linux-x64`
- `sandbox-anywhere-linux-arm64`
- `sandbox-anywhere-darwin-arm64`
- `sandbox-anywhere-darwin-x64`
- `sandbox-anywhere-relay-linux-x64` *(standalone Relay server)*
- `SHA256SUMS.txt` *(checksum verification)*

Make it executable and move it onto your `PATH`:

```bash
chmod +x sandbox-anywhere-darwin-arm64
sudo mv sandbox-anywhere-darwin-arm64 /usr/local/bin/sbaw
```

### Option C: Run from source

```bash
git clone https://github.com/phamnghia/sandbox-anywhere.git
cd sandbox-anywhere
bun install
bun run build
bun run agent doctor
```

*(When running from source, replace `sbaw` with `bun run agent` in the commands below.)*

---

## Quick Start

### Step 1: Verify OS isolation

Run `doctor` to make sure your machine supports native sandboxing:

```bash
sbaw doctor
```

Expected output:

```text
Platform: darwin (arm64)
OS isolation preflight: OK (driver=seatbelt)
```

*(On Linux, you will see `driver=bwrap`.)*

### Step 2: Share a folder

Start a sandbox for your project folder using any of the three modes:

**Via default community Relay** (works behind NAT, auto-issues a Relay API key):

```bash
sbaw share --mount ./my-project:/workspace/my-project:rw
```

**Local-only Direct mode** (no Relay, fastest for local agents):

```bash
sbaw share --direct --mount ./my-project:/workspace/my-project:rw
```

**Public HTTPS URL via Cloudflare Quick Tunnel** (requires `cloudflared`):

```bash
sbaw share --tunnel --mount ./my-project:/workspace/my-project:rw
```

### Step 3: Copy the connection details

When ready, `sbaw` prints a copy-paste-friendly banner with the credentials for your AI agent:

```text
╭──────────────────────────────────────────────────────────────────╮
│  MCP Sandbox Ready                                               │
├──────────────────────────────────────────────────────────────────┤
│  Sandbox ID    sbx_...                                           │
│  MCP URL       https://relay.sandbox-anywhere.com/mcp/sbx_...    │
│  MCP Token     <per-sandbox-bearer-token>                        │
│  Auth Header   Authorization: Bearer <per-sandbox-bearer-token>  │
│  Relay API Key sbaw_...  (auto-issued)                           │
╰──────────────────────────────────────────────────────────────────╯
```

> **Tip:** Save the `Relay API Key` (`sbaw_...`) if you want to reuse the same routing key across sessions via `--relay-api-key` or `SANDBOX_ANYWHERE_RELAY_API_KEY`.

### Step 4: Connect your AI Agent (MCP Client)

Any MCP client that supports **Streamable HTTP** can connect using the `MCP URL` and `Authorization: Bearer <MCP Token>` header:

```json
{
  "mcpServers": {
    "my-sandbox": {
      "url": "https://relay.sandbox-anywhere.com/mcp/sbx_...",
      "headers": {
        "Authorization": "Bearer <MCP_TOKEN>"
      }
    }
  }
}
```

When using `--direct` or `--tunnel`, you can verify the server is up with:

```bash
curl http://127.0.0.1:<PORT>/health
```

Press `Ctrl+C` in the terminal running `sbaw` to gracefully stop the sandbox, kill any background processes, and close the tunnel.

---

## Mount Syntax Guide (`--mount`)

You can pass `--mount` multiple times to expose several folders. Every mounted directory appears inside the sandbox under `/workspace/<alias>`.

| Format | Resulting Virtual Path | Mode |
|---|---|---|
| `--mount ./repo` | `/workspace/repo` | `rw` *(default)* |
| `--mount ./repo:ro` | `/workspace/repo` | `ro` *(read-only)* |
| `--mount ./repo:app:rw` | `/workspace/app` | `rw` |
| `--mount ./docs:/workspace/docs:ro` | `/workspace/docs` | `ro` |

- Aliases may contain only letters, digits, `.`, `_`, or `-` (and cannot be `.` or `..`).
- Symlink escapes, FIFO named pipes, and deleting a mount root are blocked at both host and OS layers.

---

## Common Recipes

### Read-write repo + read-only reference docs

```bash
sbaw share \
  --mount ./app:/workspace/app:rw \
  --mount ./docs:/workspace/docs:ro
```

### Allow specific outbound domains (e.g., npm & GitHub)

```bash
sbaw share \
  --mount ./app:/workspace/app:rw \
  --allow-domain github.com,registry.npmjs.org,*.githubusercontent.com
```

> Wildcards (`*.example.com`) are supported. Traffic goes through a local HTTP/HTTPS `CONNECT` proxy that blocks loopback, LAN, CGNAT, and cloud metadata IPs (`169.254.169.254`).

### Expose host CLI toolchains (read-only on `PATH`)

```bash
sbaw share \
  --mount ./app:/workspace/app:rw \
  --allow-bin-dir ~/.bun/bin \
  --allow-bin-dir /opt/homebrew/bin
```

### Guardrails: command deny rules, memory limit & audit log

```bash
sbaw share \
  --mount ./app:/workspace/app:rw \
  --deny-cmd "rm\\s+-rf\\s+/" \
  --deny-cmd "curl.*\\|\\s*sh" \
  --max-memory-mb 1024 \
  --audit-log ./audit.jsonl
```

### Reuse an API key & inject environment variables

```bash
export SANDBOX_ANYWHERE_RELAY_API_KEY="sbaw_..."

sbaw share \
  --mount ./app:/workspace/app:rw \
  --env NODE_ENV=development \
  --env API_BASE=http://localhost:3000
```

> Environment values injected via `--env` are automatically added to the secret redactor so they are masked if printed to stdout/stderr.

---

## Browser Use (Automation)

Sandbox Anywhere can optionally give AI agents controlled browser automation (added in `v0.2.0`). Browser actions run through a host-side **Browser Action Broker** authenticated with a per-call random token — scripts execute inside the OS sandbox while Chrome runs under strict domain, loopback, and read-only policies enforced by the host.

Browser tools are **disabled by default** (`--browser off`).

### Browser Modes

| Mode | Flag | Description | Supported In |
|---|---|---|---|
| **Off** *(default)* | `--browser off` | Browser MCP tools are hidden. | `share`, `daemon` |
| **Isolated** | `--browser isolated` | Launches a sandbox-managed Chrome/Chromium instance (headless by default, isolated session profile). Inherits `--allow-domain` when `--browser-allow-domain` is omitted. | `share`, `daemon` |
| **CDP** | `--browser cdp --browser-cdp-url <url>` | Attaches to an existing local Chrome/Chromium DevTools endpoint. Only loopback hosts (`localhost`, `127.0.0.1`, `::1`) are allowed. | `share` only |

### Common Browser Recipes

**Isolated headless browser with domain allowlist:**

```bash
sbaw share \
  --mount ./app:/workspace/app:rw \
  --allow-domain example.com,*.example.com \
  --browser isolated
```

**Separate browser domain allowlist (while keeping shell network off or narrower):**

```bash
sbaw share \
  --mount ./app:/workspace/app:rw \
  --browser isolated \
  --browser-allow-domain docs.example.com,github.com
```

**Test a local dev server (allow specific loopback ports only):**

```bash
sbaw share \
  --mount ./app:/workspace/app:rw \
  --browser isolated \
  --browser-allow-localhost-ports 3000,5173
```

> Loopback access is blocked unless explicitly listed in `--browser-allow-localhost-ports`. In `LocalNetworkProxy`, allowed loopback hostnames are also verified never to resolve to non-loopback addresses.

**Allow manual login / 2FA (`--browser-allow-headful`):**

```bash
sbaw share \
  --mount ./app:/workspace/app:rw \
  --browser isolated \
  --browser-allow-domain app.example.com \
  --browser-allow-headful
```

This registers the `browser_switch_mode` MCP tool so the agent can switch the isolated browser between `headless` and a visible `headful` window while preserving cookies/localStorage and reopening tabs.

**Read-only browser inspection (no clicks, form edits, or `evaluate`):**

```bash
sbaw share \
  --mount ./app:/workspace/app:rw \
  --browser isolated \
  --browser-allow-domain example.com \
  --browser-read-only
```

**Attach to an existing local Chrome via CDP (`share` mode only):**

1. Start Chrome with remote debugging bound to loopback:
   ```bash
   # macOS
   "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
     --remote-debugging-port=9222 \
     --remote-debugging-address=127.0.0.1 \
     --user-data-dir=/tmp/sbaw-chrome-profile

   # Linux
   google-chrome \
     --remote-debugging-port=9222 \
     --remote-debugging-address=127.0.0.1 \
     --user-data-dir=/tmp/sbaw-chrome-profile
   ```
2. Run `sbaw share` pointing to the loopback CDP endpoint (and explicitly specify allowed domains/ports):
   ```bash
   sbaw share \
     --mount ./app:/workspace/app:rw \
     --browser cdp \
     --browser-cdp-url http://127.0.0.1:9222 \
     --browser-allow-domain example.com \
     --browser-allow-localhost-ports 3000
   ```

> **Note:** `--browser cdp` rejects non-loopback CDP URLs, does not support `--browser-allow-headful`, and is not supported in `daemon` mode.

### Using `browser_script`

Agents can execute multi-step async JavaScript inside the OS sandbox using the injected `browser`, `page`, and captured `console` globals:

```js
await page.goto("http://127.0.0.1:3000");
await page.fill('input[name="email"]', "demo@example.com");
await page.click('button[type="submit"]');
await page.waitForLoadState("load");

const title = await page.title();
const snapshot = await page.snapshot();
await page.screenshot({ fullPage: true, saveTo: "/workspace/app/home.png" });

console.log("Loaded:", title);
return { title, url: await page.url(), snapshot };
```

- **Available `browser` methods:** `tabs()`, `newPage(url?)`, `page(tabId)`, `closePage(tabId)`.
- **Available `page` methods:** `goto`, `reload`, `back`, `forward`, `url`, `title`, `waitForSelector`, `waitForURL`, `waitForLoadState`, `waitForTimeout`, `snapshot`, `text`, `markdown`, `html`, `attribute`, `screenshot`, `consoleLogs`, `networkErrors`, `click`, `fill`, `type`, `press`, `select`, `hover`, `scroll`, `check`, `uncheck`, `setFiles`, `evaluate`, `close`.
- Screenshots captured via `browser_screenshot` or `page.screenshot()` are returned directly as MCP image content blocks (without base64 bloat in the JSON text payload).

### Default Browser Limits

| Limit | Default |
|---|---|
| `maxTabs` | `8` (configurable 1–32 via `--browser-max-tabs`) |
| `maxActionsPerScript` | `100` |
| `maxScreenshotsPerScript` | `5` |
| `maxScreenshotBytes` | `2 MiB` |
| `maxContentBytes` | `64 KiB` |
| `defaultTimeoutMs` / `maxTimeoutMs` | `30000` / `120000` |
| Viewport | `1280 x 720` |

---

## Available MCP Tools

Every sandbox exposes **12 core scoped MCP tools** over Streamable HTTP:

| Category | Tool | Description |
|---|---|---|
| **Info & Exec** | `sandbox_info` | Inspect host OS, isolation driver, mounts, network policy, and limits. |
| | `bash_exec` | Run a stateless bash command (`cwd`, `env`, `timeoutMs`). Returns stdout, stderr, exit code, and truncation/timeout flags. |
| **Background Processes** | `process_start` | Start a long-running command (dev server, watcher, build). Returns a `processId`. |
| | `process_list` | List all background processes and their current status. |
| | `process_logs` | Read bounded ring-buffer stdout/stderr logs (`offset`, `limit`). |
| | `process_write_stdin` | Write text input to a running process's stdin (optional `eof`). |
| | `process_kill` | Terminate a process and its entire child process group (`SIGTERM`, `SIGKILL`, `SIGINT`). |
| **Scoped Filesystem** | `read_file` | Read a UTF-8 file inside `/workspace/<alias>` with optional 1-based line slicing. |
| | `write_file` | Create or overwrite a file in a `:rw` mount (optional `createDirs`). |
| | `edit_file` | Replace exact string occurrences in a file inside a `:rw` mount. |
| | `list_files` | List files and directories inside `/workspace` (optional `recursive`, `maxEntries`). |
| | `remove_file` | Delete a file or directory inside a `:rw` mount (optional `recursive`). |

### Optional Browser Tools (when `--browser` is enabled)

When `--browser isolated` or `--browser cdp` is enabled, up to **5 additional tools** are registered:

| Tool | Condition | Description |
|---|---|---|
| `browser_script` | `--browser isolated\|cdp` | Run a multi-step async JavaScript script inside the OS sandbox using `browser`, `page`, and `console` via the host Browser Action Broker. |
| `browser_tabs` | `--browser isolated\|cdp` | List, open (`new`), or close sandbox-owned browser tabs. |
| `browser_screenshot` | `--browser isolated\|cdp` | Capture a PNG/JPEG screenshot (viewport, `fullPage`, or CSS/`@eN` selector) and return an MCP image block (optional `saveTo` inside a `:rw` mount). |
| `browser_content` | `--browser isolated\|cdp` | Read page content as `snapshot` (accessibility tree with `@eN` refs, default), `text`, `markdown`, or `html`. |
| `browser_switch_mode` | `--browser isolated` + `--browser-allow-headful` | Switch the isolated browser between `headless` and visible `headful` windows while preserving the session profile and tabs. |

---

## Daemon Mode (On-Demand Sandboxes)

Use `sbaw daemon` when you want a machine to stay online as a node so your backend or SDK can spin up dynamic sandboxes on demand:

```bash
sbaw daemon \
  --relay https://relay.sandbox-anywhere.com \
  --relay-api-key sbaw_... \
  --node-id dev-mac-01 \
  --allow-root ~/projects \
  --allow-domain github.com \
  --max-sandboxes 16
```

- Dynamic sandboxes can only mount subdirectories inside `--allow-root` (`realpath`-verified).
- A dynamic sandbox cannot request wider network access or wildcard domains beyond what the daemon allows.
- If `--relay-api-key` is omitted, the daemon automatically requests one from the Relay.

### Programmatic Usage with `@sandbox-anywhere/sdk`

```ts
import { SandboxAnywhereClient } from "@sandbox-anywhere/sdk";

const sdk = new SandboxAnywhereClient({
  relayUrl: "http://127.0.0.1:8787",
  apiKey: "sbaw_...",
});

const sandbox = await sdk.createSandbox({
  nodeId: "dev-mac-01",
  mounts: [{ hostPath: "/Users/you/projects/my-app", alias: "my-app", mode: "rw" }],
});

console.log("MCP URL:", sandbox.getMcpConnection().url);
const result = await sandbox.exec("ls -la");
console.log(result.stdout);

await sandbox.close();
```

---

## Self-Hosting the Relay Server

The Relay is a lightweight **Hono + Bun** server with no master key and no user management — all nodes, sandboxes, and REST endpoints are isolated strictly by API key (`sbaw_...`, stored as a SHA-256 hash).

### Run standalone

```bash
# From source
bun run relay --port 8787 --host 0.0.0.0 --db ./relay.sqlite --cors "*"

# Or with the installed/compiled binary
sandbox-anywhere-relay --port 8787 --host 0.0.0.0 --db ./relay.sqlite --cors "*"
```

### Relay Flags & Environment Variables

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--port <n>` | `PORT` | `8787` | HTTP/WebSocket listen port |
| `--host <addr>` | `HOST` | `127.0.0.1` | Bind address |
| `--public-url <url>` | `SANDBOX_ANYWHERE_PUBLIC_URL` | *(request URL)* | Public base URL used in generated MCP URLs |
| `--db <path>` | `SANDBOX_ANYWHERE_RELAY_DB` | *(in-memory)* | SQLite persistence file path (WAL mode, `0o600`) |
| `--cors <origin>` | `SANDBOX_ANYWHERE_CORS_ORIGIN` | *(disabled)* | `Access-Control-Allow-Origin` header value |

Then point `sbaw` at your self-hosted Relay:

```bash
sbaw share --relay http://127.0.0.1:8787 --mount ./repo:/workspace/repo:rw
```

Or set `SANDBOX_ANYWHERE_RELAY_URL` globally. You can also embed the Relay directly in an existing Bun/Hono app using `createRelayServer()` from `@sandbox-anywhere/relay`.

### Key Relay Endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Health check |
| `WS` | `/ws/host` | Outbound Host Agent reverse tunnel |
| `ALL` | `/mcp/:sandboxId` | Scoped MCP Streamable HTTP endpoint (Bearer sandbox token) |
| `POST` | `/v1/keys` | Issue a routing API key (`sbaw_...`; non-expiring unless `ttlMs` is passed) |
| `GET` / `DELETE` | `/v1/keys/me` | Inspect or revoke the current API key |
| `GET` | `/v1/nodes` | List daemon nodes belonging to your API key |
| `GET` / `POST` | `/v1/sandboxes` | List sandboxes or create a dynamic sandbox on a daemon node |
| `GET` / `DELETE` | `/v1/sandboxes/:sandboxId` | Inspect or close a sandbox |
| `POST` | `/v1/sandboxes/:sandboxId/wait` | Wait for a sandbox to become ready |
| `POST` | `/v1/sandboxes/:sandboxId/rpc` | Invoke an allowlisted RPC method directly |
| `POST` | `/v1/pairings` | Create a legacy pairing session (`joinToken`) |
| `POST` | `/v1/nodes/tokens` | Mint a legacy pre-issued node token |

---

## CLI Reference

Both `--flag value` and `--flag=value` syntax are supported.

### Subcommands

- `sbaw doctor` — Print platform/arch and verify OS isolation preflight.
- `sbaw share --mount <spec> [options]` — Share one or more folders as an ephemeral sandbox.
- `sbaw daemon --allow-root <dir> [options]` — Register a persistent node for on-demand sandboxes.

### Common Options

| Flag | Default | Description |
|---|---|---|
| `--relay <url>` | `https://relay.sandbox-anywhere.com` | Relay base URL (or `SANDBOX_ANYWHERE_RELAY_URL`) |
| `--relay-api-key <key>` | *(auto-issued)* | Routing API key (or `SANDBOX_ANYWHERE_RELAY_API_KEY` / `SANDBOX_ANYWHERE_API_KEY`) |
| `--allow-network` | off *(deny-all)* | Allow unrestricted outbound network inside the sandbox |
| `--allow-domain <csv>` | *(none)* | Allowlist domains via local anti-SSRF proxy (e.g. `github.com,*.npmjs.org`) |
| `--browser <mode>` | `off` | Enable browser tools: `off`, `isolated`, or `cdp` (`cdp` is `share`-only) |
| `--browser-cdp-url <url>` | *(none)* | Loopback Chrome CDP endpoint (required when `--browser cdp`) |
| `--browser-allow-headful` | `false` | Allow `browser_switch_mode` to show/hide isolated browser window (`isolated` mode only) |
| `--browser-bin <path>` | *(auto-detect)* | Custom Chrome/Chromium executable path for `--browser isolated` |
| `--browser-allow-domain <csv>` | *(inherits `--allow-domain` in `isolated`)* | Domain allowlist for browser navigation (only `http:` / `https:`) |
| `--browser-allow-localhost-ports <csv>` | *(none)* | Allow specific loopback ports (e.g. `3000,5173`) for local dev servers |
| `--browser-read-only` | `false` | Block mutating browser actions (`click`, `fill`, `type`, `press`, `select`, `setFiles`, `evaluate`) |
| `--browser-max-tabs <n>` | `8` | Max simultaneous sandbox-owned browser tabs (`1`–`32`) |
| `--allow-bin-dir <dir>` | *(none)* | Expose host CLI directory read-only on `PATH` (repeatable) |
| `--deny-cmd <regex>` | *(none)* | Block matching bash commands (repeatable; checked before `--allow-cmd`) |
| `--allow-cmd <regex>` | *(none)* | Require bash commands to match at least one regex (repeatable) |
| `--env <KEY=VALUE>` | *(none)* | Inject env var into sandbox (`share` mode, repeatable) |
| `--max-timeout-ms <ms>` | `300000` | Maximum `bash_exec` timeout in ms (default per-command timeout: `30000`) |
| `--max-output-bytes <n>` | `65536` | Max stdout/stderr bytes per `bash_exec` (60% head / 40% tail truncation) |
| `--max-procs <n>` | `8` | Max concurrent background processes |
| `--max-memory-mb <mb>` | *(unlimited)* | Optional memory limit via `ulimit` (MiB) |
| `--audit-log <path>` | *(none)* | Append redacted JSONL audit events (`0o600`) |
| `--log-format <pretty\|json>` | `pretty` | Log format (`cloudflared`-style colored text or JSONL) |
| `--quiet` | `false` | Suppress `INF`/`DBG` activity logs (show `WRN`/`ERR` only) |
| `--redact-pattern <regex>` | *(none)* | Additional regex pattern to redact (repeatable) |
| `--no-redact` | `false` | Disable automatic secret redaction |
| `--unsafe-no-sandbox` | `false` | **[DEV ONLY]** Bypass OS isolation if preflight fails |

### `share`-only Options

| Flag | Default | Description |
|---|---|---|
| `--mount <spec>` | *(required)* | Host directory mount specification (repeatable) |
| `--direct` | `false` | Run an in-process MCP HTTP server directly (no Relay) |
| `--tunnel [provider]` | `cloudflare` | Expose `--direct` publicly via tunnel (implies `--direct`) |
| `--host <addr>` | `127.0.0.1` | Bind address for `--direct` mode |
| `--port <n>` | `0` *(random)* | Bind port for `--direct` mode |
| `--public-url <url>` | *(none)* | Override advertised base URL in `--direct` mode (cannot combine with `--tunnel`) |
| `--cloudflared-bin <path>` | `cloudflared` | Path to `cloudflared` binary for `--tunnel` |

### `daemon`-only Options

| Flag | Default | Description |
|---|---|---|
| `--node-id <id>` | `os.hostname()` | Unique node identifier |
| `--allow-root <dir>` | *(required)* | Host root directory allowed for dynamic mounts (repeatable) |
| `--max-sandboxes <n>` | `16` | Maximum simultaneous dynamic sandboxes |

### Environment Variables

| Variable | Used By | Purpose |
|---|---|---|
| `SANDBOX_ANYWHERE_RELAY_URL` | `sbaw` | Default Relay URL when `--relay` is omitted |
| `SANDBOX_ANYWHERE_RELAY_API_KEY` | `sbaw` | Relay API key (fallback: `SANDBOX_ANYWHERE_API_KEY`) |
| `NO_COLOR` | `sbaw` | Disable ANSI colors in `pretty` log output |

---

## Security Overview

Sandbox Anywhere is designed to be **fail-closed by default**:

- **OS-level containment:** Refuses to start if `bwrap` or `sandbox-exec` preflight fails (unless you explicitly pass `--unsafe-no-sandbox` for local development).
- **Network containment:** Network is disabled (`none`) unless `--allow-domain` or `--allow-network` is provided. `LocalNetworkProxy` resolves DNS and blocks loopback, private LAN, CGNAT, and cloud metadata IPs (`169.254.169.254`) on ports other than 80/443.
- **Secret redaction:** Automatically redacts explicit `--env` values, `.env` file contents (except templates like `.env.example`), PEM private keys, URL credentials, Bearer headers, common API keys (OpenAI, Anthropic, GitHub, AWS, Google, Slack, Stripe, npm, `sbaw_`, `sbx_`, JWTs), CLI secret flags, and emails across `exec`, `read_file`, process logs, and audit logs.
- **Process cleanup:** Commands run in dedicated process groups (`PGID`) and are killed cleanly on timeout or shutdown.
- **Tenant & auth isolation:** API keys are stored as SHA-256 hashes; MCP endpoints use constant-time Bearer token checks.

Found a vulnerability? Please **do not** open a public issue. Follow [SECURITY.md](./SECURITY.md) to report it privately.

---

## Monorepo Packages

| Package | Path | Role |
|---|---|---|
| `@sandbox-anywhere/cli` | `packages/cli` | Standalone `sbaw` / `sandbox-anywhere` CLI wrapper |
| `@sandbox-anywhere/host-agent` | `packages/host-agent` | Host runtime, `DirectShareServer`, tunnel providers, guardrails, redaction |
| `@sandbox-anywhere/isolation` | `packages/isolation` | Linux `BubblewrapDriver`, macOS `SeatbeltDriver`, `LocalNetworkProxy` |
| `@sandbox-anywhere/mcp` | `packages/mcp` | Shared stateless MCP Streamable HTTP handler (12 core tools + optional browser tools) |
| `@sandbox-anywhere/relay` | `packages/relay` | Embeddable/standalone Hono + Bun Relay hub & SQLite store |
| `@sandbox-anywhere/sdk` | `packages/sdk` | TypeScript client (`SandboxAnywhereClient`, `RemoteSandbox`) |
| `@sandbox-anywhere/protocol` | `packages/protocol` | Shared types, Zod schemas, JSON-RPC 2.0 frames, `--mount` parser |

---

## Troubleshooting

### `sbaw doctor` fails on Linux with `bwrap` missing
Install `bubblewrap` using your distro's package manager (see [Prerequisites](#prerequisites)).

### `sbaw doctor` fails on Ubuntu 24.04+ with user namespace / AppArmor error
Ubuntu 24.04 restricts unprivileged user namespaces by default. Allow `bwrap` with an AppArmor profile:

```bash
sudo tee /etc/apparmor.d/bwrap >/dev/null <<'EOF'
abi <abi/4.0>,
include <tunables/global>

profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
}
EOF
sudo systemctl reload apparmor || sudo apparmor_parser -r /etc/apparmor.d/bwrap
```

### `Cannot find "cloudflared" binary required for --tunnel`
Install `cloudflared` (`brew install cloudflared` on macOS, or from [Cloudflare Downloads](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)), or pass `--cloudflared-bin /path/to/cloudflared`.

### Agent cannot download packages or reach APIs
Network access is disabled by default. Add `--allow-domain` with the domains you need (e.g., `--allow-domain registry.npmjs.org,github.com`).

### Agent gets permission errors writing files
Check that the mount uses `:rw` (not `:ro`) and, in daemon mode, that the requested path is inside `--allow-root`.

### Output contains `[REDACTED]`
Automatic secret redaction is enabled by default. Add custom patterns with `--redact-pattern`, or disable redaction only if strictly needed with `--no-redact`.

### Warning when running `--direct --host 0.0.0.0`
Exposing `--direct` on a non-loopback address serves plain HTTP without TLS. For remote access, prefer the default Relay mode, `--tunnel`, or a TLS-terminating reverse proxy with `--public-url`.

### `No Chrome/Chromium executable found on this host`
Install Google Chrome or Chromium, or pass the executable path explicitly with `--browser-bin /path/to/chrome`.

### Browser navigation or CDP URL is blocked
- Only `http:` and `https:` URLs are permitted for navigation.
- Non-loopback domains must match `--browser-allow-domain` (or `--allow-domain` in `isolated` mode); loopback URLs (`localhost`, `127.0.0.1`, `::1`) require `--browser-allow-localhost-ports`.
- `--browser-cdp-url` only accepts loopback hosts (`http`/`https`/`ws`/`wss` on `localhost`, `127.0.0.1`, or `::1`).

---

## Development & Examples

### Run the included examples

```bash
bun run examples/ephemeral-mcp.ts
bun run examples/daemon-sdk.ts
```

### Typecheck, build & test

```bash
bun run build
bun run typecheck
bun test

# Targeted suites
bun run test:isolation
bun run test:e2e
```

### Build standalone binaries

```bash
bun run build:bin
bun run build:relay:bin

# Cross-compile host agent targets
bun run build:bin:linux-x64
bun run build:bin:linux-arm64
bun run build:bin:darwin-arm64
bun run build:bin:darwin-x64
```

---

## Documentation, Contributing & License

- **Website & bilingual docs (`/en`, `/vi`):** Maintained in the separate `sandbox-anywhere-website` repository.
- **Contributing:** See [CONTRIBUTING.md](./CONTRIBUTING.md) for branch naming, commit conventions, and PR checks.
- **Changelog:** See [CHANGELOG.md](./CHANGELOG.md).
- **Security:** See [SECURITY.md](./SECURITY.md).
- **License:** [MIT](./LICENSE) © 2026 phamnghia.
