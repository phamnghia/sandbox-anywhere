#!/usr/bin/env bun
import os from "node:os";
import { selectIsolationDriver } from "@sandbox-anywhere/isolation";
import {
  parseMountFlag,
  type BrowserMode,
  type BrowserPolicy,
  type NetworkPolicy,
} from "@sandbox-anywhere/protocol";
import { DirectShareServer } from "./direct-server.js";
import { formatMcpBanner, formatTunnelLog, type TunnelLogFormat } from "./logger.js";
import { DEFAULT_RELAY_URL, HostAgent } from "./tunnel-client.js";
import {
  SUPPORTED_TUNNEL_PROVIDERS,
  resolveTunnelProvider,
  type TunnelProviderName,
} from "./tunnel-provider.js";

function printHelp(): void {
  console.log(`sbaw (sandbox-anywhere) — OS-isolated host sandbox agent (Linux bwrap / macOS Seatbelt)

Usage:
  sbaw share  --mount <host[:/workspace/alias][:rw|ro]> [--relay <url>] [--relay-api-key <key>] [options]
  sbaw share  --direct --mount <host[:/workspace/alias][:rw|ro]> [--host 127.0.0.1] [--port 0] [options]
  sbaw share  --tunnel [provider] --mount <host[:/workspace/alias][:rw|ro]> [options]
  sbaw daemon --allow-root <dir> [--relay <url>] [--relay-api-key <key>] [options]
  sbaw doctor

Common options:
  --relay <url>              Relay HTTP/WS base URL (default: ${DEFAULT_RELAY_URL})
  --relay-api-key <key>      Relay routing API key (or set SANDBOX_ANYWHERE_RELAY_API_KEY). If omitted, HostAgent automatically requests an API key from Relay.
  --allow-network            Allow full outbound network inside sandbox (default: deny-all)
  --allow-domain <csv>       Allowlist domains via local proxy (e.g. github.com,*.npmjs.org)
  --browser <mode>           Enable browser tools: off | isolated | cdp (default: off)
  --browser-cdp-url <url>    Loopback Chrome CDP endpoint (required when --browser cdp)
  --browser-allow-headful    Allow agent to call browser_switch_mode to show/hide isolated browser window (default: headless only)
  --browser-bin <path>       Optional Chrome/Chromium executable path for --browser isolated
  --browser-allow-domain <csv> Allowlist domains for browser navigation (inherits --allow-domain in isolated mode)
  --browser-allow-localhost-ports <csv> Allow specific loopback ports (e.g. 3000,5173) for dev servers
  --browser-read-only        Disallow click/fill/type/press/select/setFiles/evaluate actions
  --browser-max-tabs <n>     Maximum simultaneous sandbox-owned browser tabs (default: 8)
  --allow-bin-dir <dir>      Expose host toolchain bin dir read-only on PATH (repeatable, e.g. ~/.bun/bin)
  --deny-cmd <regex>         Block matching bash commands (repeatable)
  --allow-cmd <regex>        Only allow commands matching at least one regex (repeatable)
  --env <KEY=VALUE>          Inject environment variable into sandbox (repeatable, share mode)
  --max-timeout-ms <ms>      Maximum exec timeout in ms (default: 300000)
  --max-output-bytes <n>     Max stdout/stderr bytes per exec call (default: 65536)
  --max-procs <n>            Max concurrent background processes (default: 8)
  --max-memory-mb <mb>       Optional memory limit via ulimit (MiB)
  --audit-log <path>         Write JSONL audit events to local file
  --log-format <pretty|json> Tunnel log output format (default: pretty, cloudflared-style)
  --quiet                    Suppress INF/DBG activity logs (show WRN/ERR only)
  --redact-pattern <regex>   Additional custom regex pattern to redact from outputs/reads/audit (repeatable)
  --no-redact                Disable automatic redaction of env values, passwords, tokens, and emails
  --unsafe-no-sandbox        [DEV ONLY] Disable OS-level isolation if preflight fails

Share mode options:
  --mount <spec>             Mount host dir (repeatable). E.g. ./repo:/workspace/repo:rw
  --direct                   Run an in-process MCP HTTP server directly (no Relay/WebSocket)
  --tunnel [provider]        Expose direct MCP server publicly via tunnel (default: cloudflare; supported: ${SUPPORTED_TUNNEL_PROVIDERS.join(", ")}; implies --direct)
  --host <addr>              Bind address for --direct mode (default: 127.0.0.1)
  --port <n>                 Bind port for --direct mode (default: 0 for random free port)
  --public-url <url>         Override advertised base URL in --direct mode (e.g. Tailscale/reverse proxy)
  --cloudflared-bin <path>   Path to cloudflared binary for --tunnel (default: cloudflared)

Daemon mode options:
  --node-id <id>             Unique node identifier (default: hostname)
  --allow-root <dir>         Host directory root permitted for dynamic mounts (repeatable)
  --max-sandboxes <n>        Maximum simultaneous dynamic sandboxes (default: 16)
`);
}

function parseFlags(argv: string[]) {
  const flags: Record<string, string[]> = {};
  const booleans = new Set<string>();

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (!arg.startsWith("--")) continue;
    const eqIdx = arg.indexOf("=");
    if (eqIdx !== -1) {
      const key = arg.slice(2, eqIdx);
      const val = arg.slice(eqIdx + 1);
      (flags[key] ??= []).push(val);
      continue;
    }
    const key = arg.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith("--")) {
      booleans.add(key);
    } else {
      (flags[key] ??= []).push(next);
      i++;
    }
  }

  return {
    get: (k: string) => flags[k]?.[flags[k]!.length - 1],
    getAll: (k: string) => flags[k] ?? [],
    has: (k: string) => booleans.has(k) || Boolean(flags[k]?.length),
  };
}

function buildNetworkPolicy(parsed: ReturnType<typeof parseFlags>): NetworkPolicy {
  const allowAll = parsed.has("allow-network");
  const domainSpecs = parsed
    .getAll("allow-domain")
    .flatMap((v) => v.split(","))
    .map((s) => s.trim())
    .filter(Boolean);

  if (allowAll && domainSpecs.length > 0) {
    throw new Error("Cannot combine --allow-network and --allow-domain");
  }
  if (allowAll) return { mode: "allow-all" };
  if (domainSpecs.length > 0) return { mode: "allowlist", allowedDomains: domainSpecs };
  return { mode: "none" };
}

function buildBrowserPolicy(parsed: ReturnType<typeof parseFlags>): BrowserPolicy | undefined {
  const rawMode = (parsed.get("browser") ?? "off").trim().toLowerCase();
  if (rawMode !== "off" && rawMode !== "isolated" && rawMode !== "cdp") {
    throw new Error(`Invalid --browser "${rawMode}", expected "off", "isolated", or "cdp"`);
  }
  const mode = rawMode as BrowserMode;
  if (mode === "off") return undefined;

  const cdpUrl = parsed.get("browser-cdp-url");
  if (mode === "cdp" && !cdpUrl) {
    throw new Error('--browser cdp requires --browser-cdp-url <url> (e.g. http://127.0.0.1:9222)');
  }

  const allowHeadful = parsed.has("browser-allow-headful");
  if (mode === "cdp" && allowHeadful) {
    throw new Error("--browser-allow-headful is only supported with --browser isolated");
  }
  const executablePath = parsed.get("browser-bin");
  const allowedDomains = parsed
    .getAll("browser-allow-domain")
    .flatMap((v) => v.split(","))
    .map((s) => s.trim())
    .filter(Boolean);
  const allowLocalhostPorts = parsed
    .getAll("browser-allow-localhost-ports")
    .flatMap((v) => v.split(","))
    .map((s) => s.trim())
    .filter(Boolean)
    .map((raw) => {
      const p = Number.parseInt(raw, 10);
      if (!Number.isInteger(p) || p < 1 || p > 65535) {
        throw new Error(`Invalid port "${raw}" in --browser-allow-localhost-ports`);
      }
      return p;
    });
  const readOnly = parsed.has("browser-read-only");
  const rawMaxTabs = parsed.get("browser-max-tabs");
  let maxTabs: number | undefined;
  if (rawMaxTabs !== undefined) {
    maxTabs = Number.parseInt(rawMaxTabs, 10);
    if (!Number.isInteger(maxTabs) || maxTabs < 1 || maxTabs > 32) {
      throw new Error(`Invalid --browser-max-tabs "${rawMaxTabs}", expected integer between 1 and 32`);
    }
  }

  return {
    mode,
    ...(cdpUrl ? { cdpUrl } : {}),
    ...(allowHeadful ? { allowHeadful: true } : {}),
    ...(executablePath ? { executablePath } : {}),
    ...(allowedDomains.length > 0 ? { allowedDomains } : {}),
    ...(allowLocalhostPorts.length > 0 ? { allowLocalhostPorts } : {}),
    ...(readOnly ? { readOnly } : {}),
    ...(maxTabs !== undefined ? { maxTabs } : {}),
  };
}

async function runDoctor(): Promise<void> {
  console.log(`Platform: ${process.platform} (${process.arch})`);
  try {
    const driver = await selectIsolationDriver();
    console.log(`OS isolation preflight: OK (driver=${driver.name})`);
  } catch (err) {
    console.error(`OS isolation preflight: FAILED\n${(err as Error).message}`);
    process.exit(1);
  }
}

export async function runHostAgentCli(argv: string[] = process.argv.slice(2)): Promise<void> {
  const [subcommand, ...rest] = argv;
  if (!subcommand || subcommand === "--help" || subcommand === "-h") {
    printHelp();
    process.exit(0);
  }

  if (subcommand === "doctor") {
    await runDoctor();
    return;
  }

  const parsed = parseFlags(rest);
  const directFlag = parsed.has("direct");
  const tunnelFlag = parsed.has("tunnel");
  let tunnelProvider: TunnelProviderName | undefined;
  if (tunnelFlag) {
    try {
      const rawTunnel = parsed.get("tunnel");
      tunnelProvider = resolveTunnelProvider(rawTunnel !== undefined ? rawTunnel : true);
    } catch (err) {
      console.error(`Error: ${(err as Error).message}`);
      process.exit(1);
    }
  }
  const useDirect = directFlag || tunnelFlag;
  const relayUrlFlag = parsed.get("relay");
  const relayUrl =
    relayUrlFlag ??
    (useDirect ? undefined : process.env.SANDBOX_ANYWHERE_RELAY_URL || DEFAULT_RELAY_URL);
  const relayApiKey =
    parsed.get("relay-api-key") ??
    process.env.SANDBOX_ANYWHERE_RELAY_API_KEY ??
    process.env.SANDBOX_ANYWHERE_API_KEY;

  if (subcommand === "daemon" && useDirect) {
    console.error("Error: --direct and --tunnel are only supported with the \"share\" subcommand.");
    process.exit(1);
  }

  if (useDirect && relayUrlFlag) {
    console.error("Error: Cannot combine --relay with --direct or --tunnel.");
    process.exit(1);
  }

  const network = buildNetworkPolicy(parsed);
  let browser: BrowserPolicy | undefined;
  try {
    browser = buildBrowserPolicy(parsed);
  } catch (err) {
    console.error(`Error: ${(err as Error).message}`);
    process.exit(1);
  }
  if (subcommand === "daemon" && browser?.mode === "cdp") {
    console.error("Error: --browser cdp is not supported in daemon mode (use --browser isolated or share mode).");
    process.exit(1);
  }
  const extraBinDirs = parsed.getAll("allow-bin-dir");
  const denyPatterns = parsed.getAll("deny-cmd");
  const allowPatterns = parsed.getAll("allow-cmd");
  const maxTimeoutMs = parsed.get("max-timeout-ms")
    ? Number.parseInt(parsed.get("max-timeout-ms")!, 10)
    : undefined;
  const maxOutputBytes = parsed.get("max-output-bytes")
    ? Number.parseInt(parsed.get("max-output-bytes")!, 10)
    : undefined;
  const maxConcurrentProcesses = parsed.get("max-procs")
    ? Number.parseInt(parsed.get("max-procs")!, 10)
    : undefined;
  const maxMemoryMb = parsed.get("max-memory-mb")
    ? Number.parseInt(parsed.get("max-memory-mb")!, 10)
    : undefined;
  const unsafeNoSandbox = parsed.has("unsafe-no-sandbox");
  const auditLogPath = parsed.get("audit-log");
  const rawLogFormat = parsed.get("log-format") ?? "pretty";
  if (rawLogFormat !== "pretty" && rawLogFormat !== "json") {
    console.error(`Error: invalid --log-format "${rawLogFormat}", expected "pretty" or "json"`);
    process.exit(1);
  }
  const logFormat: TunnelLogFormat = rawLogFormat;
  const quiet = parsed.has("quiet");
  const noRedact = parsed.has("no-redact");
  const redactPatterns = parsed.getAll("redact-pattern");
  const redaction =
    noRedact || redactPatterns.length > 0
      ? {
          enabled: !noRedact,
          ...(redactPatterns.length > 0 ? { customPatterns: redactPatterns } : {}),
        }
      : undefined;

  const baseEnv: Record<string, string> = {};
  for (const item of parsed.getAll("env")) {
    const idx = item.indexOf("=");
    if (idx <= 0) {
      console.error(`Error: invalid --env "${item}", expected KEY=VALUE`);
      process.exit(1);
    }
    baseEnv[item.slice(0, idx)] = item.slice(idx + 1);
  }

  const commandPolicy =
    denyPatterns.length > 0 || allowPatterns.length > 0
      ? {
          ...(denyPatterns.length > 0 ? { denyPatterns } : {}),
          ...(allowPatterns.length > 0 ? { allowPatterns } : {}),
        }
      : undefined;

  const limits = {
    ...(maxTimeoutMs ? { maxTimeoutMs } : {}),
    ...(maxOutputBytes ? { maxOutputBytes } : {}),
    ...(maxConcurrentProcesses ? { maxConcurrentProcesses } : {}),
    ...(maxMemoryMb ? { maxMemoryMb } : {}),
  };

  const cliLog = (level: "INF" | "WRN" | "ERR", message: string, fields?: Record<string, unknown>) => {
    console.error(formatTunnelLog(level, message, fields, { format: logFormat }));
  };

  if (subcommand === "share" && useDirect) {
    const mountArgs = parsed.getAll("mount");
    if (mountArgs.length === 0) {
      console.error("Error: share mode requires at least one --mount <spec>.");
      process.exit(1);
    }
    const mounts = mountArgs.map(parseMountFlag);
    const bindHost = parsed.get("host") ?? "127.0.0.1";
    const rawPort = parsed.get("port");
    let port = 0;
    if (rawPort !== undefined) {
      port = Number.parseInt(rawPort, 10);
      if (!Number.isInteger(port) || port < 0 || port > 65535) {
        console.error(`Error: invalid --port "${rawPort}", expected integer between 0 and 65535.`);
        process.exit(1);
      }
    }
    const publicUrl = parsed.get("public-url");
    if (tunnelFlag && publicUrl) {
      console.error("Error: Cannot combine --tunnel and --public-url.");
      process.exit(1);
    }
    const cloudflaredBin = parsed.get("cloudflared-bin");

    const directServer = new DirectShareServer({
      mounts,
      ...(extraBinDirs.length > 0 ? { extraBinDirs } : {}),
      network,
      ...(browser ? { browser } : {}),
      limits,
      commandPolicy,
      redaction,
      baseEnv: Object.keys(baseEnv).length > 0 ? baseEnv : undefined,
      auditLogPath,
      host: bindHost,
      port,
      ...(publicUrl ? { publicUrl } : {}),
      ...(tunnelProvider ? { tunnel: tunnelProvider } : {}),
      ...(cloudflaredBin ? { cloudflaredBin } : {}),
      logFormat,
      quiet,
      unsafeNoSandbox,
      onLog: (line) => console.error(line),
      onTunnelExit: () => {
        cliLog("ERR", "Tunnel terminated; shutting down sandbox", {
          provider: tunnelProvider,
        });
        void directServer.stop().finally(() => process.exit(1));
      },
    });

    let shuttingDown = false;
    const shutdown = async () => {
      if (shuttingDown) return;
      shuttingDown = true;
      cliLog("INF", "Initiating graceful shutdown");
      await directServer.stop();
      process.exit(0);
    };
    process.on("SIGINT", () => void shutdown());
    process.on("SIGTERM", () => void shutdown());
    process.on("SIGHUP", () => void shutdown());

    try {
      const started = await directServer.start();
      const modeLabel = started.tunnelProvider
        ? `direct + ${started.tunnelProvider} tunnel`
        : "direct";
      if (logFormat === "json") {
        cliLog("INF", "MCP endpoint ready", {
          mode: started.tunnelProvider ? "direct+tunnel" : "direct",
          ...(started.tunnelProvider ? { tunnelProvider: started.tunnelProvider } : {}),
          sandbox: started.sandboxId,
          localUrl: started.localUrl,
          url: started.mcp.url,
          token: started.mcp.token,
        });
      } else {
        console.error(
          formatMcpBanner({
            mode: modeLabel,
            sandboxId: started.sandboxId,
            localUrl: started.localUrl,
            url: started.mcp.url,
            token: started.mcp.token,
          }),
        );
      }
    } catch (err) {
      cliLog("ERR", "Startup failed", { error: (err as Error).message });
      await directServer.stop();
      process.exit(1);
    }
    return;
  }

  let agent: HostAgent;

  if (subcommand === "share") {
    const mountArgs = parsed.getAll("mount");
    if (mountArgs.length === 0) {
      console.error("Error: share mode requires at least one --mount <spec>.");
      process.exit(1);
    }
    const mounts = mountArgs.map(parseMountFlag);

    agent = new HostAgent({
      mode: "ephemeral",
      relayUrl: relayUrl!,
      ...(relayApiKey ? { relayApiKey } : {}),
      mounts,
      ...(extraBinDirs.length > 0 ? { extraBinDirs } : {}),
      network,
      ...(browser ? { browser } : {}),
      limits,
      commandPolicy,
      redaction,
      baseEnv: Object.keys(baseEnv).length > 0 ? baseEnv : undefined,
      auditLogPath,
      logFormat,
      quiet,
      unsafeNoSandbox,
      onLog: (line) => console.error(line),
    });
  } else if (subcommand === "daemon") {
    const allowedRoots = parsed.getAll("allow-root");
    if (allowedRoots.length === 0) {
      console.error("Error: daemon mode requires at least one --allow-root <dir>.");
      process.exit(1);
    }
    const nodeId = parsed.get("node-id") ?? os.hostname();
    const maxSandboxes = parsed.get("max-sandboxes")
      ? Number.parseInt(parsed.get("max-sandboxes")!, 10)
      : undefined;

    agent = new HostAgent({
      mode: "daemon",
      relayUrl: relayUrl!,
      ...(relayApiKey ? { relayApiKey } : {}),
      nodeId,
      allowedRoots,
      ...(extraBinDirs.length > 0 ? { extraBinDirs } : {}),
      maxNetworkMode: network.mode,
      allowedDomains: network.allowedDomains,
      ...(browser ? { browser } : {}),
      ...(maxSandboxes ? { maxSandboxes } : {}),
      limits,
      commandPolicy,
      redaction,
      auditLogPath,
      logFormat,
      quiet,
      unsafeNoSandbox,
      onLog: (line) => console.error(line),
    });
  } else {
    console.error(`Unknown subcommand "${subcommand}"`);
    printHelp();
    process.exit(1);
  }

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    cliLog("INF", "Initiating graceful shutdown");
    await agent.stop();
    process.exit(0);
  };
  process.on("SIGINT", () => void shutdown());
  process.on("SIGTERM", () => void shutdown());
  process.on("SIGHUP", () => void shutdown());

  try {
    const started = await agent.start();
    if (started.mcp) {
      if (logFormat === "json") {
        cliLog("INF", "MCP endpoint ready", {
          sandbox: started.sandboxId,
          url: started.mcp.url,
          token: started.mcp.token,
          ...(started.autoIssuedKey && started.apiKey
            ? { apiKey: started.apiKey }
            : {}),
        });
      } else {
        console.error(
          formatMcpBanner({
            sandboxId: started.sandboxId,
            url: started.mcp.url,
            token: started.mcp.token,
            apiKey: started.apiKey,
            autoIssuedKey: started.autoIssuedKey,
          }),
        );
      }
    } else if (started.autoIssuedKey && started.apiKey) {
      cliLog("INF", "API key ready", {
        apiKey: started.apiKey,
      });
    }
  } catch (err) {
    cliLog("ERR", "Startup failed", { error: (err as Error).message });
    await agent.stop();
    process.exit(1);
  }
}

if (import.meta.main) {
  void runHostAgentCli();
}
