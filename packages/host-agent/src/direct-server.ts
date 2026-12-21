import crypto from "node:crypto";
import {
  selectIsolationDriver,
  type IsolationDriver,
  type SelectDriverOptions,
} from "@sandbox-anywhere/isolation";
import {
  extractBearerToken,
  handleSandboxMcpHttpRequest,
  safeTokenEqual,
} from "@sandbox-anywhere/mcp";
import type {
  BrowserPolicy,
  CommandPolicyConfig,
  McpConnectionInfo,
  MountSpec,
  NetworkPolicy,
  RedactionConfig,
  ResourceLimits,
} from "@sandbox-anywhere/protocol";
import { AuditLogger, type AuditEvent } from "./guardrails.js";
import {
  describeAuditEvent,
  formatTunnelLog,
  type LogLevel,
  type TunnelLogFormat,
} from "./logger.js";
import { SandboxRuntime } from "./sandbox-runtime.js";
import {
  resolveTunnelProvider,
  startPublicTunnel,
  type TunnelHandle,
  type TunnelProviderName,
} from "./tunnel-provider.js";

export interface DirectShareConfig extends SelectDriverOptions {
  mounts: MountSpec[];
  extraBinDirs?: string[];
  network?: NetworkPolicy;
  browser?: BrowserPolicy;
  limits?: Partial<ResourceLimits>;
  commandPolicy?: CommandPolicyConfig;
  redaction?: RedactionConfig;
  baseEnv?: Record<string, string>;
  metadata?: Record<string, string>;
  auditLogPath?: string;
  /** Bind hostname for the in-process HTTP server (default: `127.0.0.1`). */
  host?: string;
  /** Bind port for the in-process HTTP server (default: `0` for OS-assigned free port). */
  port?: number;
  /** Optional public base URL override (e.g. Tailscale/reverse proxy URL). Cannot be combined with `tunnel`. */
  publicUrl?: string;
  /** Expose the loopback MCP server publicly via a tunnel provider (`true` defaults to `"cloudflare"`). */
  tunnel?: boolean | TunnelProviderName;
  /** Optional path to `cloudflared` binary (default: `cloudflared`). */
  cloudflaredBin?: string;
  /** Optional timeout (ms) waiting for the tunnel provider to emit the public URL (default: 30000). */
  tunnelTimeoutMs?: number;
  /** Optional explicit MCP bearer token (auto-generated if omitted). */
  mcpToken?: string;
  /** Output format for logs passed to `onLog` (`pretty` or `json`). Default: `pretty`. */
  logFormat?: TunnelLogFormat;
  /** Enable ANSI colors for `pretty` logs. Defaults to TTY detection. */
  logColor?: boolean;
  /** Suppress INF/DBG activity logs (show WRN/ERR only). Default: `false`. */
  quiet?: boolean;
  /** Receive structured redacted audit events as the agent interacts with the sandbox. */
  onAuditEvent?: (event: AuditEvent) => void;
  onLog?: (msg: string) => void;
  /** Fired when `cloudflared` exits unexpectedly after startup. */
  onTunnelExit?: (code: number | null, signal: NodeJS.Signals | null) => void;
}

export interface DirectShareStartResult {
  sandboxId: string;
  bindHost: string;
  port: number;
  localUrl: string;
  tunnelUrl?: string;
  tunnelProvider?: TunnelProviderName;
  mcp: McpConnectionInfo;
}

function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase();
  return (
    normalized === "127.0.0.1" ||
    normalized === "localhost" ||
    normalized === "::1" ||
    normalized === "[::1]"
  );
}

function formatHostForUrl(host: string): string {
  const trimmed = host.trim();
  if (trimmed === "0.0.0.0") return "127.0.0.1";
  if (trimmed === "::" || trimmed === "[::]") return "[::1]";
  if (trimmed.includes(":") && !trimmed.startsWith("[")) {
    return `[${trimmed}]`;
  }
  return trimmed;
}

function generateId(prefix: string, bytes = 8): string {
  return `${prefix}_${crypto.randomBytes(bytes).toString("hex")}`;
}

function generateToken(prefix: string, bytes = 24): string {
  return `${prefix}_${crypto.randomBytes(bytes).toString("base64url")}`;
}

/**
 * Self-contained single-sandbox MCP Streamable HTTP server running directly inside
 * the host-agent process (no Relay server, no WebSocket hop, no API key management).
 * Optionally exposes the loopback server to the internet via a `cloudflared` quick tunnel.
 */
export class DirectShareServer {
  private readonly config: DirectShareConfig;
  private readonly audit: AuditLogger;
  private driver: IsolationDriver | null = null;
  private runtime: SandboxRuntime | null = null;
  private server: ReturnType<typeof Bun.serve> | null = null;
  private tunnelHandle: TunnelHandle | null = null;
  private tunnelProvider: TunnelProviderName | null = null;
  private stopPromise: Promise<void> | null = null;
  private sandboxId: string | null = null;
  private mcpToken: string | null = null;

  constructor(config: DirectShareConfig) {
    this.config = config;
    this.audit = new AuditLogger({
      filePath: config.auditLogPath,
      redaction: config.redaction,
      onEvent: (event) => {
        config.onAuditEvent?.(event);
        if (config.onLog) {
          const { level, message, fields } = describeAuditEvent(event);
          this.log(level, message, fields, event.timestamp);
        }
      },
    });
  }

  async start(): Promise<DirectShareStartResult> {
    const tunnelProvider =
      this.config.tunnel !== undefined && this.config.tunnel !== false
        ? resolveTunnelProvider(this.config.tunnel)
        : undefined;

    if (tunnelProvider && this.config.publicUrl) {
      throw new Error("Cannot combine --tunnel and --public-url");
    }

    const bindHost = this.config.host?.trim() || "127.0.0.1";
    const requestedPort = this.config.port ?? 0;
    if (!Number.isInteger(requestedPort) || requestedPort < 0 || requestedPort > 65535) {
      throw new Error(`Invalid port "${requestedPort}", expected integer between 0 and 65535`);
    }

    this.stopPromise = null;
    this.tunnelProvider = tunnelProvider ?? null;
    this.driver = await selectIsolationDriver({
      unsafeNoSandbox: this.config.unsafeNoSandbox,
      preferredDriver: this.config.preferredDriver,
    });

    const modeLabel = tunnelProvider ? "direct+tunnel" : "direct";
    this.log("INF", "Starting direct MCP server", {
      mode: modeLabel,
      ...(tunnelProvider ? { tunnelProvider } : {}),
      host: bindHost,
      port: requestedPort === 0 ? "auto" : requestedPort,
      driver: this.driver.name,
    });

    if (this.driver.unsafe) {
      this.log("WRN", "Running with --unsafe-no-sandbox; kernel-level OS isolation is DISABLED");
    }

    if (!isLoopbackHost(bindHost) && !tunnelProvider) {
      this.log(
        "WRN",
        "Binding direct HTTP MCP server to non-loopback interface without TLS; prefer Tailscale/WireGuard/reverse-proxy TLS or --tunnel",
        { host: bindHost },
      );
    }

    const sandboxId = generateId("sbx");
    const mcpToken = this.config.mcpToken?.trim() || generateToken("hbmcp");
    this.sandboxId = sandboxId;
    this.mcpToken = mcpToken;

    try {
      this.runtime = await SandboxRuntime.create({
        sandboxId,
        mode: "ephemeral",
        driver: this.driver,
        mounts: this.config.mounts,
        extraBinDirs: this.config.extraBinDirs,
        network: this.config.network ?? { mode: "none" },
        browser: this.config.browser,
        limits: this.config.limits,
        commandPolicy: this.config.commandPolicy,
        redaction: this.config.redaction,
        baseEnv: this.config.baseEnv,
        metadata: this.config.metadata,
        auditLogger: this.audit,
      });

      this.server = Bun.serve({
        hostname: bindHost,
        port: requestedPort,
        // Disable idle timeout so long-running bash_exec calls are not dropped mid-flight
        idleTimeout: 0,
        fetch: (req) => this.handleRequest(req),
      });

      const actualPort = this.server.port ?? requestedPort;
      const localBaseUrl = `http://${formatHostForUrl(bindHost)}:${actualPort}`;
      const localMcpUrl = `${localBaseUrl}/mcp/${sandboxId}`;

      this.log("INF", "Direct MCP server listening", {
        sandbox: sandboxId,
        bind: `${bindHost}:${actualPort}`,
        localUrl: localMcpUrl,
      });

      let tunnelUrl: string | undefined;
      let publicBaseUrl = this.config.publicUrl?.replace(/\/+$/, "") ?? localBaseUrl;

      if (tunnelProvider) {
        const loopbackTarget = `http://${formatHostForUrl(bindHost === "0.0.0.0" ? "127.0.0.1" : bindHost)}:${actualPort}`;
        this.tunnelHandle = await startPublicTunnel(tunnelProvider, {
          targetUrl: loopbackTarget,
          bin: this.config.cloudflaredBin,
          timeoutMs: this.config.tunnelTimeoutMs,
          onLog: (level, message, fields) => this.log(level, message, fields),
          onUnexpectedExit: (code, signal) => {
            this.config.onTunnelExit?.(code, signal);
          },
        });
        tunnelUrl = this.tunnelHandle.url;
        publicBaseUrl = tunnelUrl;
      }

      const mcp: McpConnectionInfo = {
        sandboxId,
        url: `${publicBaseUrl}/mcp/${sandboxId}`,
        token: mcpToken,
        headers: {
          Authorization: `Bearer ${mcpToken}`,
        },
      };

      return {
        sandboxId,
        bindHost,
        port: actualPort,
        localUrl: localMcpUrl,
        ...(tunnelUrl ? { tunnelUrl } : {}),
        ...(tunnelProvider ? { tunnelProvider } : {}),
        mcp,
      };
    } catch (err) {
      await this.stop();
      throw err;
    }
  }

  async stop(): Promise<void> {
    if (this.stopPromise) return this.stopPromise;
    this.stopPromise = this.performStop();
    return this.stopPromise;
  }

  private async performStop(): Promise<void> {
    const tunnel = this.tunnelHandle;
    this.tunnelHandle = null;
    if (tunnel) {
      await tunnel.stop().catch(() => {});
    }

    const server = this.server;
    this.server = null;
    if (server) {
      try {
        server.stop(true);
      } catch {
        // ignore
      }
    }

    const runtime = this.runtime;
    this.runtime = null;
    if (runtime) {
      await runtime.close().catch(() => {});
    }
  }

  private async handleRequest(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const activeSandboxId = this.sandboxId;
    const activeToken = this.mcpToken;
    const runtime = this.runtime;

    if (url.pathname === "/health" && req.method === "GET") {
      return Response.json({
        ok: true,
        service: "sandbox-anywhere-direct",
        mode: this.tunnelProvider ? "direct+tunnel" : "direct",
        ...(this.tunnelProvider ? { tunnelProvider: this.tunnelProvider } : {}),
        sandboxId: activeSandboxId,
      });
    }

    if (!activeSandboxId || !activeToken || !runtime) {
      return Response.json({ error: "Sandbox server is not ready" }, { status: 503 });
    }

    if (url.pathname !== `/mcp/${activeSandboxId}`) {
      return Response.json({ error: "Not Found" }, { status: 404 });
    }

    const token = extractBearerToken(req);
    if (!token) {
      return Response.json(
        { error: "Missing Authorization: Bearer <mcpToken>" },
        { status: 401 },
      );
    }

    if (!safeTokenEqual(token, activeToken)) {
      return Response.json({ error: "Forbidden" }, { status: 403 });
    }

    if (runtime.isClosed()) {
      return Response.json({ error: `Sandbox "${activeSandboxId}" is closed` }, { status: 410 });
    }

    const browserInfo = runtime.getInfo().browser;
    return handleSandboxMcpHttpRequest(
      req,
      activeSandboxId,
      (method, params, options) =>
        runtime.handleRpc(method, params, options?.signal) as never,
      {
        browserEnabled: Boolean(browserInfo?.enabled),
        browserAllowHeadful: Boolean(browserInfo?.allowHeadful),
      },
    );
  }

  private log(
    level: LogLevel,
    message: string,
    fields?: Record<string, unknown>,
    timestamp?: string | Date,
  ): void {
    if (!this.config.onLog) return;
    if (this.config.quiet && (level === "DBG" || level === "INF")) return;
    this.config.onLog(
      formatTunnelLog(level, message, fields, {
        format: this.config.logFormat ?? "pretty",
        color: this.config.logColor,
        timestamp,
      }),
    );
  }
}
