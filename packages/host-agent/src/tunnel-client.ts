import fs from "node:fs/promises";
import path from "node:path";
import {
  isDomainPatternSubset,
  sanitizeRemoteEnv,
  selectIsolationDriver,
  type IsolationDriver,
  type SelectDriverOptions,
} from "@sandbox-anywhere/isolation";
import {
  DEFAULT_RESOURCE_LIMITS,
  SandboxAnywhereRpcError,
  RPC_ERROR_CODES,
  SpawnSandboxRequestSchema,
  isRpcNotificationFrame,
  isRpcRequestFrame,
  isRpcResponseFrame,
  type BrowserPolicy,
  type CommandPolicyConfig,
  type HostAgentMode,
  type HostHelloParams,
  type HostHelloResult,
  type McpConnectionInfo,
  type MountSpec,
  type NetworkMode,
  type NetworkPolicy,
  type NodeCapabilities,
  type RedactionConfig,
  type ResourceLimits,
  type RpcErrorFrame,
  type RpcSuccessFrame,
} from "@sandbox-anywhere/protocol";
import { AuditLogger, type AuditEvent } from "./guardrails.js";
import {
  describeAuditEvent,
  formatTunnelLog,
  type LogLevel,
  type TunnelLogFormat,
} from "./logger.js";
import { SandboxRuntime } from "./sandbox-runtime.js";

const NETWORK_MODE_RANK: Record<NetworkMode, number> = {
  none: 0,
  allowlist: 1,
  "allow-all": 2,
};

export interface EphemeralHostAgentConfig extends SelectDriverOptions {
  mode: "ephemeral";
  relayUrl: string;
  /** Pairing joinToken (legacy pre-allocated flow). Optional — if omitted along with `relayApiKey`, HostAgent requests an API key from Relay. */
  token?: string;
  /** Relay routing API key (`sbaw_...`) to initialize a sandbox session on connect. */
  relayApiKey?: string;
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
  /** Output format for logs passed to `onLog` (`pretty` cloudflared-style or `json`). Default: `pretty`. */
  logFormat?: TunnelLogFormat;
  /** Enable ANSI colors for `pretty` logs. Defaults to TTY detection. */
  logColor?: boolean;
  /** Suppress INF/DBG activity logs (show WRN/ERR only). Default: `false`. */
  quiet?: boolean;
  /** Receive structured redacted audit events as the agent interacts with the sandbox. */
  onAuditEvent?: (event: AuditEvent) => void;
  onLog?: (msg: string) => void;
}

export interface DaemonHostAgentConfig extends SelectDriverOptions {
  mode: "daemon";
  relayUrl: string;
  /** Pre-issued node token (legacy flow). Optional — if omitted along with `relayApiKey`, HostAgent requests an API key from Relay. */
  token?: string;
  /** Relay routing API key (`sbaw_...`) to register this daemon node. */
  relayApiKey?: string;
  nodeId: string;
  allowedRoots: string[];
  extraBinDirs?: string[];
  maxNetworkMode?: NetworkMode;
  allowedDomains?: string[];
  allowPrivateIps?: boolean;
  /** Optional host browser policy ceiling for daemon mode (cdp is never exposed to remote spawn requests). */
  browser?: BrowserPolicy;
  /** Maximum simultaneous dynamic sandboxes hosted by this daemon (default: 16). */
  maxSandboxes?: number;
  limits?: Partial<ResourceLimits>;
  commandPolicy?: CommandPolicyConfig;
  redaction?: RedactionConfig;
  labels?: Record<string, string>;
  auditLogPath?: string;
  /** Output format for logs passed to `onLog` (`pretty` cloudflared-style or `json`). Default: `pretty`. */
  logFormat?: TunnelLogFormat;
  /** Enable ANSI colors for `pretty` logs. Defaults to TTY detection. */
  logColor?: boolean;
  /** Suppress INF/DBG activity logs (show WRN/ERR only). Default: `false`. */
  quiet?: boolean;
  /** Receive structured redacted audit events as the agent interacts with the sandbox. */
  onAuditEvent?: (event: AuditEvent) => void;
  onLog?: (msg: string) => void;
}

export type HostAgentConfig = EphemeralHostAgentConfig | DaemonHostAgentConfig;

export const DEFAULT_RELAY_URL = "https://relay.sandbox-anywhere.com";

export function toRelayWsUrl(relayUrl: string): string {
  const url = new URL(relayUrl);
  if (url.protocol === "http:") url.protocol = "ws:";
  if (url.protocol === "https:") url.protocol = "wss:";
  if (!url.pathname.endsWith("/ws/host")) {
    url.pathname = url.pathname.replace(/\/+$/, "") + "/ws/host";
  }
  return url.toString();
}

export function toRelayHttpUrl(relayUrl: string): string {
  const url = new URL(relayUrl);
  if (url.protocol === "ws:") url.protocol = "http:";
  if (url.protocol === "wss:") url.protocol = "https:";
  url.pathname = url.pathname.replace(/\/ws\/host\/?$/, "").replace(/\/+$/, "");
  url.search = "";
  url.hash = "";
  return url.toString().replace(/\/+$/, "");
}

export class HostAgent {
  private readonly config: HostAgentConfig;
  private driver: IsolationDriver | null = null;
  private readonly sandboxes = new Map<string, SandboxRuntime>();
  private readonly inFlight = new Map<string, AbortController>();
  private readonly audit: AuditLogger;
  private ws: WebSocket | null = null;
  private connSeq = 0;
  private activeRelayApiKey: string | undefined;
  private sessionToken: string | undefined;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private stopped = false;
  private ephemeralSandboxId: string | null = null;
  private resolvedAllowedRoots: string[] = [];
  private readyResolve: (() => void) | null = null;
  private readyReject: ((err: Error) => void) | null = null;

  constructor(config: HostAgentConfig) {
    this.config = config;
    this.activeRelayApiKey = config.relayApiKey;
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

  private async requestApiKey(): Promise<void> {
    const httpBase = toRelayHttpUrl(this.config.relayUrl);
    const endpoint = `${httpBase}/v1/keys`;
    const body = {
      name:
        this.config.mode === "daemon"
          ? `daemon:${this.config.nodeId}`
          : "ephemeral-share",
    };

    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });

    if (!res.ok) {
      const text = await res.text().catch(() => "");
      throw new Error(
        `Failed to request API key from relay (${endpoint}): HTTP ${res.status}${text ? ` — ${text}` : ""}`,
      );
    }

    const data = (await res.json()) as {
      apiKey?: string;
      key?: { keyId: string; keyPrefix: string };
    };
    if (!data.apiKey || !data.key?.keyId) {
      throw new Error(`Relay returned invalid response from ${endpoint}`);
    }

    this.activeRelayApiKey = data.apiKey;
    this.log("INF", "Issued API key", {
      key: `${data.key.keyPrefix}...`,
    });
  }

  async start(): Promise<{
    sandboxId?: string;
    nodeId?: string;
    apiKeyId?: string;
    apiKey?: string;
    autoIssuedKey: boolean;
    mcp?: McpConnectionInfo;
  }> {
    this.stopped = false;
    this.driver = await selectIsolationDriver({
      unsafeNoSandbox: this.config.unsafeNoSandbox,
      preferredDriver: this.config.preferredDriver,
    });

    this.log("INF", "Starting tunnel", {
      relay: this.config.relayUrl,
      mode: this.config.mode,
      driver: this.driver.name,
      ...(this.config.mode === "daemon" ? { node: this.config.nodeId } : {}),
    });

    if (this.driver.unsafe) {
      this.log("WRN", "Running with --unsafe-no-sandbox; kernel-level OS isolation is DISABLED");
    }

    // Auto-request an API key when neither --relay-api-key nor legacy --token is provided
    let autoIssuedKey = false;
    if (!this.activeRelayApiKey && !this.config.token) {
      await this.requestApiKey();
      autoIssuedKey = true;
    }

    if (this.config.mode === "daemon") {
      if (this.config.allowedRoots.length === 0) {
        throw new Error("Daemon mode requires at least one --allow-root directory");
      }
      this.resolvedAllowedRoots = await Promise.all(
        this.config.allowedRoots.map((r) => fs.realpath(path.resolve(r))),
      );
    } else {
      // Ephemeral mode: prepare local sandbox immediately using placeholder ID until Relay assigns or confirms it
      const preId = `ephemeral_pending`;
      const runtime = await SandboxRuntime.create({
        sandboxId: preId,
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
      this.sandboxes.set(preId, runtime);
      this.ephemeralSandboxId = preId;
    }

    const helloResult = await this.connectOnce();
    return {
      sandboxId: helloResult.sandboxId,
      nodeId: helloResult.nodeId,
      apiKeyId: helloResult.apiKeyId,
      apiKey: this.activeRelayApiKey,
      autoIssuedKey,
      mcp: helloResult.mcp,
    };
  }

  async stop(): Promise<void> {
    this.stopped = true;
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    for (const controller of this.inFlight.values()) {
      controller.abort();
    }
    this.inFlight.clear();

    if (this.ws) {
      try {
        this.ws.close(1000, "Host agent shutting down");
      } catch {
        // ignore
      }
      this.ws = null;
    }

    for (const runtime of this.sandboxes.values()) {
      await runtime.close().catch(() => {});
    }
    this.sandboxes.clear();
  }

  private connectOnce(): Promise<HostHelloResult> {
    return new Promise<HostHelloResult>((resolve, reject) => {
      const wsUrl = toRelayWsUrl(this.config.relayUrl);
      const ws = new WebSocket(wsUrl);
      this.ws = ws;

      let handshakeCompleted = false;
      const helloId = "hello_1";
      const handshakeTimer = setTimeout(() => {
        if (!handshakeCompleted) {
          ws.close(4008, "Handshake timeout");
          reject(new Error(`Handshake with relay timed out (${wsUrl})`));
        }
      }, 15_000);
      handshakeTimer.unref?.();

      ws.addEventListener("open", () => {
        const helloParams = this.buildHelloParams();
        ws.send(
          JSON.stringify({
            jsonrpc: "2.0",
            id: helloId,
            method: "host.hello",
            params: helloParams,
          }),
        );
      });

      ws.addEventListener("message", (event) => {
        const raw = typeof event.data === "string" ? event.data : String(event.data);
        let frame: unknown;
        try {
          frame = JSON.parse(raw);
        } catch {
          return;
        }

        if (!handshakeCompleted) {
          if (isRpcResponseFrame(frame) && frame.id === helloId) {
            handshakeCompleted = true;
            clearTimeout(handshakeTimer);
            if ("error" in frame) {
              const err = new Error(
                `Relay rejected host handshake: ${frame.error.message} (code ${frame.error.code})`,
              );
              ws.close();
              reject(err);
              return;
            }
            const res = frame.result as HostHelloResult;
            this.sessionToken = res.sessionToken;

            // Re-key ephemeral sandbox to the authoritative sandboxId assigned by Relay
            if (
              this.config.mode === "ephemeral" &&
              res.sandboxId &&
              this.ephemeralSandboxId &&
              this.ephemeralSandboxId !== res.sandboxId
            ) {
              const runtime = this.sandboxes.get(this.ephemeralSandboxId);
              if (runtime) {
                runtime.setSandboxId(res.sandboxId);
                this.sandboxes.delete(this.ephemeralSandboxId);
                this.sandboxes.set(res.sandboxId, runtime);
                this.ephemeralSandboxId = res.sandboxId;
              }
            }

            this.startHeartbeat(res.heartbeatIntervalMs || 15_000);
            const connIndex = ++this.connSeq;
            const protocol = wsUrl.startsWith("wss:") ? "wss" : "ws";
            if (this.config.mode === "ephemeral") {
              this.log("INF", "Registered sandbox connection", {
                sandbox: res.sandboxId,
                conn: connIndex,
                protocol,
                ...(res.apiKeyId ? { keyId: res.apiKeyId } : {}),
              });
            } else {
              this.log("INF", "Registered node daemon connection", {
                node: res.nodeId,
                conn: connIndex,
                protocol,
                ...(res.apiKeyId ? { keyId: res.apiKeyId } : {}),
              });
            }
            this.readyResolve?.();
            resolve(res);
          }
          // Ignore all frames arriving before handshake completes
          return;
        }

        if (isRpcNotificationFrame(frame)) {
          if (frame.method === "rpc.cancel") {
            const targetId = (frame.params as { id?: string } | undefined)?.id;
            if (targetId) {
              this.inFlight.get(targetId)?.abort();
            }
          }
          return;
        }

        if (isRpcRequestFrame(frame)) {
          void this.handleIncomingRpc(ws, frame.id, frame.method, frame.sandboxId, frame.params);
        }
      });

      ws.addEventListener("error", () => {
        if (!handshakeCompleted) {
          clearTimeout(handshakeTimer);
          reject(new Error(`WebSocket connection error to ${wsUrl}`));
        }
      });

      ws.addEventListener("close", (ev) => {
        clearTimeout(handshakeTimer);
        if (this.heartbeatTimer) {
          clearInterval(this.heartbeatTimer);
          this.heartbeatTimer = null;
        }
        if (!handshakeCompleted) {
          reject(new Error(`Relay closed connection before handshake (code ${ev.code})`));
          return;
        }
        if (ev.code === 4001 || ev.code === 4002) {
          this.log("ERR", "Session closed permanently by relay", {
            code: ev.code,
            reason: ev.reason || "rejected",
          });
          void this.stop();
          return;
        }
        if (!this.stopped) {
          this.log("WRN", "Connection lost; scheduling reconnect", {
            code: ev.code,
            ...(ev.reason ? { reason: ev.reason } : {}),
            retryIn: "1s",
          });
          this.scheduleReconnect(1000);
        }
      });
    });
  }

  private scheduleReconnect(delayMs: number): void {
    if (this.stopped) return;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = setTimeout(async () => {
      if (this.stopped) return;
      try {
        await this.connectOnce();
      } catch (err) {
        const nextDelay = Math.min(delayMs * 2, 15_000);
        this.log("WRN", "Reconnect failed; retrying", {
          error: (err as Error).message,
          retryIn: `${Math.round(nextDelay / 1000)}s`,
        });
        this.scheduleReconnect(nextDelay);
      }
    }, delayMs);
    this.reconnectTimer.unref?.();
  }

  private startHeartbeat(intervalMs: number): void {
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    this.heartbeatTimer = setInterval(() => {
      if (this.ws && this.ws.readyState === WebSocket.OPEN) {
        this.ws.send(
          JSON.stringify({
            jsonrpc: "2.0",
            method: "host.ping",
            params: { ts: Date.now() },
          }),
        );
      }
    }, intervalMs);
    this.heartbeatTimer.unref?.();
  }

  private buildHelloParams(): HostHelloParams {
    const driver = this.driver!;
    const hostOs =
      process.platform === "linux"
        ? "linux"
        : process.platform === "darwin"
          ? "darwin"
          : "other";

    if (this.config.mode === "ephemeral") {
      const runtime = this.ephemeralSandboxId
        ? this.sandboxes.get(this.ephemeralSandboxId)
        : undefined;
      return {
        mode: "ephemeral",
        ...(this.activeRelayApiKey ? { apiKey: this.activeRelayApiKey } : {}),
        ...(this.config.token ? { token: this.config.token } : {}),
        ...(this.sessionToken ? { sessionToken: this.sessionToken } : {}),
        sandboxInfo: runtime?.getInfo(),
      };
    }

    const limits: ResourceLimits = {
      ...DEFAULT_RESOURCE_LIMITS,
      ...(this.config.limits ?? {}),
    };

    const nodeCapabilities: NodeCapabilities = {
      nodeId: this.config.nodeId,
      os: hostOs,
      arch: process.arch,
      driver: driver.name,
      unsafe: driver.unsafe,
      allowedRoots: this.resolvedAllowedRoots,
      maxNetworkMode: this.config.maxNetworkMode ?? "none",
      ...(this.config.allowedDomains ? { allowedDomains: this.config.allowedDomains } : {}),
      limits,
      ...(this.config.labels ? { labels: this.config.labels } : {}),
    };

    return {
      mode: "daemon",
      ...(this.activeRelayApiKey ? { apiKey: this.activeRelayApiKey } : {}),
      ...(this.config.token ? { token: this.config.token } : {}),
      ...(this.sessionToken ? { sessionToken: this.sessionToken } : {}),
      nodeCapabilities,
    };
  }

  private async handleIncomingRpc(
    ws: WebSocket,
    id: string,
    method: string,
    sandboxId: string | undefined,
    params: unknown,
  ): Promise<void> {
    const controller = new AbortController();
    this.inFlight.set(id, controller);

    try {
      let result: unknown;

      let shouldStopAfterReply = false;

      if (method === "node.spawnSandbox") {
        result = await this.handleNodeSpawnSandbox(params);
      } else if (method === "node.destroySandbox") {
        if (this.config.mode !== "daemon") {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.POLICY_DENIED,
            "node.destroySandbox is only valid in daemon mode",
          );
        }
        const targetId = (params as { sandboxId?: string })?.sandboxId;
        if (!targetId) {
          throw new SandboxAnywhereRpcError(RPC_ERROR_CODES.INVALID_PARAMS, "Missing sandboxId");
        }
        const runtime = this.sandboxes.get(targetId);
        if (runtime) {
          await runtime.close();
          this.sandboxes.delete(targetId);
        }
        result = { destroyed: true };
      } else {
        const effectiveSandboxId = sandboxId ?? this.ephemeralSandboxId;
        const runtime = effectiveSandboxId ? this.sandboxes.get(effectiveSandboxId) : undefined;
        if (!runtime) {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.SANDBOX_NOT_FOUND,
            `Sandbox "${effectiveSandboxId ?? "unknown"}" is not active on this host`,
          );
        }
        result = await runtime.handleRpc(method, params, controller.signal);

        if (method === "sandbox.close") {
          this.sandboxes.delete(runtime.sandboxId);
          if (this.config.mode === "ephemeral") {
            shouldStopAfterReply = true;
          }
        }
      }

      if (ws.readyState === WebSocket.OPEN) {
        const reply: RpcSuccessFrame = { jsonrpc: "2.0", id, result };
        ws.send(JSON.stringify(reply));
      }

      if (shouldStopAfterReply) {
        setTimeout(() => void this.stop(), 25).unref?.();
      }
    } catch (err) {
      if (ws.readyState === WebSocket.OPEN) {
        const rpcErr =
          err instanceof SandboxAnywhereRpcError
            ? err.toRpcError()
            : {
                code: RPC_ERROR_CODES.INTERNAL_ERROR,
                message: err instanceof Error ? err.message : String(err),
              };
        const reply: RpcErrorFrame = { jsonrpc: "2.0", id, error: rpcErr };
        ws.send(JSON.stringify(reply));
      }
    } finally {
      this.inFlight.delete(id);
    }
  }

  private async handleNodeSpawnSandbox(rawParams: unknown) {
    if (this.config.mode !== "daemon") {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.POLICY_DENIED,
        "Host agent is running in ephemeral mode and cannot spawn dynamic sandboxes",
      );
    }

    const maxSandboxes = this.config.maxSandboxes ?? 16;
    if (this.sandboxes.size >= maxSandboxes) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.LIMIT_EXCEEDED,
        `Node "${this.config.nodeId}" reached maximum active sandboxes (${maxSandboxes})`,
      );
    }

    const req = SpawnSandboxRequestSchema.parse(rawParams);
    if (this.sandboxes.has(req.sandboxId)) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Sandbox "${req.sandboxId}" already exists on node "${this.config.nodeId}"`,
      );
    }

    const effectiveNetwork = this.validateRequestedNetwork(req.network);
    const effectiveBrowser = this.validateRequestedBrowser(req.browser, effectiveNetwork);

    const runtime = await SandboxRuntime.create({
      sandboxId: req.sandboxId,
      nodeId: this.config.nodeId,
      mode: "daemon",
      driver: this.driver!,
      mounts: req.mounts,
      allowedRoots: this.resolvedAllowedRoots,
      extraBinDirs: this.config.extraBinDirs,
      network: effectiveNetwork,
      browser: effectiveBrowser,
      limits: this.config.limits,
      commandPolicy: this.config.commandPolicy,
      redaction: this.config.redaction,
      // Apply strict remote env sanitization so remote createSandbox cannot override PATH/HOME/IFS/SHELLOPTS/etc.
      baseEnv: sanitizeRemoteEnv(req.env),
      metadata: req.metadata,
      auditLogger: this.audit,
    });

    this.sandboxes.set(req.sandboxId, runtime);
    return runtime.getInfo();
  }

  /**
   * Host-side defense in depth: requested network policy can never exceed the daemon's ceiling.
   */
  private validateRequestedNetwork(requested?: NetworkPolicy): NetworkPolicy {
    if (this.config.mode !== "daemon") {
      return requested ?? { mode: "none" };
    }

    const maxMode = this.config.maxNetworkMode ?? "none";
    const desired = requested ?? { mode: "none" };

    if (NETWORK_MODE_RANK[desired.mode] > NETWORK_MODE_RANK[maxMode]) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.POLICY_DENIED,
        `Requested network mode "${desired.mode}" exceeds node ceiling "${maxMode}"`,
      );
    }

    if (desired.mode === "allowlist") {
      const hostAllowlist = this.config.allowedDomains;
      const requestedDomains = desired.allowedDomains ?? hostAllowlist ?? [];

      if (hostAllowlist && hostAllowlist.length > 0) {
        for (const domain of requestedDomains) {
          if (!isDomainPatternSubset(domain, hostAllowlist)) {
            throw new SandboxAnywhereRpcError(
              RPC_ERROR_CODES.POLICY_DENIED,
              `Requested domain "${domain}" is not permitted by node allowlist`,
            );
          }
        }
      }

      return {
        mode: "allowlist",
        allowedDomains: requestedDomains,
        allowPrivateIps: Boolean(this.config.allowPrivateIps && desired.allowPrivateIps),
      };
    }

    return {
      mode: desired.mode,
      allowPrivateIps: Boolean(this.config.allowPrivateIps && desired.allowPrivateIps),
    };
  }

  /**
   * Host-side defense in depth for daemon mode: remote requests may never attach to host CDP
   * and cannot widen browser domains, localhost ports, write access, or headful mode beyond daemon config.
   */
  private validateRequestedBrowser(
    requested:
      | {
          mode: "off" | "isolated";
          allowedDomains?: string[];
          allowLocalhostPorts?: number[];
          readOnly?: boolean;
          allowHeadful?: boolean;
          maxTabs?: number;
        }
      | undefined,
    effectiveNetwork: NetworkPolicy,
  ): BrowserPolicy | undefined {
    if (this.config.mode !== "daemon") return undefined;
    const hostBrowser = this.config.browser;
    if (!requested || requested.mode === "off") {
      return hostBrowser?.mode === "isolated" ? hostBrowser : { mode: "off" };
    }
    if (!hostBrowser || hostBrowser.mode !== "isolated") {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.POLICY_DENIED,
        'Remote browser mode "isolated" is disabled on this daemon node (start daemon with --browser isolated)',
      );
    }

    const hostDomains =
      hostBrowser.allowedDomains && hostBrowser.allowedDomains.length > 0
        ? hostBrowser.allowedDomains
        : effectiveNetwork.mode === "allow-all"
          ? ["*"]
          : effectiveNetwork.allowedDomains ?? [];
    const reqDomains = requested.allowedDomains ?? hostDomains;
    if (hostDomains.length > 0 && !hostDomains.includes("*")) {
      for (const d of reqDomains) {
        if (!isDomainPatternSubset(d, hostDomains)) {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.POLICY_DENIED,
            `Requested browser domain "${d}" is not permitted by node browser allowlist`,
          );
        }
      }
    }

    const hostPorts = new Set(hostBrowser.allowLocalhostPorts ?? []);
    const reqPorts = requested.allowLocalhostPorts ?? [];
    for (const p of reqPorts) {
      if (!hostPorts.has(p)) {
        throw new SandboxAnywhereRpcError(
          RPC_ERROR_CODES.POLICY_DENIED,
          `Requested browser localhost port ${p} is not permitted by node allowlist`,
        );
      }
    }

    return {
      ...hostBrowser,
      mode: "isolated",
      allowedDomains: reqDomains,
      allowLocalhostPorts:
        requested.allowLocalhostPorts ?? hostBrowser.allowLocalhostPorts ?? [],
      readOnly: Boolean(hostBrowser.readOnly || requested.readOnly),
      allowHeadful: Boolean(hostBrowser.allowHeadful && requested.allowHeadful),
      maxTabs: Math.min(requested.maxTabs ?? hostBrowser.maxTabs ?? 8, hostBrowser.maxTabs ?? 8),
    };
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
