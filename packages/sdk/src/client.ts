import {
  SandboxAnywhereRpcError,
  RPC_ERROR_CODES,
  type EditFileRequest,
  type EditFileResult,
  type ExecRequest,
  type ExecResult,
  type FileEntry,
  type ListFilesRequest,
  type McpConnectionInfo,
  type MountSpec,
  type NetworkPolicy,
  type NodeCapabilities,
  type ProcessInfo,
  type ProcessKillRequest,
  type ProcessLogsRequest,
  type ProcessLogsResult,
  type ProcessStartRequest,
  type ProcessWriteStdinRequest,
  type ReadFileRequest,
  type ReadFileResult,
  type RemoveFileRequest,
  type RpcMethodMap,
  type RpcMethodName,
  type SandboxInfo,
  type SandboxStatus,
  type WriteFileRequest,
} from "@sandbox-anywhere/protocol";

export interface SandboxAnywhereClientOptions {
  relayUrl: string;
  apiKey?: string;
  fetchImpl?: typeof fetch;
}

export interface PairingHandle {
  sandboxId: string;
  joinToken: string;
  expiresAt: string;
  mcp: McpConnectionInfo;
  waitUntilReady(timeoutMs?: number): Promise<RemoteSandbox>;
}

export interface ApiKeySummary {
  keyId: string;
  name: string;
  keyPrefix: string;
  revoked: boolean;
  createdAt: string;
  /** ISO-8601 expiration timestamp if set; omitted for non-expiring keys. */
  expiresAt?: string;
  lastUsedAt?: string;
}

export interface IssuedApiKey {
  apiKey: string;
  key: ApiKeySummary;
}

export interface NodeSummary {
  nodeId: string;
  apiKeyId: string;
  status: "online" | "offline";
  capabilities: NodeCapabilities;
  connectedAt: string;
  lastSeenAt: string;
}

export interface SandboxSummary {
  sandboxId: string;
  apiKeyId: string;
  mode: "ephemeral" | "daemon";
  nodeId?: string;
  status: SandboxStatus;
  info?: SandboxInfo;
  metadata?: Record<string, string>;
  mcpUrl: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateSandboxOptions {
  nodeId: string;
  mounts: MountSpec[];
  network?: NetworkPolicy;
  env?: Record<string, string>;
  metadata?: Record<string, string>;
}

export class RemoteSandbox {
  readonly id: string;
  readonly mcp: McpConnectionInfo;
  private readonly client: SandboxAnywhereClient;

  constructor(client: SandboxAnywhereClient, sandboxId: string, mcp: McpConnectionInfo) {
    this.client = client;
    this.id = sandboxId;
    this.mcp = mcp;
  }

  getMcpConnection(): McpConnectionInfo {
    return { ...this.mcp, headers: { ...this.mcp.headers } };
  }

  rpc<M extends RpcMethodName>(
    method: M,
    params: RpcMethodMap[M]["params"],
    timeoutMs?: number,
  ): Promise<RpcMethodMap[M]["result"]> {
    return this.client.callSandboxRpc(this.id, method, params, timeoutMs);
  }

  info(): Promise<SandboxInfo> {
    return this.rpc("sandbox.info", {});
  }

  exec(command: string, options: Omit<ExecRequest, "command"> = {}): Promise<ExecResult> {
    return this.rpc("exec.run", { command, ...options }, options.timeoutMs ? options.timeoutMs + 15_000 : undefined);
  }

  startProcess(req: ProcessStartRequest): Promise<ProcessInfo> {
    return this.rpc("proc.start", req);
  }

  async listProcesses(): Promise<ProcessInfo[]> {
    const res = await this.rpc("proc.list", {});
    return res.processes;
  }

  processLogs(req: ProcessLogsRequest): Promise<ProcessLogsResult> {
    return this.rpc("proc.logs", req);
  }

  async writeStdin(req: ProcessWriteStdinRequest): Promise<void> {
    await this.rpc("proc.writeStdin", req);
  }

  async killProcess(req: ProcessKillRequest): Promise<void> {
    await this.rpc("proc.kill", req);
  }

  readFile(
    path: string,
    options: Omit<ReadFileRequest, "path"> = {},
  ): Promise<ReadFileResult> {
    return this.rpc("fs.read", { path, ...options });
  }

  writeFile(
    path: string,
    content: string,
    options: Omit<WriteFileRequest, "path" | "content"> = {},
  ): Promise<{ path: string; bytesWritten: number }> {
    return this.rpc("fs.write", { path, content, ...options });
  }

  editFile(req: EditFileRequest): Promise<EditFileResult> {
    return this.rpc("fs.edit", req);
  }

  async listFiles(
    path?: string,
    options: Omit<ListFilesRequest, "path"> = {},
  ): Promise<FileEntry[]> {
    const res = await this.rpc("fs.list", { ...(path ? { path } : {}), ...options });
    return res.entries;
  }

  async removeFile(
    path: string,
    options: Omit<RemoveFileRequest, "path"> = {},
  ): Promise<void> {
    await this.rpc("fs.remove", { path, ...options });
  }

  async close(): Promise<void> {
    await this.client.closeSandbox(this.id);
  }
}

export class SandboxAnywhereClient {
  private readonly baseUrl: string;
  private readonly apiKey?: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: SandboxAnywhereClientOptions) {
    this.baseUrl = options.relayUrl.replace(/\/+$/, "");
    this.apiKey = options.apiKey;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  async createApiKey(
    options: { name?: string; ttlMs?: number } = {},
  ): Promise<IssuedApiKey> {
    return this.request<IssuedApiKey>("POST", "/v1/keys", options);
  }

  async getMyApiKey(): Promise<ApiKeySummary> {
    const res = await this.request<{ key: ApiKeySummary }>("GET", "/v1/keys/me");
    return res.key;
  }

  async revokeMyApiKey(): Promise<void> {
    await this.request("DELETE", "/v1/keys/me");
  }

  async createPairing(options: {
    ttlMs?: number;
    metadata?: Record<string, string>;
  } = {}): Promise<PairingHandle> {
    const res = await this.request<{
      sandboxId: string;
      joinToken: string;
      expiresAt: string;
      mcp: McpConnectionInfo;
    }>("POST", "/v1/pairings", options);

    return {
      ...res,
      waitUntilReady: (timeoutMs?: number) => this.waitForSandbox(res.sandboxId, timeoutMs),
    };
  }

  async registerNodeToken(options: {
    allowedNodeId?: string;
    labels?: Record<string, string>;
  } = {}): Promise<{ token: string }> {
    return this.request<{ token: string }>("POST", "/v1/nodes/tokens", options);
  }

  async listNodes(): Promise<NodeSummary[]> {
    const res = await this.request<{ nodes: NodeSummary[] }>("GET", "/v1/nodes");
    return res.nodes;
  }

  async listSandboxes(): Promise<SandboxSummary[]> {
    const res = await this.request<{ sandboxes: SandboxSummary[] }>("GET", "/v1/sandboxes");
    return res.sandboxes;
  }

  async createSandbox(options: CreateSandboxOptions): Promise<RemoteSandbox> {
    const res = await this.request<{
      sandbox: SandboxSummary;
      mcp: McpConnectionInfo;
    }>("POST", "/v1/sandboxes", options);
    return new RemoteSandbox(this, res.sandbox.sandboxId, res.mcp);
  }

  async connectSandbox(sandboxId: string): Promise<RemoteSandbox> {
    const res = await this.request<{
      sandbox: SandboxSummary;
      mcp: McpConnectionInfo;
    }>("GET", `/v1/sandboxes/${encodeURIComponent(sandboxId)}`);
    return new RemoteSandbox(this, res.sandbox.sandboxId, res.mcp);
  }

  async waitForSandbox(sandboxId: string, timeoutMs = 60_000): Promise<RemoteSandbox> {
    const res = await this.request<{
      sandbox: SandboxSummary;
      mcp: McpConnectionInfo;
    }>("POST", `/v1/sandboxes/${encodeURIComponent(sandboxId)}/wait`, { timeoutMs });
    return new RemoteSandbox(this, res.sandbox.sandboxId, res.mcp);
  }

  async closeSandbox(sandboxId: string): Promise<void> {
    await this.request("DELETE", `/v1/sandboxes/${encodeURIComponent(sandboxId)}`);
  }

  async callSandboxRpc<M extends RpcMethodName>(
    sandboxId: string,
    method: M,
    params: RpcMethodMap[M]["params"],
    timeoutMs?: number,
  ): Promise<RpcMethodMap[M]["result"]> {
    const res = await this.request<{ result: RpcMethodMap[M]["result"] }>(
      "POST",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/rpc`,
      { method, params, ...(timeoutMs ? { timeoutMs } : {}) },
    );
    return res.result;
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const headers: Record<string, string> = {};
    if (this.apiKey) {
      headers.Authorization = `Bearer ${this.apiKey}`;
    }
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });

    const data = (await response.json().catch(() => ({}))) as {
      error?: { code?: number; message?: string; data?: unknown } | string;
    };

    if (!response.ok) {
      if (typeof data.error === "object" && data.error) {
        throw new SandboxAnywhereRpcError(
          data.error.code ?? RPC_ERROR_CODES.INTERNAL_ERROR,
          data.error.message ?? `Relay HTTP ${response.status}`,
          data.error.data,
        );
      }
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INTERNAL_ERROR,
        typeof data.error === "string" ? data.error : `Relay HTTP ${response.status}`,
      );
    }

    return data as T;
  }
}
