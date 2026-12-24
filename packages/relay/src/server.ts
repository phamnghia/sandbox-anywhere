import {
  MountSpecSchema,
  NetworkPolicySchema,
  RPC_ERROR_CODES,
  SandboxAnywhereRpcError,
  type McpConnectionInfo,
  type MountSpec,
  type NetworkPolicy,
  type RpcMethodMap,
  type RpcMethodName,
  type SandboxStatus,
} from "@sandbox-anywhere/protocol";
import { Hono, type Context } from "hono";
import { cors } from "hono/cors";
import { z } from "zod";
import { extractBearerToken, generateId, generateToken, hashApiKey } from "./auth.js";
import { TunnelHub, type TunnelSocketLike } from "./hub.js";
import { handleScopedMcpRequest } from "./mcp-handler.js";
import {
  InMemoryRelayStore,
  type ApiKeyRecord,
  type NodeRecord,
  type RelayStore,
  type SandboxRecord,
} from "./store.js";

const MAX_CONTROL_BODY_BYTES = 4 * 1024 * 1024;

export interface RelayServerOptions {
  /** Public base HTTP(S) URL used to build MCP URLs (e.g. `https://relay.example.com`). */
  publicUrl?: string;
  /** Pluggable store backend (defaults to `InMemoryRelayStore`). */
  store?: RelayStore;
  /** Optional CORS Access-Control-Allow-Origin value (e.g. `"*"` or `"https://app.example.com"`). */
  corsOrigin?: string;
}

export interface CreateApiKeyOptions {
  name?: string;
  /** Optional expiration TTL in milliseconds. Omit for a non-expiring API key. */
  ttlMs?: number;
}

export interface SanitizedApiKey {
  keyId: string;
  name: string;
  keyPrefix: string;
  revoked: boolean;
  createdAt: string;
  /** ISO-8601 expiration timestamp if set; omitted for non-expiring keys. */
  expiresAt?: string;
  lastUsedAt?: string;
}

export interface IssuedApiKeyResult {
  apiKey: string;
  key: SanitizedApiKey;
}

export interface CreatePairingOptions {
  apiKeyId: string;
  ttlMs?: number;
  metadata?: Record<string, string>;
}

export interface CreatePairingResult {
  sandboxId: string;
  joinToken: string;
  expiresAt: string;
  mcp: McpConnectionInfo;
  waitUntilReady(timeoutMs?: number): Promise<SandboxRecord>;
}

export interface CreateSandboxOnNodeOptions {
  apiKeyId: string;
  nodeId: string;
  mounts: MountSpec[];
  network?: NetworkPolicy;
  env?: Record<string, string>;
  metadata?: Record<string, string>;
}

export interface CreateSandboxOnNodeResult {
  sandbox: SandboxRecord;
  mcp: McpConnectionInfo;
}

export interface RegisterNodeTokenOptions {
  apiKeyId: string;
  allowedNodeId?: string;
  labels?: Record<string, string>;
}

const CreateApiKeyBodySchema = z.object({
  name: z.string().min(1).max(128).optional(),
  ttlMs: z.number().int().positive().optional(),
});

const CreateSandboxBodySchema = z.object({
  nodeId: z.string().min(1),
  mounts: z.array(MountSpecSchema).min(1),
  network: NetworkPolicySchema.optional(),
  env: z.record(z.string(), z.string()).optional(),
  metadata: z.record(z.string(), z.string()).optional(),
});

const CreatePairingBodySchema = z.object({
  ttlMs: z.number().int().positive().max(86_400_000).optional(),
  metadata: z.record(z.string(), z.string()).optional(),
});

const CreateNodeTokenBodySchema = z.object({
  allowedNodeId: z.string().min(1).optional(),
  labels: z.record(z.string(), z.string()).optional(),
});

const WaitSandboxBodySchema = z.object({
  timeoutMs: z.number().int().positive().max(300_000).optional(),
});

const RpcProxyBodySchema = z.object({
  method: z.string().min(1),
  params: z.unknown().optional(),
  timeoutMs: z.number().int().positive().optional(),
});

const ALLOWED_SANDBOX_RPC_METHODS = new Set<string>([
  "sandbox.info",
  "sandbox.close",
  "exec.run",
  "proc.start",
  "proc.list",
  "proc.logs",
  "proc.writeStdin",
  "proc.kill",
  "fs.read",
  "fs.write",
  "fs.edit",
  "fs.list",
  "fs.remove",
]);

export interface BunUpgradeableServer {
  upgrade(req: Request, options?: { data?: unknown }): boolean;
}

export type RelayHonoEnv = {
  Bindings: BunUpgradeableServer | undefined;
  Variables: {
    apiKey: ApiKeyRecord;
  };
};

export interface RelayServer {
  readonly app: Hono<RelayHonoEnv>;
  readonly store: RelayStore;
  readonly hub: TunnelHub;
  fetch(req: Request, server?: BunUpgradeableServer): Promise<Response>;
  readonly websocket: {
    maxPayloadLength: number;
    open(ws: TunnelSocketLike): void;
    message(ws: TunnelSocketLike, message: string | Buffer | Uint8Array): void;
    close(ws: TunnelSocketLike): void;
  };
  createApiKey(options?: CreateApiKeyOptions): Promise<IssuedApiKeyResult>;
  getApiKey(keyId: string): Promise<ApiKeyRecord | undefined>;
  revokeApiKey(keyId: string): Promise<void>;
  createPairing(options: CreatePairingOptions): Promise<CreatePairingResult>;
  registerNodeToken(options: RegisterNodeTokenOptions): Promise<{ token: string }>;
  createSandboxOnNode(options: CreateSandboxOnNodeOptions): Promise<CreateSandboxOnNodeResult>;
  waitForSandboxReady(sandboxId: string, timeoutMs?: number): Promise<SandboxRecord>;
  getSandbox(sandboxId: string): Promise<SandboxRecord | undefined>;
  listSandboxes(): Promise<SandboxRecord[]>;
  listNodes(): Promise<NodeRecord[]>;
  closeSandbox(sandboxId: string): Promise<void>;
  callSandboxRpc<M extends RpcMethodName>(
    sandboxId: string,
    method: M,
    params: RpcMethodMap[M]["params"],
    options?: { timeoutMs?: number; signal?: AbortSignal },
  ): Promise<RpcMethodMap[M]["result"]>;
  buildMcpConnection(sandboxId: string, mcpToken: string, baseUrl?: string): McpConnectionInfo;
}

export function createRelayServer(options: RelayServerOptions = {}): RelayServer {
  const store = options.store ?? new InMemoryRelayStore();
  const configuredBaseUrl = options.publicUrl?.replace(/\/+$/, "");

  function buildMcpConnection(
    sandboxId: string,
    mcpToken: string,
    requestOrigin?: string,
  ): McpConnectionInfo {
    const base = configuredBaseUrl ?? requestOrigin ?? "http://127.0.0.1:8787";
    return {
      sandboxId,
      url: `${base}/mcp/${sandboxId}`,
      token: mcpToken,
      headers: {
        Authorization: `Bearer ${mcpToken}`,
      },
    };
  }

  const hub = new TunnelHub(store, { buildMcpConnection });

  async function createApiKey(opts: CreateApiKeyOptions = {}): Promise<IssuedApiKeyResult> {
    const rawKey = generateToken("sbaw");
    const now = Date.now();
    const expiresAt = opts.ttlMs !== undefined ? now + opts.ttlMs : undefined;

    const record: ApiKeyRecord = {
      keyId: generateId("key"),
      name: opts.name?.trim() || "default",
      keyHash: hashApiKey(rawKey),
      keyPrefix: rawKey.slice(0, 15),
      revoked: false,
      createdAt: now,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
    };

    await store.createApiKey(record);
    return {
      apiKey: rawKey,
      key: sanitizeApiKeyRecord(record),
    };
  }

  async function createPairing(
    opts: CreatePairingOptions,
    requestOrigin?: string,
  ): Promise<CreatePairingResult> {
    const sandboxId = generateId("sbx");
    const joinToken = generateToken("hbjoin");
    const mcpToken = generateToken("hbmcp");
    const now = Date.now();
    const expiresAt = now + (opts.ttlMs ?? 5 * 60_000);

    await store.createPairing({
      sandboxId,
      apiKeyId: opts.apiKeyId,
      joinToken,
      mcpToken,
      createdAt: now,
      expiresAt,
      used: false,
      metadata: opts.metadata,
    });

    await store.upsertSandbox({
      sandboxId,
      apiKeyId: opts.apiKeyId,
      mode: "ephemeral",
      mcpToken,
      status: "pending",
      metadata: opts.metadata,
      createdAt: now,
      updatedAt: now,
    });

    return {
      sandboxId,
      joinToken,
      expiresAt: new Date(expiresAt).toISOString(),
      mcp: buildMcpConnection(sandboxId, mcpToken, requestOrigin),
      waitUntilReady: (timeoutMs) => hub.waitForSandboxReady(sandboxId, timeoutMs),
    };
  }

  async function registerNodeToken(opts: RegisterNodeTokenOptions): Promise<{ token: string }> {
    const token = generateToken("hbnode");
    await store.createNodeToken({
      token,
      apiKeyId: opts.apiKeyId,
      allowedNodeId: opts.allowedNodeId,
      labels: opts.labels,
      createdAt: Date.now(),
      revoked: false,
    });
    return { token };
  }

  async function createSandboxOnNode(
    opts: CreateSandboxOnNodeOptions,
    requestOrigin?: string,
  ): Promise<CreateSandboxOnNodeResult> {
    const node = await store.getNode(opts.nodeId);
    if (!node || node.status !== "online") {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.SANDBOX_OFFLINE,
        `Node "${opts.nodeId}" is not online`,
      );
    }

    const sandboxId = generateId("sbx");
    const mcpToken = generateToken("hbmcp");

    const info = await hub.callNodeRpc(opts.nodeId, "node.spawnSandbox", {
      sandboxId,
      mounts: opts.mounts,
      network: opts.network,
      env: opts.env,
      metadata: opts.metadata,
    });

    const now = Date.now();
    const record: SandboxRecord = {
      sandboxId,
      apiKeyId: opts.apiKeyId,
      mode: "daemon",
      nodeId: opts.nodeId,
      mcpToken,
      status: "ready",
      info,
      metadata: opts.metadata,
      createdAt: now,
      updatedAt: now,
    };

    try {
      await store.upsertSandbox(record);
    } catch (err) {
      // Prevent orphaned sandbox on the remote node if Relay store persistence fails
      await hub.callNodeRpc(opts.nodeId, "node.destroySandbox", { sandboxId }).catch(() => {});
      throw err;
    }

    return {
      sandbox: record,
      mcp: buildMcpConnection(sandboxId, mcpToken, requestOrigin),
    };
  }

  async function closeSandbox(sandboxId: string): Promise<void> {
    const record = await store.getSandbox(sandboxId);
    if (!record || record.status === "closed") return;

    try {
      if (record.mode === "daemon" && record.nodeId) {
        await hub.callNodeRpc(record.nodeId, "node.destroySandbox", { sandboxId });
      } else if (record.status === "ready") {
        await hub.callSandboxRpc(sandboxId, "sandbox.close", {}, { timeoutMs: 10_000 });
      }
    } catch {
      // Best effort cleanup if host is already offline
    }

    record.status = "closed";
    record.updatedAt = Date.now();
    await store.upsertSandbox(record);
  }

  const app = new Hono<RelayHonoEnv>();

  // Skip CORS wrapping on /ws/host so 101 WebSocket upgrades remain untouched
  if (options.corsOrigin) {
    const corsMiddleware = cors({
      origin: options.corsOrigin,
      allowMethods: ["GET", "POST", "DELETE", "OPTIONS"],
      allowHeaders: ["Authorization", "Content-Type", "Accept", "Mcp-Session-Id", "Last-Event-ID"],
      exposeHeaders: ["Mcp-Session-Id"],
    });
    app.use("*", async (c, next) => {
      if (c.req.path === "/ws/host") {
        await next();
        return;
      }
      return corsMiddleware(c, next);
    });
  }

  // Centralized error handling
  app.onError((err, c) => {
    if (err instanceof SandboxAnywhereRpcError) {
      const status =
        err.code === RPC_ERROR_CODES.LIMIT_EXCEEDED
          ? 413
          : err.code === RPC_ERROR_CODES.SANDBOX_NOT_FOUND
            ? 404
            : err.code === RPC_ERROR_CODES.SANDBOX_OFFLINE
              ? 503
              : err.code === RPC_ERROR_CODES.POLICY_DENIED ||
                  err.code === RPC_ERROR_CODES.READ_ONLY_MOUNT ||
                  err.code === RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX
                ? 403
                : 400;
      return c.json({ error: err.toRpcError() }, status);
    }
    if (err instanceof z.ZodError) {
      return c.json(
        { error: { code: RPC_ERROR_CODES.INVALID_PARAMS, message: err.message } },
        400,
      );
    }
    if (err instanceof SyntaxError) {
      return c.json(
        { error: { code: RPC_ERROR_CODES.PARSE_ERROR, message: "Invalid JSON body" } },
        400,
      );
    }
    return c.json(
      {
        error: {
          code: RPC_ERROR_CODES.INTERNAL_ERROR,
          message: err instanceof Error ? err.message : String(err),
        },
      },
      500,
    );
  });

  app.notFound((c) => c.json({ error: "Not Found" }, 404));

  // Health check
  app.get("/health", (c) => c.json({ ok: true, service: "sandbox-anywhere-relay" }));

  // Outbound HostAgent WebSocket tunnel endpoint
  app.get("/ws/host", (c) => {
    const origin = new URL(c.req.url).origin;
    const server = c.env;
    if (server && server.upgrade(c.req.raw, { data: { origin } })) {
      return new Response(null, { status: 101 });
    }
    return c.json({ error: "WebSocket upgrade required on /ws/host" }, 426);
  });

  // Scoped MCP Streamable HTTP endpoint
  app.all("/mcp/:sandboxId", async (c) => {
    const sandboxId = c.req.param("sandboxId");
    return handleScopedMcpRequest(c.req.raw, sandboxId, store, hub);
  });

  // Public bootstrap endpoint: mint a non-expiring routing API key
  app.post("/v1/keys", async (c) => {
    const body = CreateApiKeyBodySchema.parse(await readJsonOrEmpty(c.req.raw));
    const issued = await createApiKey(body);
    return c.json(issued, 201);
  });

  // All other /v1/* endpoints are strictly routed & isolated by Bearer API key
  const v1 = new Hono<RelayHonoEnv>();
  v1.use("*", async (c, next) => {
    const token = extractBearerToken(c.req.raw);
    if (!token) {
      return c.json({ error: "Missing Authorization: Bearer <apiKey>" }, 401);
    }
    const keyRec = await store.getApiKeyByHash(hashApiKey(token));
    if (!keyRec || keyRec.revoked) {
      return c.json({ error: "Unauthorized" }, 401);
    }
    if (keyRec.expiresAt !== undefined && Date.now() > keyRec.expiresAt) {
      return c.json({ error: "API key expired" }, 401);
    }
    void store.touchApiKeyLastUsed(keyRec.keyId, Date.now()).catch(() => {});
    c.set("apiKey", keyRec);
    await next();
  });

  v1.get("/keys/me", (c) => {
    return c.json({ key: sanitizeApiKeyRecord(c.get("apiKey")) });
  });

  v1.delete("/keys/me", async (c) => {
    const keyId = c.get("apiKey").keyId;
    await store.revokeApiKey(keyId);
    await hub.disconnectByApiKey(keyId, "API key revoked");
    return c.json({ revoked: true });
  });

  v1.post("/pairings", async (c) => {
    const origin = getRequestOrigin(c);
    const body = CreatePairingBodySchema.parse(await readJsonOrEmpty(c.req.raw));
    const pairing = await createPairing(
      { ...body, apiKeyId: c.get("apiKey").keyId },
      origin,
    );
    return c.json(
      {
        sandboxId: pairing.sandboxId,
        joinToken: pairing.joinToken,
        expiresAt: pairing.expiresAt,
        mcp: pairing.mcp,
      },
      201,
    );
  });

  v1.post("/nodes/tokens", async (c) => {
    const body = CreateNodeTokenBodySchema.parse(await readJsonOrEmpty(c.req.raw));
    const issued = await registerNodeToken({
      ...body,
      apiKeyId: c.get("apiKey").keyId,
    });
    return c.json(issued, 201);
  });

  v1.get("/nodes", async (c) => {
    const nodes = await store.listNodesByApiKey(c.get("apiKey").keyId);
    return c.json({
      nodes: nodes.map((n) => ({
        nodeId: n.nodeId,
        apiKeyId: n.apiKeyId,
        status: n.status === "online" && hub.hasLiveNode(n.nodeId) ? "online" : "offline",
        capabilities: n.capabilities,
        connectedAt: new Date(n.connectedAt).toISOString(),
        lastSeenAt: new Date(n.lastSeenAt).toISOString(),
      })),
    });
  });

  v1.get("/sandboxes", async (c) => {
    const origin = getRequestOrigin(c);
    const sandboxes = await store.listSandboxesByApiKey(c.get("apiKey").keyId);
    return c.json({
      sandboxes: sandboxes.map((s) =>
        sanitizeSandboxRecord(s, buildMcpConnection(s.sandboxId, s.mcpToken, origin), hub),
      ),
    });
  });

  v1.post("/sandboxes", async (c) => {
    const origin = getRequestOrigin(c);
    const apiKeyId = c.get("apiKey").keyId;
    const body = CreateSandboxBodySchema.parse(await readJsonOrEmpty(c.req.raw));
    const targetNode = await store.getNode(body.nodeId);
    if (!targetNode || targetNode.apiKeyId !== apiKeyId) {
      return c.json({ error: `Node "${body.nodeId}" not found` }, 404);
    }
    const created = await createSandboxOnNode({ ...body, apiKeyId }, origin);
    return c.json(
      {
        sandbox: sanitizeSandboxRecord(created.sandbox, created.mcp, hub),
        mcp: created.mcp,
      },
      201,
    );
  });

  v1.get("/sandboxes/:sandboxId", async (c) => {
    const origin = getRequestOrigin(c);
    const sandboxId = c.req.param("sandboxId");
    const sbx = await store.getSandbox(sandboxId);
    if (!sbx || sbx.apiKeyId !== c.get("apiKey").keyId) {
      return c.json({ error: "Sandbox not found" }, 404);
    }
    const mcp = buildMcpConnection(sbx.sandboxId, sbx.mcpToken, origin);
    return c.json({
      sandbox: sanitizeSandboxRecord(sbx, mcp, hub),
      mcp,
    });
  });

  v1.delete("/sandboxes/:sandboxId", async (c) => {
    const sandboxId = c.req.param("sandboxId");
    const sbx = await store.getSandbox(sandboxId);
    if (!sbx || sbx.apiKeyId !== c.get("apiKey").keyId) {
      return c.json({ error: "Sandbox not found" }, 404);
    }
    await closeSandbox(sandboxId);
    return c.json({ closed: true });
  });

  v1.post("/sandboxes/:sandboxId/wait", async (c) => {
    const origin = getRequestOrigin(c);
    const sandboxId = c.req.param("sandboxId");
    const apiKeyId = c.get("apiKey").keyId;
    const existing = await store.getSandbox(sandboxId);
    if (existing && existing.apiKeyId !== apiKeyId) {
      return c.json({ error: "Sandbox not found" }, 404);
    }
    const body = WaitSandboxBodySchema.parse(await readJsonOrEmpty(c.req.raw));
    const sbx = await hub.waitForSandboxReady(sandboxId, body.timeoutMs ?? 60_000);
    if (sbx.apiKeyId !== apiKeyId) {
      return c.json({ error: "Sandbox not found" }, 404);
    }
    const mcp = buildMcpConnection(sbx.sandboxId, sbx.mcpToken, origin);
    return c.json({
      sandbox: sanitizeSandboxRecord(sbx, mcp, hub),
      mcp,
    });
  });

  v1.post("/sandboxes/:sandboxId/rpc", async (c) => {
    const sandboxId = c.req.param("sandboxId");
    const existing = await store.getSandbox(sandboxId);
    if (!existing || existing.apiKeyId !== c.get("apiKey").keyId) {
      return c.json({ error: "Sandbox not found" }, 404);
    }
    const body = RpcProxyBodySchema.parse(await readJsonOrEmpty(c.req.raw));
    if (!ALLOWED_SANDBOX_RPC_METHODS.has(body.method)) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.POLICY_DENIED,
        `RPC method "${body.method}" is not allowed on /v1/sandboxes/:id/rpc`,
      );
    }
    const result = await hub.callSandboxRpc(
      sandboxId,
      body.method as RpcMethodName,
      (body.params ?? {}) as never,
      { timeoutMs: body.timeoutMs },
    );
    return c.json({ result });
  });

  app.route("/v1", v1);

  return {
    app,
    store,
    hub,
    fetch: (req, server) => Promise.resolve(app.fetch(req, server)),
    websocket: {
      maxPayloadLength: 8 * 1024 * 1024,
      open(ws: TunnelSocketLike) {
        hub.handleOpen(ws);
      },
      message(ws: TunnelSocketLike, message: string | Buffer | Uint8Array) {
        const text = typeof message === "string" ? message : Buffer.from(message).toString("utf8");
        void hub.handleMessage(ws, text);
      },
      close(ws: TunnelSocketLike) {
        void hub.handleClose(ws);
      },
    },
    createApiKey,
    getApiKey: (keyId) => store.getApiKey(keyId),
    revokeApiKey: (keyId) => store.revokeApiKey(keyId),
    createPairing: (opts) => createPairing(opts),
    registerNodeToken,
    createSandboxOnNode: (opts) => createSandboxOnNode(opts),
    waitForSandboxReady: (sandboxId, timeoutMs) => hub.waitForSandboxReady(sandboxId, timeoutMs),
    getSandbox: (sandboxId) => store.getSandbox(sandboxId),
    listSandboxes: () => store.listSandboxes(),
    listNodes: () => store.listNodes(),
    closeSandbox,
    callSandboxRpc: (sandboxId, method, params, opts) =>
      hub.callSandboxRpc(sandboxId, method, params, opts),
    buildMcpConnection,
  };
}

function getRequestOrigin(c: Context<RelayHonoEnv>): string {
  return new URL(c.req.url).origin;
}

function sanitizeApiKeyRecord(record: ApiKeyRecord): SanitizedApiKey {
  return {
    keyId: record.keyId,
    name: record.name,
    keyPrefix: record.keyPrefix,
    revoked: record.revoked,
    createdAt: new Date(record.createdAt).toISOString(),
    ...(record.expiresAt !== undefined ? { expiresAt: new Date(record.expiresAt).toISOString() } : {}),
    ...(record.lastUsedAt ? { lastUsedAt: new Date(record.lastUsedAt).toISOString() } : {}),
  };
}

function sanitizeSandboxRecord(record: SandboxRecord, mcp: McpConnectionInfo, hub: TunnelHub) {
  const status: SandboxStatus =
    record.status === "ready" && !hub.hasLiveConnection(record) ? "disconnected" : record.status;
  return {
    sandboxId: record.sandboxId,
    apiKeyId: record.apiKeyId,
    mode: record.mode,
    nodeId: record.nodeId,
    status,
    info: record.info,
    metadata: record.metadata,
    mcpUrl: mcp.url,
    createdAt: new Date(record.createdAt).toISOString(),
    updatedAt: new Date(record.updatedAt).toISOString(),
  };
}

async function readJsonOrEmpty(req: Request): Promise<Record<string, unknown>> {
  const declaredLen = req.headers.get("content-length");
  if (declaredLen && Number.parseInt(declaredLen, 10) > MAX_CONTROL_BODY_BYTES) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.LIMIT_EXCEEDED,
      `Request body exceeds ${MAX_CONTROL_BODY_BYTES} bytes`,
    );
  }
  const buf = await req.arrayBuffer();
  if (buf.byteLength > MAX_CONTROL_BODY_BYTES) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.LIMIT_EXCEEDED,
      `Request body exceeds ${MAX_CONTROL_BODY_BYTES} bytes`,
    );
  }
  const text = Buffer.from(buf).toString("utf8");
  if (!text.trim()) return {};
  return JSON.parse(text) as Record<string, unknown>;
}
