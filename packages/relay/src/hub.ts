import crypto from "node:crypto";
import {
  SandboxAnywhereRpcError,
  RPC_ERROR_CODES,
  isRpcNotificationFrame,
  isRpcRequestFrame,
  isRpcResponseFrame,
  type HostHelloParams,
  type HostHelloResult,
  type McpConnectionInfo,
  type RpcErrorFrame,
  type RpcMethodMap,
  type RpcMethodName,
  type RpcRequestFrame,
  type RpcSuccessFrame,
  type SandboxInfo,
} from "@sandbox-anywhere/protocol";
import { generateId, generateToken, hashApiKey, safeTokenEqual } from "./auth.js";
import type { ApiKeyRecord, RelayStore, SandboxRecord } from "./store.js";

const MAX_WS_FRAME_BYTES = 8 * 1024 * 1024;

export interface TunnelSocketLike {
  send(data: string): void;
  close(code?: number, reason?: string): void;
  readyState?: number;
  data?: { origin?: string } | unknown;
}

interface PendingRpc {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
  socket: TunnelSocketLike;
}

interface ActiveConnection {
  socket: TunnelSocketLike;
  mode: "ephemeral" | "daemon";
  sessionToken: string;
  apiKeyId: string;
  sandboxId?: string;
  nodeId?: string;
}

export type BuildMcpConnectionFn = (
  sandboxId: string,
  mcpToken: string,
  requestOrigin?: string,
) => McpConnectionInfo;

export class TunnelHub {
  private readonly store: RelayStore;
  private readonly buildMcpConnection?: BuildMcpConnectionFn;
  private readonly socketToConn = new Map<TunnelSocketLike, ActiveConnection>();
  private readonly sandboxToSocket = new Map<string, TunnelSocketLike>();
  private readonly nodeToSocket = new Map<string, TunnelSocketLike>();
  private readonly pending = new Map<string, PendingRpc>();
  private readonly handshakeTimers = new Map<TunnelSocketLike, ReturnType<typeof setTimeout>>();
  private readonly readyWaiters = new Map<
    string,
    Array<{ resolve: (rec: SandboxRecord) => void; reject: (err: Error) => void }>
  >();

  constructor(store: RelayStore, options?: { buildMcpConnection?: BuildMcpConnectionFn }) {
    this.store = store;
    this.buildMcpConnection = options?.buildMcpConnection;
  }

  handleOpen(socket: TunnelSocketLike, handshakeTimeoutMs = 10_000): void {
    const timer = setTimeout(() => {
      this.handshakeTimers.delete(socket);
      if (!this.socketToConn.has(socket)) {
        try {
          socket.close(4008, "Handshake timeout");
        } catch {
          // ignore
        }
      }
    }, handshakeTimeoutMs);
    timer.unref?.();
    this.handshakeTimers.set(socket, timer);
  }

  private clearHandshakeTimer(socket: TunnelSocketLike): void {
    const timer = this.handshakeTimers.get(socket);
    if (timer) {
      clearTimeout(timer);
      this.handshakeTimers.delete(socket);
    }
  }

  async handleMessage(socket: TunnelSocketLike, raw: string): Promise<void> {
    if (Buffer.byteLength(raw, "utf8") > MAX_WS_FRAME_BYTES) {
      socket.close(1009, "Message too large");
      return;
    }
    let frame: unknown;
    try {
      frame = JSON.parse(raw);
    } catch {
      return;
    }

    if (isRpcRequestFrame(frame) && frame.method === "host.hello") {
      if (this.socketToConn.has(socket)) {
        const reply: RpcErrorFrame = {
          jsonrpc: "2.0",
          id: frame.id,
          error: {
            code: RPC_ERROR_CODES.INVALID_REQUEST,
            message: "Duplicate host.hello on already authenticated socket",
          },
        };
        socket.send(JSON.stringify(reply));
        return;
      }
      await this.handleHello(socket, frame.id, frame.params as HostHelloParams);
      return;
    }

    // All frames other than the initial host.hello require an authenticated tunnel socket
    const conn = this.socketToConn.get(socket);
    if (!conn) {
      return;
    }

    if (isRpcNotificationFrame(frame)) {
      if (frame.method === "host.ping") {
        if (conn.nodeId) {
          const node = await this.store.getNode(conn.nodeId);
          if (node) {
            node.lastSeenAt = Date.now();
            await this.store.upsertNode(node);
          }
        }
      }
      return;
    }

    if (isRpcResponseFrame(frame)) {
      const pending = this.pending.get(frame.id);
      if (!pending) return;
      // Prevent cross-socket / spoofed RPC response hijacking
      if (pending.socket !== socket) return;
      this.pending.delete(frame.id);
      clearTimeout(pending.timer);
      if ("error" in frame) {
        pending.reject(
          new SandboxAnywhereRpcError(frame.error.code, frame.error.message, frame.error.data),
        );
      } else {
        pending.resolve(frame.result);
      }
      return;
    }
  }

  async handleClose(socket: TunnelSocketLike): Promise<void> {
    this.clearHandshakeTimer(socket);
    const conn = this.socketToConn.get(socket);
    this.socketToConn.delete(socket);

    // Reject all in-flight RPCs on this socket
    for (const [id, item] of this.pending.entries()) {
      if (item.socket === socket) {
        this.pending.delete(id);
        clearTimeout(item.timer);
        item.reject(
          new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.SANDBOX_OFFLINE,
            "Host agent tunnel disconnected while command was in progress",
          ),
        );
      }
    }

    if (!conn) return;

    if (conn.mode === "ephemeral" && conn.sandboxId) {
      if (this.sandboxToSocket.get(conn.sandboxId) === socket) {
        this.sandboxToSocket.delete(conn.sandboxId);
        const existing = await this.store.getSandbox(conn.sandboxId).catch(() => undefined);
        if (existing && existing.status !== "closed") {
          existing.status = "disconnected";
          existing.updatedAt = Date.now();
          await this.store.upsertSandbox(existing).catch(() => {});
        }
      }
    } else if (conn.mode === "daemon" && conn.nodeId) {
      if (this.nodeToSocket.get(conn.nodeId) === socket) {
        this.nodeToSocket.delete(conn.nodeId);
        await this.store.setNodeOffline(conn.nodeId).catch(() => {});
        const sandboxes = await this.store.listSandboxes().catch(() => []);
        for (const sbx of sandboxes) {
          if (sbx.nodeId === conn.nodeId && sbx.status === "ready") {
            sbx.status = "disconnected";
            sbx.updatedAt = Date.now();
            await this.store.upsertSandbox(sbx).catch(() => {});
          }
        }
      }
    }
  }

  private async assertApiKeyActive(apiKeyId: string | undefined): Promise<void> {
    if (!apiKeyId) return;
    const keyRec = await this.store.getApiKey(apiKeyId);
    if (!keyRec) return;
    if (keyRec.revoked) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.UNAUTHORIZED,
        "API key has been revoked",
      );
    }
    if (keyRec.expiresAt !== undefined && Date.now() > keyRec.expiresAt) {
      throw new SandboxAnywhereRpcError(RPC_ERROR_CODES.UNAUTHORIZED, "API key has expired");
    }
  }

  /**
   * Immediately closes all live host-agent tunnels (ephemeral & daemon) belonging to a revoked/expired
   * API key and fails any pending RPCs or ready waiters.
   */
  async disconnectByApiKey(apiKeyId: string, reason = "API key revoked"): Promise<number> {
    const targets: TunnelSocketLike[] = [];
    for (const [socket, conn] of this.socketToConn.entries()) {
      if (conn.apiKeyId === apiKeyId) {
        targets.push(socket);
      }
    }

    for (const socket of targets) {
      try {
        socket.close(4001, reason);
      } catch {
        // ignore
      }
      await this.handleClose(socket);
    }

    const sandboxes = await this.store.listSandboxesByApiKey(apiKeyId).catch(() => []);
    for (const sbx of sandboxes) {
      const waiters = this.readyWaiters.get(sbx.sandboxId);
      if (waiters) {
        this.readyWaiters.delete(sbx.sandboxId);
        const err = new SandboxAnywhereRpcError(RPC_ERROR_CODES.UNAUTHORIZED, reason);
        for (const w of waiters) {
          w.reject(err);
        }
      }
    }

    return targets.length;
  }

  private async authenticateApiKey(rawKey: string): Promise<ApiKeyRecord> {
    const keyRec = await this.store.getApiKeyByHash(hashApiKey(rawKey));
    if (!keyRec || keyRec.revoked) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.UNAUTHORIZED,
        "Invalid or revoked API key",
      );
    }
    if (keyRec.expiresAt !== undefined && Date.now() > keyRec.expiresAt) {
      throw new SandboxAnywhereRpcError(RPC_ERROR_CODES.UNAUTHORIZED, "API key has expired");
    }
    void this.store.touchApiKeyLastUsed(keyRec.keyId, Date.now()).catch(() => {});
    return keyRec;
  }

  private getSocketOrigin(socket: TunnelSocketLike): string | undefined {
    const data = socket.data;
    if (
      data &&
      typeof data === "object" &&
      "origin" in data &&
      typeof (data as { origin?: unknown }).origin === "string"
    ) {
      return (data as { origin: string }).origin;
    }
    return undefined;
  }

  private async handleHello(
    socket: TunnelSocketLike,
    id: string,
    params: HostHelloParams,
  ): Promise<void> {
    try {
      const rawApiKey =
        params?.apiKey ??
        (params?.token?.startsWith("sbaw_") ? params.token : undefined);

      if (!params || !params.mode || (!params.token && !rawApiKey)) {
        throw new SandboxAnywhereRpcError(RPC_ERROR_CODES.INVALID_PARAMS, "Missing host.hello params");
      }

      if (params.mode === "ephemeral") {
        // Self-initializing ephemeral sandbox authenticated by a routing API key
        if (rawApiKey) {
          const keyRec = await this.authenticateApiKey(rawApiKey);

          let existingSandbox: SandboxRecord | undefined;
          if (params.sessionToken) {
            const scopedSandboxes = await this.store.listSandboxesByApiKey(keyRec.keyId);
            existingSandbox = scopedSandboxes.find(
              (s) =>
                s.mode === "ephemeral" &&
                s.sessionToken &&
                safeTokenEqual(s.sessionToken, params.sessionToken!),
            );
            if (existingSandbox?.status === "closed") {
              throw new SandboxAnywhereRpcError(
                RPC_ERROR_CODES.UNAUTHORIZED,
                "Sandbox has been permanently closed",
              );
            }
          }

          const sandboxId = existingSandbox?.sandboxId ?? generateId("sbx");
          const mcpToken = existingSandbox?.mcpToken ?? generateToken("hbmcp");
          const sessionToken = existingSandbox?.sessionToken ?? generateToken("hbsess");
          const sandboxInfo: SandboxInfo | undefined = params.sandboxInfo
            ? { ...params.sandboxInfo, sandboxId }
            : existingSandbox?.info;

          const now = Date.now();
          const record: SandboxRecord = {
            sandboxId,
            apiKeyId: keyRec.keyId,
            mode: "ephemeral",
            sessionToken,
            mcpToken,
            status: "ready",
            info: sandboxInfo,
            metadata: {
              ...(existingSandbox?.metadata ?? {}),
              ...(sandboxInfo?.metadata ?? {}),
            },
            createdAt: existingSandbox?.createdAt ?? now,
            updatedAt: now,
          };

          const prevSocket = this.sandboxToSocket.get(sandboxId);
          if (prevSocket && prevSocket !== socket) {
            try {
              prevSocket.close(4002, "Replaced by resumed host session");
            } catch {
              // ignore
            }
          }

          await this.store.upsertSandbox(record);
          this.clearHandshakeTimer(socket);
          this.socketToConn.set(socket, {
            socket,
            mode: "ephemeral",
            sessionToken,
            apiKeyId: keyRec.keyId,
            sandboxId,
          });
          this.sandboxToSocket.set(sandboxId, socket);

          const mcp = this.buildMcpConnection?.(sandboxId, mcpToken, this.getSocketOrigin(socket));
          const result: HostHelloResult = {
            accepted: true,
            sessionToken,
            sandboxId,
            apiKeyId: keyRec.keyId,
            ...(mcp ? { mcp } : {}),
            heartbeatIntervalMs: 15_000,
          };
          const reply: RpcSuccessFrame = { jsonrpc: "2.0", id, result };
          socket.send(JSON.stringify(reply));

          this.notifyReady(record);
          return;
        }

        // Legacy pairing joinToken flow
        const pairing = await this.store.getPairingByJoinToken(params.token!);
        if (!pairing) {
          throw new SandboxAnywhereRpcError(RPC_ERROR_CODES.UNAUTHORIZED, "Invalid join token");
        }
        await this.assertApiKeyActive(pairing.apiKeyId);

        const existingSandbox = await this.store.getSandbox(pairing.sandboxId);
        if (existingSandbox?.status === "closed") {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.UNAUTHORIZED,
            "Sandbox has been permanently closed",
          );
        }

        const isResume = Boolean(
          pairing.used &&
            params.sessionToken &&
            existingSandbox?.sessionToken &&
            safeTokenEqual(params.sessionToken, existingSandbox.sessionToken),
        );

        if (pairing.used && !isResume) {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.UNAUTHORIZED,
            "Join token has already been used",
          );
        }
        if (!isResume && Date.now() > pairing.expiresAt) {
          throw new SandboxAnywhereRpcError(RPC_ERROR_CODES.UNAUTHORIZED, "Join token has expired");
        }

        if (!pairing.used) {
          await this.store.markPairingUsed(params.token!);
        }

        const sessionToken = existingSandbox?.sessionToken ?? generateToken("hbsess");
        const sandboxInfo: SandboxInfo | undefined = params.sandboxInfo
          ? { ...params.sandboxInfo, sandboxId: pairing.sandboxId }
          : existingSandbox?.info;

        const record: SandboxRecord = {
          sandboxId: pairing.sandboxId,
          apiKeyId: pairing.apiKeyId,
          mode: "ephemeral",
          sessionToken,
          mcpToken: pairing.mcpToken,
          status: "ready",
          info: sandboxInfo,
          metadata: {
            ...(pairing.metadata ?? {}),
            ...(sandboxInfo?.metadata ?? {}),
          },
          createdAt: existingSandbox?.createdAt ?? Date.now(),
          updatedAt: Date.now(),
        };

        const prevSocket = this.sandboxToSocket.get(pairing.sandboxId);
        if (prevSocket && prevSocket !== socket) {
          try {
            prevSocket.close(4002, "Replaced by resumed host session");
          } catch {
            // ignore
          }
        }
        await this.store.upsertSandbox(record);
        this.clearHandshakeTimer(socket);
        this.socketToConn.set(socket, {
          socket,
          mode: "ephemeral",
          sessionToken,
          apiKeyId: pairing.apiKeyId,
          sandboxId: pairing.sandboxId,
        });
        this.sandboxToSocket.set(pairing.sandboxId, socket);

        const result: HostHelloResult = {
          accepted: true,
          sessionToken,
          sandboxId: pairing.sandboxId,
          apiKeyId: pairing.apiKeyId,
          heartbeatIntervalMs: 15_000,
        };
        const reply: RpcSuccessFrame = { jsonrpc: "2.0", id, result };
        socket.send(JSON.stringify(reply));

        this.notifyReady(record);
        return;
      }

      if (params.mode === "daemon") {
        let ownerApiKeyId: string;
        let allowedNodeId: string | undefined;

        if (rawApiKey) {
          const keyRec = await this.authenticateApiKey(rawApiKey);
          ownerApiKeyId = keyRec.keyId;
        } else {
          const tokenRec = await this.store.getNodeToken(params.token!);
          if (!tokenRec || tokenRec.revoked) {
            throw new SandboxAnywhereRpcError(RPC_ERROR_CODES.UNAUTHORIZED, "Invalid or revoked node token");
          }
          await this.assertApiKeyActive(tokenRec.apiKeyId);
          ownerApiKeyId = tokenRec.apiKeyId;
          allowedNodeId = tokenRec.allowedNodeId;
        }

        const caps = params.nodeCapabilities;
        if (!caps?.nodeId) {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.INVALID_PARAMS,
            "Missing nodeCapabilities.nodeId",
          );
        }
        if (allowedNodeId && allowedNodeId !== caps.nodeId) {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.UNAUTHORIZED,
            `Node token is restricted to nodeId "${allowedNodeId}"`,
          );
        }

        const existingNode = await this.store.getNode(caps.nodeId);
        if (existingNode?.apiKeyId && existingNode.apiKeyId !== ownerApiKeyId) {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.UNAUTHORIZED,
            `Node "${caps.nodeId}" is owned by another API key`,
          );
        }

        const matchesExistingSession = Boolean(
          params.sessionToken &&
            existingNode?.sessionToken &&
            safeTokenEqual(params.sessionToken, existingNode.sessionToken),
        );

        const prevNodeSocket = this.nodeToSocket.get(caps.nodeId);
        if (prevNodeSocket && prevNodeSocket !== socket && !matchesExistingSession) {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.UNAUTHORIZED,
            `Node "${caps.nodeId}" is already online under an active session`,
          );
        }

        const sessionToken = matchesExistingSession
          ? existingNode!.sessionToken
          : generateToken("hbsess");

        const now = Date.now();
        await this.store.upsertNode({
          nodeId: caps.nodeId,
          apiKeyId: ownerApiKeyId,
          sessionToken,
          status: "online",
          capabilities: caps,
          connectedAt: existingNode?.connectedAt ?? now,
          lastSeenAt: now,
        });

        // On resume, restore disconnected sandboxes; on a fresh daemon session, close orphaned ones
        const nodeSandboxes = await this.store.listSandboxesByApiKey(ownerApiKeyId);
        for (const sbx of nodeSandboxes) {
          if (sbx.nodeId !== caps.nodeId) continue;
          if (matchesExistingSession) {
            if (sbx.status === "disconnected") {
              sbx.status = "ready";
              sbx.updatedAt = now;
              await this.store.upsertSandbox(sbx);
            }
          } else if (sbx.status !== "closed") {
            sbx.status = "closed";
            sbx.updatedAt = now;
            await this.store.upsertSandbox(sbx);
          }
        }

        if (prevNodeSocket && prevNodeSocket !== socket) {
          try {
            prevNodeSocket.close(4002, "Replaced by resumed node session");
          } catch {
            // ignore
          }
        }
        this.clearHandshakeTimer(socket);
        this.socketToConn.set(socket, {
          socket,
          mode: "daemon",
          sessionToken,
          apiKeyId: ownerApiKeyId,
          nodeId: caps.nodeId,
        });
        this.nodeToSocket.set(caps.nodeId, socket);

        const result: HostHelloResult = {
          accepted: true,
          sessionToken,
          nodeId: caps.nodeId,
          apiKeyId: ownerApiKeyId,
          heartbeatIntervalMs: 15_000,
        };
        const reply: RpcSuccessFrame = { jsonrpc: "2.0", id, result };
        socket.send(JSON.stringify(reply));
        return;
      }

      throw new SandboxAnywhereRpcError(RPC_ERROR_CODES.INVALID_PARAMS, "Unsupported host mode");
    } catch (err) {
      const rpcErr =
        err instanceof SandboxAnywhereRpcError
          ? err.toRpcError()
          : {
              code: RPC_ERROR_CODES.INTERNAL_ERROR,
              message: err instanceof Error ? err.message : String(err),
            };
      const reply: RpcErrorFrame = { jsonrpc: "2.0", id, error: rpcErr };
      socket.send(JSON.stringify(reply));
      socket.close(4001, rpcErr.message);
    }
  }

  private notifyReady(record: SandboxRecord): void {
    const waiters = this.readyWaiters.get(record.sandboxId);
    if (!waiters) return;
    this.readyWaiters.delete(record.sandboxId);
    for (const w of waiters) {
      w.resolve(record);
    }
  }

  hasLiveNode(nodeId: string): boolean {
    const socket = this.nodeToSocket.get(nodeId);
    if (!socket) return false;
    return socket.readyState === undefined || socket.readyState === 1;
  }

  hasLiveConnection(record: SandboxRecord): boolean {
    if (record.mode === "daemon" && record.nodeId) {
      return this.hasLiveNode(record.nodeId);
    }
    const socket = this.sandboxToSocket.get(record.sandboxId);
    if (!socket) return false;
    return socket.readyState === undefined || socket.readyState === 1;
  }

  async waitForSandboxReady(sandboxId: string, timeoutMs = 60_000): Promise<SandboxRecord> {
    const existing = await this.store.getSandbox(sandboxId);
    if (existing?.status === "closed") {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.SANDBOX_NOT_FOUND,
        `Sandbox "${sandboxId}" is closed`,
      );
    }
    if (existing && existing.status === "ready" && this.hasLiveConnection(existing)) {
      return existing;
    }

    return new Promise<SandboxRecord>((resolve, reject) => {
      const entry = {
        resolve: (rec: SandboxRecord) => {
          clearTimeout(timer);
          resolve(rec);
        },
        reject: (err: Error) => {
          clearTimeout(timer);
          reject(err);
        },
      };

      const timer = setTimeout(() => {
        const list = this.readyWaiters.get(sandboxId);
        if (list) {
          const filtered = list.filter((w) => w !== entry);
          if (filtered.length > 0) this.readyWaiters.set(sandboxId, filtered);
          else this.readyWaiters.delete(sandboxId);
        }
        reject(new Error(`Timed out waiting for sandbox "${sandboxId}" to connect`));
      }, timeoutMs);
      timer.unref?.();

      const list = this.readyWaiters.get(sandboxId) ?? [];
      list.push(entry);
      this.readyWaiters.set(sandboxId, list);
    });
  }

  async callNodeRpc<M extends "node.spawnSandbox" | "node.destroySandbox">(
    nodeId: string,
    method: M,
    params: RpcMethodMap[M]["params"],
    timeoutMs = 30_000,
  ): Promise<RpcMethodMap[M]["result"]> {
    const socket = this.nodeToSocket.get(nodeId);
    if (!socket) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.SANDBOX_OFFLINE,
        `Host node "${nodeId}" is offline`,
      );
    }
    return this.sendRpc(socket, undefined, method, params, timeoutMs) as Promise<
      RpcMethodMap[M]["result"]
    >;
  }

  async callSandboxRpc<M extends RpcMethodName>(
    sandboxId: string,
    method: M,
    params: RpcMethodMap[M]["params"],
    options: { timeoutMs?: number; signal?: AbortSignal } = {},
  ): Promise<RpcMethodMap[M]["result"]> {
    const record = await this.store.getSandbox(sandboxId);
    if (!record) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.SANDBOX_NOT_FOUND,
        `Sandbox "${sandboxId}" not found`,
      );
    }
    if (record.status === "closed") {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.SANDBOX_NOT_FOUND,
        `Sandbox "${sandboxId}" is closed`,
      );
    }
    await this.assertApiKeyActive(record.apiKeyId);

    const socket =
      record.mode === "daemon" && record.nodeId
        ? this.nodeToSocket.get(record.nodeId)
        : this.sandboxToSocket.get(sandboxId);

    if (!socket) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.SANDBOX_OFFLINE,
        `Sandbox "${sandboxId}" is currently offline`,
      );
    }

    return this.sendRpc(
      socket,
      sandboxId,
      method,
      params,
      options.timeoutMs ?? 330_000,
      options.signal,
    ) as Promise<RpcMethodMap[M]["result"]>;
  }

  private sendRpc(
    socket: TunnelSocketLike,
    sandboxId: string | undefined,
    method: string,
    params: unknown,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<unknown> {
    const id = `rpc_${crypto.randomBytes(12).toString("hex")}`;

    return new Promise((resolve, reject) => {
      const cleanup = () => {
        this.pending.delete(id);
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
      };

      const onAbort = () => {
        cleanup();
        try {
          socket.send(
            JSON.stringify({
              jsonrpc: "2.0",
              method: "rpc.cancel",
              params: { id },
            }),
          );
        } catch {
          // ignore
        }
        reject(new SandboxAnywhereRpcError(RPC_ERROR_CODES.CANCELLED, "RPC call aborted"));
      };

      const timer = setTimeout(() => {
        onAbort();
      }, timeoutMs);
      timer.unref?.();

      if (signal) {
        if (signal.aborted) {
          clearTimeout(timer);
          reject(new SandboxAnywhereRpcError(RPC_ERROR_CODES.CANCELLED, "RPC call aborted"));
          return;
        }
        signal.addEventListener("abort", onAbort, { once: true });
      }

      this.pending.set(id, {
        socket,
        timer,
        resolve: (val) => {
          signal?.removeEventListener("abort", onAbort);
          resolve(val);
        },
        reject: (err) => {
          signal?.removeEventListener("abort", onAbort);
          reject(err);
        },
      });

      const frame: RpcRequestFrame = {
        jsonrpc: "2.0",
        id,
        method,
        ...(sandboxId ? { sandboxId } : {}),
        params,
      };
      try {
        socket.send(JSON.stringify(frame));
      } catch (err) {
        cleanup();
        reject(
          new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.SANDBOX_OFFLINE,
            `Failed to transmit RPC to host agent: ${(err as Error).message}`,
          ),
        );
      }
    });
  }
}
