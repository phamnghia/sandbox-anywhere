import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { HostAgent } from "@sandbox-anywhere/host-agent";
import {
  InMemoryRelayStore,
  SqliteRelayStore,
  TunnelHub,
  createRelayServer,
} from "@sandbox-anywhere/relay";
import { SandboxAnywhereClient } from "@sandbox-anywhere/sdk";

function postMcp(url: string, headers: Record<string, string>, method: string, id = 1) {
  return fetch(url, {
    method: "POST",
    headers: {
      ...headers,
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id,
      method,
      ...(method === "initialize"
        ? {
            params: {
              protocolVersion: "2025-03-26",
              capabilities: {},
              clientInfo: { name: "test-client", version: "1.0.0" },
            },
          }
        : {}),
    }),
  });
}

describe("Relay MCP rejects offline, pending, stale, and orphaned sandboxes", () => {
  let tmpDir: string;
  let repoDir: string;

  beforeAll(async () => {
    tmpDir = await fs.realpath(
      await fs.mkdtemp(path.join(os.tmpdir(), "sandbox-anywhere-mcp-offline-")),
    );
    repoDir = path.join(tmpDir, "repo");
    await fs.mkdir(repoDir, { recursive: true });
    await fs.writeFile(path.join(repoDir, "hello.txt"), "hello\n");
  });

  afterAll(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  test("rejects MCP initialize/tools/list with 503 for pending pairing and after ephemeral host stops", async () => {
    const relay = createRelayServer();
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: (req, srv) => relay.fetch(req, srv),
      websocket: relay.websocket,
    });
    const baseUrl = server.url.toString().replace(/\/$/, "");
    const { apiKey } = await new SandboxAnywhereClient({ relayUrl: baseUrl }).createApiKey({
      name: "mcp-offline-ephemeral",
    });
    const sdk = new SandboxAnywhereClient({ relayUrl: baseUrl, apiKey });

    let agent: HostAgent | null = null;
    try {
      // 1. Pending pairing (host has not connected yet) -> 503
      const pairing = await sdk.createPairing();
      const pendingInit = await postMcp(pairing.mcp.url, pairing.mcp.headers, "initialize");
      expect(pendingInit.status).toBe(503);

      const pendingClient = new Client({ name: "pending-test", version: "1.0.0" });
      const pendingTransport = new StreamableHTTPClientTransport(new URL(pairing.mcp.url), {
        requestInit: { headers: pairing.mcp.headers },
      });
      await expect(pendingClient.connect(pendingTransport)).rejects.toThrow();

      // 2. Host connects -> MCP connects successfully
      agent = new HostAgent({
        mode: "ephemeral",
        relayUrl: baseUrl,
        token: pairing.joinToken,
        mounts: [{ hostPath: repoDir, alias: "repo", mode: "rw" }],
        network: { mode: "none" },
      });
      const [readySbx] = await Promise.all([pairing.waitUntilReady(5000), agent.start()]);

      const liveClient = new Client({ name: "live-test", version: "1.0.0" });
      const liveTransport = new StreamableHTTPClientTransport(new URL(readySbx.mcp.url), {
        requestInit: { headers: readySbx.mcp.headers },
      });
      await liveClient.connect(liveTransport);
      const { tools } = await liveClient.listTools();
      expect(tools.length).toBeGreaterThan(0);
      await liveTransport.close();

      // 3. Host shuts down (Ctrl+C / stop) -> MCP must NOT report successful connection
      await agent.stop();
      agent = null;
      await new Promise((r) => setTimeout(r, 80));

      const afterStopInit = await postMcp(readySbx.mcp.url, readySbx.mcp.headers, "initialize");
      expect(afterStopInit.status).toBe(503);
      const afterStopList = await postMcp(readySbx.mcp.url, readySbx.mcp.headers, "tools/list");
      expect(afterStopList.status).toBe(503);

      const deadClient = new Client({ name: "dead-test", version: "1.0.0" });
      const deadTransport = new StreamableHTTPClientTransport(new URL(readySbx.mcp.url), {
        requestInit: { headers: readySbx.mcp.headers },
      });
      await expect(deadClient.connect(deadTransport)).rejects.toThrow();

      const sandboxes = await sdk.listSandboxes();
      expect(sandboxes.find((s) => s.sandboxId === readySbx.id)?.status).toBe("disconnected");
    } finally {
      await agent?.stop();
      server.stop(true);
    }
  });

  test("rejects stale 'ready' SQLite sandbox & reports offline node after relay restart", async () => {
    const dbPath = path.join(tmpDir, "stale-relay.sqlite");
    const store1 = new SqliteRelayStore(dbPath);
    const relay1 = createRelayServer({ store: store1 });
    const issued = await relay1.createApiKey({ name: "stale-key" });
    await store1.upsertNode({
      nodeId: "stale-node",
      apiKeyId: issued.key.keyId,
      sessionToken: "hbsess_stale",
      status: "online",
      capabilities: {
        nodeId: "stale-node",
        os: "darwin",
        arch: "arm64",
        driver: "seatbelt",
        unsafe: false,
        allowedRoots: [repoDir],
        maxNetworkMode: "none",
        limits: {
          defaultTimeoutMs: 30_000,
          maxTimeoutMs: 300_000,
          maxOutputBytes: 65_536,
          maxFileBytes: 2_097_152,
          maxConcurrentProcesses: 8,
          maxProcessLogBytes: 524_288,
        },
      },
      connectedAt: Date.now(),
      lastSeenAt: Date.now(),
    });
    await store1.upsertSandbox({
      sandboxId: "sbx_stale_ready",
      apiKeyId: issued.key.keyId,
      mode: "daemon",
      nodeId: "stale-node",
      mcpToken: "hbmcp_stale",
      status: "ready",
      createdAt: Date.now(),
      updatedAt: Date.now(),
    });
    store1.close();

    // Relay #2 boots with the persisted SQLite DB, but no host WebSocket is connected
    const store2 = new SqliteRelayStore(dbPath);
    const relay2 = createRelayServer({ store: store2 });
    const server2 = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: (req, srv) => relay2.fetch(req, srv),
      websocket: relay2.websocket,
    });
    const baseUrl = server2.url.toString().replace(/\/$/, "");
    const sdk = new SandboxAnywhereClient({ relayUrl: baseUrl, apiKey: issued.apiKey });

    try {
      const mcpInit = await postMcp(
        `${baseUrl}/mcp/sbx_stale_ready`,
        { Authorization: "Bearer hbmcp_stale" },
        "initialize",
      );
      expect(mcpInit.status).toBe(503);

      const nodes = await sdk.listNodes();
      expect(nodes.find((n) => n.nodeId === "stale-node")?.status).toBe("offline");

      const sandboxes = await sdk.listSandboxes();
      expect(sandboxes.find((s) => s.sandboxId === "sbx_stale_ready")?.status).toBe("disconnected");
    } finally {
      server2.stop(true);
      store2.close();
    }
  });

  test("daemon stop returns 503 and fresh daemon restart closes orphaned sandboxes (410)", async () => {
    const relay = createRelayServer();
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: (req, srv) => relay.fetch(req, srv),
      websocket: relay.websocket,
    });
    const baseUrl = server.url.toString().replace(/\/$/, "");
    const { apiKey } = await new SandboxAnywhereClient({ relayUrl: baseUrl }).createApiKey({
      name: "daemon-restart-key",
    });
    const sdk = new SandboxAnywhereClient({ relayUrl: baseUrl, apiKey });

    let daemon1: HostAgent | null = null;
    let daemon2: HostAgent | null = null;
    try {
      daemon1 = new HostAgent({
        mode: "daemon",
        relayUrl: baseUrl,
        relayApiKey: apiKey,
        nodeId: "restart-node",
        allowedRoots: [repoDir],
        maxNetworkMode: "none",
      });
      await daemon1.start();

      const sbx = await sdk.createSandbox({
        nodeId: "restart-node",
        mounts: [{ hostPath: repoDir, alias: "repo", mode: "rw" }],
      });

      const okInit = await postMcp(sbx.mcp.url, sbx.mcp.headers, "initialize");
      expect(okInit.status).toBe(200);

      // Stop daemon1 -> sandbox is offline (503)
      await daemon1.stop();
      daemon1 = null;
      await new Promise((r) => setTimeout(r, 80));

      const offlineInit = await postMcp(sbx.mcp.url, sbx.mcp.headers, "initialize");
      expect(offlineInit.status).toBe(503);

      // Start fresh daemon2 with same nodeId (no sessionToken) -> old sandbox is gone (410)
      daemon2 = new HostAgent({
        mode: "daemon",
        relayUrl: baseUrl,
        relayApiKey: apiKey,
        nodeId: "restart-node",
        allowedRoots: [repoDir],
        maxNetworkMode: "none",
      });
      await daemon2.start();

      const goneInit = await postMcp(sbx.mcp.url, sbx.mcp.headers, "initialize");
      expect(goneInit.status).toBe(410);
    } finally {
      await daemon2?.stop();
      await daemon1?.stop();
      server.stop(true);
    }
  });

  test("replaced socket close does not mark resumed sandbox disconnected, and non-OPEN readyState is treated as offline", async () => {
    const store = new InMemoryRelayStore();
    const hub = new TunnelHub(store);
    await store.createPairing({
      sandboxId: "sbx_resume_race",
      apiKeyId: "key_1",
      joinToken: "hbjoin_race",
      mcpToken: "hbmcp_race",
      createdAt: Date.now(),
      expiresAt: Date.now() + 60_000,
      used: false,
    });

    const sock1 = { send: () => {}, close: () => {}, readyState: 1 };
    const sock2 = { send: () => {}, close: () => {}, readyState: 1 };

    await hub.handleMessage(
      sock1,
      JSON.stringify({
        jsonrpc: "2.0",
        id: "h1",
        method: "host.hello",
        params: { mode: "ephemeral", token: "hbjoin_race" },
      }),
    );
    const rec1 = await store.getSandbox("sbx_resume_race");
    expect(rec1?.status).toBe("ready");

    // Resume on sock2
    await hub.handleMessage(
      sock2,
      JSON.stringify({
        jsonrpc: "2.0",
        id: "h2",
        method: "host.hello",
        params: {
          mode: "ephemeral",
          token: "hbjoin_race",
          sessionToken: rec1?.sessionToken,
        },
      }),
    );

    // Delayed close arrives for old sock1 -> must NOT clobber sock2's ready state
    await hub.handleClose(sock1);
    const recAfterOldClose = await store.getSandbox("sbx_resume_race");
    expect(recAfterOldClose?.status).toBe("ready");
    expect(hub.hasLiveConnection(recAfterOldClose!)).toBe(true);

    // If sock2 enters CLOSING/CLOSED readyState before close event fires, treat as offline
    sock2.readyState = 3;
    expect(hub.hasLiveConnection(recAfterOldClose!)).toBe(false);
  });
});
