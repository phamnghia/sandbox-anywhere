import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { HostAgent, toRelayHttpUrl } from "@sandbox-anywhere/host-agent";
import { SqliteRelayStore, createRelayServer } from "@sandbox-anywhere/relay";
import { SandboxAnywhereClient } from "@sandbox-anywhere/sdk";

describe("Hono Relay API-Key Routing & Auto Key Bootstrap", () => {
  let tmpRoot: string;
  let dirA: string;
  let dirB: string;
  let dbPath: string;
  let store: SqliteRelayStore;
  let server: ReturnType<typeof Bun.serve>;
  let baseUrl: string;
  let relayRef: ReturnType<typeof createRelayServer>;

  beforeAll(async () => {
    tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), "sbx-key-routing-"));
    dirA = path.join(tmpRoot, "repo-a");
    dirB = path.join(tmpRoot, "repo-b");
    dbPath = path.join(tmpRoot, "relay.sqlite");

    await fs.mkdir(dirA, { recursive: true });
    await fs.mkdir(dirB, { recursive: true });
    await fs.writeFile(path.join(dirA, "hello.txt"), "hello from key A\n", "utf8");
    await fs.writeFile(path.join(dirB, "hello.txt"), "hello from key B\n", "utf8");

    store = new SqliteRelayStore(dbPath);
    relayRef = createRelayServer({
      store,
      corsOrigin: "*",
    });

    server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: (req, srv) => relayRef.fetch(req, srv),
      websocket: relayRef.websocket,
    });

    baseUrl = `http://127.0.0.1:${server.port}`;
  });

  afterAll(async () => {
    server?.stop(true);
    store?.close();
    await fs.rm(tmpRoot, { recursive: true, force: true });
  });

  test("exposes Hono app, removes /v1/users, rejects unauthenticated resource access, and hashes keys in SQLite", async () => {
    expect(relayRef.app).toBeDefined();

    // /health works
    const health = await fetch(`${baseUrl}/health`);
    expect(health.status).toBe(200);
    expect(await health.json()).toEqual({ ok: true, service: "sandbox-anywhere-relay" });

    // /v1/users no longer exists
    const usersRes = await fetch(`${baseUrl}/v1/users`, { method: "GET" });
    expect(usersRes.status).toBe(401);

    const bootstrap = new SandboxAnywhereClient({ relayUrl: baseUrl });
    const issued = await bootstrap.createApiKey({ name: "check-routes" });
    expect(issued.apiKey.startsWith("sbaw_")).toBe(true);
    expect(issued.key.expiresAt).toBeUndefined();

    // Even with a valid API key, /v1/users and /v1/me are gone -> 404
    const usersWithKey = await fetch(`${baseUrl}/v1/users`, {
      headers: { Authorization: `Bearer ${issued.apiKey}` },
    });
    expect(usersWithKey.status).toBe(404);
    const meWithKey = await fetch(`${baseUrl}/v1/me`, {
      headers: { Authorization: `Bearer ${issued.apiKey}` },
    });
    expect(meWithKey.status).toBe(404);

    // Unauthenticated access to /v1/sandboxes, /v1/nodes, /v1/keys/me is rejected with 401
    expect((await fetch(`${baseUrl}/v1/sandboxes`)).status).toBe(401);
    expect((await fetch(`${baseUrl}/v1/nodes`)).status).toBe(401);
    expect((await fetch(`${baseUrl}/v1/keys/me`)).status).toBe(401);

    // Invalid JSON body returns clean 400
    const badJson = await fetch(`${baseUrl}/v1/keys`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{not-json",
    });
    expect(badJson.status).toBe(400);

    // Raw key is NEVER stored in SQLite (SHA-256 hash only)
    const dbBytes = await fs.readFile(dbPath, "utf8");
    expect(dbBytes).not.toContain(issued.apiKey);

    // Invalid ws:// URL normalizes properly to http:// for bootstrap
    expect(toRelayHttpUrl("ws://127.0.0.1:8787/ws/host")).toBe("http://127.0.0.1:8787");
    expect(toRelayHttpUrl("wss://relay.example.com/")).toBe("https://relay.example.com");
  });

  test("ephemeral HostAgent auto-requests non-expiring API key when --relay-api-key is omitted", async () => {
    const agent = new HostAgent({
      mode: "ephemeral",
      // Pass ws:// URL to verify toRelayHttpUrl conversion works seamlessly
      relayUrl: baseUrl.replace(/^http/, "ws"),
      mounts: [{ hostPath: dirA, alias: "repo", mode: "rw" }],
      network: { mode: "none" },
    });

    try {
      const started = await agent.start();
      expect(started.autoIssuedKey).toBe(true);
      expect(started.apiKey?.startsWith("sbaw_")).toBe(true);
      expect(started.apiKeyId).toBeDefined();
      expect(started.sandboxId).toBeDefined();
      expect(started.mcp?.url).toBe(`${baseUrl}/mcp/${started.sandboxId}`);

      // Verify auto-issued key has no expiration by default
      const autoSdk = new SandboxAnywhereClient({ relayUrl: baseUrl, apiKey: started.apiKey });
      const keyMeta = await autoSdk.getMyApiKey();
      expect(keyMeta.keyId).toBe(started.apiKeyId!);
      expect(keyMeta.expiresAt).toBeUndefined();

      // MCP endpoint works immediately
      const mcpClient = new Client({ name: "auto-ephemeral-mcp", version: "0.1.0" });
      const transport = new StreamableHTTPClientTransport(new URL(started.mcp!.url), {
        requestInit: { headers: started.mcp!.headers },
      });
      await mcpClient.connect(transport);
      const readRes = await mcpClient.callTool({
        name: "read_file",
        arguments: { path: "/workspace/repo/hello.txt" },
      });
      expect((readRes.content as Array<{ text: string }>)[0]!.text).toContain("hello from key A");
      await mcpClient.close();

      // Another API key CANNOT see, connect, RPC, or close this sandbox
      const otherIssued = await new SandboxAnywhereClient({ relayUrl: baseUrl }).createApiKey({
        name: "other-key",
      });
      const otherSdk = new SandboxAnywhereClient({
        relayUrl: baseUrl,
        apiKey: otherIssued.apiKey,
      });
      expect(await otherSdk.listSandboxes()).toHaveLength(0);
      await expect(otherSdk.connectSandbox(started.sandboxId!)).rejects.toThrow();
      await expect(
        otherSdk.callSandboxRpc(started.sandboxId!, "exec.run", { command: "echo nope" }),
      ).rejects.toThrow();
      await expect(otherSdk.closeSandbox(started.sandboxId!)).rejects.toThrow();

      // Own SDK can see and exec on it
      const ownSbx = await autoSdk.connectSandbox(started.sandboxId!);
      expect((await ownSbx.exec("cat hello.txt")).stdout).toContain("hello from key A");
    } finally {
      await agent.stop();
    }
  });

  test("daemon HostAgent auto-requests non-expiring key, isolates nodes by key, blocks hijack, and enforces optional expiresAt/revocation", async () => {
    const autoDaemon = new HostAgent({
      mode: "daemon",
      relayUrl: baseUrl,
      nodeId: "auto-daemon-node",
      allowedRoots: [dirA],
      maxNetworkMode: "none",
    });

    const otherIssued = await new SandboxAnywhereClient({ relayUrl: baseUrl }).createApiKey({
      name: "key-b",
    });
    const sdkB = new SandboxAnywhereClient({ relayUrl: baseUrl, apiKey: otherIssued.apiKey });

    try {
      const started = await autoDaemon.start();
      expect(started.autoIssuedKey).toBe(true);
      expect(started.nodeId).toBe("auto-daemon-node");
      expect(started.apiKeyId).toBeDefined();

      const sdkA = new SandboxAnywhereClient({ relayUrl: baseUrl, apiKey: started.apiKey });
      const nodesA = await sdkA.listNodes();
      expect(nodesA.some((n) => n.nodeId === "auto-daemon-node" && n.status === "online")).toBe(
        true,
      );

      // Key A spawns sandbox on its own daemon
      const sbx = await sdkA.createSandbox({
        nodeId: "auto-daemon-node",
        mounts: [{ hostPath: dirA, alias: "app", mode: "ro" }],
      });
      expect((await sbx.exec("cat hello.txt")).stdout).toContain("hello from key A");
      await sbx.close();

      // Key B cannot see Key A's node, cannot spawn on it, and cannot hijack its nodeId
      expect(await sdkB.listNodes()).toHaveLength(0);
      await expect(
        sdkB.createSandbox({
          nodeId: "auto-daemon-node",
          mounts: [{ hostPath: dirA, alias: "app", mode: "ro" }],
        }),
      ).rejects.toThrow();

      const hijackDaemon = new HostAgent({
        mode: "daemon",
        relayUrl: baseUrl,
        relayApiKey: otherIssued.apiKey,
        nodeId: "auto-daemon-node",
        allowedRoots: [dirB],
      });
      await expect(hijackDaemon.start()).rejects.toThrow(/another API key/i);
      await hijackDaemon.stop();

      // Revoking a key immediately blocks REST and WS handshake
      await sdkB.revokeMyApiKey();
      await expect(sdkB.getMyApiKey()).rejects.toThrow();
      const revokedAgent = new HostAgent({
        mode: "ephemeral",
        relayUrl: baseUrl,
        relayApiKey: otherIssued.apiKey,
        mounts: [{ hostPath: dirB, alias: "repo", mode: "rw" }],
      });
      await expect(revokedAgent.start()).rejects.toThrow(/revoked/i);
      await revokedAgent.stop();

      // Optional expiresAt / ttlMs is preserved and enforced when explicitly requested
      const expiring = await new SandboxAnywhereClient({ relayUrl: baseUrl }).createApiKey({
        name: "tiny-ttl",
        ttlMs: 80,
      });
      const expiringSdk = new SandboxAnywhereClient({
        relayUrl: baseUrl,
        apiKey: expiring.apiKey,
      });
      expect((await expiringSdk.getMyApiKey()).expiresAt).toBeDefined();
      await new Promise((r) => setTimeout(r, 120));
      await expect(expiringSdk.getMyApiKey()).rejects.toThrow(/expired/i);

      const expiredAgent = new HostAgent({
        mode: "ephemeral",
        relayUrl: baseUrl,
        relayApiKey: expiring.apiKey,
        mounts: [{ hostPath: dirA, alias: "repo", mode: "rw" }],
      });
      await expect(expiredAgent.start()).rejects.toThrow(/expired/i);
      await expiredAgent.stop();
    } finally {
      await autoDaemon.stop();
    }
  });
});
