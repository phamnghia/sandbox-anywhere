import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { HostAgent } from "@sandbox-anywhere/host-agent";
import { RPC_ERROR_CODES } from "@sandbox-anywhere/protocol";
import { createRelayServer } from "@sandbox-anywhere/relay";
import { SandboxAnywhereClient } from "@sandbox-anywhere/sdk";

describe("E2E Node Daemon + SDK", () => {
  let tmpDir: string;
  let allowedRoot: string;
  let projectA: string;
  let projectB: string;
  let forbiddenDir: string;
  let bunServer: ReturnType<typeof Bun.serve>;
  let baseUrl: string;
  let daemonAgent: HostAgent;
  let sdkClient: SandboxAnywhereClient;

  beforeAll(async () => {
    tmpDir = await fs.realpath(
      await fs.mkdtemp(path.join(os.tmpdir(), "sandbox-anywhere-e2e-daemon-")),
    );
    allowedRoot = path.join(tmpDir, "projects");
    projectA = path.join(allowedRoot, "project-a");
    projectB = path.join(allowedRoot, "project-b");
    forbiddenDir = path.join(tmpDir, "private-outside");

    await fs.mkdir(projectA, { recursive: true });
    await fs.mkdir(projectB, { recursive: true });
    await fs.mkdir(forbiddenDir, { recursive: true });
    await fs.writeFile(path.join(projectA, "a.txt"), "alpha\n");
    await fs.writeFile(path.join(projectB, "b.txt"), "beta\n");

    const relay = createRelayServer();
    bunServer = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req, srv) {
        return relay.fetch(req, srv);
      },
      websocket: relay.websocket,
    });
    baseUrl = bunServer.url.toString().replace(/\/$/, "");
    const { apiKey } = await new SandboxAnywhereClient({ relayUrl: baseUrl }).createApiKey({
      name: "e2e-daemon",
    });
    sdkClient = new SandboxAnywhereClient({ relayUrl: baseUrl, apiKey });

    daemonAgent = new HostAgent({
      mode: "daemon",
      relayUrl: baseUrl,
      relayApiKey: apiKey,
      nodeId: "dev-node-1",
      allowedRoots: [allowedRoot],
      maxNetworkMode: "none",
    });
    await daemonAgent.start();
  });

  afterAll(async () => {
    await daemonAgent?.stop();
    bunServer?.stop(true);
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  test("spawns multiple isolated sandboxes via SDK and enforces daemon host policy", async () => {
    const nodes = await sdkClient.listNodes();
    expect(nodes).toHaveLength(1);
    expect(nodes[0]!.nodeId).toBe("dev-node-1");
    expect(nodes[0]!.status).toBe("online");

    // 1. Daemon rejects mounts outside allowedRoots
    await expect(
      sdkClient.createSandbox({
        nodeId: "dev-node-1",
        mounts: [{ hostPath: forbiddenDir, alias: "secret", mode: "ro" }],
      }),
    ).rejects.toMatchObject({ code: RPC_ERROR_CODES.POLICY_DENIED });

    // 2. Daemon rejects escalating network mode above host ceiling ("none")
    await expect(
      sdkClient.createSandbox({
        nodeId: "dev-node-1",
        mounts: [{ hostPath: projectA, alias: "a", mode: "rw" }],
        network: { mode: "allow-all" },
      }),
    ).rejects.toMatchObject({ code: RPC_ERROR_CODES.POLICY_DENIED });

    // 3. Dynamically spawn two concurrent isolated sandboxes on the same host node
    const sbxA = await sdkClient.createSandbox({
      nodeId: "dev-node-1",
      mounts: [{ hostPath: projectA, alias: "projA", mode: "rw" }],
    });
    const sbxB = await sdkClient.createSandbox({
      nodeId: "dev-node-1",
      mounts: [{ hostPath: projectB, alias: "projB", mode: "rw" }],
    });

    try {
      expect((await sbxA.readFile("/workspace/projA/a.txt")).content).toBe("alpha\n");
      expect((await sbxB.readFile("/workspace/projB/b.txt")).content).toBe("beta\n");

      // Cross-sandbox isolation: sbxA cannot read projectB's files even via bash
      const crossRead = await sbxA.exec(`cat "${path.join(projectB, "b.txt")}"`);
      expect(crossRead.exitCode).not.toBe(0);
      expect(crossRead.stdout).not.toContain("beta");

      // Cross-sandbox MCP token isolation: sbxA's MCP token cannot call sbxB's MCP endpoint
      const crossMcp = await fetch(sbxB.getMcpConnection().url, {
        method: "POST",
        headers: {
          ...sbxA.getMcpConnection().headers,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      expect(crossMcp.status).toBe(403);

      // Write via SDK RemoteSandbox interface
      await sbxA.writeFile("/workspace/projA/new.txt", "hello from sandbox-anywhere");
      const filesA = await sbxA.listFiles("/workspace/projA");
      expect(filesA.map((f) => f.name)).toContain("new.txt");

      // Closing sbxA leaves sbxB healthy
      await sbxA.close();
      const execB = await sbxB.exec("cat b.txt");
      expect(execB.exitCode).toBe(0);
      expect(execB.stdout.trim()).toBe("beta");
    } finally {
      await sbxA.close().catch(() => {});
      await sbxB.close().catch(() => {});
    }
  });
});
