import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { HostAgent } from "@sandbox-anywhere/host-agent";
import { createRelayServer } from "@sandbox-anywhere/relay";
import { SandboxAnywhereClient } from "@sandbox-anywhere/sdk";

/**
 * Runnable example: Hono Relay + Node Daemon + TypeScript SDK routed by API key.
 * Run with: `bun run examples/daemon-sdk.ts`
 */
async function main() {
  const rootDir = await fs.realpath(
    await fs.mkdtemp(path.join(os.tmpdir(), "sandbox-anywhere-daemon-example-")),
  );
  const repoDir = path.join(rootDir, "my-app");
  await fs.mkdir(repoDir, { recursive: true });
  await fs.writeFile(path.join(repoDir, "index.ts"), 'console.log("hello sandbox-anywhere");\n');

  const relay = createRelayServer();
  const server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    fetch: (req, srv) => relay.fetch(req, srv),
    websocket: relay.websocket,
  });
  const baseUrl = server.url.toString().replace(/\/$/, "");

  // Mint a routing API key (or let HostAgent auto-request one when omitted)
  const bootstrapSdk = new SandboxAnywhereClient({ relayUrl: baseUrl });
  const { apiKey } = await bootstrapSdk.createApiKey({ name: "daemon-example" });
  const sdk = new SandboxAnywhereClient({ relayUrl: baseUrl, apiKey });

  const daemon = new HostAgent({
    mode: "daemon",
    relayUrl: baseUrl,
    relayApiKey: apiKey,
    nodeId: "local-dev-node",
    allowedRoots: [rootDir],
    maxNetworkMode: "none",
  });
  await daemon.start();

  const sandbox = await sdk.createSandbox({
    nodeId: "local-dev-node",
    mounts: [{ hostPath: repoDir, alias: "my-app", mode: "rw" }],
  });
  try {
    console.log("Dynamic sandbox ID:", sandbox.id);
    console.log("Scoped MCP URL:", sandbox.getMcpConnection().url);
    console.log("File content:", (await sandbox.readFile("/workspace/my-app/index.ts")).content);
    console.log("Exec result:", await sandbox.exec("wc -l index.ts"));
  } finally {
    await sandbox.close();
    await daemon.stop();
    server.stop(true);
    await fs.rm(rootDir, { recursive: true, force: true });
  }
}

void main();
