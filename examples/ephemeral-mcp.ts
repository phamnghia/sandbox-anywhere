import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { HostAgent } from "@sandbox-anywhere/host-agent";
import { createRelayServer } from "@sandbox-anywhere/relay";
import { SandboxAnywhereClient } from "@sandbox-anywhere/sdk";

/**
 * Runnable example: Embedded Hono Relay + Self-Initializing Ephemeral Host Agent (auto API key) + MCP Client.
 * Run with: `bun run examples/ephemeral-mcp.ts`
 */
async function main() {
  const workDir = await fs.realpath(
    await fs.mkdtemp(path.join(os.tmpdir(), "sandbox-anywhere-example-")),
  );
  await fs.writeFile(path.join(workDir, "README.txt"), "Hello from host directory!\n");

  const relay = createRelayServer({ corsOrigin: "*" });
  const server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    fetch: (req, srv) => relay.fetch(req, srv),
    websocket: relay.websocket,
  });
  const baseUrl = server.url.toString().replace(/\/$/, "");

  // No --relay-api-key or pairing token needed: HostAgent automatically requests
  // a non-expiring API key from POST /v1/keys and self-initializes the sandbox session.
  const hostAgent = new HostAgent({
    mode: "ephemeral",
    relayUrl: baseUrl,
    mounts: [{ hostPath: workDir, alias: "project", mode: "rw" }],
    network: { mode: "none" },
    onLog: (msg) => console.log(`[host-agent] ${msg}`),
  });

  const started = await hostAgent.start();
  const sdk = new SandboxAnywhereClient({ relayUrl: baseUrl, apiKey: started.apiKey });
  const mcp = started.mcp!;

  console.log("Sandbox ready:", started.sandboxId);
  console.log("MCP endpoint:", mcp.url);

  const mcpClient = new Client({ name: "sandbox-anywhere-example-agent", version: "1.0.0" });
  const transport = new StreamableHTTPClientTransport(new URL(mcp.url), {
    requestInit: { headers: mcp.headers },
  });
  await mcpClient.connect(transport);

  try {
    const info = await mcpClient.callTool({ name: "sandbox_info", arguments: {} });
    console.log("sandbox_info:", (info.content as Array<{ text: string }>)[0]?.text);

    const exec = await mcpClient.callTool({
      name: "bash_exec",
      arguments: { command: "ls -la && cat README.txt" },
    });
    console.log("bash_exec:", (exec.content as Array<{ text: string }>)[0]?.text);
  } finally {
    await transport.close();
    if (started.sandboxId) await sdk.closeSandbox(started.sandboxId);
    await hostAgent.stop();
    server.stop(true);
    await fs.rm(workDir, { recursive: true, force: true });
  }
}

void main();
