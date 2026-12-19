import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { HostAgent } from "@sandbox-anywhere/host-agent";
import { createRelayServer } from "@sandbox-anywhere/relay";
import { SandboxAnywhereClient } from "@sandbox-anywhere/sdk";

describe("E2E Ephemeral Share + MCP Streamable HTTP", () => {
  let tmpDir: string;
  let repoDir: string;
  let docsDir: string;
  let bunServer: ReturnType<typeof Bun.serve>;
  let baseUrl: string;
  let hostAgent: HostAgent;
  let sdkClient: SandboxAnywhereClient;

  beforeAll(async () => {
    tmpDir = await fs.realpath(
      await fs.mkdtemp(path.join(os.tmpdir(), "sandbox-anywhere-e2e-ephemeral-")),
    );
    repoDir = path.join(tmpDir, "repo");
    docsDir = path.join(tmpDir, "docs");
    await fs.mkdir(repoDir, { recursive: true });
    await fs.mkdir(docsDir, { recursive: true });
    await fs.writeFile(path.join(repoDir, "app.ts"), 'export const greeting = "hello";\n');
    await fs.writeFile(path.join(docsDir, "guide.md"), "# Guide\nRead only.\n");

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
      name: "e2e-ephemeral",
    });
    sdkClient = new SandboxAnywhereClient({ relayUrl: baseUrl, apiKey });
  });

  afterAll(async () => {
    await hostAgent?.stop();
    bunServer?.stop(true);
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  test("connects ephemeral host agent and runs full MCP tool workflow with strict token scoping", async () => {
    const pairing = await sdkClient.createPairing({ metadata: { env: "test" } });

    hostAgent = new HostAgent({
      mode: "ephemeral",
      relayUrl: baseUrl,
      token: pairing.joinToken,
      mounts: [
        { hostPath: repoDir, alias: "repo", mode: "rw" },
        { hostPath: docsDir, alias: "docs", mode: "ro" },
      ],
      network: { mode: "none" },
    });

    const [readySandbox] = await Promise.all([
      pairing.waitUntilReady(10_000),
      hostAgent.start(),
    ]);

    expect(readySandbox.id).toBe(pairing.sandboxId);

    // Verify wrong Bearer token is rejected with 403 on MCP endpoint
    const badAuthRes = await fetch(readySandbox.mcp.url, {
      method: "POST",
      headers: {
        Authorization: "Bearer wrong_token",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(badAuthRes.status).toBe(403);

    // Connect a real MCP Streamable HTTP Client
    const mcpClient = new Client({ name: "sandbox-anywhere-e2e-test", version: "1.0.0" });
    const transport = new StreamableHTTPClientTransport(new URL(readySandbox.mcp.url), {
      requestInit: {
        headers: readySandbox.mcp.headers,
      },
    });
    await mcpClient.connect(transport);

    try {
      const { tools } = await mcpClient.listTools();
      const toolNames = tools.map((t) => t.name).sort();
      expect(toolNames).toEqual([
        "bash_exec",
        "edit_file",
        "list_files",
        "process_kill",
        "process_list",
        "process_logs",
        "process_start",
        "process_write_stdin",
        "read_file",
        "remove_file",
        "sandbox_info",
        "write_file",
      ]);

      // 1. sandbox_info
      const infoRes = await mcpClient.callTool({ name: "sandbox_info", arguments: {} });
      const infoJson = JSON.parse((infoRes.content as Array<{ text: string }>)[0]!.text);
      expect(infoJson.mounts).toHaveLength(2);
      expect(infoJson.unsafe).toBe(false);

      // 2. list_files on /workspace
      const listRes = await mcpClient.callTool({ name: "list_files", arguments: {} });
      const listJson = JSON.parse((listRes.content as Array<{ text: string }>)[0]!.text);
      expect(listJson.entries.map((e: { name: string }) => e.name)).toEqual(["repo", "docs"]);

      // 3. write_file -> edit_file -> read_file
      await mcpClient.callTool({
        name: "write_file",
        arguments: { path: "/workspace/repo/notes.txt", content: "line1\nline2\nline3\n" },
      });
      await mcpClient.callTool({
        name: "edit_file",
        arguments: {
          path: "/workspace/repo/notes.txt",
          oldText: "line2",
          newText: "LINE_TWO_EDITED",
        },
      });
      const readRes = await mcpClient.callTool({
        name: "read_file",
        arguments: { path: "/workspace/repo/notes.txt" },
      });
      const readJson = JSON.parse((readRes.content as Array<{ text: string }>)[0]!.text);
      expect(readJson.content).toContain("LINE_TWO_EDITED");

      // Verify live bind: file on host was updated directly
      const hostContent = await fs.readFile(path.join(repoDir, "notes.txt"), "utf8");
      expect(hostContent).toContain("LINE_TWO_EDITED");

      // 4. Read-only mount protection over MCP returns isError: true
      const roWriteRes = await mcpClient.callTool({
        name: "write_file",
        arguments: { path: "/workspace/docs/blocked.txt", content: "no" },
      });
      expect(roWriteRes.isError).toBe(true);

      // 5. bash_exec
      const execRes = await mcpClient.callTool({
        name: "bash_exec",
        arguments: { command: "cat notes.txt | grep LINE_TWO_EDITED" },
      });
      const execJson = JSON.parse((execRes.content as Array<{ text: string }>)[0]!.text);
      expect(execJson.exitCode).toBe(0);
      expect(execJson.stdout.trim()).toBe("LINE_TWO_EDITED");

      // 6. Background process: start -> write_stdin -> logs -> kill
      const startRes = await mcpClient.callTool({
        name: "process_start",
        arguments: { command: "while read line; do echo \"GOT:$line\"; done" },
      });
      const proc = JSON.parse((startRes.content as Array<{ text: string }>)[0]!.text);
      expect(proc.status).toBe("running");

      await mcpClient.callTool({
        name: "process_write_stdin",
        arguments: { processId: proc.processId, input: "ping_from_mcp\n", eof: false },
      });
      await new Promise((r) => setTimeout(r, 150));

      const logsRes = await mcpClient.callTool({
        name: "process_logs",
        arguments: { processId: proc.processId },
      });
      const logsJson = JSON.parse((logsRes.content as Array<{ text: string }>)[0]!.text);
      expect(logsJson.output).toContain("GOT:ping_from_mcp");

      await mcpClient.callTool({
        name: "process_kill",
        arguments: { processId: proc.processId },
      });

      // 7. remove_file
      await mcpClient.callTool({
        name: "remove_file",
        arguments: { path: "/workspace/repo/notes.txt" },
      });
      await expect(fs.access(path.join(repoDir, "notes.txt"))).rejects.toThrow();
    } finally {
      await transport.close();
    }
  });
});
