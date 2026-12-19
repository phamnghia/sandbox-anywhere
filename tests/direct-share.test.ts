import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {
  DEFAULT_RELAY_URL,
  DirectShareServer,
  formatMcpBanner,
  resolveTunnelProvider,
} from "@sandbox-anywhere/host-agent";

function parseJsonToolText(result: unknown): Record<string, unknown> {
  const content = (result as { content?: Array<{ type: string; text?: string }> }).content ?? [];
  const text = content[0]?.text ?? "{}";
  return JSON.parse(text) as Record<string, unknown>;
}

describe("Direct Share Mode (--direct) & Cloudflared Tunnel (--tunnel)", () => {
  let tmpDir: string;
  let repoDir: string;
  let mockCloudflaredPath: string;
  let failingCloudflaredPath: string;
  let argsLogPath: string;

  beforeAll(async () => {
    tmpDir = await fs.realpath(
      await fs.mkdtemp(path.join(os.tmpdir(), "sandbox-anywhere-direct-")),
    );
    repoDir = path.join(tmpDir, "repo");
    await fs.mkdir(repoDir, { recursive: true });
    await fs.writeFile(path.join(repoDir, "hello.txt"), "hello direct mode\n");

    argsLogPath = path.join(tmpDir, "cloudflared-args.txt");
    mockCloudflaredPath = path.join(tmpDir, "mock-cloudflared.sh");
    await fs.writeFile(
      mockCloudflaredPath,
      `#!/usr/bin/env bash
printf '%s\\n' "$@" > "${argsLogPath}"
echo "2026-12-19T16:00:00Z INF +--------------------------------------------------------------------------------------------+" >&2
echo "2026-12-19T16:00:00Z INF |  https://mock-sbaw-test.trycloudflare.com                                                  |" >&2
echo "2026-12-19T16:00:00Z INF +--------------------------------------------------------------------------------------------+" >&2
echo "2026-12-19T16:00:01Z INF Registered tunnel connection connIndex=0" >&2
trap 'exit 0' TERM INT
while true; do sleep 1; done
`,
      { mode: 0o755 },
    );

    failingCloudflaredPath = path.join(tmpDir, "failing-cloudflared.sh");
    await fs.writeFile(
      failingCloudflaredPath,
      `#!/usr/bin/env bash
echo "simulated cloudflared failure" >&2
exit 1
`,
      { mode: 0o755 },
    );
  });

  afterAll(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  test("serves scoped MCP Streamable HTTP directly in-process with strict bearer auth", async () => {
    const server = new DirectShareServer({
      mounts: [{ hostPath: repoDir, alias: "repo", mode: "rw" }],
      network: { mode: "none" },
      baseEnv: { MY_SECRET: "super-secret-value-12345" },
    });

    const started = await server.start();
    const mcpClient = new Client({ name: "direct-test-client", version: "0.1.0" });

    try {
      expect(started.bindHost).toBe("127.0.0.1");
      expect(started.port).toBeGreaterThan(0);
      expect(started.mcp.url).toBe(`http://127.0.0.1:${started.port}/mcp/${started.sandboxId}`);
      expect(started.tunnelUrl).toBeUndefined();

      // Health check works without auth
      const healthRes = await fetch(`http://127.0.0.1:${started.port}/health`);
      expect(healthRes.status).toBe(200);
      const health = (await healthRes.json()) as Record<string, unknown>;
      expect(health.ok).toBe(true);
      expect(health.mode).toBe("direct");
      expect(health.sandboxId).toBe(started.sandboxId);

      // Wrong path returns 404
      const notFoundRes = await fetch(`http://127.0.0.1:${started.port}/mcp/sbx_wrong`, {
        method: "POST",
        headers: { Authorization: `Bearer ${started.mcp.token}` },
      });
      expect(notFoundRes.status).toBe(404);

      // Missing bearer token returns 401
      const noAuthRes = await fetch(started.mcp.url, { method: "POST" });
      expect(noAuthRes.status).toBe(401);

      // Wrong bearer token returns 403
      const badAuthRes = await fetch(started.mcp.url, {
        method: "POST",
        headers: {
          Authorization: "Bearer hbmcp_wrong",
          "Content-Type": "application/json",
        },
        body: "{}",
      });
      expect(badAuthRes.status).toBe(403);

      // Full MCP client roundtrip
      const transport = new StreamableHTTPClientTransport(new URL(started.mcp.url), {
        requestInit: { headers: started.mcp.headers },
      });
      await mcpClient.connect(transport);

      const tools = await mcpClient.listTools();
      const toolNames = tools.tools.map((t) => t.name);
      expect(toolNames).toContain("sandbox_info");
      expect(toolNames).toContain("bash_exec");
      expect(toolNames).toContain("read_file");
      expect(toolNames).toContain("write_file");

      const info = parseJsonToolText(await mcpClient.callTool({ name: "sandbox_info", arguments: {} }));
      expect(info.sandboxId).toBe(started.sandboxId);

      const readRes = parseJsonToolText(
        await mcpClient.callTool({
          name: "read_file",
          arguments: { path: "/workspace/repo/hello.txt" },
        }),
      );
      expect(readRes.content).toContain("hello direct mode");

      await mcpClient.callTool({
        name: "write_file",
        arguments: { path: "/workspace/repo/created.txt", content: "direct write ok\n" },
      });
      const hostFile = await fs.readFile(path.join(repoDir, "created.txt"), "utf8");
      expect(hostFile).toBe("direct write ok\n");

      const execRes = parseJsonToolText(
        await mcpClient.callTool({
          name: "bash_exec",
          arguments: { command: 'echo "secret=$MY_SECRET"' },
        }),
      );
      expect(String(execRes.stdout)).not.toContain("super-secret-value-12345");
      expect(String(execRes.stdout)).toContain("[REDACTED");
    } finally {
      await mcpClient.close().catch(() => {});
      await server.stop();
    }
  });

  test("supports --public-url override without tunnel", async () => {
    const server = new DirectShareServer({
      mounts: [{ hostPath: repoDir, alias: "repo", mode: "ro" }],
      publicUrl: "https://my-mac.tail12345.ts.net/",
    });
    try {
      const started = await server.start();
      expect(started.mcp.url).toBe(`https://my-mac.tail12345.ts.net/mcp/${started.sandboxId}`);
      expect(started.localUrl).toBe(`http://127.0.0.1:${started.port}/mcp/${started.sandboxId}`);
    } finally {
      await server.stop();
    }
  });

  test("starts cloudflared quick tunnel, parses public URL, and cleans up on stop", async () => {
    const logs: string[] = [];
    const server = new DirectShareServer({
      mounts: [{ hostPath: repoDir, alias: "repo", mode: "ro" }],
      tunnel: true,
      cloudflaredBin: mockCloudflaredPath,
      tunnelTimeoutMs: 5_000,
      logColor: false,
      onLog: (line) => logs.push(line),
    });

    const started = await server.start();
    try {
      expect(started.tunnelProvider).toBe("cloudflare");
      expect(started.tunnelUrl).toBe("https://mock-sbaw-test.trycloudflare.com");
      expect(started.mcp.url).toBe(
        `https://mock-sbaw-test.trycloudflare.com/mcp/${started.sandboxId}`,
      );
      expect(started.localUrl).toBe(`http://127.0.0.1:${started.port}/mcp/${started.sandboxId}`);

      const healthRes = await fetch(`http://127.0.0.1:${started.port}/health`);
      const health = (await healthRes.json()) as Record<string, unknown>;
      expect(health.mode).toBe("direct+tunnel");
      expect(health.tunnelProvider).toBe("cloudflare");

      const passedArgs = (await fs.readFile(argsLogPath, "utf8")).trim().split("\n");
      expect(passedArgs).toEqual([
        "tunnel",
        "--no-autoupdate",
        "--url",
        `http://127.0.0.1:${started.port}`,
      ]);

      // Banner shows mode, local URL, and public tunnel URL
      const banner = formatMcpBanner({
        mode: "direct + cloudflare tunnel",
        sandboxId: started.sandboxId,
        localUrl: started.localUrl,
        url: started.mcp.url,
        token: started.mcp.token,
        color: false,
      });
      expect(banner).toContain("direct + cloudflare tunnel");
      expect(banner).toContain("Local URL");
      expect(banner).toContain(started.localUrl);
      expect(banner).toContain(started.mcp.url);
    } finally {
      await server.stop();
    }

    // Local port should be closed after stop
    await expect(fetch(`http://127.0.0.1:${started.port}/health`)).rejects.toThrow();
    expect(logs.some((l) => l.includes("Cloudflared tunnel ready"))).toBe(true);
  });

  test("rejects missing cloudflared binary with install hint and cleans up", async () => {
    const server = new DirectShareServer({
      mounts: [{ hostPath: repoDir, alias: "repo", mode: "ro" }],
      tunnel: true,
      cloudflaredBin: path.join(tmpDir, "does-not-exist-cloudflared"),
    });

    await expect(server.start()).rejects.toThrow(/Cannot find .*cloudflared/);
  });

  test("rejects early cloudflared exit with output tail", async () => {
    const server = new DirectShareServer({
      mounts: [{ hostPath: repoDir, alias: "repo", mode: "ro" }],
      tunnel: true,
      cloudflaredBin: failingCloudflaredPath,
    });

    await expect(server.start()).rejects.toThrow(/simulated cloudflared failure/);
  });

  test("rejects combining tunnel and publicUrl", async () => {
    const server = new DirectShareServer({
      mounts: [{ hostPath: repoDir, alias: "repo", mode: "ro" }],
      tunnel: true,
      publicUrl: "https://example.com",
    });

    await expect(server.start()).rejects.toThrow(/Cannot combine --tunnel and --public-url/);
  });

  test("resolves tunnel provider defaulting to cloudflare and rejects unsupported providers", async () => {
    expect(resolveTunnelProvider()).toBe("cloudflare");
    expect(resolveTunnelProvider(true)).toBe("cloudflare");
    expect(resolveTunnelProvider("cloudflare")).toBe("cloudflare");
    expect(resolveTunnelProvider("CLOUDFLARE")).toBe("cloudflare");
    expect(() => resolveTunnelProvider("ngrok")).toThrow(/Unsupported tunnel provider/);
    expect(() => resolveTunnelProvider("")).toThrow(/Unsupported tunnel provider/);

    const server = new DirectShareServer({
      mounts: [{ hostPath: repoDir, alias: "repo", mode: "ro" }],
      tunnel: "ngrok" as never,
    });
    await expect(server.start()).rejects.toThrow(/Unsupported tunnel provider/);

    const explicitServer = new DirectShareServer({
      mounts: [{ hostPath: repoDir, alias: "repo", mode: "ro" }],
      tunnel: "cloudflare",
      cloudflaredBin: mockCloudflaredPath,
      tunnelTimeoutMs: 5_000,
    });
    try {
      const started = await explicitServer.start();
      expect(started.tunnelProvider).toBe("cloudflare");
      expect(started.tunnelUrl).toBe("https://mock-sbaw-test.trycloudflare.com");
    } finally {
      await explicitServer.stop();
    }
  });

  test("defaults CLI relay URL to community relay when --relay is omitted", async () => {
    expect(DEFAULT_RELAY_URL).toBe("https://relay.sandbox-anywhere.com");
    const cliPath = path.resolve(import.meta.dir, "../packages/host-agent/src/cli.ts");
    const proc = Bun.spawn(["bun", "run", cliPath, "--help"], {
      stdout: "pipe",
      stderr: "pipe",
    });
    const out = await new Response(proc.stdout).text();
    expect(await proc.exited).toBe(0);
    expect(out).toContain(`default: ${DEFAULT_RELAY_URL}`);
  });

  test("CLI rejects invalid flag combinations", async () => {
    const cliPath = path.resolve(import.meta.dir, "../packages/host-agent/src/cli.ts");

    const cases = [
      ["share", "--relay", "http://127.0.0.1:8787", "--direct", "--mount", `${repoDir}:/workspace/repo:ro`],
      ["share", "--relay", "http://127.0.0.1:8787", "--tunnel", "--mount", `${repoDir}:/workspace/repo:ro`],
      ["share", "--tunnel", "ngrok", "--mount", `${repoDir}:/workspace/repo:ro`],
      ["share", "--tunnel=ngrok", "--mount", `${repoDir}:/workspace/repo:ro`],
      ["share", "--tunnel=", "--mount", `${repoDir}:/workspace/repo:ro`],
      ["share", "--tunnel", "--public-url", "https://example.com", "--mount", `${repoDir}:/workspace/repo:ro`],
      ["daemon", "--direct", "--allow-root", repoDir],
    ];

    for (const args of cases) {
      const proc = Bun.spawn(["bun", "run", cliPath, ...args], {
        stdout: "pipe",
        stderr: "pipe",
        env: { ...process.env, SANDBOX_ANYWHERE_RELAY_URL: "" },
      });
      const exitCode = await proc.exited;
      expect(exitCode).not.toBe(0);
    }
  });
});
