import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  HostAgent,
  TunnelLogger,
  formatAuditEvent,
  formatMcpBanner,
  formatTunnelLog,
} from "@sandbox-anywhere/host-agent";
import { createRelayServer } from "@sandbox-anywhere/relay";
import { SandboxAnywhereClient } from "@sandbox-anywhere/sdk";

describe("Cloudflared-style TunnelLogger", () => {
  test("formats pretty and json lines with quoting, escaping, truncation, and colors", () => {
    const plain = formatTunnelLog(
      "INF",
      "exec.run",
      {
        sandbox: "sbx_123",
        cwd: "/workspace/repo",
        cmd: "echo hello\nworld",
      },
      { format: "pretty", color: false, timestamp: "2026-12-19T16:15:02.456Z" },
    );
    expect(plain).toBe(
      '2026-12-19T16:15:02Z INF exec.run sandbox=sbx_123 cwd=/workspace/repo cmd="echo hello\\nworld"',
    );

    const colored = formatTunnelLog(
      "WRN",
      "policy.denied",
      { cmd: "rm -rf /" },
      { format: "pretty", color: true, timestamp: "2026-12-19T16:15:02Z" },
    );
    expect(colored).toContain("\x1b[33mWRN\x1b[0m");
    expect(colored).toContain("\x1b[36mcmd\x1b[0m=\"rm -rf /\"");

    const truncated = formatTunnelLog(
      "INF",
      "exec.run",
      { cmd: "a".repeat(200) },
      { format: "pretty", color: false, maxFieldLength: 20, timestamp: "2026-12-19T16:15:02Z" },
    );
    expect(truncated).toContain(`cmd=${"a".repeat(17)}...`);

    const jsonLine = formatTunnelLog(
      "ERR",
      "Startup failed",
      { error: "connection refused" },
      { format: "json", timestamp: "2026-12-19T16:15:02.999Z" },
    );
    expect(JSON.parse(jsonLine)).toEqual({
      time: "2026-12-19T16:15:02Z",
      level: "err",
      message: "Startup failed",
      error: "connection refused",
    });
  });

  test("maps audit events cleanly with appropriate severity levels", () => {
    const okExec = formatAuditEvent(
      {
        timestamp: "2026-12-19T16:15:03Z",
        sandboxId: "sbx_abc",
        event: "exec.done",
        details: { command: "ls -la", exitCode: 0, timedOut: false, durationMs: 12 },
      },
      { color: false },
    );
    expect(okExec).toBe(
      '2026-12-19T16:15:03Z INF exec.done sandbox=sbx_abc exit=0 duration=12ms timedOut=false cmd="ls -la"',
    );

    const failExec = formatAuditEvent(
      {
        timestamp: "2026-12-19T16:15:04Z",
        sandboxId: "sbx_abc",
        event: "exec.done",
        details: { command: "false", exitCode: 1, timedOut: false, durationMs: 5 },
      },
      { color: false },
    );
    expect(failExec).toContain("WRN exec.done");

    const fsRead = formatAuditEvent(
      {
        timestamp: "2026-12-19T16:15:05Z",
        sandboxId: "sbx_abc",
        event: "fs.read",
        details: { path: "/workspace/repo/index.ts", startLine: 1, endLine: 40, truncated: false },
      },
      { color: false },
    );
    expect(fsRead).toBe(
      "2026-12-19T16:15:05Z INF fs.read sandbox=sbx_abc path=/workspace/repo/index.ts lines=1-40",
    );

    const quietLines: string[] = [];
    const quietLogger = new TunnelLogger({ quiet: true, color: false, write: (l) => quietLines.push(l) });
    quietLogger.log("INF", "hidden");
    quietLogger.log("DBG", "hidden-dbg");
    quietLogger.log("WRN", "shown-wrn");
    quietLogger.log("ERR", "shown-err");
    expect(quietLines).toHaveLength(2);
    expect(quietLines[0]).toContain("WRN shown-wrn");
    expect(quietLines[1]).toContain("ERR shown-err");
  });

  test("renders highlighted MCP connection banner without truncating values", () => {
    const plainBanner = formatMcpBanner({
      sandboxId: "sbx_8e39e428ce483062",
      url: "http://127.0.0.1:8787/mcp/sbx_8e39e428ce483062",
      token: "hbmcp_1YkukJm0_wexHtzbdEIxGaysjtr0Bt4t",
      apiKey: "sbaw_irQJUuvJZSt6WqnaHcE_ajlHD6k7lcnd",
      apiKeyExpiresAt: "2026-12-19T17:15:02.000Z",
      autoIssuedKey: true,
      color: false,
    });

    expect(plainBanner).toContain("MCP Sandbox Ready");
    expect(plainBanner).toContain("sbx_8e39e428ce483062");
    expect(plainBanner).toContain("http://127.0.0.1:8787/mcp/sbx_8e39e428ce483062");
    expect(plainBanner).toContain("hbmcp_1YkukJm0_wexHtzbdEIxGaysjtr0Bt4t");
    expect(plainBanner).toContain("Authorization: Bearer hbmcp_1YkukJm0_wexHtzbdEIxGaysjtr0Bt4t");
    expect(plainBanner).toContain("sbaw_irQJUuvJZSt6WqnaHcE_ajlHD6k7lcnd");
    expect(plainBanner).toContain("2026-12-19T17:15:02Z");

    // All box lines have identical visual width
    const boxLines = plainBanner.trim().split("\n");
    const widths = new Set(boxLines.map((l) => l.length));
    expect(widths.size).toBe(1);

    const coloredBanner = formatMcpBanner({
      sandboxId: "sbx_abc",
      url: "http://127.0.0.1:8787/mcp/sbx_abc",
      token: "hbmcp_xyz",
      color: true,
    });
    expect(coloredBanner).toContain("\x1b[1m\x1b[92mMCP Sandbox Ready\x1b[0m");
    expect(coloredBanner).toContain("\x1b[1m\x1b[96mhttp://127.0.0.1:8787/mcp/sbx_abc\x1b[0m");
    expect(coloredBanner).toContain("\x1b[1m\x1b[33mhbmcp_xyz\x1b[0m");
  });

  describe("HostAgent live tunnel log streaming", () => {
    let tmpDir: string;
    let server: ReturnType<typeof Bun.serve>;
    let baseUrl: string;

    beforeAll(async () => {
      tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "sbx-tunnel-log-"));
      await fs.writeFile(path.join(tmpDir, "hello.txt"), "hi\n", "utf8");

      const relay = createRelayServer();
      server = Bun.serve({
        port: 0,
        hostname: "127.0.0.1",
        fetch: (req, srv) => relay.fetch(req, srv),
        websocket: relay.websocket,
      });
      baseUrl = `http://127.0.0.1:${server.port}`;
    });

    afterAll(async () => {
      server?.stop(true);
      await fs.rm(tmpDir, { recursive: true, force: true });
    });

    test("streams cloudflared-style logs for tunnel lifecycle and redacted sandbox actions", async () => {
      const lines: string[] = [];
      const agent = new HostAgent({
        mode: "ephemeral",
        relayUrl: baseUrl,
        mounts: [{ hostPath: tmpDir, alias: "repo", mode: "rw" }],
        network: { mode: "none" },
        commandPolicy: { denyPatterns: ["blocked_cmd"] },
        logColor: false,
        onLog: (line) => lines.push(line),
      });

      try {
        const started = await agent.start();
        const sdk = new SandboxAnywhereClient({ relayUrl: baseUrl, apiKey: started.apiKey });
        const sbx = await sdk.connectSandbox(started.sandboxId!);

        await sbx.listFiles("/workspace/repo");
        await sbx.readFile("/workspace/repo/hello.txt");
        await sbx.writeFile("/workspace/repo/out.txt", "data");
        await sbx.exec('echo "password=superSecretValue user@acme.io"');
        await expect(sbx.exec("blocked_cmd")).rejects.toThrow();

        const proc = await sbx.startProcess({ command: "cat" });
        await sbx.writeStdin({ processId: proc.processId, input: "TOP_SECRET_STDIN\n", eof: true });
        await sbx.processLogs({ processId: proc.processId });
        await sbx.killProcess({ processId: proc.processId });

        const joined = lines.join("\n");
        expect(joined).toContain("INF Starting tunnel");
        expect(joined).toContain("INF Issued API key");
        expect(joined).toContain("INF Registered sandbox connection");
        expect(joined).toContain("INF fs.list");
        expect(joined).toContain("INF fs.read");
        expect(joined).toContain("INF fs.write");
        expect(joined).toContain("INF exec.run");
        expect(joined).toContain("INF exec.done");
        expect(joined).toContain("WRN policy.denied");
        expect(joined).toContain("INF proc.start");
        expect(joined).toContain("INF proc.stdin");
        expect(joined).toContain("INF proc.logs");
        expect(joined).toContain("INF proc.kill");

        // Redaction & stdin privacy
        expect(joined).not.toContain("superSecretValue");
        expect(joined).not.toContain("user@acme.io");
        expect(joined).not.toContain("TOP_SECRET_STDIN");
        expect(joined).toContain("[REDACTED:PASSWORD]");
        expect(joined).toContain("[REDACTED:EMAIL]");
        expect(joined).toContain("bytes=17");
      } finally {
        await agent.stop();
      }
    });
  });
});
