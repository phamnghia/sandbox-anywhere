import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import fs from "node:fs/promises";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { LocalNetworkProxy, selectIsolationDriver } from "@sandbox-anywhere/isolation";
import { handleSandboxMcpHttpRequest } from "@sandbox-anywhere/mcp";
import {
  AuditLogger,
  SandboxRuntime,
  assertBrowserUrlAllowed,
  assertBrowserWriteAllowed,
  findBrowserExecutable,
  resolveBrowserPolicy,
  validateLoopbackCdpUrl,
} from "@sandbox-anywhere/host-agent";
import { RPC_ERROR_CODES, SandboxAnywhereRpcError } from "@sandbox-anywhere/protocol";

async function callMcp(
  method: string,
  params: Record<string, unknown>,
  options: { browserEnabled?: boolean; browserAllowHeadful?: boolean },
  rpcHandler: (rpcMethod: string, rpcParams: unknown) => Promise<unknown>,
) {
  const req = new Request("http://localhost/mcp/sbx_test", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const res = await handleSandboxMcpHttpRequest(
    req,
    "sbx_test",
    (m, p) => rpcHandler(m, p) as never,
    options,
  );
  return (await res.json()) as {
    result?: {
      tools?: Array<{ name: string }>;
      content?: Array<{ type: string; text?: string; data?: string; mimeType?: string }>;
      isError?: boolean;
    };
    error?: unknown;
  };
}

function hasSystemChrome(): boolean {
  try {
    findBrowserExecutable();
    return true;
  } catch {
    return false;
  }
}

describe("browser policy", () => {
  test("inherits network allowedDomains in isolated mode and keeps allowHeadful false by default", () => {
    const policy = resolveBrowserPolicy(
      { mode: "isolated" },
      { mode: "allowlist", allowedDomains: ["example.com", "*.github.com"] },
    );
    expect(policy.enabled).toBe(true);
    expect(policy.mode).toBe("isolated");
    expect(policy.allowHeadful).toBe(false);
    expect(policy.allowedDomains).toEqual(["example.com", "*.github.com"]);
    expect(policy.allowLocalhostPorts).toEqual([]);
  });

  test("enforces http/https only, domain allowlist, and explicit loopback ports", () => {
    const policy = resolveBrowserPolicy(
      {
        mode: "isolated",
        allowedDomains: ["example.com"],
        allowLocalhostPorts: [3000],
      },
      { mode: "none" },
    );

    expect(() => assertBrowserUrlAllowed("https://example.com/app", policy)).not.toThrow();
    expect(() => assertBrowserUrlAllowed("http://127.0.0.1:3000/login", policy)).not.toThrow();
    expect(() => assertBrowserUrlAllowed("http://localhost:3000/", policy)).not.toThrow();

    for (const blocked of [
      "file:///etc/passwd",
      "chrome://settings",
      "javascript:alert(1)",
      "https://evil.com",
      "http://127.0.0.1:9222/json",
      "http://localhost:8080",
    ]) {
      expect(() => assertBrowserUrlAllowed(blocked, policy)).toThrow(SandboxAnywhereRpcError);
    }
  });

  test("rejects non-loopback CDP URL and requires cdpUrl in cdp mode", () => {
    expect(() => resolveBrowserPolicy({ mode: "cdp" }, { mode: "none" })).toThrow();
    expect(() => validateLoopbackCdpUrl("http://10.0.0.5:9222")).toThrow();
    expect(() => validateLoopbackCdpUrl("http://127.0.0.1:9222")).not.toThrow();
    expect(() => validateLoopbackCdpUrl("ws://localhost:9222/devtools/browser/abc")).not.toThrow();
  });

  test("enforces readOnly write guard and keeps allowHeadful false in cdp mode", () => {
    const cdpPolicy = resolveBrowserPolicy(
      { mode: "cdp", cdpUrl: "http://127.0.0.1:9222", allowHeadful: true, readOnly: true },
      { mode: "none" },
    );
    expect(cdpPolicy.allowHeadful).toBe(false);
    expect(() => assertBrowserWriteAllowed(cdpPolicy, "page.click")).toThrow(SandboxAnywhereRpcError);
  });
});

describe("LocalNetworkProxy allowedLoopbackPorts", () => {
  test("allows only specified loopback port and still blocks other loopback ports", async () => {
    const target = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("hello-dev-server");
    });
    await new Promise<void>((resolve) => target.listen(0, "127.0.0.1", resolve));
    const allowedPort = (target.address() as AddressInfo).port;

    const blockedTarget = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("should-not-reach");
    });
    await new Promise<void>((resolve) => blockedTarget.listen(0, "127.0.0.1", resolve));
    const blockedPort = (blockedTarget.address() as AddressInfo).port;

    const proxy = new LocalNetworkProxy({
      allowedDomains: [],
      allowedLoopbackPorts: [allowedPort],
    });
    const ep = await proxy.start();
    if (ep.type !== "tcp") throw new Error("Expected TCP proxy");

    const proxyGet = (port: number) =>
      new Promise<{ status: number; body: string }>((resolve, reject) => {
        const req = http.request(
          {
            host: ep.host,
            port: ep.port,
            method: "GET",
            path: `http://127.0.0.1:${port}/`,
            headers: { Host: `127.0.0.1:${port}`, Connection: "close" },
          },
          (res) => {
            let body = "";
            res.on("data", (chunk) => {
              body += chunk.toString("utf8");
            });
            res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
          },
        );
        req.on("error", reject);
        req.end();
      });

    try {
      const okRes = await proxyGet(allowedPort);
      expect(okRes.status).toBe(200);
      expect(okRes.body).toBe("hello-dev-server");

      const deniedRes = await proxyGet(blockedPort);
      expect(deniedRes.status).toBe(403);
    } finally {
      await proxy.stop();
      target.closeAllConnections?.();
      blockedTarget.closeAllConnections?.();
      target.close();
      blockedTarget.close();
    }
  });
});

describe("MCP browser tool registration & image content blocks", () => {
  test("hides browser tools when disabled, registers 4 tools when enabled, and adds browser_switch_mode when allowHeadful is true", async () => {
    const noop = async () => ({});

    const off = await callMcp("tools/list", {}, { browserEnabled: false }, noop);
    const offNames = (off.result?.tools ?? []).map((t) => t.name);
    expect(offNames.some((n) => n.startsWith("browser_"))).toBe(false);

    const on4 = await callMcp(
      "tools/list",
      {},
      { browserEnabled: true, browserAllowHeadful: false },
      noop,
    );
    const on4Names = (on4.result?.tools ?? []).map((t) => t.name);
    expect(on4Names).toContain("browser_script");
    expect(on4Names).toContain("browser_tabs");
    expect(on4Names).toContain("browser_screenshot");
    expect(on4Names).toContain("browser_content");
    expect(on4Names).not.toContain("browser_switch_mode");

    const on5 = await callMcp(
      "tools/list",
      {},
      { browserEnabled: true, browserAllowHeadful: true },
      noop,
    );
    const on5Names = (on5.result?.tools ?? []).map((t) => t.name);
    expect(on5Names).toContain("browser_script");
    expect(on5Names).toContain("browser_tabs");
    expect(on5Names).toContain("browser_screenshot");
    expect(on5Names).toContain("browser_content");
    expect(on5Names).toContain("browser_switch_mode");
  });

  test("returns MCP image content blocks for browser_screenshot and browser_script without base64 in text JSON", async () => {
    const fakeBase64 = Buffer.from("fake-jpeg-bytes").toString("base64");

    const shotRes = await callMcp(
      "tools/call",
      { name: "browser_screenshot", arguments: { format: "jpeg" } },
      { browserEnabled: true },
      async (method) => {
        expect(method).toBe("browser.screenshot");
        return {
          tabId: "tab_1",
          url: "http://127.0.0.1:3000",
          title: "App",
          screenshot: {
            name: "view",
            mimeType: "image/jpeg",
            base64: fakeBase64,
            bytes: 15,
            width: 1280,
            height: 720,
          },
        };
      },
    );

    expect(shotRes.result?.content).toHaveLength(2);
    expect(shotRes.result?.content?.[0]?.type).toBe("text");
    expect(shotRes.result?.content?.[0]?.text).not.toContain(fakeBase64);
    expect(shotRes.result?.content?.[1]).toEqual({
      type: "image",
      data: fakeBase64,
      mimeType: "image/jpeg",
    });

    const scriptRes = await callMcp(
      "tools/call",
      { name: "browser_script", arguments: { code: "return 42;" } },
      { browserEnabled: true },
      async (method) => {
        expect(method).toBe("browser.script");
        return {
          ok: true,
          result: 42,
          logs: [{ level: "log", text: "done" }],
          screenshots: [
            {
              name: "step-1",
              mimeType: "image/png",
              base64: fakeBase64,
              bytes: 15,
            },
          ],
          activeTabId: "tab_1",
          url: "http://127.0.0.1:3000",
          title: "App",
          actionsCount: 2,
          durationMs: 120,
          timedOut: false,
          truncated: false,
        };
      },
    );

    expect(scriptRes.result?.isError).toBeUndefined();
    expect(scriptRes.result?.content).toHaveLength(2);
    expect(scriptRes.result?.content?.[0]?.text).not.toContain(fakeBase64);
    expect(scriptRes.result?.content?.[1]).toEqual({
      type: "image",
      data: fakeBase64,
      mimeType: "image/png",
    });
  });
});

describe("browser CLI flag validation", () => {
  const cliPath = path.resolve(import.meta.dir, "../packages/cli/src/cli.ts");

  test("rejects invalid browser flag combinations", () => {
    const cases = [
      ["share", "--mount", ".", "--browser", "extension"],
      ["share", "--mount", ".", "--browser", "cdp"],
      ["share", "--mount", ".", "--browser", "cdp", "--browser-cdp-url", "http://127.0.0.1:9222", "--browser-allow-headful"],
      ["daemon", "--allow-root", ".", "--browser", "cdp", "--browser-cdp-url", "http://127.0.0.1:9222"],
    ];
    for (const args of cases) {
      const proc = spawnSync(process.execPath, ["run", cliPath, ...args], {
        encoding: "utf8",
        timeout: 5000,
      });
      expect(proc.status).not.toBe(0);
    }
  });
});

describe("browser_script runner inside OS sandbox + mock CDP broker", () => {
  test("executes multi-step browser script inside OS sandbox and captures screenshot via broker", async () => {
    const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), "sbaw-browser-test-"));
    const mountDir = path.join(tmpRoot, "repo");
    await fs.mkdir(mountDir, { recursive: true });

    let currentUrl = "about:blank";
    let currentTitle = "Blank";
    const fakePng = Buffer.from("mock-png").toString("base64");

    const mockCdpServer: ReturnType<typeof Bun.serve> = Bun.serve({
      port: 0,
      fetch(req, server): Response | undefined {
        if (new URL(req.url).pathname === "/json/version") {
          return Response.json({
            webSocketDebuggerUrl: `ws://127.0.0.1:${mockCdpServer.port}/devtools/browser/mock`,
          });
        }
        if (server.upgrade(req, { data: undefined })) return undefined;
        return new Response("not found", { status: 404 });
      },
      websocket: {
        message(ws, raw) {
          const msg = JSON.parse(String(raw)) as {
            id: number;
            method: string;
            params?: Record<string, unknown>;
            sessionId?: string;
          };
          const reply = (result: Record<string, unknown>) => {
            ws.send(JSON.stringify({ id: msg.id, result }));
          };

          switch (msg.method) {
            case "Target.createTarget":
              reply({ targetId: "tgt_1" });
              return;
            case "Target.attachToTarget":
              reply({ sessionId: "sess_1" });
              return;
            case "Page.enable":
            case "Runtime.enable":
            case "DOM.enable":
            case "Network.enable":
            case "Target.closeTarget":
              reply({});
              return;
            case "Page.navigate":
              currentUrl = String(msg.params?.url ?? "about:blank");
              currentTitle = "Mock Demo Page";
              reply({});
              ws.send(
                JSON.stringify({
                  method: "Page.loadEventFired",
                  sessionId: msg.sessionId,
                  params: {},
                }),
              );
              return;
            case "Runtime.evaluate": {
              const expr = String(msg.params?.expression ?? "");
              if (expr.includes("location.href")) {
                reply({
                  result: { value: { url: currentUrl, title: currentTitle } },
                });
                return;
              }
              if (expr.includes("innerWidth")) {
                reply({ result: { value: { width: 1280, height: 720 } } });
                return;
              }
              if (expr.includes("innerText")) {
                reply({ result: { value: "Hello from mock page" } });
                return;
              }
              reply({ result: { value: null } });
              return;
            }
            case "Page.captureScreenshot":
              reply({ data: fakePng });
              return;
            default:
              reply({});
              return;
          }
        },
      },
    });

    const driver = await selectIsolationDriver();
    const runtime = await SandboxRuntime.create({
      sandboxId: "sbx_browser_mock",
      mode: "ephemeral",
      driver,
      mounts: [{ hostPath: mountDir, alias: "repo", mode: "rw" }],
      network: { mode: "none" },
      browser: {
        mode: "cdp",
        cdpUrl: `http://127.0.0.1:${mockCdpServer.port}`,
        allowedDomains: ["example.com"],
      },
    });

    try {
      const info = runtime.getInfo();
      expect(info.browser?.enabled).toBe(true);
      expect(info.browser?.mode).toBe("cdp");

      const scriptResult = (await runtime.handleRpc("browser.script", {
        code: `
          await page.goto("https://example.com/demo");
          const txt = await page.text();
          const shot = await page.screenshot({ name: "demo", format: "png" });
          console.log("captured:", shot.name, txt);
          return { url: await page.url(), title: await page.title(), text: txt, shotHasBase64: "base64" in shot };
        `,
      })) as {
        ok: boolean;
        error?: string;
        result: { url: string; title: string; text: string; shotHasBase64: boolean };
        logs: Array<{ level: string; text: string }>;
        screenshots: Array<{ name: string; base64: string; mimeType: string }>;
        actionsCount: number;
      };

      expect(scriptResult.ok).toBe(true);
      expect(scriptResult.result).toEqual({
        url: "https://example.com/demo",
        title: "Mock Demo Page",
        text: "Hello from mock page",
        shotHasBase64: false,
      });
      expect(scriptResult.logs).toHaveLength(1);
      expect(scriptResult.logs[0]?.text).toContain("captured: demo Hello from mock page");
      expect(scriptResult.screenshots).toHaveLength(1);
      expect(scriptResult.screenshots[0]?.base64).toBe(fakePng);
      expect(scriptResult.actionsCount).toBeGreaterThanOrEqual(4);

      const blocked = (await runtime.handleRpc("browser.script", {
        code: `await page.goto("https://evil.example.org");`,
      })) as { ok: boolean; error?: string };
      expect(blocked.ok).toBe(false);
      expect(blocked.error).toContain("not in allowedDomains");

      await expect(
        runtime.handleRpc("browser.switchMode", { mode: "headful" }),
      ).rejects.toMatchObject({ code: RPC_ERROR_CODES.POLICY_DENIED });
    } finally {
      await runtime.close();
      mockCdpServer.stop(true);
      await fs.rm(tmpRoot, { recursive: true, force: true });
    }
  });
});

describe.skipIf(!hasSystemChrome())("isolated browser E2E with real headless Chrome", () => {
  test("navigates via LocalNetworkProxy, fills form, reads snapshot/markdown/text/html, captures real JPEG, and enforces saveTo & allowHeadful", async () => {
    const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), "sbaw-real-chrome-"));
    const mountDir = path.join(tmpRoot, "repo");
    await fs.mkdir(mountDir, { recursive: true });

    const server = http.createServer((req, res) => {
      if (req.url === "/") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!doctype html>
<html><head><title>Sandbox Demo</title></head>
<body>
  <h1>Welcome</h1>
  <p>Read this <a href="/docs">docs link</a>.</p>
  <form id="f">
    <input name="email" type="text" placeholder="Email" />
    <input name="password" type="password" placeholder="Password" />
    <button id="go" type="button">Submit</button>
  </form>
  <div id="status">waiting</div>
  <script>
    document.getElementById("go").addEventListener("click", () => {
      const email = document.querySelector('input[name="email"]').value;
      document.getElementById("status").textContent = "signed-in:" + email;
    });
  </script>
</body></html>`);
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as AddressInfo).port;

    const driver = await selectIsolationDriver();
    const auditEvents: Array<{ event: string; data?: Record<string, unknown> }> = [];
    const auditLogger = new AuditLogger({
      onEvent: (ev) => auditEvents.push({ event: ev.event, data: ev.details }),
    });
    const runtime = await SandboxRuntime.create({
      sandboxId: "sbx_real_chrome",
      mode: "ephemeral",
      driver,
      mounts: [{ hostPath: mountDir, alias: "repo", mode: "rw" }],
      network: { mode: "none" },
      browser: {
        mode: "isolated",
        allowLocalhostPorts: [port],
        allowHeadful: false,
      },
      auditLogger,
    });

    try {
      const scriptRes = (await runtime.handleRpc("browser.script", {
        code: `
          await page.goto("http://127.0.0.1:${port}/");
          const snap = await page.snapshot();
          await page.fill('input[name="email"]', 'dev@example.com');
          await page.fill('input[name="password"]', 'super-secret-pw');
          await page.click('#go');
          const status = await page.text('#status');
          const shot = await page.screenshot({ name: "home", format: "jpeg", saveTo: "/workspace/repo/home.jpg" });
          return { hasSnap: snap.includes("Submit"), status, shotBytes: shot.bytes, savedPath: shot.savedPath };
        `,
        timeoutMs: 30_000,
      })) as {
        ok: boolean;
        error?: string;
        result: { hasSnap: boolean; status: string; shotBytes: number; savedPath: string };
        screenshots: Array<{ base64: string; mimeType: string; bytes: number }>;
      };

      expect(scriptRes.ok).toBe(true);
      expect(scriptRes.result.hasSnap).toBe(true);
      // SecretRedactor automatically redacts emails in page.text()
      expect(scriptRes.result.status).toBe("signed-in:[REDACTED:EMAIL]");
      expect(scriptRes.result.savedPath).toBe("/workspace/repo/home.jpg");
      expect(scriptRes.screenshots).toHaveLength(1);
      const jpgBuf = Buffer.from(scriptRes.screenshots[0]!.base64, "base64");
      // JPEG magic bytes: 0xFF 0xD8
      expect(jpgBuf[0]).toBe(0xff);
      expect(jpgBuf[1]).toBe(0xd8);
      const savedBuf = await fs.readFile(path.join(mountDir, "home.jpg"));
      expect(savedBuf.length).toBe(jpgBuf.length);

      // Direct MCP browser_content formats
      const md = (await runtime.handleRpc("browser.content", { format: "markdown" })) as {
        content: string;
      };
      expect(md.content).toContain("# Welcome");
      expect(md.content).toContain("[docs link](/docs)");

      const html = (await runtime.handleRpc("browser.content", {
        format: "html",
        selector: "#status",
      })) as { content: string };
      expect(html.content).toContain("signed-in:[REDACTED:EMAIL]");

      // Password input must be redacted in snapshot
      const snap = (await runtime.handleRpc("browser.content", { format: "snapshot" })) as {
        content: string;
      };
      expect(snap.content).not.toContain("super-secret-pw");
      expect(snap.content).toContain("[REDACTED]");

      // Direct MCP browser_screenshot
      const shot = (await runtime.handleRpc("browser.screenshot", {
        format: "png",
      })) as { screenshot: { base64: string; mimeType: string } };
      const pngBuf = Buffer.from(shot.screenshot.base64, "base64");
      expect(pngBuf[0]).toBe(0x89);
      expect(pngBuf[1]).toBe(0x50); // 'P'

      // saveTo traversal outside sandbox must fail
      await expect(
        runtime.handleRpc("browser.screenshot", { saveTo: "/etc/passwd" }),
      ).rejects.toMatchObject({ code: RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX });

      // switchMode rejected when allowHeadful is false
      await expect(
        runtime.handleRpc("browser.switchMode", { mode: "headful" }),
      ).rejects.toMatchObject({ code: RPC_ERROR_CODES.POLICY_DENIED });

      // Audit log must never record raw password value
      const fillAudit = auditEvents.filter((e) => e.event === "browser.fill");
      expect(fillAudit.length).toBeGreaterThanOrEqual(2);
      expect(JSON.stringify(fillAudit)).not.toContain("super-secret-pw");
      expect(JSON.stringify(fillAudit)).toContain("[REDACTED:PASSWORD]");
    } finally {
      await runtime.close();
      server.closeAllConnections?.();
      server.close();
      await fs.rm(tmpRoot, { recursive: true, force: true });
    }
  }, 30_000);
});
