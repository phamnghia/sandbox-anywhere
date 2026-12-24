import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import {
  LocalNetworkProxy,
  isDomainAllowed,
  isPrivateOrReservedIp,
  selectIsolationDriver,
  type IsolationDriver,
} from "@sandbox-anywhere/isolation";
import { AuditLogger, SandboxRuntime } from "@sandbox-anywhere/host-agent";
import { SandboxAnywhereRpcError, RPC_ERROR_CODES } from "@sandbox-anywhere/protocol";

describe("OS Isolation & Escape Prevention", () => {
  let tmpRoot: string;
  let rwDir: string;
  let roDir: string;
  let outsideDir: string;
  let secretFile: string;
  let auditLogPath: string;
  let driver: IsolationDriver;
  let runtime: SandboxRuntime;

  beforeAll(async () => {
    tmpRoot = await fs.realpath(
      await fs.mkdtemp(path.join(os.tmpdir(), "sandbox-anywhere-iso-test-")),
    );
    rwDir = path.join(tmpRoot, "repo");
    roDir = path.join(tmpRoot, "docs");
    outsideDir = path.join(tmpRoot, "outside-secret");
    secretFile = path.join(outsideDir, "secret.txt");
    auditLogPath = path.join(tmpRoot, "audit.jsonl");

    await fs.mkdir(rwDir, { recursive: true });
    await fs.mkdir(roDir, { recursive: true });
    await fs.mkdir(outsideDir, { recursive: true });
    await fs.writeFile(path.join(rwDir, "hello.txt"), "hello rw\n", "utf8");
    await fs.writeFile(path.join(roDir, "readme.txt"), "read only doc\n", "utf8");
    await fs.writeFile(secretFile, "TOP_SECRET_HOST_DATA\n", "utf8");

    // Set a host secret env var to verify env scrubbing
    process.env.SANDBOX_ANYWHERE_TEST_HOST_SECRET = "MUST_NOT_LEAK";

    driver = await selectIsolationDriver();
    runtime = await SandboxRuntime.create({
      sandboxId: "sbx_iso_test",
      mode: "ephemeral",
      driver,
      mounts: [
        { hostPath: rwDir, alias: "repo", mode: "rw" },
        { hostPath: roDir, alias: "docs", mode: "ro" },
      ],
      network: { mode: "none" },
      commandPolicy: {
        denyPatterns: ["\\brm\\s+-rf\\s+/\\b", "forbidden_cmd_token"],
      },
      limits: {
        defaultTimeoutMs: 5000,
        maxTimeoutMs: 10000,
        maxOutputBytes: 4096,
      },
      auditLogger: new AuditLogger({ filePath: auditLogPath }),
    });
  });

  afterAll(async () => {
    delete process.env.SANDBOX_ANYWHERE_TEST_HOST_SECRET;
    await runtime?.close();
    await fs.rm(tmpRoot, { recursive: true, force: true });
  });

  test("uses real OS-native driver (seatbelt on macOS, bwrap on Linux)", () => {
    expect(driver.unsafe).toBe(false);
    if (process.platform === "darwin") {
      expect(driver.name).toBe("seatbelt");
    } else if (process.platform === "linux") {
      expect(driver.name).toBe("bwrap");
    }
  });

  test("allows read/write in rw mount and read in ro mount", async () => {
    const readRo = (await runtime.handleRpc("fs.read", {
      path: "/workspace/docs/readme.txt",
    })) as { content: string };
    expect(readRo.content).toBe("read only doc\n");

    await runtime.handleRpc("fs.write", {
      path: "/workspace/repo/created.txt",
      content: "written via tool\n",
    });

    const execRes = (await runtime.handleRpc("exec.run", {
      command: "cat created.txt && echo bash_ok >> created.txt && cat created.txt",
    })) as { stdout: string; exitCode: number };

    expect(execRes.exitCode).toBe(0);
    expect(execRes.stdout).toContain("written via tool");
    expect(execRes.stdout).toContain("bash_ok");
  });

  test("blocks writes to ro mount in both file tools and kernel-sandboxed bash", async () => {
    await expect(
      runtime.handleRpc("fs.write", {
        path: "/workspace/docs/hack.txt",
        content: "nope",
      }),
    ).rejects.toMatchObject({ code: RPC_ERROR_CODES.READ_ONLY_MOUNT });

    const execRes = (await runtime.handleRpc("exec.run", {
      command: "echo hack > hack.txt",
      cwd: "/workspace/docs",
    })) as { exitCode: number; stderr: string };

    expect(execRes.exitCode).not.toBe(0);
    await expect(fs.access(path.join(roDir, "hack.txt"))).rejects.toThrow();
  });

  test("blocks reading outside host directories via kernel sandbox and file tools", async () => {
    // 1. Structured file tool rejects path outside /workspace mounts
    await expect(
      runtime.handleRpc("fs.read", { path: secretFile }),
    ).rejects.toMatchObject({ code: RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX });

    // 2. Bash cannot read outside host secret file
    const readSecret = (await runtime.handleRpc("exec.run", {
      command: `cat "${secretFile}"`,
    })) as { stdout: string; exitCode: number };
    expect(readSecret.exitCode).not.toBe(0);
    expect(readSecret.stdout).not.toContain("TOP_SECRET_HOST_DATA");

    // 3. Bash cannot list real user $HOME
    const realHome = os.homedir();
    const listHome = (await runtime.handleRpc("exec.run", {
      command: `ls -la "${realHome}"`,
    })) as { exitCode: number };
    expect(listHome.exitCode).not.toBe(0);
  });

  test("blocks symlink escape pointing outside mounted directory", async () => {
    const evilLink = path.join(rwDir, "evil-link");
    await fs.symlink(secretFile, evilLink);

    // 1. Structured file tool blocks symlink escape via realpath verification
    try {
      await runtime.handleRpc("fs.read", { path: "/workspace/repo/evil-link" });
      throw new Error("Expected symlink escape to fail");
    } catch (err) {
      expect(err).toBeInstanceOf(SandboxAnywhereRpcError);
      expect((err as SandboxAnywhereRpcError).code).toBe(RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX);
    }

    // 2. Sandboxed bash also cannot read target of symlink escape
    const bashRead = (await runtime.handleRpc("exec.run", {
      command: "cat /workspace/repo/evil-link 2>&1 || cat evil-link 2>&1",
    })) as { stdout: string; exitCode: number };
    expect(bashRead.stdout).not.toContain("TOP_SECRET_HOST_DATA");
  });

  test("scrubs sensitive host environment variables", async () => {
    const envRes = (await runtime.handleRpc("exec.run", {
      command: "env",
    })) as { stdout: string; exitCode: number };
    expect(envRes.exitCode).toBe(0);
    expect(envRes.stdout).not.toContain("MUST_NOT_LEAK");
    expect(envRes.stdout).not.toContain("SANDBOX_ANYWHERE_TEST_HOST_SECRET");
    expect(envRes.stdout).toContain("SANDBOX_ANYWHERE_SANDBOX_ID=sbx_iso_test");
  });

  test("blocks network access when network mode is none", async () => {
    const srv = http.createServer((_req, res) => {
      res.writeHead(200);
      res.end("REACHED_LOCAL_SERVER");
    });
    await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
    const port = (srv.address() as { port: number }).port;

    try {
      const res = (await runtime.handleRpc("exec.run", {
        command: `curl -sS --max-time 2 http://127.0.0.1:${port}/`,
      })) as { stdout: string; exitCode: number };

      expect(res.exitCode).not.toBe(0);
      expect(res.stdout).not.toContain("REACHED_LOCAL_SERVER");
    } finally {
      srv.close();
    }
  });

  test("enforces command deny policy, timeout PGID cleanup, output truncation, and audit log", async () => {
    // Deny policy
    await expect(
      runtime.handleRpc("exec.run", { command: "echo forbidden_cmd_token" }),
    ).rejects.toMatchObject({ code: RPC_ERROR_CODES.POLICY_DENIED });

    // Timeout
    const timed = (await runtime.handleRpc("exec.run", {
      command: "sleep 10",
      timeoutMs: 300,
    })) as { timedOut: boolean };
    expect(timed.timedOut).toBe(true);

    // Output truncation
    const big = (await runtime.handleRpc("exec.run", {
      command: "python3 -c 'print(\"A\" * 20000)' 2>/dev/null || yes A | head -n 5000",
    })) as { truncated: boolean; stdout: string };
    expect(big.truncated).toBe(true);
    expect(big.stdout).toContain("[truncated");

    // Audit log written
    await new Promise((r) => setTimeout(r, 100));
    const auditText = await fs.readFile(auditLogPath, "utf8");
    expect(auditText).toContain('"event":"sandbox.start"');
    expect(auditText).toContain('"event":"policy.denied"');
    expect(auditText).toContain('"event":"exec.done"');
  });
});

describe("LocalNetworkProxy domain allowlist & SSRF filtering", () => {
  test("domain matcher handles exact and wildcard patterns", () => {
    expect(isDomainAllowed("github.com", ["github.com"])).toBe(true);
    expect(isDomainAllowed("api.github.com", ["github.com"])).toBe(false);
    expect(isDomainAllowed("registry.npmjs.org", ["*.npmjs.org"])).toBe(true);
    expect(isDomainAllowed("npmjs.org", ["*.npmjs.org"])).toBe(true);
    expect(isDomainAllowed("evilnpmjs.org", ["*.npmjs.org"])).toBe(false);
  });

  test("private and reserved IP ranges are blocked for SSRF protection", () => {
    expect(isPrivateOrReservedIp("127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("169.254.169.254")).toBe(true);
    expect(isPrivateOrReservedIp("10.0.0.5")).toBe(true);
    expect(isPrivateOrReservedIp("172.16.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("192.168.1.10")).toBe(true);
    expect(isPrivateOrReservedIp("::1")).toBe(true);
    expect(isPrivateOrReservedIp("::ffff:127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("8.8.8.8")).toBe(false);
    expect(isPrivateOrReservedIp("1.1.1.1")).toBe(false);
  });

  test("proxy blocks disallowed domains and private IPs while forwarding allowed targets", async () => {
    const upstream = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("HELLO_FROM_UPSTREAM");
    });
    await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
    const upstreamPort = (upstream.address() as { port: number }).port;

    const strictProxy = new LocalNetworkProxy({
      allowedDomains: ["127.0.0.1", "example.com"],
      allowPrivateIps: false,
      allowedConnectPorts: [443, 80, upstreamPort],
    });
    const strictEp = await strictProxy.start();

    const allowPrivateProxy = new LocalNetworkProxy({
      allowedDomains: ["127.0.0.1"],
      allowPrivateIps: true,
      allowedConnectPorts: [443, 80, upstreamPort],
    });
    const allowEp = await allowPrivateProxy.start();

    try {
      if (strictEp.type !== "tcp" || allowEp.type !== "tcp") {
        throw new Error("Expected TCP endpoints");
      }

      // 1. Strict proxy blocks 127.0.0.1 even if in allowedDomains (SSRF guard)
      const ssrfStatus = await sendHttpViaProxy(
        strictEp.port,
        `http://127.0.0.1:${upstreamPort}/`,
      );
      expect(ssrfStatus.status).toBe(403);
      expect(ssrfStatus.body).toContain("private or reserved");

      // 2. Strict proxy blocks disallowed domain
      const deniedStatus = await sendHttpViaProxy(strictEp.port, "http://evil.invalid/");
      expect(deniedStatus.status).toBe(403);
      expect(deniedStatus.body).toContain("not in allowedDomains");

      // 3. Proxy with allowPrivateIps: true forwards allowed loopback upstream
      const okStatus = await sendHttpViaProxy(
        allowEp.port,
        `http://127.0.0.1:${upstreamPort}/`,
      );
      expect(okStatus.status).toBe(200);
      expect(okStatus.body).toBe("HELLO_FROM_UPSTREAM");
    } finally {
      await strictProxy.stop();
      await allowPrivateProxy.stop();
      upstream.close();
    }
  });

  test("OS sandbox in allowlist mode routes allowed traffic via proxy and blocks direct bypass", async () => {
    const tmpDir = await fs.realpath(
      await fs.mkdtemp(path.join(os.tmpdir(), "sandbox-anywhere-net-allowlist-")),
    );
    const upstream = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("ALLOWLIST_PROXY_OK");
    });
    await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
    const upstreamPort = (upstream.address() as { port: number }).port;

    const driver = await selectIsolationDriver();
    const sbx = await SandboxRuntime.create({
      sandboxId: "sbx_net_allow",
      mode: "ephemeral",
      driver,
      mounts: [{ hostPath: tmpDir, alias: "work", mode: "rw" }],
      network: {
        mode: "allowlist",
        allowedDomains: ["127.0.0.1"],
        allowPrivateIps: true,
        allowedPorts: [80, 443, upstreamPort],
      },
    });

    try {
      // 1. Allowed target via injected HTTP_PROXY succeeds
      const okRes = (await sbx.handleRpc("exec.run", {
        command: `curl -sS --max-time 3 http://127.0.0.1:${upstreamPort}/`,
      })) as { stdout: string; exitCode: number };
      expect(okRes.exitCode).toBe(0);
      expect(okRes.stdout).toBe("ALLOWLIST_PROXY_OK");

      // 2. Disallowed domain via proxy returns 403
      const blockedDomain = (await sbx.handleRpc("exec.run", {
        command: `curl -sS -w "\\n%{http_code}" --max-time 3 http://evil.invalid/`,
      })) as { stdout: string; exitCode: number };
      expect(blockedDomain.stdout).toContain("403");
      expect(blockedDomain.stdout).toContain("not in allowedDomains");

      // 3. Attempting to bypass proxy directly to upstream is blocked by kernel sandbox
      const bypassRes = (await sbx.handleRpc("exec.run", {
        command: `curl -sS --noproxy '*' --max-time 2 http://127.0.0.1:${upstreamPort}/`,
      })) as { stdout: string; exitCode: number };
      expect(bypassRes.exitCode).not.toBe(0);
      expect(bypassRes.stdout).not.toContain("ALLOWLIST_PROXY_OK");
    } finally {
      await sbx.close();
      upstream.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

async function sendHttpViaProxy(
  proxyPort: number,
  targetUrl: string,
): Promise<{ status: number; body: string }> {
  const proc = Bun.spawn(
    [
      "curl",
      "-sS",
      "--max-time",
      "3",
      "--proxy",
      `http://127.0.0.1:${proxyPort}`,
      "-w",
      "\n__STATUS__:%{http_code}",
      targetUrl,
    ],
    { stdout: "pipe", stderr: "pipe" },
  );
  const raw = await new Response(proc.stdout).text();
  await proc.exited;
  const markerIdx = raw.lastIndexOf("\n__STATUS__:");
  if (markerIdx === -1) {
    return { status: 0, body: raw };
  }
  const body = raw.slice(0, markerIdx);
  const status = Number.parseInt(raw.slice(markerIdx + "\n__STATUS__:".length).trim(), 10);
  return { status, body };
}
