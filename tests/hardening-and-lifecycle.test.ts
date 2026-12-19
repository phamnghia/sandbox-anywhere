import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { HostAgent, SandboxRuntime } from "@sandbox-anywhere/host-agent";
import { LocalNetworkProxy, selectIsolationDriver } from "@sandbox-anywhere/isolation";
import { RPC_ERROR_CODES, parseMountFlag } from "@sandbox-anywhere/protocol";
import { SqliteRelayStore, createRelayServer } from "@sandbox-anywhere/relay";
import { SandboxAnywhereClient } from "@sandbox-anywhere/sdk";

describe("Hardening: CONNECT proxy, PGID cleanup, file/process limits, git in sandbox", () => {
  let tmpDir: string;
  let repoDir: string;
  let outsideFile: string;
  let runtime: SandboxRuntime;

  beforeAll(async () => {
    tmpDir = await fs.realpath(
      await fs.mkdtemp(path.join(os.tmpdir(), "sandbox-anywhere-hardening-")),
    );
    repoDir = path.join(tmpDir, "repo");
    outsideFile = path.join(tmpDir, "outside.txt");
    await fs.mkdir(repoDir, { recursive: true });
    await fs.writeFile(outsideFile, "SECRET_OUTSIDE\n");
    await fs.writeFile(
      path.join(repoDir, "sample.txt"),
      "line1\nfoo\nline3\nfoo\nline5\n",
      "utf8",
    );

    const driver = await selectIsolationDriver();
    runtime = await SandboxRuntime.create({
      sandboxId: "sbx_hardening",
      mode: "ephemeral",
      driver,
      mounts: [{ hostPath: repoDir, alias: "repo", mode: "rw" }],
      network: { mode: "none" },
      limits: {
        defaultTimeoutMs: 5000,
        maxTimeoutMs: 10000,
        maxOutputBytes: 16_384,
        maxFileBytes: 1024,
        maxConcurrentProcesses: 2,
      },
    });
  });

  afterAll(async () => {
    await runtime?.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  test("HTTPS CONNECT tunnel allows valid target and blocks private/disallowed targets", async () => {
    const echoServer = net.createServer((sock) => {
      sock.on("data", (d: Buffer) => sock.write(Buffer.concat([Buffer.from("ECHO:"), d])));
    });
    await new Promise<void>((resolve) => echoServer.listen(0, "127.0.0.1", resolve));
    const echoPort = (echoServer.address() as net.AddressInfo).port;

    const strictProxy = new LocalNetworkProxy({
      allowedDomains: ["127.0.0.1"],
      allowPrivateIps: false,
      allowedConnectPorts: [443, 80, echoPort],
    });
    const allowProxy = new LocalNetworkProxy({
      allowedDomains: ["127.0.0.1"],
      allowPrivateIps: true,
      allowedConnectPorts: [443, 80, echoPort],
    });

    const strictEp = await strictProxy.start();
    const allowEp = await allowProxy.start();

    try {
      if (strictEp.type !== "tcp" || allowEp.type !== "tcp") {
        throw new Error("Expected TCP proxy endpoints");
      }

      // 1. Disallowed domain over CONNECT -> 403
      const denied = await rawConnect(strictEp.port, "evil.invalid:443");
      expect(denied.header).toContain("403 Forbidden");
      expect(denied.header + denied.tunnelReply).toContain("not in allowedDomains");

      // 2. Private IP over CONNECT when allowPrivateIps=false -> 403
      const ssrf = await rawConnect(strictEp.port, `127.0.0.1:${echoPort}`);
      expect(ssrf.header).toContain("403 Forbidden");
      expect(ssrf.header + ssrf.tunnelReply).toContain("private or reserved");

      // 3. Allowed target over CONNECT -> 200 and bidirectional tunnel works
      const ok = await rawConnect(allowEp.port, `127.0.0.1:${echoPort}`, "HELLO_TUNNEL");
      expect(ok.header).toContain("200 Connection Established");
      expect(ok.tunnelReply).toBe("ECHO:HELLO_TUNNEL");
    } finally {
      await strictProxy.stop();
      await allowProxy.stop();
      echoServer.close();
    }
  });

  test("kills entire process group (including forked grandchildren) on timeout", async () => {
    const res = (await runtime.handleRpc("exec.run", {
      command: "sleep 60 & echo GRANDCHILD=$!; wait",
      timeoutMs: 350,
    })) as { stdout: string; timedOut: boolean };

    expect(res.timedOut).toBe(true);
    const match = res.stdout.match(/GRANDCHILD=(\d+)/);
    expect(match).not.toBeNull();
    const grandchildPid = Number.parseInt(match![1]!, 10);

    // Wait briefly for OS signal reaping
    await new Promise((r) => setTimeout(r, 150));

    let alive = true;
    try {
      process.kill(grandchildPid, 0);
    } catch {
      alive = false;
    }
    expect(alive).toBe(false);
  });

  test("enforces read_file slicing, edit_file ambiguity, mount-root delete guard, symlink hiding, and file/proc limits", async () => {
    // 1. read_file line slicing
    const sliced = (await runtime.handleRpc("fs.read", {
      path: "/workspace/repo/sample.txt",
      startLine: 2,
      endLine: 4,
    })) as { content: string; truncated: boolean; totalLines: number };
    expect(sliced.content).toBe("foo\nline3\nfoo");
    expect(sliced.truncated).toBe(true);

    // 2. edit_file rejects ambiguous match when replaceAll is false
    await expect(
      runtime.handleRpc("fs.edit", {
        path: "/workspace/repo/sample.txt",
        oldText: "foo",
        newText: "bar",
      }),
    ).rejects.toMatchObject({ code: RPC_ERROR_CODES.INVALID_PARAMS });

    // Succeeds when replaceAll is true
    const edited = (await runtime.handleRpc("fs.edit", {
      path: "/workspace/repo/sample.txt",
      oldText: "foo",
      newText: "bar",
      replaceAll: true,
    })) as { replacements: number };
    expect(edited.replacements).toBe(2);

    // 3. remove_file refuses to remove mount root
    await expect(
      runtime.handleRpc("fs.remove", { path: "/workspace/repo", recursive: true }),
    ).rejects.toMatchObject({ code: RPC_ERROR_CODES.POLICY_DENIED });

    // 4. list_files hides symlinks pointing outside mount root
    await fs.symlink(outsideFile, path.join(repoDir, "sneaky-link"));
    const listed = (await runtime.handleRpc("fs.list", { path: "/workspace/repo" })) as {
      entries: Array<{ name: string }>;
    };
    expect(listed.entries.map((e) => e.name)).not.toContain("sneaky-link");
    await fs.unlink(path.join(repoDir, "sneaky-link"));

    // 5. maxFileBytes limit (1024 bytes)
    await expect(
      runtime.handleRpc("fs.write", {
        path: "/workspace/repo/too-big.txt",
        content: "X".repeat(2048),
      }),
    ).rejects.toMatchObject({ code: RPC_ERROR_CODES.LIMIT_EXCEEDED });

    // 6. maxConcurrentProcesses limit (2)
    const p1 = (await runtime.handleRpc("proc.start", { command: "sleep 30" })) as {
      processId: string;
    };
    const p2 = (await runtime.handleRpc("proc.start", { command: "sleep 30" })) as {
      processId: string;
    };
    try {
      await expect(
        runtime.handleRpc("proc.start", { command: "sleep 30" }),
      ).rejects.toMatchObject({ code: RPC_ERROR_CODES.LIMIT_EXCEEDED });
    } finally {
      await runtime.handleRpc("proc.kill", { processId: p1.processId, signal: "SIGKILL" });
      await runtime.handleRpc("proc.kill", { processId: p2.processId, signal: "SIGKILL" });
    }
  });

  test("standard CLI toolchains (git init/status/add) work inside the OS sandbox", async () => {
    const res = (await runtime.handleRpc("exec.run", {
      command:
        'git init -q && git config user.email "bot@sandbox-anywhere.local" && git config user.name "SandboxAnywhere" && git status --short',
    })) as { stdout: string; stderr: string; exitCode: number };

    expect(res.exitCode).toBe(0);
    expect(res.stdout).toContain("sample.txt");
  });

  test("parseMountFlag and unsafe-direct opt-in rules behave strictly", async () => {
    expect(parseMountFlag("./repo:/workspace/repo:rw")).toEqual({
      hostPath: "./repo",
      alias: "repo",
      mode: "rw",
    });
    expect(parseMountFlag("./docs:/workspace/docs:ro")).toEqual({
      hostPath: "./docs",
      alias: "docs",
      mode: "ro",
    });
    expect(parseMountFlag("./app:ro")).toEqual({
      hostPath: "./app",
      alias: "app",
      mode: "ro",
    });

    await expect(
      selectIsolationDriver({ preferredDriver: "unsafe-direct", unsafeNoSandbox: false }),
    ).rejects.toThrow(/--unsafe-no-sandbox/);

    const unsafeDriver = await selectIsolationDriver({ unsafeNoSandbox: true });
    expect(unsafeDriver.name).toBe("unsafe-direct");
    expect(unsafeDriver.unsafe).toBe(true);
  });
});

describe("Lifecycle: SqliteRelayStore, Ephemeral ID sync, Reconnect/Resume, CORS & 410 Gone", () => {
  let tmpDir: string;
  let repoDir: string;
  let dbPath: string;
  let hostAgent: HostAgent | null = null;
  let server: ReturnType<typeof Bun.serve> | null = null;
  let store: SqliteRelayStore | null = null;

  beforeAll(async () => {
    tmpDir = await fs.realpath(
      await fs.mkdtemp(path.join(os.tmpdir(), "sandbox-anywhere-lifecycle-")),
    );
    repoDir = path.join(tmpDir, "repo");
    dbPath = path.join(tmpDir, "relay.sqlite");
    await fs.mkdir(repoDir, { recursive: true });
    await fs.writeFile(path.join(repoDir, "hello.txt"), "persist-me\n");
  });

  afterAll(async () => {
    await hostAgent?.stop();
    server?.stop(true);
    store?.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  test("syncs real sandboxId, persists across Relay restart via SQLite, resumes tunnel, and enforces CORS + 410", async () => {
    // 1. Start Relay #1 with SqliteRelayStore + CORS
    store = new SqliteRelayStore(dbPath);
    const relay1 = createRelayServer({
      store,
      corsOrigin: "*",
    });
    server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req, srv) {
        return relay1.fetch(req, srv);
      },
      websocket: relay1.websocket,
    });
    const port = server.port!;
    const baseUrl = `http://127.0.0.1:${port}`;
    const { apiKey } = await new SandboxAnywhereClient({ relayUrl: baseUrl }).createApiKey({
      name: "sqlite-lifecycle",
    });
    const sdk = new SandboxAnywhereClient({ relayUrl: baseUrl, apiKey });

    const pairing = await sdk.createPairing();
    hostAgent = new HostAgent({
      mode: "ephemeral",
      relayUrl: baseUrl,
      token: pairing.joinToken,
      mounts: [{ hostPath: repoDir, alias: "repo", mode: "rw" }],
      network: { mode: "none" },
    });

    const [sbx] = await Promise.all([pairing.waitUntilReady(5000), hostAgent.start()]);

    // Verify sandboxId sync (NOT "ephemeral_pending")
    const info = await sbx.info();
    expect(info.sandboxId).toBe(pairing.sandboxId);
    const envCheck = await sbx.exec("echo $SANDBOX_ANYWHERE_SANDBOX_ID");
    expect(envCheck.stdout.trim()).toBe(pairing.sandboxId);

    // Verify CORS preflight on MCP endpoint
    const corsRes = await fetch(sbx.mcp.url, { method: "OPTIONS" });
    expect(corsRes.status).toBe(204);
    expect(corsRes.headers.get("access-control-allow-origin")).toBe("*");
    expect(corsRes.headers.get("access-control-allow-headers")).toContain("Authorization");

    // 2. Simulate Relay restart on the same port + same SQLite database
    server.stop(true);
    store.close();

    store = new SqliteRelayStore(dbPath);
    const relay2 = createRelayServer({
      store,
      corsOrigin: "*",
    });
    server = Bun.serve({
      port,
      hostname: "127.0.0.1",
      fetch(req, srv) {
        return relay2.fetch(req, srv);
      },
      websocket: relay2.websocket,
    });

    // HostAgent should automatically reconnect & resume using sessionToken within ~2.5s
    const resumedSbx = await sdk.waitForSandbox(pairing.sandboxId, 6000);
    const afterResume = await resumedSbx.exec("cat hello.txt");
    expect(afterResume.exitCode).toBe(0);
    expect(afterResume.stdout.trim()).toBe("persist-me");

    // 3. Close sandbox cleanly and verify MCP returns 410 Gone
    await resumedSbx.close();
    const goneRes = await fetch(resumedSbx.mcp.url, {
      method: "POST",
      headers: {
        ...resumedSbx.mcp.headers,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(goneRes.status).toBe(410);
  });
});

function rawConnect(
  proxyPort: number,
  authority: string,
  payloadToSend?: string,
): Promise<{ header: string; tunnelReply: string }> {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host: "127.0.0.1", port: proxyPort });
    let buffer = "";
    let headerDone = false;
    let header = "";
    let tunnelReply = "";

    const timer = setTimeout(() => {
      sock.destroy();
      resolve({ header, tunnelReply });
    }, 1500);

    sock.once("connect", () => {
      sock.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);
    });

    sock.on("data", (chunk: Buffer) => {
      if (!headerDone) {
        buffer += chunk.toString("utf8");
        const sep = buffer.indexOf("\r\n\r\n");
        if (sep !== -1) {
          headerDone = true;
          header = buffer.slice(0, sep);
          const rest = buffer.slice(sep + 4);
          if (rest) tunnelReply += rest;
          if (header.includes("200") && payloadToSend) {
            sock.write(payloadToSend);
          } else {
            clearTimeout(timer);
            sock.destroy();
            resolve({ header, tunnelReply });
          }
        }
      } else {
        tunnelReply += chunk.toString("utf8");
        if (tunnelReply.includes("ECHO:")) {
          clearTimeout(timer);
          sock.destroy();
          resolve({ header, tunnelReply });
        }
      }
    });

    sock.on("close", () => {
      clearTimeout(timer);
      resolve({ header, tunnelReply });
    });

    sock.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}
