import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { AuditLogger, HostAgent, SandboxRuntime, type AuditEvent } from "@sandbox-anywhere/host-agent";
import {
  BubblewrapDriver,
  LocalNetworkProxy,
  SeatbeltDriver,
  buildSandboxEnv,
  generateSeatbeltProfile,
  isDomainPatternSubset,
  isPrivateOrReservedIp,
  selectIsolationDriver,
} from "@sandbox-anywhere/isolation";
import {
  MountSpecSchema,
  RPC_ERROR_CODES,
  SpawnSandboxRequestSchema,
} from "@sandbox-anywhere/protocol";
import {
  InMemoryRelayStore,
  SqliteRelayStore,
  TunnelHub,
  createRelayServer,
} from "@sandbox-anywhere/relay";
import { SandboxAnywhereClient } from "@sandbox-anywhere/sdk";

describe("Security Regression Suite (SA-01 through SA-12)", () => {
  let tmpDir: string;
  let repoDir: string;
  let outsideTarget: string;

  beforeAll(async () => {
    tmpDir = await fs.realpath(
      await fs.mkdtemp(path.join(os.tmpdir(), "sandbox-anywhere-secreg-")),
    );
    repoDir = path.join(tmpDir, "repo");
    outsideTarget = path.join(tmpDir, "never-created-outside.txt");
    await fs.mkdir(repoDir, { recursive: true });
    await fs.writeFile(path.join(repoDir, "seed.txt"), "seed\n");
  });

  afterAll(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  test("SA-01 & SA-04: macOS Seatbelt keeps stateDir/workspace read-only, uses in-memory -p profile, and strips DNS/IPC mach services when network != allow-all", async () => {
    const profileNone = generateSeatbeltProfile({
      stateDir: "/private/tmp/sbx",
      homeDir: "/private/tmp/sbx/home",
      tmpDir: "/private/tmp/sbx/tmp",
      workspaceDir: "/private/tmp/sbx/workspace",
      mounts: [
        {
          hostPath: repoDir,
          alias: "repo",
          mode: "rw",
          virtualPath: "/workspace/repo",
          sandboxPath: "/private/tmp/sbx/workspace/repo",
        },
      ],
      networkMode: "none",
    });

    // SA-01: stateDir root & workspace must NOT have file-write*
    expect(profileNone).not.toContain('(allow file-write* (subpath "/private/tmp/sbx"))');
    expect(profileNone).not.toContain('(allow file-write* (subpath "/private/tmp/sbx/workspace"))');
    expect(profileNone).toContain('(allow file-write* (subpath "/private/tmp/sbx/home"))');
    expect(profileNone).toContain('(allow file-write* (subpath "/private/tmp/sbx/tmp"))');

    // SA-04: no dnssd / SecurityServer / CoreServices / notification_center in none mode
    expect(profileNone).not.toContain("com.apple.dnssd.service");
    expect(profileNone).not.toContain("com.apple.SecurityServer");
    expect(profileNone).not.toContain("com.apple.CoreServices.coreservicesd");
    expect(profileNone).not.toContain("com.apple.system.notification_center");
    expect(profileNone).not.toContain('(subpath "/private/etc")');

    if (process.platform === "darwin") {
      const driver = new SeatbeltDriver();
      const handle = await driver.prepareSandbox({
        sandboxId: "sbx_hb01",
        mounts: [{ hostPath: repoDir, alias: "repo", mode: "rw" }],
        network: { mode: "none" },
      });
      try {
        // Confirm no profile.sb file was written inside stateDir
        await expect(fs.access(path.join(handle.stateDir, "profile.sb"))).rejects.toThrow();

        const spec = driver.buildSpawnSpec(handle, "true", { cwd: handle.mounts[0]!.sandboxPath });
        expect(spec.argv[1]).toBe("-p");
        expect(spec.argv).toContain("--noprofile");
        expect(spec.argv).toContain("--norc");

        const sbx = await SandboxRuntime.create({
          sandboxId: "sbx_hb01_live",
          mode: "ephemeral",
          driver,
          mounts: [{ hostPath: repoDir, alias: "repo", mode: "rw" }],
          network: { mode: "none" },
        });
        try {
          // Attempting to create a file in stateDir parent of HOME (i.e. $HOME/..) must fail under Seatbelt
          const res = (await sbx.handleRpc("exec.run", {
            command: 'touch "$HOME/../tamper.sb" "$SANDBOX_ANYWHERE_WORKSPACE/tamper_link"',
          })) as { exitCode: number };
          expect(res.exitCode).not.toBe(0);
        } finally {
          await sbx.close();
        }
      } finally {
        await driver.cleanupSandbox(handle);
      }
    }
  });

  test("SA-02 & SA-11 & SA-12: blocks dangling symlink write escape, prevents circular symlink walkDir loops, and audits security violations + reads", async () => {
    const events: AuditEvent[] = [];
    const driver = await selectIsolationDriver();
    const sbx = await SandboxRuntime.create({
      sandboxId: "sbx_hb02",
      mode: "ephemeral",
      driver,
      mounts: [{ hostPath: repoDir, alias: "repo", mode: "rw" }],
      network: { mode: "none" },
      auditLogger: new AuditLogger({ onEvent: (ev) => events.push(ev) }),
    });

    const danglingLink = path.join(repoDir, "dangling-out");
    const loopLink = path.join(repoDir, "self-loop");

    try {
      // SA-02: Create a dangling symlink pointing to a non-existent file OUTSIDE the mount
      await fs.symlink(outsideTarget, danglingLink);

      await expect(
        sbx.handleRpc("fs.write", {
          path: "/workspace/repo/dangling-out",
          content: "should-never-write-outside",
        }),
      ).rejects.toMatchObject({ code: RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX });

      // Confirm outside target was NEVER created
      await expect(fs.access(outsideTarget)).rejects.toThrow();

      // SA-11: Circular symlink inside mount does not cause infinite recursion in list_files
      await fs.symlink(".", loopLink);
      const listed = (await sbx.handleRpc("fs.list", {
        path: "/workspace/repo",
        recursive: true,
        maxEntries: 50,
      })) as { entries: Array<{ name: string }> };
      expect(listed.entries.length).toBeLessThan(20);

      // SA-12: Audit log recorded both security.violation and fs.read
      await sbx.handleRpc("fs.read", { path: "/workspace/repo/seed.txt" });
      expect(events.some((e) => e.event === "security.violation")).toBe(true);
      expect(events.some((e) => e.event === "fs.read")).toBe(true);
    } finally {
      await fs.rm(danglingLink, { force: true }).catch(() => {});
      await fs.rm(loopLink, { force: true }).catch(() => {});
      await sbx.close();
    }
  });

  test("SA-03: TunnelHub blocks unauthenticated/cross-socket RPC response spoofing and closes idle unauthenticated sockets", async () => {
    const store = new InMemoryRelayStore();
    const hub = new TunnelHub(store);
    const closedCodes: number[] = [];

    const idleSock = {
      send: () => {},
      close: (code?: number) => {
        closedCodes.push(code ?? 0);
      },
    };
    hub.handleOpen(idleSock, 50);
    await new Promise((r) => setTimeout(r, 90));
    expect(closedCodes).toContain(4008);

    // Pair a legitimate host socket and start an in-flight RPC
    await store.createPairing({
      sandboxId: "sbx_legit",
      apiKeyId: "key_legit",
      joinToken: "hbjoin_legit",
      mcpToken: "hbmcp_legit",
      createdAt: Date.now(),
      expiresAt: Date.now() + 60_000,
      used: false,
    });

    let capturedRpcId = "";
    const legitSock = {
      send: (raw: string) => {
        const frame = JSON.parse(raw) as { id?: string; method?: string };
        if (frame.method === "sandbox.info" && frame.id) {
          capturedRpcId = frame.id;
        }
      },
      close: () => {},
    };
    const attackerSock = { send: () => {}, close: () => {} };

    await hub.handleMessage(
      legitSock,
      JSON.stringify({
        jsonrpc: "2.0",
        id: "h1",
        method: "host.hello",
        params: { mode: "ephemeral", token: "hbjoin_legit" },
      }),
    );

    const rpcPromise = hub.callSandboxRpc("sbx_legit", "sandbox.info", {}, { timeoutMs: 2000 });
    await new Promise((r) => setTimeout(r, 20));
    expect(capturedRpcId).toMatch(/^rpc_[0-9a-f]{24}$/);

    // Attacker socket attempts to spoof response for capturedRpcId -> must be ignored
    await hub.handleMessage(
      attackerSock,
      JSON.stringify({
        jsonrpc: "2.0",
        id: capturedRpcId,
        result: { spoofed: true },
      }),
    );

    // Now legitimate socket responds with real result
    await hub.handleMessage(
      legitSock,
      JSON.stringify({
        jsonrpc: "2.0",
        id: capturedRpcId,
        result: { sandboxId: "sbx_legit", legit: true },
      }),
    );

    const resolved = (await rpcPromise) as unknown as { legit?: boolean; spoofed?: boolean };
    expect(resolved.legit).toBe(true);
    expect(resolved.spoofed).toBeUndefined();
  });

  test("SA-05 & SA-07: IPv6 SSRF edge cases, CONNECT port restrictions, and strict domain subset validation", async () => {
    // SA-05: IPv6 alternative & transition notations must all be blocked
    expect(isPrivateOrReservedIp("0:0:0:0:0:0:0:1")).toBe(true);
    expect(isPrivateOrReservedIp("0000:0000:0000:0000:0000:0000:0000:0001")).toBe(true);
    expect(isPrivateOrReservedIp("[::1]")).toBe(true);
    expect(isPrivateOrReservedIp("fe80::1%en0")).toBe(true);
    expect(isPrivateOrReservedIp("64:ff9b::169.254.169.254")).toBe(true);
    expect(isPrivateOrReservedIp("2002:7f00:0001::")).toBe(true);
    expect(isPrivateOrReservedIp("::ffff:7f00:1")).toBe(true);
    expect(isPrivateOrReservedIp("198.18.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("2606:4700:4700::1111")).toBe(false);

    // SA-05: CONNECT to non-default port (e.g. 22) is blocked by default
    const proxy = new LocalNetworkProxy({ allowedDomains: ["example.com"] });
    const ep = await proxy.start();
    try {
      if (ep.type !== "tcp") throw new Error("Expected TCP");
      const resp = await new Promise<string>((resolve, reject) => {
        const s = net.connect({ host: "127.0.0.1", port: ep.port });
        let out = "";
        s.once("connect", () =>
          s.write("CONNECT example.com:22 HTTP/1.1\r\nHost: example.com:22\r\n\r\n"),
        );
        s.on("data", (d: Buffer) => {
          out += d.toString("utf8");
        });
        s.on("close", () => resolve(out));
        s.on("error", reject);
      });
      expect(resp).toContain("403 Forbidden");
      expect(resp).toContain("port 22 is not permitted");
    } finally {
      await proxy.stop();
    }

    // SA-07: Wildcard cannot widen exact host allowlist
    expect(isDomainPatternSubset("*.github.com", ["github.com"])).toBe(false);
    expect(isDomainPatternSubset("*", ["github.com"])).toBe(false);
    expect(isDomainPatternSubset("github.com", ["github.com"])).toBe(true);
    expect(isDomainPatternSubset("api.github.com", ["*.github.com"])).toBe(true);
    expect(isDomainPatternSubset("*.api.github.com", ["*.github.com"])).toBe(true);
    expect(isDomainPatternSubset("*.evil.com", ["*.github.com"])).toBe(false);
  });

  test("SA-08 & SA-09: --noprofile --norc prevents bashrc persistence, bwrap drops caps & excludes /opt, and env scrubbing blocks dangerous requestEnv", async () => {
    // SA-08: Bubblewrap spawn spec checks
    const bwrap = new BubblewrapDriver();
    const fakeSpec = bwrap.buildSpawnSpec(
      {
        sandboxId: "sbx_bwrap_check",
        driver: "bwrap",
        unsafe: false,
        stateDir: "/tmp/s",
        homeDir: "/tmp/s/home",
        tmpDir: "/tmp/s/tmp",
        workspaceDir: "/workspace",
        useSymlinkWorkspace: false,
        mounts: [
          {
            hostPath: repoDir,
            alias: "repo",
            mode: "rw",
            virtualPath: "/workspace/repo",
            sandboxPath: "/workspace/repo",
          },
        ],
        network: { mode: "none" },
      },
      "echo hi",
      { cwd: "/workspace/repo" },
    );
    expect(fakeSpec.argv).toContain("--cap-drop");
    expect(fakeSpec.argv).toContain("ALL");
    expect(fakeSpec.argv).not.toContain("/opt");
    expect(fakeSpec.argv).toContain("--noprofile");
    expect(fakeSpec.argv).toContain("--norc");

    // SA-09: Dangerous requestEnv overrides are stripped
    const env = buildSandboxEnv({
      sandboxId: "sbx_env",
      homeDir: "/safe/home",
      tmpDir: "/safe/tmp",
      workspaceDir: "/workspace",
      requestEnv: {
        PATH: "/evil/bin",
        HOME: "/Users/victim",
        IFS: ":",
        SHELLOPTS: "xtrace",
        SANDBOX_ANYWHERE_SANDBOX_ID: "forged",
        LD_PRELOAD: "/evil.so",
        "BASH_FUNC_ls%%": "() { echo pwned; }",
        SAFE_APP_VAR: "allowed",
      },
    });
    expect(env.PATH).not.toContain("/evil/bin");
    expect(env.HOME).toBe("/safe/home");
    expect(env.IFS).toBeUndefined();
    expect(env.SHELLOPTS).toBeUndefined();
    expect(env.SANDBOX_ANYWHERE_SANDBOX_ID).toBe("sbx_env");
    expect(env.LD_PRELOAD).toBeUndefined();
    expect(env["BASH_FUNC_ls%%"]).toBeUndefined();
    expect(env.SAFE_APP_VAR).toBe("allowed");

    // SA-08 runtime check: writing to ~/.bashrc / ~/.bash_profile does NOT run on next bash_exec
    const driver = await selectIsolationDriver();
    const sbx = await SandboxRuntime.create({
      sandboxId: "sbx_hb08",
      mode: "ephemeral",
      driver,
      mounts: [{ hostPath: repoDir, alias: "repo", mode: "rw" }],
      network: { mode: "none" },
    });
    try {
      await sbx.handleRpc("exec.run", {
        command: 'echo "echo PROFILE_PERSISTED" > "$HOME/.bash_profile" && echo "echo RC_PERSISTED" > "$HOME/.bashrc"',
      });
      const next = (await sbx.handleRpc("exec.run", { command: "echo CLEAN" })) as {
        stdout: string;
      };
      expect(next.stdout.trim()).toBe("CLEAN");
    } finally {
      await sbx.close();
    }
  });

  test("SA-06 & SA-10 & SA-12: blocks live daemon hijack, blocks node.* on /v1/sandboxes/:id/rpc, prevents closed sandbox resurrection, and returns uniform 403 on MCP", async () => {
    const relay = createRelayServer();
    const srv = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: (r, s) => relay.fetch(r, s),
      websocket: relay.websocket,
    });
    const baseUrl = srv.url.toString().replace(/\/$/, "");
    const { apiKey: secKey } = await new SandboxAnywhereClient({ relayUrl: baseUrl }).createApiKey({
      name: "sec-test",
    });
    const sdk = new SandboxAnywhereClient({ relayUrl: baseUrl, apiKey: secKey });

    let daemon1: HostAgent | null = null;
    let daemon2: HostAgent | null = null;
    let ephemeral: HostAgent | null = null;

    try {
      // SA-12: Unknown sandboxId on /mcp/:id returns 403 (same as wrong token, preventing enumeration)
      const enumRes = await fetch(`${baseUrl}/mcp/sbx_does_not_exist`, {
        method: "POST",
        headers: {
          Authorization: "Bearer hbmcp_random",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      expect(enumRes.status).toBe(403);

      // SA-06: Second daemon using same nodeToken + nodeId cannot hijack live online daemon
      const { token: nodeToken } = await sdk.registerNodeToken();
      daemon1 = new HostAgent({
        mode: "daemon",
        relayUrl: baseUrl,
        token: nodeToken,
        nodeId: "node-secure-1",
        allowedRoots: [repoDir],
      });
      await daemon1.start();

      daemon2 = new HostAgent({
        mode: "daemon",
        relayUrl: baseUrl,
        token: nodeToken,
        nodeId: "node-secure-1",
        allowedRoots: [repoDir],
      });
      await expect(daemon2.start()).rejects.toThrow(/already online/i);

      // SA-10a: /v1/sandboxes/:id/rpc blocks internal node.* methods
      const sbx = await sdk.createSandbox({
        nodeId: "node-secure-1",
        mounts: [{ hostPath: repoDir, alias: "repo", mode: "rw" }],
      });
      const badRpcRes = await fetch(`${baseUrl}/v1/sandboxes/${sbx.id}/rpc`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${secKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          method: "node.spawnSandbox",
          params: { sandboxId: "forged", mounts: [{ hostPath: repoDir, alias: "r", mode: "rw" }] },
        }),
      });
      expect(badRpcRes.status).toBe(403);
      await sbx.close();

      // SA-10b: Closed ephemeral sandbox cannot be resurrected by reconnecting
      const pairing = await sdk.createPairing();
      ephemeral = new HostAgent({
        mode: "ephemeral",
        relayUrl: baseUrl,
        token: pairing.joinToken,
        mounts: [{ hostPath: repoDir, alias: "repo", mode: "rw" }],
      });
      const [ephSbx] = await Promise.all([pairing.waitUntilReady(5000), ephemeral.start()]);
      const savedRecord = await relay.store.getSandbox(ephSbx.id);
      await ephSbx.close();

      // Try re-connecting via WS with the old joinToken + old sessionToken
      const ws = new WebSocket(`${baseUrl.replace(/^http/, "ws")}/ws/host`);
      const helloReply = await new Promise<{ error?: { code: number; message: string } }>(
        (resolve, reject) => {
          ws.addEventListener("open", () => {
            ws.send(
              JSON.stringify({
                jsonrpc: "2.0",
                id: "resurrect_1",
                method: "host.hello",
                params: {
                  mode: "ephemeral",
                  token: pairing.joinToken,
                  sessionToken: savedRecord?.sessionToken,
                },
              }),
            );
          });
          ws.addEventListener("message", (ev) => {
            resolve(JSON.parse(String(ev.data)) as { error?: { code: number; message: string } });
            ws.close();
          });
          ws.addEventListener("error", reject);
        },
      );
      expect(helloReply.error?.code).toBe(RPC_ERROR_CODES.UNAUTHORIZED);
      expect(helloReply.error?.message).toContain("permanently closed");
    } finally {
      await ephemeral?.stop();
      await daemon2?.stop();
      await daemon1?.stop();
      srv.stop(true);
    }
  });

  test("SA-13 & SA-14 & SA-15 & SA-16 & SA-17 & SA-18: Round 2 regressions", async () => {
    // SA-13: Mount alias "." / ".." and traversal sandboxId rejected by schemas
    expect(() =>
      MountSpecSchema.parse({ hostPath: repoDir, alias: "..", mode: "rw" }),
    ).toThrow();
    expect(() =>
      MountSpecSchema.parse({ hostPath: repoDir, alias: ".", mode: "rw" }),
    ).toThrow();
    expect(() =>
      SpawnSandboxRequestSchema.parse({
        sandboxId: "../../escape",
        mounts: [{ hostPath: repoDir, alias: "repo", mode: "rw" }],
      }),
    ).toThrow();

    // SA-15: Concurrent exec cap + SA-17: Audit file mode 0600 + trailing # comment + symlink parent mkdir guard
    const auditFile = path.join(tmpDir, "audit-perm.jsonl");
    const driver = await selectIsolationDriver();
    const sbx = await SandboxRuntime.create({
      sandboxId: "sbx_r2_limits",
      mode: "ephemeral",
      driver,
      mounts: [{ hostPath: repoDir, alias: "repo", mode: "rw" }],
      network: { mode: "none" },
      limits: { maxConcurrentProcesses: 1, maxMemoryMb: 1024 },
      auditLogger: new AuditLogger({ filePath: auditFile }),
    });

    const symlinkParent = path.join(repoDir, "symdir");
    const outsideSubdir = path.join(tmpDir, "outside-dir-target");
    await fs.mkdir(outsideSubdir, { recursive: true });
    await fs.symlink(outsideSubdir, symlinkParent);

    try {
      // SA-17: Command ending with `# comment` (no trailing newline) runs cleanly
      const commentRes = (await sbx.handleRpc("exec.run", {
        command: "echo COMMENT_OK # trailing comment without newline",
      })) as { exitCode: number; stdout: string };
      expect(commentRes.exitCode).toBe(0);
      expect(commentRes.stdout.trim()).toBe("COMMENT_OK");

      // SA-17: Writing through a symlinked parent directory is blocked
      await expect(
        sbx.handleRpc("fs.write", {
          path: "/workspace/repo/symdir/nested/pwn.txt",
          content: "no",
        }),
      ).rejects.toMatchObject({ code: RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX });
      await expect(fs.access(path.join(outsideSubdir, "nested"))).rejects.toThrow();

      // SA-15: Concurrent exec limit (maxConcurrentProcesses = 1) rejects 2nd parallel exec
      const firstExec = sbx.handleRpc("exec.run", { command: "sleep 0.4" });
      await new Promise((r) => setTimeout(r, 40));
      await expect(
        sbx.handleRpc("exec.run", { command: "echo second" }),
      ).rejects.toMatchObject({ code: RPC_ERROR_CODES.LIMIT_EXCEEDED });
      await firstExec;

      // SA-17: Audit file permissions are restricted (0600)
      await new Promise((r) => setTimeout(r, 80));
      const st = await fs.stat(auditFile);
      expect(st.mode & 0o077).toBe(0);
    } finally {
      await fs.rm(symlinkParent, { force: true }).catch(() => {});
      await sbx.close();
    }

    // SA-14 & SA-16 & SA-18: Daemon remote env sanitization, maxSandboxes cap, oversized WS frame, /wait bounds & closed fast-fail
    const relay = createRelayServer();
    const srv = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: (r, s) => relay.fetch(r, s),
      websocket: relay.websocket,
    });
    const baseUrl = srv.url.toString().replace(/\/$/, "");
    const { apiKey: r2Key } = await new SandboxAnywhereClient({ relayUrl: baseUrl }).createApiKey({
      name: "r2-test",
    });
    const sdk = new SandboxAnywhereClient({ relayUrl: baseUrl, apiKey: r2Key });
    const { token } = await sdk.registerNodeToken({ allowedNodeId: "node-r2" });

    const daemon = new HostAgent({
      mode: "daemon",
      relayUrl: baseUrl,
      token,
      nodeId: "node-r2",
      allowedRoots: [repoDir],
      maxSandboxes: 1,
    });
    await daemon.start();

    try {
      // SA-14: Remote createSandbox env cannot override PATH, HOME, IFS, SHELLOPTS, SANDBOX_ANYWHERE_*
      const sbx1 = await sdk.createSandbox({
        nodeId: "node-r2",
        mounts: [{ hostPath: repoDir, alias: "repo", mode: "rw" }],
        env: {
          PATH: "/evil/path",
          HOME: "/Users/other",
          SHELLOPTS: "xtrace",
          SAFE_VAR: "ok123",
        },
      });

      const envOut = await sbx1.exec("echo PATH=$PATH; echo SAFE=$SAFE_VAR; echo SHELLOPTS=$SHELLOPTS");
      expect(envOut.stdout).not.toContain("/evil/path");
      expect(envOut.stdout).toContain("SAFE=ok123");
      expect(envOut.stdout).not.toContain("xtrace");

      // SA-14: 2nd sandbox exceeds maxSandboxes=1
      await expect(
        sdk.createSandbox({
          nodeId: "node-r2",
          mounts: [{ hostPath: repoDir, alias: "repo", mode: "ro" }],
        }),
      ).rejects.toMatchObject({ code: RPC_ERROR_CODES.LIMIT_EXCEEDED });

      // SA-18: /wait rejects excessive timeoutMs (> 300_000)
      const badWait = await fetch(`${baseUrl}/v1/sandboxes/${sbx1.id}/wait`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${r2Key}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ timeoutMs: 999_999_999 }),
      });
      expect(badWait.status).toBe(400);

      // SA-18: /wait fails fast with 404 after sandbox is closed
      await sbx1.close();
      const closedWait = await fetch(`${baseUrl}/v1/sandboxes/${sbx1.id}/wait`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${r2Key}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ timeoutMs: 5000 }),
      });
      expect(closedWait.status).toBe(404);

      // SA-16: Oversized WS frame (> 8 MiB) closes socket with 1009
      const closedCodes: number[] = [];
      const hugeSock = {
        send: () => {},
        close: (code?: number) => {
          closedCodes.push(code ?? 0);
        },
      };
      await relay.hub.handleMessage(hugeSock, "X".repeat(8 * 1024 * 1024 + 16));
      expect(closedCodes).toContain(1009);
    } finally {
      await daemon.stop();
      srv.stop(true);
    }
  });

  test("SA-19 & SA-20: rejects FIFO named pipes without blocking and restricts SQLite DB permissions to 0600", async () => {
    const driver = await selectIsolationDriver();
    const sbx = await SandboxRuntime.create({
      sandboxId: "sbx_r3_fifo",
      mode: "ephemeral",
      driver,
      mounts: [{ hostPath: repoDir, alias: "repo", mode: "rw" }],
      network: { mode: "none" },
    });

    const fifoHostPath = path.join(repoDir, "test_fifo");
    const dbFile = path.join(tmpDir, "secure-relay.sqlite");

    try {
      const mk = (await sbx.handleRpc("exec.run", {
        command: "mkfifo test_fifo",
      })) as { exitCode: number };
      expect(mk.exitCode).toBe(0);

      // SA-19: Reading, writing, and editing a FIFO must fail immediately (non-blocking) with INVALID_PARAMS
      await expect(
        sbx.handleRpc("fs.read", { path: "/workspace/repo/test_fifo" }),
      ).rejects.toMatchObject({ code: RPC_ERROR_CODES.INVALID_PARAMS });

      await expect(
        sbx.handleRpc("fs.write", { path: "/workspace/repo/test_fifo", content: "blocked" }),
      ).rejects.toMatchObject({ code: RPC_ERROR_CODES.INVALID_PARAMS });

      await expect(
        sbx.handleRpc("fs.edit", {
          path: "/workspace/repo/test_fifo",
          oldText: "a",
          newText: "b",
        }),
      ).rejects.toMatchObject({ code: RPC_ERROR_CODES.INVALID_PARAMS });

      // SA-20: SqliteRelayStore restricts DB file mode to 0600
      const sqlStore = new SqliteRelayStore(dbFile);
      sqlStore.close();
      const dbStat = await fs.stat(dbFile);
      expect(dbStat.mode & 0o077).toBe(0);
    } finally {
      await fs.rm(fifoHostPath, { force: true }).catch(() => {});
      await sbx.close();
    }
  });
});
