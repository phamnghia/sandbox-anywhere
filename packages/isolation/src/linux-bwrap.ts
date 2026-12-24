import { spawnSync } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type {
  DriverExecOptions,
  IsolationDriver,
  PreflightResult,
  PreparedSandboxHandle,
  PreparedSandboxSpec,
  SpawnSpec,
} from "./driver.js";
import { buildSandboxEnv } from "./env.js";
import { LocalNetworkProxy } from "./network-proxy.js";
import { resolveHostMounts, WORKSPACE_ROOT } from "./paths.js";

const READONLY_SYSTEM_DIRS = ["/usr", "/bin", "/lib"];
const OPTIONAL_READONLY_PATHS = [
  "/lib64",
  "/sbin",
  "/etc/ssl",
  "/etc/ca-certificates",
  "/etc/pki",
  "/etc/hosts",
  "/etc/nsswitch.conf",
  "/etc/localtime",
  "/etc/alternatives",
];

function findBwrapBinary(): string | null {
  const candidates = ["/usr/bin/bwrap", "/bin/bwrap", "bwrap"];
  for (const bin of candidates) {
    const check = spawnSync(bin, ["--version"], { encoding: "utf8", timeout: 3000 });
    if (check.status === 0) return bin;
  }
  return null;
}

export class BubblewrapDriver implements IsolationDriver {
  readonly name = "bwrap" as const;
  readonly unsafe = false;
  readonly useSymlinkWorkspace = false;

  private bwrapBin = "bwrap";
  private readonly proxies = new Map<string, LocalNetworkProxy>();

  async preflight(): Promise<PreflightResult> {
    if (process.platform !== "linux") {
      return {
        ok: false,
        driver: this.name,
        reason: `BubblewrapDriver is only supported on Linux (current platform: ${process.platform})`,
      };
    }

    const bin = findBwrapBinary();
    if (!bin) {
      return {
        ok: false,
        driver: this.name,
        reason: "bubblewrap (bwrap) binary was not found in PATH",
        fixHint:
          "Install bubblewrap (e.g. `sudo apt-get install -y bubblewrap` or `sudo dnf install -y bubblewrap`), or pass --unsafe-no-sandbox for dev only.",
      };
    }
    this.bwrapBin = bin;

    const probe = spawnSync(
      bin,
      [
        "--ro-bind",
        "/",
        "/",
        "--unshare-user",
        "--unshare-pid",
        "--die-with-parent",
        "--",
        "/bin/true",
      ],
      { encoding: "utf8", timeout: 5000 },
    );

    if (probe.status !== 0) {
      const stderr = (probe.stderr || probe.error?.message || "unknown error").trim();
      const isAppArmor =
        stderr.includes("Operation not permitted") ||
        stderr.includes("setting up uid map") ||
        stderr.includes("loopback");
      return {
        ok: false,
        driver: this.name,
        reason: `bubblewrap preflight failed: ${stderr}`,
        fixHint: isAppArmor
          ? "Unprivileged user namespaces appear restricted (common on Ubuntu 24.04 AppArmor or unprivileged containers). Create an AppArmor profile for /usr/bin/bwrap or enable unprivileged userns, or pass --unsafe-no-sandbox for dev only."
          : "Verify bubblewrap works on this host (`bwrap --ro-bind / / -- /bin/true`), or pass --unsafe-no-sandbox for dev only.",
      };
    }

    return { ok: true, driver: this.name };
  }

  async prepareSandbox(spec: PreparedSandboxSpec): Promise<PreparedSandboxHandle> {
    const rawStateDir = await fs.mkdtemp(path.join(os.tmpdir(), `sandbox-anywhere-${spec.sandboxId.slice(0, 12)}-`));
    await fs.chmod(rawStateDir, 0o700);
    const stateDir = await fs.realpath(rawStateDir);

    const homeDir = path.join(stateDir, "home");
    const tmpDir = path.join(stateDir, "tmp");
    const artifactsDir = path.join(stateDir, "artifacts");
    const workspaceDir = WORKSPACE_ROOT;

    await fs.mkdir(homeDir, { recursive: true, mode: 0o700 });
    await fs.mkdir(tmpDir, { recursive: true, mode: 0o700 });
    await fs.mkdir(artifactsDir, { recursive: true, mode: 0o700 });

    const mounts = await resolveHostMounts(spec.mounts, stateDir, {
      useSymlinkWorkspace: false,
      allowedRoots: spec.allowedRoots,
    });

    const extraBinDirs: string[] = [];
    for (const rawDir of spec.extraBinDirs ?? []) {
      const realDir = await fs.realpath(path.resolve(rawDir));
      const st = await fs.stat(realDir);
      if (!st.isDirectory()) {
        throw new Error(`extraBinDir is not a directory: "${rawDir}"`);
      }
      extraBinDirs.push(realDir);
    }

    let proxyUrl: string | undefined;
    let proxySocketPath: string | undefined;

    if (spec.network.mode === "allowlist") {
      proxySocketPath = path.join(stateDir, "proxy.sock");
      const proxy = new LocalNetworkProxy({
        allowedDomains: spec.network.allowedDomains ?? [],
        allowPrivateIps: spec.network.allowPrivateIps,
        allowedConnectPorts: spec.network.allowedPorts,
        onDecision: spec.onProxyDecision,
        unixSocketPath: proxySocketPath,
      });
      await proxy.start();
      this.proxies.set(spec.sandboxId, proxy);
      // Inside the isolated network namespace, a local bridge forwards 127.0.0.1:18080 -> /run/sandbox-anywhere/proxy.sock
      proxyUrl = "http://127.0.0.1:18080";
    }

    return {
      sandboxId: spec.sandboxId,
      driver: this.name,
      unsafe: false,
      stateDir,
      homeDir,
      tmpDir,
      artifactsDir,
      workspaceDir,
      useSymlinkWorkspace: false,
      mounts,
      ...(extraBinDirs.length > 0 ? { extraBinDirs } : {}),
      network: spec.network,
      ...(spec.extraAllowedLoopbackPorts && spec.extraAllowedLoopbackPorts.length > 0
        ? { extraAllowedLoopbackPorts: spec.extraAllowedLoopbackPorts }
        : {}),
      ...(spec.extraUnixSockets && spec.extraUnixSockets.length > 0
        ? { extraUnixSockets: spec.extraUnixSockets }
        : {}),
      baseEnv: spec.baseEnv,
      maxMemoryMb: spec.maxMemoryMb,
      proxyUrl,
      driverData: { proxySocketPath },
    };
  }

  buildSpawnSpec(
    handle: PreparedSandboxHandle,
    command: string,
    options: DriverExecOptions,
  ): SpawnSpec {
    const virtualBinDirs = (handle.extraBinDirs ?? []).map(
      (_dir, idx) => `/opt/sandbox-anywhere-bin/${idx}`,
    );

    const env = buildSandboxEnv({
      sandboxId: handle.sandboxId,
      homeDir: "/home/sandbox",
      tmpDir: "/tmp",
      artifactsDir: "/artifacts",
      workspaceDir: WORKSPACE_ROOT,
      extraPathDirs: virtualBinDirs,
      baseEnv: handle.baseEnv,
      requestEnv: options.env,
      proxyUrl: handle.proxyUrl,
    });

    const args: string[] = [
      this.bwrapBin,
      "--die-with-parent",
      "--new-session",
      "--cap-drop",
      "ALL",
      "--unshare-user",
      "--unshare-pid",
      "--unshare-uts",
      "--unshare-ipc",
      "--hostname",
      "sandbox-anywhere",
    ];

    if (handle.network.mode !== "allow-all") {
      args.push("--unshare-net");
    }

    for (const dir of READONLY_SYSTEM_DIRS) {
      args.push("--ro-bind", dir, dir);
    }
    for (const p of OPTIONAL_READONLY_PATHS) {
      args.push("--ro-bind-try", p, p);
    }
    if (handle.network.mode === "allow-all") {
      args.push("--ro-bind-try", "/etc/resolv.conf", "/etc/resolv.conf");
    }

    args.push("--proc", "/proc");
    args.push("--dev", "/dev");
    args.push("--tmpfs", "/tmp");
    args.push("--dir", "/home");
    args.push("--bind", handle.homeDir, "/home/sandbox");
    if (handle.artifactsDir) {
      args.push("--ro-bind", handle.artifactsDir, "/artifacts");
    }
    args.push("--dir", WORKSPACE_ROOT);

    for (const mount of handle.mounts) {
      args.push(mount.mode === "rw" ? "--bind" : "--ro-bind", mount.hostPath, mount.virtualPath);
    }

    if (handle.extraBinDirs && handle.extraBinDirs.length > 0) {
      args.push("--dir", "/opt/sandbox-anywhere-bin");
      handle.extraBinDirs.forEach((binDir, idx) => {
        args.push("--ro-bind", binDir, `/opt/sandbox-anywhere-bin/${idx}`);
      });
    }

    const proxySocketPath = handle.driverData?.proxySocketPath as string | undefined;
    let effectiveCommand = command;

    if (handle.network.mode === "allowlist" && proxySocketPath) {
      args.push("--dir", "/run/sandbox-anywhere");
      args.push("--bind", proxySocketPath, "/run/sandbox-anywhere/proxy.sock");
      // Bridge loopback 127.0.0.1:18080 inside the isolated netns to the host-side proxy Unix socket
      effectiveCommand = buildLinuxProxyBridgeWrapper(command);
    }

    if (handle.extraUnixSockets && handle.extraUnixSockets.length > 0) {
      if (!(handle.network.mode === "allowlist" && proxySocketPath)) {
        args.push("--dir", "/run/sandbox-anywhere");
      }
      for (const sock of handle.extraUnixSockets) {
        args.push("--bind", sock.hostPath, sock.sandboxPath);
      }
    }

    if (handle.maxMemoryMb && Number.isFinite(handle.maxMemoryMb) && handle.maxMemoryMb > 0) {
      effectiveCommand = `ulimit -v ${Math.floor(handle.maxMemoryMb * 1024)} 2>/dev/null || true\n${effectiveCommand}`;
    }

    args.push("--chdir", options.cwd);
    args.push("--clearenv");
    for (const [k, v] of Object.entries(env)) {
      args.push("--setenv", k, v);
    }

    args.push("--", "/bin/bash", "--noprofile", "--norc", "-c", effectiveCommand);

    return {
      argv: args,
      cwd: handle.stateDir,
      env: {},
    };
  }

  async cleanupSandbox(handle: PreparedSandboxHandle): Promise<void> {
    const proxy = this.proxies.get(handle.sandboxId);
    if (proxy) {
      this.proxies.delete(handle.sandboxId);
      await proxy.stop().catch(() => {});
    }
    await fs.rm(handle.stateDir, { recursive: true, force: true }).catch(() => {});
  }
}

/**
 * Inside `--unshare-net`, loopback `127.0.0.1` is isolated from the host.
 * If `socat` or `python3` is present inside the read-only system dirs, spin up a
 * lightweight foreground-cleanup bridge from 127.0.0.1:18080 -> /run/sandbox-anywhere/proxy.sock.
 */
function buildLinuxProxyBridgeWrapper(userCommand: string): string {
  const pyBridge = [
    "import os,socket,threading",
    "s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('127.0.0.1',18080));s.listen(64)",
    "open('/tmp/.sa_proxy_ready','w').close()",
    "def f(a,b):",
    " try:",
    "  while d:=a.recv(16384):b.sendall(d)",
    " except:pass",
    " finally:",
    "  try:a.close()",
    "  except:pass",
    "  try:b.close()",
    "  except:pass",
    "def h(c):",
    " u=socket.socket(socket.AF_UNIX);u.connect('/run/sandbox-anywhere/proxy.sock')",
    " threading.Thread(target=f,args=(c,u),daemon=True).start()",
    " threading.Thread(target=f,args=(u,c),daemon=True).start()",
    "while True:",
    " c,_=s.accept();threading.Thread(target=h,args=(c,),daemon=True).start()",
  ].join("\n");

  const encoded = Buffer.from(pyBridge, "utf8").toString("base64");

  return [
    `_SA_BRIDGE_PID=""`,
    `/bin/rm -f /tmp/.sa_proxy_ready`,
    `if command -v python3 >/dev/null 2>&1; then`,
    `  python3 -c "import base64; exec(base64.b64decode('${encoded}'))" >/dev/null 2>&1 &`,
    `  _SA_BRIDGE_PID=$!`,
    `  for _i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50; do [ -f /tmp/.sa_proxy_ready ] && break; sleep 0.02; done`,
    `elif command -v socat >/dev/null 2>&1; then`,
    `  socat TCP-LISTEN:18080,bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:/run/sandbox-anywhere/proxy.sock >/dev/null 2>&1 &`,
    `  _SA_BRIDGE_PID=$!`,
    `  for _i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50; do (exec 3<>/dev/tcp/127.0.0.1/18080) 2>/dev/null && break; sleep 0.02; done`,
    `fi`,
    `(`,
    userCommand,
    `)`,
    `_SA_RC=$?`,
    `[ -n "$_SA_BRIDGE_PID" ] && kill "$_SA_BRIDGE_PID" 2>/dev/null || true`,
    `exit "$_SA_RC"`,
  ].join("\n");
}
