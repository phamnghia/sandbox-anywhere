import { spawnSync } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { ResolvedMount } from "@sandbox-anywhere/protocol";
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
import { resolveHostMounts } from "./paths.js";

const SANDBOX_EXEC_BIN = "/usr/bin/sandbox-exec";

function escapeSbplString(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function collectAncestorDirs(targetPaths: string[]): string[] {
  const ancestors = new Set<string>(["/"]);
  for (const p of targetPaths) {
    let cur = path.dirname(p);
    while (cur && cur !== "/" && !ancestors.has(cur)) {
      ancestors.add(cur);
      cur = path.dirname(cur);
    }
  }
  return Array.from(ancestors).sort();
}

export function generateSeatbeltProfile(params: {
  stateDir: string;
  homeDir: string;
  tmpDir: string;
  artifactsDir?: string;
  workspaceDir: string;
  mounts: ResolvedMount[];
  extraBinDirs?: string[];
  networkMode: "none" | "allow-all" | "allowlist";
  proxyPort?: number;
  extraAllowedLoopbackPorts?: number[];
}): string {
  const machServices = [
    "com.apple.system.logger",
    "com.apple.system.opendirectoryd.libinfo",
  ];

  if (params.networkMode === "allowlist") {
    // TLS cert validation via proxy; mDNSResponder (dnssd) remains blocked to prevent DNS exfiltration
    machServices.push("com.apple.trustd.agent");
  } else if (params.networkMode === "allow-all") {
    machServices.push(
      "com.apple.trustd.agent",
      "com.apple.SecurityServer",
      "com.apple.dnssd.service",
      "com.apple.SystemConfiguration.configd",
    );
  }

  const lines: string[] = [
    "(version 1)",
    "(deny default)",
    "",
    ";; Core process execution & signals inside the sandbox",
    "(allow process-exec*)",
    "(allow process-fork)",
    "(allow signal (target same-sandbox))",
    "(allow sysctl-read)",
    "(allow mach-lookup",
    ...machServices.map((svc) => `  (global-name "${svc}")`),
    ")",
    "(allow ipc-posix-shm-read-data)",
    "",
    ";; Minimal read-only OS & toolchain paths (user data like /Users is NOT included)",
    "(allow file-read*",
    '  (literal "/")',
    '  (literal "/dev")',
    '  (literal "/dev/null")',
    '  (literal "/dev/zero")',
    '  (literal "/dev/random")',
    '  (literal "/dev/urandom")',
    '  (literal "/dev/tty")',
    '  (subpath "/dev/fd")',
    '  (subpath "/usr")',
    '  (subpath "/bin")',
    '  (subpath "/sbin")',
    '  (subpath "/System")',
    '  (subpath "/Library/Frameworks")',
    '  (subpath "/Library/Developer/CommandLineTools")',
    '  (subpath "/Library/Apple")',
    '  (subpath "/opt/homebrew")',
    '  (subpath "/usr/local")',
    '  (subpath "/private/etc/ssl")',
    '  (subpath "/private/etc/paths.d")',
    '  (literal "/private/etc/hosts")',
    '  (literal "/private/etc/localtime")',
    '  (literal "/private/etc/services")',
    '  (literal "/private/etc/protocols")',
    '  (literal "/private/etc/paths")',
    '  (literal "/private/etc/shells")',
    ...(params.networkMode === "allow-all"
      ? ['  (literal "/private/etc/resolv.conf")']
      : []),
    '  (subpath "/private/var/select")',
    '  (literal "/etc")',
    '  (literal "/tmp")',
    '  (literal "/var")',
    '  (literal "/private")',
    '  (literal "/private/etc")',
    '  (literal "/private/tmp")',
    '  (literal "/private/var")',
    ")",
    "",
    ";; Device writes (/dev/null, /dev/zero, /dev/tty)",
    "(allow file-write*",
    '  (literal "/dev/null")',
    '  (literal "/dev/zero")',
    '  (literal "/dev/tty")',
    '  (literal "/dev/dtracehelper")',
    ")",
    '(allow file-ioctl (literal "/dev/null") (literal "/dev/tty"))',
    "",
    ";; Allow metadata-only traversal on exact ancestor directories of stateDir & mounts",
  ];

  const ancestors = collectAncestorDirs([
    params.stateDir,
    ...params.mounts.map((m) => m.hostPath),
    ...(params.extraBinDirs ?? []),
  ]);
  if (ancestors.length > 0) {
    lines.push("(allow file-read-metadata");
    for (const dir of ancestors) {
      lines.push(`  (literal "${escapeSbplString(dir)}")`);
    }
    lines.push(")");
  }

  lines.push("");
  lines.push(";; Sandbox private directories: ONLY home and tmp are writable (workspace symlinks, artifacts & stateDir root are read-only)");
  lines.push(`(allow file-read-metadata (literal "${escapeSbplString(params.stateDir)}"))`);
  lines.push(`(allow file-read* (subpath "${escapeSbplString(params.workspaceDir)}"))`);
  if (params.artifactsDir) {
    lines.push(`(allow file-read* (subpath "${escapeSbplString(params.artifactsDir)}"))`);
  }
  lines.push(`(allow file-read* (subpath "${escapeSbplString(params.homeDir)}"))`);
  lines.push(`(allow file-write* (subpath "${escapeSbplString(params.homeDir)}"))`);
  lines.push(`(allow file-read* (subpath "${escapeSbplString(params.tmpDir)}"))`);
  lines.push(`(allow file-write* (subpath "${escapeSbplString(params.tmpDir)}"))`);

  lines.push("");
  lines.push(";; Explicitly mounted host directories");
  for (const mount of params.mounts) {
    const escaped = escapeSbplString(mount.hostPath);
    lines.push(`;; mount /workspace/${mount.alias} (${mount.mode})`);
    lines.push(`(allow file-read* (subpath "${escaped}"))`);
    if (mount.mode === "rw") {
      lines.push(`(allow file-write* (subpath "${escaped}"))`);
    }
  }

  if (params.extraBinDirs && params.extraBinDirs.length > 0) {
    lines.push("");
    lines.push(";; Explicitly allowed read-only host toolchain bin directories");
    for (const binDir of params.extraBinDirs) {
      lines.push(`(allow file-read* (subpath "${escapeSbplString(binDir)}"))`);
    }
  }

  lines.push("");
  lines.push(";; Network policy");
  const extraLoopbackPorts = (params.extraAllowedLoopbackPorts ?? []).filter(
    (p) => Number.isInteger(p) && p >= 1 && p <= 65535,
  );
  if (params.networkMode === "allow-all") {
    lines.push("(allow network*)");
    lines.push("(allow system-socket)");
  } else if (params.networkMode === "allowlist" && params.proxyPort) {
    lines.push("(allow system-socket)");
    lines.push(`(allow network-outbound (remote ip "localhost:${params.proxyPort}"))`);
    for (const port of extraLoopbackPorts) {
      lines.push(`(allow network-outbound (remote ip "localhost:${port}"))`);
    }
  } else if (extraLoopbackPorts.length > 0) {
    lines.push("(allow system-socket)");
    for (const port of extraLoopbackPorts) {
      lines.push(`(allow network-outbound (remote ip "localhost:${port}"))`);
    }
  } else {
    lines.push(";; network denied by default");
  }

  return lines.join("\n") + "\n";
}

export class SeatbeltDriver implements IsolationDriver {
  readonly name = "seatbelt" as const;
  readonly unsafe = false;
  readonly useSymlinkWorkspace = true;

  private readonly proxies = new Map<string, LocalNetworkProxy>();

  async preflight(): Promise<PreflightResult> {
    if (process.platform !== "darwin") {
      return {
        ok: false,
        driver: this.name,
        reason: `SeatbeltDriver is only supported on macOS (current platform: ${process.platform})`,
      };
    }

    try {
      await fs.access(SANDBOX_EXEC_BIN);
    } catch {
      return {
        ok: false,
        driver: this.name,
        reason: `macOS sandbox binary not found at ${SANDBOX_EXEC_BIN}`,
        fixHint: "Ensure macOS base utilities are available or pass --unsafe-no-sandbox for dev only.",
      };
    }

    const probe = spawnSync(
      SANDBOX_EXEC_BIN,
      ["-p", "(version 1)(allow default)", "/usr/bin/true"],
      { encoding: "utf8", timeout: 5000 },
    );

    if (probe.status !== 0) {
      return {
        ok: false,
        driver: this.name,
        reason: `sandbox-exec preflight failed: ${(probe.stderr || probe.error?.message || "unknown error").trim()}`,
        fixHint:
          "Check macOS sandbox-exec permissions (nested sandbox restrictions can block sandbox-exec) or use --unsafe-no-sandbox for dev only.",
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
    const workspaceDir = path.join(stateDir, "workspace");

    await fs.mkdir(homeDir, { recursive: true, mode: 0o700 });
    await fs.mkdir(tmpDir, { recursive: true, mode: 0o700 });
    await fs.mkdir(artifactsDir, { recursive: true, mode: 0o700 });
    await fs.mkdir(workspaceDir, { recursive: true, mode: 0o700 });

    const mounts = await resolveHostMounts(spec.mounts, stateDir, {
      useSymlinkWorkspace: true,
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
    let proxyPort: number | undefined;

    if (spec.network.mode === "allowlist") {
      const proxy = new LocalNetworkProxy({
        allowedDomains: spec.network.allowedDomains ?? [],
        allowPrivateIps: spec.network.allowPrivateIps,
        allowedConnectPorts: spec.network.allowedPorts,
        onDecision: spec.onProxyDecision,
      });
      const ep = await proxy.start();
      if (ep.type !== "tcp") {
        await proxy.stop();
        throw new Error("Expected TCP proxy endpoint on macOS");
      }
      this.proxies.set(spec.sandboxId, proxy);
      proxyPort = ep.port;
      proxyUrl = `http://${ep.host}:${ep.port}`;
    }

    const profileContent = generateSeatbeltProfile({
      stateDir,
      homeDir,
      tmpDir,
      artifactsDir,
      workspaceDir,
      mounts,
      extraBinDirs,
      networkMode: spec.network.mode,
      proxyPort,
      extraAllowedLoopbackPorts: spec.extraAllowedLoopbackPorts,
    });

    return {
      sandboxId: spec.sandboxId,
      driver: this.name,
      unsafe: false,
      stateDir,
      homeDir,
      tmpDir,
      artifactsDir,
      workspaceDir,
      useSymlinkWorkspace: true,
      mounts,
      ...(extraBinDirs.length > 0 ? { extraBinDirs } : {}),
      network: spec.network,
      ...(spec.extraAllowedLoopbackPorts && spec.extraAllowedLoopbackPorts.length > 0
        ? { extraAllowedLoopbackPorts: spec.extraAllowedLoopbackPorts }
        : {}),
      baseEnv: spec.baseEnv,
      maxMemoryMb: spec.maxMemoryMb,
      proxyUrl,
      driverData: { profileContent, proxyPort },
    };
  }

  buildSpawnSpec(
    handle: PreparedSandboxHandle,
    command: string,
    options: DriverExecOptions,
  ): SpawnSpec {
    const profileContent = String(handle.driverData?.profileContent ?? "");
    const env = buildSandboxEnv({
      sandboxId: handle.sandboxId,
      homeDir: handle.homeDir,
      tmpDir: handle.tmpDir,
      artifactsDir: handle.artifactsDir,
      workspaceDir: handle.workspaceDir,
      extraPathDirs: handle.extraBinDirs,
      baseEnv: handle.baseEnv,
      requestEnv: options.env,
      proxyUrl: handle.proxyUrl,
    });

    const wrappedCmd =
      handle.maxMemoryMb && Number.isFinite(handle.maxMemoryMb) && handle.maxMemoryMb > 0
        ? `ulimit -v ${Math.floor(handle.maxMemoryMb * 1024)} 2>/dev/null || true\n${command}`
        : command;

    return {
      argv: [
        SANDBOX_EXEC_BIN,
        "-p",
        profileContent,
        "/bin/bash",
        "--noprofile",
        "--norc",
        "-c",
        wrappedCmd,
      ],
      cwd: options.cwd,
      env,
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
