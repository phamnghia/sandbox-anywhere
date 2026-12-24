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
import { resolveHostMounts } from "./paths.js";

/**
 * Fallback driver enabled ONLY when the operator explicitly passes `--unsafe-no-sandbox`.
 * Still enforces path validation in file tools, env scrubbing, and symlink workspace layout,
 * but does NOT provide kernel-level process isolation for arbitrary bash commands.
 */
export class UnsafeDirectDriver implements IsolationDriver {
  readonly name = "unsafe-direct" as const;
  readonly unsafe = true;
  readonly useSymlinkWorkspace = true;

  private readonly proxies = new Map<string, LocalNetworkProxy>();

  async preflight(): Promise<PreflightResult> {
    return { ok: true, driver: this.name };
  }

  async prepareSandbox(spec: PreparedSandboxSpec): Promise<PreparedSandboxHandle> {
    const rawStateDir = await fs.mkdtemp(path.join(os.tmpdir(), `sandbox-anywhere-unsafe-${spec.sandboxId.slice(0, 12)}-`));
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
      extraBinDirs.push(realDir);
    }

    let proxyUrl: string | undefined;
    if (spec.network.mode === "allowlist") {
      const proxy = new LocalNetworkProxy({
        allowedDomains: spec.network.allowedDomains ?? [],
        allowPrivateIps: spec.network.allowPrivateIps,
        allowedConnectPorts: spec.network.allowedPorts,
        onDecision: spec.onProxyDecision,
      });
      const ep = await proxy.start();
      if (ep.type === "tcp") {
        this.proxies.set(spec.sandboxId, proxy);
        proxyUrl = `http://${ep.host}:${ep.port}`;
      }
    }

    return {
      sandboxId: spec.sandboxId,
      driver: this.name,
      unsafe: true,
      stateDir,
      homeDir,
      tmpDir,
      artifactsDir,
      workspaceDir,
      useSymlinkWorkspace: true,
      mounts,
      ...(extraBinDirs.length > 0 ? { extraBinDirs } : {}),
      network: spec.network,
      baseEnv: spec.baseEnv,
      maxMemoryMb: spec.maxMemoryMb,
      proxyUrl,
    };
  }

  buildSpawnSpec(
    handle: PreparedSandboxHandle,
    command: string,
    options: DriverExecOptions,
  ): SpawnSpec {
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

    return {
      argv: ["/bin/bash", "--noprofile", "--norc", "-c", command],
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
