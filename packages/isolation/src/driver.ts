import type {
  DriverName,
  MountSpec,
  NetworkPolicy,
  ResolvedMount,
} from "@sandbox-anywhere/protocol";
import type { DomainProxyOptions } from "./network-proxy.js";

export interface PreflightResult {
  ok: boolean;
  driver: DriverName;
  reason?: string;
  fixHint?: string;
}

export interface PreparedSandboxSpec {
  sandboxId: string;
  mounts: MountSpec[];
  allowedRoots?: string[];
  /** Extra host directories exposed read-only and prepended to PATH (e.g. ~/.bun/bin). */
  extraBinDirs?: string[];
  network: NetworkPolicy;
  /** Optional callback invoked for each LocalNetworkProxy decision (for audit logging). */
  onProxyDecision?: DomainProxyOptions["onDecision"];
  /** Additional loopback TCP ports reachable inside the sandbox (e.g. host-agent browser broker on macOS). */
  extraAllowedLoopbackPorts?: number[];
  /** Additional host Unix sockets bind-mounted into the sandbox (e.g. host-agent browser broker on Linux bwrap). */
  extraUnixSockets?: Array<{ hostPath: string; sandboxPath: string }>;
  baseEnv?: Record<string, string>;
  maxMemoryMb?: number;
}

export interface PreparedSandboxHandle {
  sandboxId: string;
  driver: DriverName;
  unsafe: boolean;
  stateDir: string;
  homeDir: string;
  tmpDir: string;
  /** Host-written, sandbox-read-only scratch directory for intermediate artifacts (e.g. screenshots). */
  artifactsDir?: string;
  workspaceDir: string;
  useSymlinkWorkspace: boolean;
  mounts: ResolvedMount[];
  /** Resolved host bin directories exposed read-only. */
  extraBinDirs?: string[];
  network: NetworkPolicy;
  extraAllowedLoopbackPorts?: number[];
  extraUnixSockets?: Array<{ hostPath: string; sandboxPath: string }>;
  baseEnv?: Record<string, string>;
  maxMemoryMb?: number;
  proxyUrl?: string;
  driverData?: Record<string, unknown>;
}

export interface DriverExecOptions {
  cwd: string;
  env?: Record<string, string>;
}

export interface SpawnSpec {
  argv: string[];
  cwd: string;
  env: Record<string, string>;
}

export interface IsolationDriver {
  readonly name: DriverName;
  readonly unsafe: boolean;
  readonly useSymlinkWorkspace: boolean;
  preflight(): Promise<PreflightResult>;
  prepareSandbox(spec: PreparedSandboxSpec): Promise<PreparedSandboxHandle>;
  buildSpawnSpec(
    handle: PreparedSandboxHandle,
    command: string,
    options: DriverExecOptions,
  ): SpawnSpec;
  cleanupSandbox(handle: PreparedSandboxHandle): Promise<void>;
}
