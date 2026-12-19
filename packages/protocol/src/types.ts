export type MountMode = "ro" | "rw";

export type NetworkMode = "none" | "allow-all" | "allowlist";

export type DriverName = "bwrap" | "seatbelt" | "unsafe-direct";

export type HostAgentMode = "ephemeral" | "daemon";

export type SandboxStatus = "pending" | "ready" | "disconnected" | "closed";

export interface MountSpec {
  /** Path on the host machine (resolved to realpath on the host). */
  hostPath: string;
  /** Logical mount alias inside `/workspace/<alias>` (e.g. "repo"). */
  alias: string;
  /** Read-only or read-write access. */
  mode: MountMode;
}

export interface ResolvedMount extends MountSpec {
  /** Virtual path presented to agents (e.g. `/workspace/repo`). */
  virtualPath: string;
  /** Path visible inside the sandbox process (`virtualPath` on Linux bwrap, symlink path on macOS Seatbelt). */
  sandboxPath: string;
}

export interface NetworkPolicy {
  mode: NetworkMode;
  /** Allowed hostnames or wildcard suffixes (e.g. `github.com`, `*.npmjs.org`) when mode === "allowlist". */
  allowedDomains?: string[];
  /** Allow private/loopback IP targets through proxy (default false to prevent SSRF). */
  allowPrivateIps?: boolean;
}

export interface ResourceLimits {
  /** Default command execution timeout in ms (default 30_000). */
  defaultTimeoutMs: number;
  /** Maximum allowed command timeout in ms (default 300_000). */
  maxTimeoutMs: number;
  /** Maximum bytes kept for stdout/stderr per exec call (default 65_536). */
  maxOutputBytes: number;
  /** Maximum bytes readable/writable per file tool call (default 2_097_152 = 2 MiB). */
  maxFileBytes: number;
  /** Maximum concurrent background processes per sandbox (default 8). */
  maxConcurrentProcesses: number;
  /** Maximum ring-buffer bytes retained per background process (default 524_288 = 512 KiB). */
  maxProcessLogBytes: number;
  /** Optional memory limit in MiB enforced via ulimit/rlimit when supported. */
  maxMemoryMb?: number;
}

export const DEFAULT_RESOURCE_LIMITS: ResourceLimits = {
  defaultTimeoutMs: 30_000,
  maxTimeoutMs: 300_000,
  maxOutputBytes: 65_536,
  maxFileBytes: 2 * 1024 * 1024,
  maxConcurrentProcesses: 8,
  maxProcessLogBytes: 512 * 1024,
};

export interface CommandPolicyConfig {
  /** Regex patterns that are blocked from execution on the host. */
  denyPatterns?: string[];
  /** Optional allowlist regex patterns; if set, commands must match at least one pattern. */
  allowPatterns?: string[];
}

export interface RedactionConfig {
  /** Master switch to enable/disable sensitive data redaction (default: true). */
  enabled?: boolean;
  /** Redact values in .env files and sensitive KEY=VALUE env assignments (default: true). */
  env?: boolean;
  /** Redact passwords, API keys, tokens, private keys, and URL credentials (default: true). */
  secrets?: boolean;
  /** Redact email addresses (default: true). */
  emails?: boolean;
  /** Additional custom regex patterns to redact. */
  customPatterns?: string[];
  /** Explicit literal secret values to redact if they appear in output or logs. */
  extraValues?: string[];
  /** Override replacement placeholder (default uses category tags like "[REDACTED:PASSWORD]"). */
  placeholder?: string;
}

export interface SandboxInfo {
  sandboxId: string;
  nodeId?: string;
  mode: HostAgentMode;
  os: "linux" | "darwin" | "other";
  arch: string;
  driver: DriverName;
  unsafe: boolean;
  mounts: Array<{
    alias: string;
    virtualPath: string;
    mode: MountMode;
  }>;
  defaultCwd: string;
  network: {
    mode: NetworkMode;
    allowedDomains?: string[];
  };
  limits: ResourceLimits;
  redaction?: {
    enabled: boolean;
  };
  metadata?: Record<string, string>;
  createdAt: string;
}

export interface ExecRequest {
  command: string;
  cwd?: string;
  env?: Record<string, string>;
  timeoutMs?: number;
}

export interface ExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  signal?: string;
  timedOut: boolean;
  truncated: boolean;
  durationMs: number;
}

export interface ProcessStartRequest {
  command: string;
  cwd?: string;
  env?: Record<string, string>;
}

export interface ProcessInfo {
  processId: string;
  command: string;
  cwd: string;
  status: "running" | "exited" | "killed";
  exitCode: number | null;
  signal: string | null;
  startedAt: string;
  endedAt?: string;
}

export interface ProcessLogsRequest {
  processId: string;
  offset?: number;
  limit?: number;
}

export interface ProcessLogsResult {
  processId: string;
  status: "running" | "exited" | "killed";
  exitCode: number | null;
  signal: string | null;
  output: string;
  offset: number;
  nextOffset: number;
  droppedBytes: number;
}

export interface ProcessWriteStdinRequest {
  processId: string;
  input: string;
  eof?: boolean;
}

export interface ProcessKillRequest {
  processId: string;
  signal?: "SIGTERM" | "SIGKILL" | "SIGINT";
}

export interface ReadFileRequest {
  path: string;
  startLine?: number;
  endLine?: number;
}

export interface ReadFileResult {
  path: string;
  content: string;
  totalLines: number;
  startLine: number;
  endLine: number;
  truncated: boolean;
}

export interface WriteFileRequest {
  path: string;
  content: string;
  createDirs?: boolean;
}

export interface EditFileRequest {
  path: string;
  oldText: string;
  newText: string;
  replaceAll?: boolean;
}

export interface EditFileResult {
  path: string;
  replacements: number;
}

export interface ListFilesRequest {
  path?: string;
  recursive?: boolean;
  maxEntries?: number;
}

export interface FileEntry {
  name: string;
  path: string;
  isDirectory: boolean;
  size?: number;
  mode?: MountMode;
}

export interface RemoveFileRequest {
  path: string;
  recursive?: boolean;
}

export interface SpawnSandboxRequest {
  sandboxId: string;
  mounts: MountSpec[];
  network?: NetworkPolicy;
  env?: Record<string, string>;
  metadata?: Record<string, string>;
}

export interface NodeCapabilities {
  nodeId: string;
  os: "linux" | "darwin" | "other";
  arch: string;
  driver: DriverName;
  unsafe: boolean;
  allowedRoots: string[];
  maxNetworkMode: NetworkMode;
  allowedDomains?: string[];
  limits: ResourceLimits;
  labels?: Record<string, string>;
}

export interface McpConnectionInfo {
  sandboxId: string;
  url: string;
  token: string;
  headers: {
    Authorization: string;
  };
}
