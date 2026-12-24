export type MountMode = "ro" | "rw";

export type NetworkMode = "none" | "allow-all" | "allowlist";

export type BrowserMode = "off" | "isolated" | "cdp";

export type BrowserContentFormat = "snapshot" | "text" | "markdown" | "html";

export type BrowserScreenshotFormat = "png" | "jpeg";

export type BrowserDisplayMode = "headless" | "headful";

export interface BrowserPolicy {
  mode: BrowserMode;
  /** Chrome DevTools Protocol HTTP or WebSocket URL (host-only, required when mode === "cdp"). */
  cdpUrl?: string;
  /** Allow the agent to switch the isolated browser between headless and visible (headful) mode via browser_switch_mode. Default: false. */
  allowHeadful?: boolean;
  /** Optional Chrome/Chromium executable path for mode === "isolated". */
  executablePath?: string;
  /** Allowed hostnames/wildcards for browser navigation (inherits network.allowedDomains in isolated mode when omitted). */
  allowedDomains?: string[];
  /** Explicitly allowed loopback ports (e.g. [3000, 5173]) for dev servers. Default: [] (blocked). */
  allowLocalhostPorts?: number[];
  /** Disallow mutating actions (click, fill, type, press, select, setFiles, evaluate). Default: false. */
  readOnly?: boolean;
  /** Maximum simultaneous sandbox-owned tabs (default: 8). */
  maxTabs?: number;
  /** Maximum broker actions allowed per browser_script call (default: 100). */
  maxActionsPerScript?: number;
  /** Maximum screenshots captured per browser_script call (default: 5). */
  maxScreenshotsPerScript?: number;
  /** Maximum size in bytes per screenshot (default: 2 MiB). */
  maxScreenshotBytes?: number;
  /** Maximum bytes returned by browser_content (default: 65_536). */
  maxContentBytes?: number;
  /** Default browser_script timeout in ms (default: 30_000). */
  defaultTimeoutMs?: number;
  /** Maximum browser_script timeout in ms (default: 120_000). */
  maxTimeoutMs?: number;
  /** Default viewport width for isolated browser (default: 1280). */
  viewportWidth?: number;
  /** Default viewport height for isolated browser (default: 720). */
  viewportHeight?: number;
}

export interface BrowserInfoSummary {
  enabled: boolean;
  mode: BrowserMode;
  readOnly?: boolean;
  allowHeadful?: boolean;
  allowedDomains?: string[];
  allowLocalhostPorts?: number[];
  maxTabs?: number;
}

export const DEFAULT_BROWSER_LIMITS = {
  maxTabs: 8,
  maxActionsPerScript: 100,
  maxScreenshotsPerScript: 5,
  maxScreenshotBytes: 2 * 1024 * 1024,
  maxContentBytes: 65_536,
  defaultTimeoutMs: 30_000,
  maxTimeoutMs: 120_000,
  viewportWidth: 1280,
  viewportHeight: 720,
} as const;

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
  /** Optional host-configured destination ports permitted via proxy (defaults to [443, 80]). */
  allowedPorts?: number[];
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
  browser?: BrowserInfoSummary;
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
  browser?: {
    mode: "off" | "isolated";
    allowedDomains?: string[];
    allowLocalhostPorts?: number[];
    readOnly?: boolean;
    allowHeadful?: boolean;
    maxTabs?: number;
  };
  env?: Record<string, string>;
  metadata?: Record<string, string>;
}

export interface BrowserTabInfo {
  tabId: string;
  url: string;
  title: string;
  isActive: boolean;
}

export interface BrowserTabsRequest {
  action: "list" | "new" | "close";
  tabId?: string;
  url?: string;
}

export interface BrowserTabsResult {
  action: "list" | "new" | "close";
  tabs: BrowserTabInfo[];
  tab?: BrowserTabInfo;
  closed?: boolean;
}

export interface BrowserContentRequest {
  tabId?: string;
  format?: BrowserContentFormat;
  selector?: string;
  maxNodes?: number;
  offset?: number;
  limit?: number;
}

export interface BrowserContentResult {
  tabId: string;
  url: string;
  title: string;
  format: BrowserContentFormat;
  content: string;
  offset: number;
  nextOffset: number;
  truncated: boolean;
}

export interface BrowserScreenshotRequest {
  tabId?: string;
  selector?: string;
  fullPage?: boolean;
  format?: BrowserScreenshotFormat;
  quality?: number;
  name?: string;
  saveTo?: string;
}

export interface BrowserScreenshotData {
  name: string;
  mimeType: "image/png" | "image/jpeg";
  base64: string;
  bytes: number;
  width?: number;
  height?: number;
  savedPath?: string;
}

export interface BrowserScreenshotResult {
  tabId: string;
  url: string;
  title: string;
  screenshot: BrowserScreenshotData;
}

export interface BrowserScriptRequest {
  code: string;
  tabId?: string;
  timeoutMs?: number;
}

export interface BrowserScriptLogEntry {
  level: "log" | "warn" | "error";
  text: string;
}

export interface BrowserScriptResult {
  ok: boolean;
  result: unknown;
  error?: string;
  logs: BrowserScriptLogEntry[];
  screenshots: BrowserScreenshotData[];
  activeTabId?: string;
  url?: string;
  title?: string;
  actionsCount: number;
  durationMs: number;
  timedOut: boolean;
  truncated: boolean;
}

export interface BrowserSwitchModeRequest {
  mode: BrowserDisplayMode;
  reason?: string;
}

export interface BrowserSwitchModeResult {
  mode: BrowserDisplayMode;
  headless: boolean;
  restoredTabs: number;
  activeTabId?: string;
  url?: string;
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
