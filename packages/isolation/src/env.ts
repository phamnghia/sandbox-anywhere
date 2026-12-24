const BLOCKED_BASE_ENV_KEYS = new Set([
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "LD_AUDIT",
  "DYLD_INSERT_LIBRARIES",
  "DYLD_LIBRARY_PATH",
  "DYLD_FRAMEWORK_PATH",
  "DYLD_FALLBACK_LIBRARY_PATH",
  "BASH_ENV",
  "ENV",
  "PROMPT_COMMAND",
]);

const BLOCKED_REQUEST_ENV_KEYS = new Set([
  ...BLOCKED_BASE_ENV_KEYS,
  "HOME",
  "TMPDIR",
  "TMP",
  "TEMP",
  "PATH",
  "USER",
  "LOGNAME",
  "SHELL",
  "IFS",
  "SHELLOPTS",
  "BASHOPTS",
  "PS4",
  "CDPATH",
  "GLOBIGNORE",
  "ZDOTDIR",
]);

const BLOCKED_REQUEST_ENV_PREFIXES = ["LD_", "DYLD_", "SANDBOX_ANYWHERE_", "BASH_FUNC_"];

const PROXY_ENV_KEYS = new Set([
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "ALL_PROXY",
  "NO_PROXY",
  "http_proxy",
  "https_proxy",
  "all_proxy",
  "no_proxy",
]);

export function isBlockedRequestEnvKey(key: string): boolean {
  if (BLOCKED_REQUEST_ENV_KEYS.has(key)) return true;
  const upper = key.toUpperCase();
  if (BLOCKED_REQUEST_ENV_KEYS.has(upper)) return true;
  return BLOCKED_REQUEST_ENV_PREFIXES.some((prefix) => upper.startsWith(prefix));
}

export function sanitizeRemoteEnv(
  raw?: Record<string, string>,
): Record<string, string> | undefined {
  if (!raw) return undefined;
  const cleaned: Record<string, string> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (isBlockedRequestEnvKey(key)) continue;
    if (PROXY_ENV_KEYS.has(key)) continue;
    cleaned[key] = value;
  }
  return Object.keys(cleaned).length > 0 ? cleaned : undefined;
}

function isBlockedBaseEnvKey(key: string): boolean {
  if (BLOCKED_BASE_ENV_KEYS.has(key)) return true;
  const upper = key.toUpperCase();
  return upper.startsWith("LD_") || upper.startsWith("DYLD_") || upper.startsWith("BASH_FUNC_");
}

export interface BuildSandboxEnvOptions {
  sandboxId: string;
  homeDir: string;
  tmpDir: string;
  artifactsDir?: string;
  workspaceDir: string;
  extraPathDirs?: string[];
  baseEnv?: Record<string, string>;
  requestEnv?: Record<string, string>;
  proxyUrl?: string;
}

/**
 * Constructs a sanitized environment for sandboxed commands.
 * Uses strict allowlist inheritance from host process.env so host secrets
 * (AWS keys, API tokens, SSH_AUTH_SOCK, etc.) never leak into the sandbox,
 * and prevents per-request env overrides from tampering with PATH, HOME, IFS,
 * SHELLOPTS, dynamic linker vars, or proxy settings.
 */
export function buildSandboxEnv(options: BuildSandboxEnvOptions): Record<string, string> {
  const safePath =
    process.platform === "darwin"
      ? "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
      : "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

  const env: Record<string, string> = {
    PATH: safePath,
    HOME: options.homeDir,
    TMPDIR: options.tmpDir,
    TMP: options.tmpDir,
    TEMP: options.tmpDir,
    USER: "sandbox",
    LOGNAME: "sandbox",
    SHELL: "/bin/bash",
    TERM: process.env.TERM || "xterm-256color",
    LANG: process.env.LANG || "C.UTF-8",
    SANDBOX_ANYWHERE_SANDBOX_ID: options.sandboxId,
    SANDBOX_ANYWHERE_WORKSPACE: options.workspaceDir,
    ...(options.artifactsDir ? { SANDBOX_ANYWHERE_ARTIFACTS: options.artifactsDir } : {}),
  };

  const hostPath = process.env.PATH ?? "";
  const extraSafeSegments = hostPath
    .split(":")
    .filter(
      (segment) =>
        segment &&
        (segment.startsWith("/opt/homebrew/") ||
          segment.startsWith("/usr/local/") ||
          segment.startsWith("/nix/")),
    );
  if (extraSafeSegments.length > 0 || (options.extraPathDirs && options.extraPathDirs.length > 0)) {
    const merged = Array.from(
      new Set([...(options.extraPathDirs ?? []), ...extraSafeSegments, ...safePath.split(":")]),
    );
    env.PATH = merged.join(":");
  }

  if (options.baseEnv) {
    for (const [key, value] of Object.entries(options.baseEnv)) {
      if (isBlockedBaseEnvKey(key)) continue;
      if (options.proxyUrl && PROXY_ENV_KEYS.has(key)) continue;
      env[key] = value;
    }
  }

  if (options.requestEnv) {
    for (const [key, value] of Object.entries(options.requestEnv)) {
      if (isBlockedRequestEnvKey(key)) continue;
      if (options.proxyUrl && PROXY_ENV_KEYS.has(key)) continue;
      env[key] = value;
    }
  }

  if (options.proxyUrl) {
    env.HTTP_PROXY = options.proxyUrl;
    env.HTTPS_PROXY = options.proxyUrl;
    env.ALL_PROXY = options.proxyUrl;
    env.http_proxy = options.proxyUrl;
    env.https_proxy = options.proxyUrl;
    env.all_proxy = options.proxyUrl;
    env.NO_PROXY = "";
    env.no_proxy = "";
  }

  return env;
}
