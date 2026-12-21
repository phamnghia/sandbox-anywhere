import fs from "node:fs";
import path from "node:path";
import { isDomainAllowed } from "@sandbox-anywhere/isolation";
import {
  DEFAULT_BROWSER_LIMITS,
  RPC_ERROR_CODES,
  SandboxAnywhereRpcError,
  type BrowserInfoSummary,
  type BrowserPolicy,
  type NetworkPolicy,
} from "@sandbox-anywhere/protocol";

export interface ResolvedBrowserPolicy {
  enabled: boolean;
  mode: "off" | "isolated" | "cdp";
  cdpUrl?: string;
  allowHeadful: boolean;
  executablePath?: string;
  allowedDomains: string[];
  allowLocalhostPorts: number[];
  readOnly: boolean;
  maxTabs: number;
  maxActionsPerScript: number;
  maxScreenshotsPerScript: number;
  maxScreenshotBytes: number;
  maxContentBytes: number;
  defaultTimeoutMs: number;
  maxTimeoutMs: number;
  viewportWidth: number;
  viewportHeight: number;
}

export function resolveBrowserPolicy(
  policy: BrowserPolicy | undefined,
  network: NetworkPolicy,
): ResolvedBrowserPolicy {
  const mode = policy?.mode ?? "off";
  const enabled = mode === "isolated" || mode === "cdp";

  let allowedDomains: string[] = [];
  if (policy?.allowedDomains && policy.allowedDomains.length > 0) {
    allowedDomains = policy.allowedDomains.map((d) => d.trim()).filter(Boolean);
  } else if (mode === "isolated") {
    if (network.mode === "allow-all") {
      allowedDomains = ["*"];
    } else if (network.mode === "allowlist" && network.allowedDomains?.length) {
      allowedDomains = network.allowedDomains.map((d) => d.trim()).filter(Boolean);
    }
  }

  const allowLocalhostPorts = Array.from(
    new Set(
      (policy?.allowLocalhostPorts ?? []).filter(
        (p) => Number.isInteger(p) && p >= 1 && p <= 65535,
      ),
    ),
  ).sort((a, b) => a - b);

  if (mode === "cdp") {
    if (!policy?.cdpUrl) {
      throw new Error('Browser mode "cdp" requires cdpUrl (--browser-cdp-url).');
    }
    validateLoopbackCdpUrl(policy.cdpUrl);
  }

  return {
    enabled,
    mode,
    ...(policy?.cdpUrl ? { cdpUrl: policy.cdpUrl } : {}),
    allowHeadful: mode === "isolated" && Boolean(policy?.allowHeadful),
    ...(policy?.executablePath ? { executablePath: policy.executablePath } : {}),
    allowedDomains,
    allowLocalhostPorts,
    readOnly: Boolean(policy?.readOnly),
    maxTabs: policy?.maxTabs ?? DEFAULT_BROWSER_LIMITS.maxTabs,
    maxActionsPerScript:
      policy?.maxActionsPerScript ?? DEFAULT_BROWSER_LIMITS.maxActionsPerScript,
    maxScreenshotsPerScript:
      policy?.maxScreenshotsPerScript ?? DEFAULT_BROWSER_LIMITS.maxScreenshotsPerScript,
    maxScreenshotBytes:
      policy?.maxScreenshotBytes ?? DEFAULT_BROWSER_LIMITS.maxScreenshotBytes,
    maxContentBytes: policy?.maxContentBytes ?? DEFAULT_BROWSER_LIMITS.maxContentBytes,
    defaultTimeoutMs: policy?.defaultTimeoutMs ?? DEFAULT_BROWSER_LIMITS.defaultTimeoutMs,
    maxTimeoutMs: policy?.maxTimeoutMs ?? DEFAULT_BROWSER_LIMITS.maxTimeoutMs,
    viewportWidth: policy?.viewportWidth ?? DEFAULT_BROWSER_LIMITS.viewportWidth,
    viewportHeight: policy?.viewportHeight ?? DEFAULT_BROWSER_LIMITS.viewportHeight,
  };
}

export function toBrowserInfoSummary(
  policy: ResolvedBrowserPolicy,
): BrowserInfoSummary {
  if (!policy.enabled) {
    return { enabled: false, mode: "off" };
  }
  return {
    enabled: true,
    mode: policy.mode,
    ...(policy.readOnly ? { readOnly: true } : {}),
    ...(policy.allowHeadful ? { allowHeadful: true } : {}),
    ...(policy.allowedDomains.length > 0 ? { allowedDomains: policy.allowedDomains } : {}),
    ...(policy.allowLocalhostPorts.length > 0
      ? { allowLocalhostPorts: policy.allowLocalhostPorts }
      : {}),
    maxTabs: policy.maxTabs,
  };
}

function stripBrackets(hostname: string): string {
  const s = hostname.trim().toLowerCase();
  return s.startsWith("[") && s.endsWith("]") ? s.slice(1, -1) : s;
}

export function isLoopbackHostname(hostname: string): boolean {
  const h = stripBrackets(hostname).replace(/\.$/, "");
  return h === "localhost" || h === "127.0.0.1" || h === "::1";
}

export function validateLoopbackCdpUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid CDP URL "${rawUrl}"`);
  }
  if (
    parsed.protocol !== "http:" &&
    parsed.protocol !== "https:" &&
    parsed.protocol !== "ws:" &&
    parsed.protocol !== "wss:"
  ) {
    throw new Error(
      `Unsupported CDP URL protocol "${parsed.protocol}" (expected http, https, ws, or wss)`,
    );
  }
  if (!isLoopbackHostname(parsed.hostname)) {
    throw new Error(
      `CDP URL host "${parsed.hostname}" is not loopback; only localhost/127.0.0.1/::1 are allowed for safety`,
    );
  }
  return parsed;
}

export function assertBrowserUrlAllowed(
  rawUrl: string,
  policy: ResolvedBrowserPolicy,
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.INVALID_PARAMS,
      `Invalid URL "${rawUrl}"`,
    );
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.POLICY_DENIED,
      `Browser navigation blocked: scheme "${parsed.protocol}" is not permitted (only http: and https: are allowed)`,
    );
  }

  const hostname = stripBrackets(parsed.hostname);
  const port = parsed.port
    ? Number.parseInt(parsed.port, 10)
    : parsed.protocol === "https:"
      ? 443
      : 80;

  if (isLoopbackHostname(hostname)) {
    if (!policy.allowLocalhostPorts.includes(port)) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.POLICY_DENIED,
        `Browser navigation blocked: loopback port ${port} is not in allowLocalhostPorts`,
      );
    }
    return parsed;
  }

  if (!isDomainAllowed(hostname, policy.allowedDomains)) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.POLICY_DENIED,
      `Browser navigation blocked: domain "${hostname}" is not in allowedDomains`,
    );
  }

  return parsed;
}

export function assertBrowserWriteAllowed(
  policy: ResolvedBrowserPolicy,
  action: string,
): void {
  if (policy.readOnly) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.POLICY_DENIED,
      `Browser action "${action}" is blocked because --browser-read-only is enabled`,
    );
  }
}

export function findBrowserExecutable(explicitPath?: string): string {
  if (explicitPath) {
    const resolved = path.resolve(explicitPath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`Browser executable not found at "${resolved}"`);
    }
    return resolved;
  }

  const candidates =
    process.platform === "darwin"
      ? [
          "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
          "/Applications/Chromium.app/Contents/MacOS/Chromium",
          "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
          "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ]
      : [
          "/usr/bin/google-chrome",
          "/usr/bin/google-chrome-stable",
          "/usr/bin/chromium",
          "/usr/bin/chromium-browser",
          "/snap/bin/chromium",
          "/usr/bin/brave-browser",
        ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }

  const pathDirs = (process.env.PATH ?? "").split(path.delimiter).filter(Boolean);
  const binNames = ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"];
  for (const dir of pathDirs) {
    for (const name of binNames) {
      const full = path.join(dir, name);
      if (fs.existsSync(full)) return full;
    }
  }

  throw new Error(
    "No Chrome/Chromium executable found on this host. Install Chrome/Chromium or pass --browser-bin <path>.",
  );
}
