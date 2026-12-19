import { startCloudflaredTunnel } from "./cloudflared.js";
import type { LogLevel } from "./logger.js";

export const SUPPORTED_TUNNEL_PROVIDERS = ["cloudflare"] as const;
export type TunnelProviderName = (typeof SUPPORTED_TUNNEL_PROVIDERS)[number];

export interface TunnelStartOptions {
  /** Local HTTP origin to expose (e.g. `http://127.0.0.1:8787`). */
  targetUrl: string;
  /** Optional provider binary path override (e.g. path to `cloudflared`). */
  bin?: string;
  /** Timeout waiting for the provider to print the public URL (default: 30000ms). */
  timeoutMs?: number;
  /** Optional structured log callback. */
  onLog?: (level: LogLevel, message: string, fields?: Record<string, unknown>) => void;
  /** Fired if the tunnel process exits unexpectedly after startup. */
  onUnexpectedExit?: (code: number | null, signal: NodeJS.Signals | null) => void;
}

export interface TunnelHandle {
  readonly provider: TunnelProviderName;
  readonly url: string;
  readonly pid: number | undefined;
  stop(): Promise<void>;
}

/**
 * Resolves a `--tunnel` flag/config value into a supported provider name.
 * Defaults to `"cloudflare"` when passed as `true` or omitted.
 */
export function resolveTunnelProvider(value?: string | boolean): TunnelProviderName {
  if (value === undefined || value === true) {
    return "cloudflare";
  }
  if (value === false) {
    throw new Error("Tunnel is disabled.");
  }
  const normalized = value.trim().toLowerCase();
  if ((SUPPORTED_TUNNEL_PROVIDERS as readonly string[]).includes(normalized)) {
    return normalized as TunnelProviderName;
  }
  throw new Error(
    `Unsupported tunnel provider "${value}". Supported providers: ${SUPPORTED_TUNNEL_PROVIDERS.join(", ")}.`,
  );
}

/**
 * Starts a public tunnel using the requested provider.
 */
export async function startPublicTunnel(
  provider: TunnelProviderName,
  options: TunnelStartOptions,
): Promise<TunnelHandle> {
  switch (provider) {
    case "cloudflare":
      return startCloudflaredTunnel(options);
    default:
      throw new Error(
        `Unsupported tunnel provider "${String(provider)}". Supported providers: ${SUPPORTED_TUNNEL_PROVIDERS.join(", ")}.`,
      );
  }
}
