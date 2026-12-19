import { spawn, type ChildProcess } from "node:child_process";
import type { LogLevel } from "./logger.js";

const TRY_CLOUDFLARE_URL_RE = /https:\/\/[a-zA-Z0-9-]+\.trycloudflare\.com\b/;
const MAX_RECENT_LINES = 15;
const DEFAULT_TUNNEL_TIMEOUT_MS = 30_000;
const SHUTDOWN_GRACE_MS = 3_000;

export interface CloudflaredTunnelOptions {
  /** Local HTTP origin to expose (e.g. `http://127.0.0.1:8787`). */
  targetUrl: string;
  /** Path or binary name for `cloudflared` (default: `cloudflared`). */
  bin?: string;
  /** Timeout waiting for Cloudflare to print the public URL (default: 30000ms). */
  timeoutMs?: number;
  /** Optional structured log callback. */
  onLog?: (level: LogLevel, message: string, fields?: Record<string, unknown>) => void;
  /** Fired if `cloudflared` exits unexpectedly after the tunnel URL was established. */
  onUnexpectedExit?: (code: number | null, signal: NodeJS.Signals | null) => void;
}

export interface CloudflaredTunnelHandle {
  readonly provider: "cloudflare";
  readonly url: string;
  readonly pid: number | undefined;
  stop(): Promise<void>;
}

function formatMissingBinaryMessage(bin: string): string {
  const installHint =
    process.platform === "darwin"
      ? "Install it with: brew install cloudflared"
      : "Install it from: https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/";
  return `Cannot find "${bin}" binary required for --tunnel. ${installHint} (or pass --cloudflared-bin <path>).`;
}

function terminateChild(proc: ChildProcess): Promise<void> {
  if (proc.exitCode !== null || proc.signalCode !== null) {
    return Promise.resolve();
  }

  return new Promise<void>((resolve) => {
    const forceTimer = setTimeout(() => {
      if (proc.exitCode === null && proc.signalCode === null) {
        try {
          proc.kill("SIGKILL");
        } catch {
          // ignore
        }
      }
      resolve();
    }, SHUTDOWN_GRACE_MS);
    forceTimer.unref?.();

    proc.once("exit", () => {
      clearTimeout(forceTimer);
      resolve();
    });

    try {
      proc.kill("SIGTERM");
    } catch {
      clearTimeout(forceTimer);
      resolve();
    }
  });
}

/**
 * Spawns a Cloudflare Quick Tunnel (`cloudflared tunnel --no-autoupdate --url <targetUrl>`)
 * and resolves once a `https://*.trycloudflare.com` URL is emitted.
 */
export function startCloudflaredTunnel(
  options: CloudflaredTunnelOptions,
): Promise<CloudflaredTunnelHandle> {
  const bin = options.bin ?? "cloudflared";
  const timeoutMs = options.timeoutMs ?? DEFAULT_TUNNEL_TIMEOUT_MS;
  const args = ["tunnel", "--no-autoupdate", "--url", options.targetUrl];

  options.onLog?.("INF", "Starting cloudflared quick tunnel", {
    bin,
    target: options.targetUrl,
  });

  return new Promise<CloudflaredTunnelHandle>((resolve, reject) => {
    let settled = false;
    let stopping = false;
    let tunnelUrl: string | null = null;
    const recentLines: string[] = [];
    let stopPromise: Promise<void> | null = null;

    const proc = spawn(bin, args, {
      stdio: ["ignore", "pipe", "pipe"],
    });

    const recordLine = (raw: string) => {
      const line = raw.trim();
      if (!line) return;
      recentLines.push(line);
      if (recentLines.length > MAX_RECENT_LINES) {
        recentLines.shift();
      }

      if (!tunnelUrl) {
        const match = line.match(TRY_CLOUDFLARE_URL_RE);
        if (match) {
          tunnelUrl = match[0];
          settled = true;
          clearTimeout(timeoutTimer);
          options.onLog?.("INF", "Cloudflared tunnel ready", {
            url: tunnelUrl,
            target: options.targetUrl,
          });
          resolve({
            provider: "cloudflare",
            url: tunnelUrl,
            pid: proc.pid,
            stop: () => {
              if (!stopPromise) {
                stopping = true;
                stopPromise = terminateChild(proc);
              }
              return stopPromise;
            },
          });
          return;
        }
      }

      if (/Registered tunnel connection/i.test(line)) {
        options.onLog?.("INF", "Cloudflared edge connection registered");
      } else {
        options.onLog?.("DBG", "cloudflared", { line });
      }
    };

    const attachLineReader = (stream: NodeJS.ReadableStream | null) => {
      if (!stream) return;
      let remainder = "";
      stream.setEncoding("utf8");
      stream.on("data", (chunk: string) => {
        remainder += chunk;
        const lines = remainder.split(/\r?\n/);
        remainder = lines.pop() ?? "";
        for (const line of lines) {
          recordLine(line);
        }
      });
      stream.on("end", () => {
        if (remainder.trim()) {
          recordLine(remainder);
        }
      });
    };

    attachLineReader(proc.stdout);
    attachLineReader(proc.stderr);

    const timeoutTimer = setTimeout(() => {
      if (settled) return;
      settled = true;
      stopping = true;
      void terminateChild(proc);
      const tail = recentLines.length > 0 ? `\nLast output:\n${recentLines.join("\n")}` : "";
      reject(
        new Error(
          `Timed out waiting for cloudflared quick tunnel URL after ${timeoutMs}ms.${tail}`,
        ),
      );
    }, timeoutMs);
    timeoutTimer.unref?.();

    proc.once("error", (err: NodeJS.ErrnoException) => {
      clearTimeout(timeoutTimer);
      if (!settled) {
        settled = true;
        if (err.code === "ENOENT") {
          reject(new Error(formatMissingBinaryMessage(bin)));
        } else {
          reject(new Error(`Failed to spawn "${bin}": ${err.message}`));
        }
      }
    });

    proc.once("exit", (code, signal) => {
      clearTimeout(timeoutTimer);
      if (!settled) {
        settled = true;
        const tail = recentLines.length > 0 ? `\nOutput:\n${recentLines.join("\n")}` : "";
        reject(
          new Error(
            `cloudflared exited before establishing tunnel (code=${code ?? "null"}, signal=${signal ?? "null"}).${tail}`,
          ),
        );
        return;
      }

      if (!stopping) {
        options.onLog?.("ERR", "cloudflared exited unexpectedly", {
          code: code ?? undefined,
          signal: signal ?? undefined,
        });
        options.onUnexpectedExit?.(code, signal);
      }
    });
  });
}
