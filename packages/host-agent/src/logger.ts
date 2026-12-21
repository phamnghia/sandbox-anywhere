import type { AuditEvent } from "./guardrails.js";

export type LogLevel = "DBG" | "INF" | "WRN" | "ERR";
export type TunnelLogFormat = "pretty" | "json";

export interface TunnelLoggerOptions {
  /** Output format: `pretty` (cloudflared-style) or `json` (JSONL). Default: `pretty`. */
  format?: TunnelLogFormat;
  /** Enable ANSI colors in `pretty` mode. Defaults to `Boolean(process.stderr.isTTY && !process.env.NO_COLOR)`. */
  color?: boolean;
  /** Suppress non-warning/error activity logs (exec/fs/proc). Default: `false`. */
  quiet?: boolean;
  /** Max length for single field values in `pretty` mode before truncation. Default: 140. */
  maxFieldLength?: number;
  /** Optional sink function; defaults to `console.error`. */
  write?: (line: string) => void;
}

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  gray: "\x1b[90m",
  cyan: "\x1b[36m",
  brightCyan: "\x1b[96m",
  green: "\x1b[32m",
  brightGreen: "\x1b[92m",
  yellow: "\x1b[33m",
  red: "\x1b[31m",
  white: "\x1b[97m",
} as const;

function colorForLevel(level: LogLevel): string {
  switch (level) {
    case "INF":
      return ANSI.green;
    case "WRN":
      return ANSI.yellow;
    case "ERR":
      return ANSI.red;
    case "DBG":
      return ANSI.cyan;
  }
}

function formatIsoSeconds(timestamp?: string | Date): string {
  const iso = (timestamp ? new Date(timestamp) : new Date()).toISOString();
  // Match cloudflared style: 2026-12-19T16:15:02Z (drop milliseconds for compactness)
  return iso.replace(/\.\d{3}Z$/, "Z");
}

function escapeAndTruncate(raw: string, maxLen: number): string {
  const singleLine = raw
    .replaceAll("\\", "\\\\")
    .replaceAll("\r", "\\r")
    .replaceAll("\n", "\\n")
    .replaceAll("\t", "\\t");
  if (singleLine.length <= maxLen) return singleLine;
  return `${singleLine.slice(0, Math.max(0, maxLen - 3))}...`;
}

function formatScalarValue(value: unknown, maxLen: number): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value === "boolean" || typeof value === "number") {
    return String(value);
  }
  if (typeof value === "string") {
    const cleaned = escapeAndTruncate(value, maxLen);
    if (cleaned === "" || /[\s="']/.test(cleaned)) {
      return `"${cleaned.replaceAll('"', '\\"')}"`;
    }
    return cleaned;
  }
  if (Array.isArray(value)) {
    const items = value
      .map((item) => {
        if (
          item &&
          typeof item === "object" &&
          "virtualPath" in item &&
          "mode" in item
        ) {
          const m = item as { virtualPath: string; mode: string };
          return `${m.virtualPath}:${m.mode}`;
        }
        return typeof item === "string" ? item : JSON.stringify(item);
      })
      .join(",");
    return `[${escapeAndTruncate(items, maxLen)}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    if ("mode" in obj && typeof obj.mode === "string") {
      if (Array.isArray(obj.allowedDomains) && obj.allowedDomains.length > 0) {
        return `${obj.mode}(${obj.allowedDomains.join(",")})`;
      }
      return obj.mode;
    }
    return escapeAndTruncate(JSON.stringify(obj), maxLen);
  }
  return escapeAndTruncate(String(value), maxLen);
}

/**
 * Formats a structured tunnel log line in Cloudflare Tunnel (`cloudflared`) style:
 *   `2026-12-19T16:15:02Z INF Running command sandbox=sbx_abc cwd=/workspace/repo cmd="ls -la"`
 */
export function formatTunnelLog(
  level: LogLevel,
  message: string,
  fields?: Record<string, unknown>,
  options: { format?: TunnelLogFormat; color?: boolean; timestamp?: string | Date; maxFieldLength?: number } = {},
): string {
  const format = options.format ?? "pretty";
  const ts = formatIsoSeconds(options.timestamp);
  const maxLen = options.maxFieldLength ?? 140;

  if (format === "json") {
    return JSON.stringify({
      time: ts,
      level: level.toLowerCase(),
      message,
      ...(fields ?? {}),
    });
  }

  const useColor = options.color ?? Boolean(process.stderr.isTTY && !process.env.NO_COLOR);
  const tsText = useColor ? `${ANSI.gray}${ts}${ANSI.reset}` : ts;
  const lvlText = useColor ? `${colorForLevel(level)}${level}${ANSI.reset}` : level;

  const parts: string[] = [tsText, lvlText, message];

  if (fields) {
    for (const [key, value] of Object.entries(fields)) {
      const formatted = formatScalarValue(value, maxLen);
      if (formatted === undefined) continue;
      const keyText = useColor ? `${ANSI.cyan}${key}${ANSI.reset}` : key;
      parts.push(`${keyText}=${formatted}`);
    }
  }

  return parts.join(" ");
}

/**
 * Maps a redacted `AuditEvent` emitted by `SandboxRuntime` into a readable
 * cloudflared-style level, message, and ordered key-value fields.
 */
export function describeAuditEvent(event: AuditEvent): {
  level: LogLevel;
  message: string;
  fields: Record<string, unknown>;
} {
  const d = event.details ?? {};
  const base: Record<string, unknown> = { sandbox: event.sandboxId };

  switch (event.event) {
    case "sandbox.start":
      return {
        level: d.unsafe ? "WRN" : "INF",
        message: d.unsafe ? "Sandbox started (UNSAFE: no OS isolation)" : "Sandbox initialized",
        fields: {
          ...base,
          driver: d.driver,
          network: d.network,
          mounts: d.mounts,
        },
      };

    case "sandbox.close":
      return {
        level: "INF",
        message: "Sandbox closed",
        fields: base,
      };

    case "sandbox.info":
      return {
        level: "DBG",
        message: "Sandbox info requested",
        fields: base,
      };

    case "exec.run":
      return {
        level: "INF",
        message: "exec.run",
        fields: {
          ...base,
          cwd: d.cwd,
          cmd: d.command,
        },
      };

    case "exec.done": {
      const exitCode = typeof d.exitCode === "number" ? d.exitCode : undefined;
      const timedOut = Boolean(d.timedOut);
      return {
        level: timedOut || (exitCode !== undefined && exitCode !== 0) ? "WRN" : "INF",
        message: "exec.done",
        fields: {
          ...base,
          exit: d.exitCode,
          duration: typeof d.durationMs === "number" ? `${d.durationMs}ms` : undefined,
          timedOut,
          ...(d.truncated ? { truncated: true } : {}),
          cmd: d.command,
        },
      };
    }

    case "proc.start":
      return {
        level: "INF",
        message: "proc.start",
        fields: {
          ...base,
          proc: d.processId,
          cwd: d.cwd,
          cmd: d.command,
        },
      };

    case "proc.list":
      return {
        level: "DBG",
        message: "proc.list",
        fields: {
          ...base,
          count: d.count,
        },
      };

    case "proc.logs":
      return {
        level: "INF",
        message: "proc.logs",
        fields: {
          ...base,
          proc: d.processId,
          status: d.status,
          offset: d.offset,
          bytes: d.bytes,
        },
      };

    case "proc.writeStdin":
      return {
        level: "INF",
        message: "proc.stdin",
        fields: {
          ...base,
          proc: d.processId,
          bytes: d.bytes,
          eof: d.eof,
        },
      };

    case "proc.kill":
      return {
        level: "INF",
        message: "proc.kill",
        fields: {
          ...base,
          proc: d.processId,
          signal: d.signal,
        },
      };

    case "fs.read":
      return {
        level: "INF",
        message: "fs.read",
        fields: {
          ...base,
          path: d.path,
          lines:
            d.startLine !== undefined && d.endLine !== undefined
              ? `${d.startLine}-${d.endLine}`
              : undefined,
          ...(d.truncated ? { truncated: true } : {}),
        },
      };

    case "fs.write":
      return {
        level: "INF",
        message: "fs.write",
        fields: {
          ...base,
          path: d.path,
          bytes: d.bytesWritten,
        },
      };

    case "fs.edit":
      return {
        level: "INF",
        message: "fs.edit",
        fields: {
          ...base,
          path: d.path,
          replacements: d.replacements,
        },
      };

    case "fs.list":
      return {
        level: "INF",
        message: "fs.list",
        fields: {
          ...base,
          path: d.path,
          entries: d.entries,
          ...(d.recursive ? { recursive: true } : {}),
        },
      };

    case "fs.remove":
      return {
        level: "INF",
        message: "fs.remove",
        fields: {
          ...base,
          path: d.path,
          removed: d.removed,
        },
      };

    case "browser.launch":
    case "browser.connect":
      return {
        level: "INF",
        message: event.event,
        fields: {
          ...base,
          mode: d.mode,
          ...(d.headless !== undefined ? { headless: d.headless } : {}),
        },
      };

    case "browser.navigate":
      return {
        level: "INF",
        message: "browser.navigate",
        fields: {
          ...base,
          tab: d.tabId,
          url: d.url,
        },
      };

    case "browser.content":
      return {
        level: "INF",
        message: "browser.content",
        fields: {
          ...base,
          tab: d.tabId,
          format: d.format,
          url: d.url,
          ...(d.truncated ? { truncated: true } : {}),
        },
      };

    case "browser.screenshot":
      return {
        level: "INF",
        message: "browser.screenshot",
        fields: {
          ...base,
          tab: d.tabId,
          name: d.name,
          mime: d.mimeType,
          bytes: d.bytes,
          url: d.url,
          ...(d.savedPath ? { saved: d.savedPath } : {}),
        },
      };

    case "browser.script.start":
      return {
        level: "INF",
        message: "browser.script",
        fields: {
          ...base,
          tab: d.tabId,
          codeBytes: d.codeBytes,
          timeoutMs: d.timeoutMs,
        },
      };

    case "browser.script.done":
      return {
        level: d.ok ? "INF" : "WRN",
        message: "browser.script.done",
        fields: {
          ...base,
          ok: d.ok,
          tab: d.tabId,
          actions: d.actionsCount,
          screenshots: d.screenshots,
          durationMs: d.durationMs,
          ...(d.timedOut ? { timedOut: true } : {}),
        },
      };

    case "browser.proxy_blocked":
      return {
        level: "WRN",
        message: "browser.proxy_blocked",
        fields: {
          ...base,
          host: d.host,
          port: d.port,
          reason: d.reason,
        },
      };

    case "browser.switch_mode":
      return {
        level: d.mode === "headful" ? "WRN" : "INF",
        message: "browser.switch_mode",
        fields: {
          ...base,
          mode: d.mode,
          ...(d.reason ? { reason: d.reason } : {}),
          tabs: d.tabsToRestore,
        },
      };

    case "policy.denied":
      return {
        level: "WRN",
        message: "policy.denied",
        fields: {
          ...base,
          cmd: d.command,
        },
      };

    case "security.violation":
      return {
        level: "WRN",
        message: "security.violation",
        fields: {
          ...base,
          method: d.method,
          code: d.code,
          reason: d.message,
        },
      };

    default:
      return {
        level: "INF",
        message: event.event,
        fields: {
          ...base,
          ...d,
        },
      };
  }
}

export function formatAuditEvent(
  event: AuditEvent,
  options: { format?: TunnelLogFormat; color?: boolean; maxFieldLength?: number } = {},
): string {
  const { level, message, fields } = describeAuditEvent(event);
  return formatTunnelLog(level, message, fields, {
    ...options,
    timestamp: event.timestamp,
  });
}

export class TunnelLogger {
  private readonly format: TunnelLogFormat;
  private readonly color?: boolean;
  private readonly quiet: boolean;
  private readonly maxFieldLength: number;
  private readonly writeFn: (line: string) => void;

  constructor(options: TunnelLoggerOptions = {}) {
    this.format = options.format ?? "pretty";
    this.color = options.color;
    this.quiet = options.quiet ?? false;
    this.maxFieldLength = options.maxFieldLength ?? 140;
    this.writeFn = options.write ?? ((line) => console.error(line));
  }

  log(level: LogLevel, message: string, fields?: Record<string, unknown>): void {
    if (this.quiet && (level === "DBG" || level === "INF")) return;
    this.writeFn(
      formatTunnelLog(level, message, fields, {
        format: this.format,
        color: this.color,
        maxFieldLength: this.maxFieldLength,
      }),
    );
  }

  logAuditEvent(event: AuditEvent): void {
    const { level, message, fields } = describeAuditEvent(event);
    if (this.quiet && (level === "DBG" || level === "INF")) return;
    // Skip noisy read-only debug polls unless json format or explicitly verbose? Keep DBG visible in pretty too!
    this.writeFn(
      formatTunnelLog(level, message, fields, {
        format: this.format,
        color: this.color,
        timestamp: event.timestamp,
        maxFieldLength: this.maxFieldLength,
      }),
    );
  }
}

export interface McpBannerParams {
  sandboxId?: string;
  mode?: string;
  localUrl?: string;
  url: string;
  token: string;
  apiKey?: string;
  apiKeyExpiresAt?: string;
  autoIssuedKey?: boolean;
  color?: boolean;
}

/**
 * Renders a highlighted, copy-paste-friendly box for MCP connection details.
 * Never truncates URLs, tokens, or keys.
 */
export function formatMcpBanner(params: McpBannerParams): string {
  const useColor = params.color ?? Boolean(process.stderr.isTTY && !process.env.NO_COLOR);
  const paint = (code: string, text: string) => (useColor ? `${code}${text}${ANSI.reset}` : text);

  const rows: Array<[string, string, string]> = [];
  if (params.mode) {
    rows.push(["Mode", params.mode, ANSI.white]);
  }
  if (params.sandboxId) {
    rows.push(["Sandbox ID", params.sandboxId, ANSI.white]);
  }
  if (params.localUrl && params.localUrl !== params.url) {
    rows.push(["Local URL", params.localUrl, ANSI.dim]);
  }
  rows.push(["MCP URL", params.url, `${ANSI.bold}${ANSI.brightCyan}`]);
  rows.push(["MCP Token", params.token, `${ANSI.bold}${ANSI.yellow}`]);
  rows.push(["Auth Header", `Authorization: Bearer ${params.token}`, ANSI.white]);
  if (params.autoIssuedKey && params.apiKey) {
    const expiryNote = params.apiKeyExpiresAt
      ? `  (auto-issued, expires ${formatIsoSeconds(params.apiKeyExpiresAt)})`
      : "  (auto-issued)";
    rows.push(["Relay API Key", params.apiKey + expiryNote, ANSI.dim]);
  }

  const title = "MCP Sandbox Ready";
  const labelWidth = Math.max(...rows.map(([label]) => label.length));
  const contentWidth = Math.max(
    title.length,
    ...rows.map(([label, value]) => labelWidth + 3 + value.length),
  );
  const innerWidth = contentWidth + 4; // 2 spaces padding on each side

  const top = `╭${"─".repeat(innerWidth)}╮`;
  const mid = `├${"─".repeat(innerWidth)}┤`;
  const bot = `╰${"─".repeat(innerWidth)}╯`;

  const padLine = (plainText: string, styledText: string) => {
    const pad = Math.max(0, contentWidth - plainText.length);
    return `${paint(ANSI.brightCyan, "│")}  ${styledText}${" ".repeat(pad)}  ${paint(ANSI.brightCyan, "│")}`;
  };

  const lines = [
    "",
    paint(ANSI.brightCyan, top),
    padLine(title, paint(`${ANSI.bold}${ANSI.brightGreen}`, title)),
    paint(ANSI.brightCyan, mid),
    ...rows.map(([label, value, valueColor]) => {
      const paddedLabel = label.padEnd(labelWidth);
      const plain = `${paddedLabel}   ${value}`;
      const styled = `${paint(ANSI.cyan, paddedLabel)}   ${paint(valueColor, value)}`;
      return padLine(plain, styled);
    }),
    paint(ANSI.brightCyan, bot),
    "",
  ];

  return lines.join("\n");
}
