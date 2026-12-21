import { z } from "zod";
import type { MountMode, MountSpec } from "./types.js";

export const MountModeSchema = z.enum(["ro", "rw"]);

export const NetworkModeSchema = z.enum(["none", "allow-all", "allowlist"]);

export const BrowserModeSchema = z.enum(["off", "isolated", "cdp"]);

export const BrowserContentFormatSchema = z.enum(["snapshot", "text", "markdown", "html"]);

export const BrowserScreenshotFormatSchema = z.enum(["png", "jpeg"]);

export const MountSpecSchema = z.object({
  hostPath: z.string().min(1),
  alias: z
    .string()
    .min(1)
    .max(64)
    .regex(/^[a-zA-Z0-9._-]+$/, "Mount alias must contain only letters, digits, '.', '_', or '-'")
    .refine((v) => v !== "." && v !== "..", 'Mount alias cannot be "." or ".."'),
  mode: MountModeSchema.default("rw"),
});

export const NetworkPolicySchema = z.object({
  mode: NetworkModeSchema.default("none"),
  allowedDomains: z.array(z.string().min(1)).optional(),
  allowPrivateIps: z.boolean().optional(),
});

export const ExecRequestSchema = z.object({
  command: z.string().min(1),
  cwd: z.string().optional(),
  env: z.record(z.string(), z.string()).optional(),
  timeoutMs: z.number().int().positive().optional(),
});

export const ProcessStartRequestSchema = z.object({
  command: z.string().min(1),
  cwd: z.string().optional(),
  env: z.record(z.string(), z.string()).optional(),
});

export const ProcessLogsRequestSchema = z.object({
  processId: z.string().min(1),
  offset: z.number().int().nonnegative().optional(),
  limit: z.number().int().positive().max(512 * 1024).optional(),
});

export const ProcessWriteStdinRequestSchema = z.object({
  processId: z.string().min(1),
  input: z.string().max(256 * 1024),
  eof: z.boolean().optional(),
});

export const ProcessKillRequestSchema = z.object({
  processId: z.string().min(1),
  signal: z.enum(["SIGTERM", "SIGKILL", "SIGINT"]).optional(),
});

export const ReadFileRequestSchema = z.object({
  path: z.string().min(1),
  startLine: z.number().int().positive().optional(),
  endLine: z.number().int().positive().optional(),
});

export const WriteFileRequestSchema = z.object({
  path: z.string().min(1),
  content: z.string(),
  createDirs: z.boolean().optional(),
});

export const EditFileRequestSchema = z.object({
  path: z.string().min(1),
  oldText: z.string().min(1),
  newText: z.string(),
  replaceAll: z.boolean().optional(),
});

export const ListFilesRequestSchema = z.object({
  path: z.string().optional(),
  recursive: z.boolean().optional(),
  maxEntries: z.number().int().positive().max(2000).optional(),
});

export const RemoveFileRequestSchema = z.object({
  path: z.string().min(1),
  recursive: z.boolean().optional(),
});

export const BrowserPolicySchema = z.object({
  mode: BrowserModeSchema.default("off"),
  cdpUrl: z.string().min(1).optional(),
  allowHeadful: z.boolean().optional(),
  executablePath: z.string().min(1).optional(),
  allowedDomains: z.array(z.string().min(1)).optional(),
  allowLocalhostPorts: z.array(z.number().int().min(1).max(65535)).optional(),
  readOnly: z.boolean().optional(),
  maxTabs: z.number().int().positive().max(32).optional(),
  maxActionsPerScript: z.number().int().positive().max(1000).optional(),
  maxScreenshotsPerScript: z.number().int().positive().max(20).optional(),
  maxScreenshotBytes: z.number().int().positive().max(10 * 1024 * 1024).optional(),
  maxContentBytes: z.number().int().positive().max(512 * 1024).optional(),
  defaultTimeoutMs: z.number().int().positive().optional(),
  maxTimeoutMs: z.number().int().positive().optional(),
  viewportWidth: z.number().int().min(320).max(3840).optional(),
  viewportHeight: z.number().int().min(240).max(2160).optional(),
});

export const BrowserTabsRequestSchema = z.object({
  action: z.enum(["list", "new", "close"]),
  tabId: z.string().min(1).optional(),
  url: z.string().min(1).optional(),
});

export const BrowserContentRequestSchema = z.object({
  tabId: z.string().min(1).optional(),
  format: BrowserContentFormatSchema.default("snapshot"),
  selector: z.string().min(1).optional(),
  maxNodes: z.number().int().positive().max(1000).optional(),
  offset: z.number().int().nonnegative().optional(),
  limit: z.number().int().positive().max(512 * 1024).optional(),
});

export const BrowserScreenshotRequestSchema = z.object({
  tabId: z.string().min(1).optional(),
  selector: z.string().min(1).optional(),
  fullPage: z.boolean().optional(),
  format: BrowserScreenshotFormatSchema.optional(),
  quality: z.number().int().min(10).max(100).optional(),
  name: z.string().min(1).max(120).optional(),
  saveTo: z.string().min(1).optional(),
});

export const BrowserScriptRequestSchema = z.object({
  code: z.string().min(1).max(256 * 1024),
  tabId: z.string().min(1).optional(),
  timeoutMs: z.number().int().positive().optional(),
});

export const BrowserSwitchModeRequestSchema = z.object({
  mode: z.enum(["headless", "headful"]),
  reason: z.string().max(500).optional(),
});

export const SpawnSandboxRequestSchema = z.object({
  sandboxId: z
    .string()
    .min(1)
    .max(64)
    .regex(/^[a-zA-Z0-9_-]+$/, "sandboxId must contain only letters, digits, '_' or '-'"),
  mounts: z.array(MountSpecSchema).min(1).max(32),
  network: NetworkPolicySchema.optional(),
  browser: z
    .object({
      mode: z.enum(["off", "isolated"]),
      allowedDomains: z.array(z.string().min(1)).optional(),
      allowLocalhostPorts: z.array(z.number().int().min(1).max(65535)).optional(),
      readOnly: z.boolean().optional(),
      allowHeadful: z.boolean().optional(),
      maxTabs: z.number().int().positive().max(32).optional(),
    })
    .optional(),
  env: z.record(z.string(), z.string()).optional(),
  metadata: z.record(z.string(), z.string()).optional(),
});

/**
 * Parses CLI mount flags such as:
 *   `./repo:/workspace/repo:rw`
 *   `./docs:/workspace/docs:ro`
 *   `./repo:repo:rw`
 *   `./repo` (alias derived from basename, mode defaults to `rw`)
 */
export function parseMountFlag(raw: string): MountSpec {
  const parts = raw.split(":");
  let hostPath = parts[0] ?? "";
  let targetOrAlias = parts[1];
  let modePart = parts[2];

  if (!hostPath) {
    throw new Error(`Invalid mount specification "${raw}": missing host path`);
  }

  let mode: MountMode = "rw";
  if (modePart !== undefined) {
    if (modePart !== "ro" && modePart !== "rw") {
      throw new Error(`Invalid mount mode "${modePart}" in "${raw}": expected "ro" or "rw"`);
    }
    mode = modePart;
  } else if (targetOrAlias === "ro" || targetOrAlias === "rw") {
    mode = targetOrAlias;
    targetOrAlias = undefined;
  }

  let alias: string;
  if (targetOrAlias) {
    const cleaned = targetOrAlias.replace(/^\/workspace\//, "").replace(/^\/+|\/+$/g, "");
    if (!cleaned || cleaned.includes("/")) {
      throw new Error(
        `Invalid mount target "${targetOrAlias}" in "${raw}": expected /workspace/<alias> or <alias>`,
      );
    }
    alias = cleaned;
  } else {
    const normalized = hostPath.replace(/\/+$/, "");
    const base = normalized.split("/").pop() || "workspace";
    alias = base.replace(/[^a-zA-Z0-9._-]/g, "_") || "workspace";
  }

  return MountSpecSchema.parse({ hostPath, alias, mode });
}
