import { z } from "zod";
import type { MountMode, MountSpec } from "./types.js";

export const MountModeSchema = z.enum(["ro", "rw"]);

export const NetworkModeSchema = z.enum(["none", "allow-all", "allowlist"]);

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

export const SpawnSandboxRequestSchema = z.object({
  sandboxId: z
    .string()
    .min(1)
    .max(64)
    .regex(/^[a-zA-Z0-9_-]+$/, "sandboxId must contain only letters, digits, '_' or '-'"),
  mounts: z.array(MountSpecSchema).min(1).max(32),
  network: NetworkPolicySchema.optional(),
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
