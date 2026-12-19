import fs from "node:fs/promises";
import path from "node:path";
import {
  SandboxAnywhereRpcError,
  RPC_ERROR_CODES,
  type CommandPolicyConfig,
  type RedactionConfig,
  type ResourceLimits,
} from "@sandbox-anywhere/protocol";
import { SecretRedactor } from "./redaction.js";

export interface AuditEvent {
  timestamp: string;
  sandboxId: string;
  event: string;
  details?: Record<string, unknown>;
}

export class AuditLogger {
  private readonly filePath?: string;
  private readonly onEvent?: (event: AuditEvent) => void;
  private readonly redactor: SecretRedactor;
  private dirEnsured = false;

  constructor(
    options: {
      filePath?: string;
      onEvent?: (event: AuditEvent) => void;
      redactor?: SecretRedactor;
      redaction?: RedactionConfig;
    } = {},
  ) {
    this.filePath = options.filePath;
    this.onEvent = options.onEvent;
    this.redactor = options.redactor ?? new SecretRedactor(options.redaction);
  }

  log(sandboxId: string, event: string, details?: Record<string, unknown>): void {
    const safeDetails = details ? this.redactor.redactValue(details) : undefined;
    const entry: AuditEvent = {
      timestamp: new Date().toISOString(),
      sandboxId,
      event,
      ...(safeDetails ? { details: safeDetails } : {}),
    };
    this.onEvent?.(entry);
    if (this.filePath) {
      void this.appendLine(JSON.stringify(entry) + "\n");
    }
  }

  private async appendLine(line: string): Promise<void> {
    if (!this.filePath) return;
    try {
      if (!this.dirEnsured) {
        await fs.mkdir(path.dirname(this.filePath), { recursive: true, mode: 0o700 });
        this.dirEnsured = true;
      }
      await fs.appendFile(this.filePath, line, { encoding: "utf8", mode: 0o600 });
    } catch {
      // Never crash sandbox execution because of an audit write error
    }
  }
}

export class CommandPolicyEnforcer {
  private readonly denyRegexes: RegExp[];
  private readonly allowRegexes?: RegExp[];

  constructor(config?: CommandPolicyConfig) {
    this.denyRegexes = (config?.denyPatterns ?? []).map((p) => new RegExp(p));
    this.allowRegexes =
      config?.allowPatterns && config.allowPatterns.length > 0
        ? config.allowPatterns.map((p) => new RegExp(p))
        : undefined;
  }

  assertAllowed(command: string): void {
    for (const rx of this.denyRegexes) {
      if (rx.test(command)) {
        throw new SandboxAnywhereRpcError(
          RPC_ERROR_CODES.POLICY_DENIED,
          `Command blocked by host deny policy (${rx.source})`,
        );
      }
    }

    if (this.allowRegexes) {
      const matched = this.allowRegexes.some((rx) => rx.test(command));
      if (!matched) {
        throw new SandboxAnywhereRpcError(
          RPC_ERROR_CODES.POLICY_DENIED,
          "Command did not match any host allow policy pattern",
        );
      }
    }
  }
}

export function clampTimeoutMs(requested: number | undefined, limits: ResourceLimits): number {
  const value = requested ?? limits.defaultTimeoutMs;
  if (value <= 0) return limits.defaultTimeoutMs;
  return Math.min(value, limits.maxTimeoutMs);
}

/**
 * Keeps bounded head + tail chunks of an output stream so total memory stays capped
 * even if a sandboxed process emits gigabytes of output.
 */
export class BoundedOutputCollector {
  private readonly maxBytes: number;
  private readonly headBudget: number;
  private readonly tailBudget: number;
  private headChunks: Buffer[] = [];
  private headBytes = 0;
  private tailBuffer = Buffer.alloc(0);
  private totalBytes = 0;

  constructor(maxBytes: number) {
    this.maxBytes = Math.max(256, maxBytes);
    this.headBudget = Math.floor(this.maxBytes * 0.6);
    this.tailBudget = this.maxBytes - this.headBudget;
  }

  push(chunk: Buffer): void {
    this.totalBytes += chunk.length;

    if (this.headBytes < this.headBudget) {
      const remainingHead = this.headBudget - this.headBytes;
      if (chunk.length <= remainingHead) {
        this.headChunks.push(chunk);
        this.headBytes += chunk.length;
        return;
      }
      this.headChunks.push(chunk.subarray(0, remainingHead));
      this.headBytes += remainingHead;
      chunk = chunk.subarray(remainingHead);
    }

    if (this.tailBudget <= 0) return;

    if (chunk.length >= this.tailBudget) {
      this.tailBuffer = Buffer.from(chunk.subarray(chunk.length - this.tailBudget));
    } else {
      const combined = Buffer.concat([this.tailBuffer, chunk]);
      this.tailBuffer =
        combined.length > this.tailBudget
          ? combined.subarray(combined.length - this.tailBudget)
          : combined;
    }
  }

  finalize(): { text: string; truncated: boolean } {
    if (this.totalBytes <= this.maxBytes) {
      const head = Buffer.concat(this.headChunks);
      const combined = this.tailBuffer.length > 0 ? Buffer.concat([head, this.tailBuffer]) : head;
      return { text: combined.toString("utf8"), truncated: false };
    }

    const head = Buffer.concat(this.headChunks).toString("utf8");
    const tail = this.tailBuffer.toString("utf8");
    const omitted = Math.max(0, this.totalBytes - this.headBytes - this.tailBuffer.length);
    return {
      text: `${head}\n... [truncated ${omitted} bytes] ...\n${tail}`,
      truncated: true,
    };
  }
}
