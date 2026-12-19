import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import type { IsolationDriver, PreparedSandboxHandle } from "@sandbox-anywhere/isolation";
import {
  SandboxAnywhereRpcError,
  RPC_ERROR_CODES,
  type ExecResult,
  type ProcessInfo,
  type ProcessKillRequest,
  type ProcessLogsRequest,
  type ProcessLogsResult,
  type ProcessWriteStdinRequest,
  type ResourceLimits,
} from "@sandbox-anywhere/protocol";
import { BoundedOutputCollector, clampTimeoutMs } from "./guardrails.js";

function killProcessGroup(pid: number | undefined, signal: NodeJS.Signals): void {
  if (!pid) return;
  try {
    // Negative PID signals the entire detached process group on POSIX (Linux & macOS)
    process.kill(-pid, signal);
  } catch {
    try {
      process.kill(pid, signal);
    } catch {
      // Already exited
    }
  }
}

export async function runStatelessExec(params: {
  driver: IsolationDriver;
  handle: PreparedSandboxHandle;
  command: string;
  processCwd: string;
  env?: Record<string, string>;
  timeoutMs?: number;
  limits: ResourceLimits;
  signal?: AbortSignal;
}): Promise<ExecResult> {
  const startedAt = Date.now();
  const timeoutMs = clampTimeoutMs(params.timeoutMs, params.limits);
  const spawnSpec = params.driver.buildSpawnSpec(params.handle, params.command, {
    cwd: params.processCwd,
    env: params.env,
  });

  const [bin, ...args] = spawnSpec.argv;
  if (!bin) {
    throw new SandboxAnywhereRpcError(RPC_ERROR_CODES.INTERNAL_ERROR, "Empty spawn argv");
  }

  const stdoutCollector = new BoundedOutputCollector(params.limits.maxOutputBytes);
  const stderrCollector = new BoundedOutputCollector(params.limits.maxOutputBytes);

  return new Promise<ExecResult>((resolve, reject) => {
    let settled = false;
    let timedOut = false;
    let forceKillTimer: ReturnType<typeof setTimeout> | undefined;

    const child = spawn(bin, args, {
      cwd: spawnSpec.cwd,
      env: spawnSpec.env,
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
    });

    const terminateGroup = (isTimeout: boolean) => {
      if (isTimeout) timedOut = true;
      killProcessGroup(child.pid, "SIGTERM");
      forceKillTimer = setTimeout(() => {
        killProcessGroup(child.pid, "SIGKILL");
      }, 2000);
      forceKillTimer.unref?.();
    };

    const timeoutTimer = setTimeout(() => terminateGroup(true), timeoutMs);
    timeoutTimer.unref?.();

    const onAbort = () => terminateGroup(false);
    params.signal?.addEventListener("abort", onAbort, { once: true });

    child.stdout?.on("data", (chunk: Buffer) => stdoutCollector.push(chunk));
    child.stderr?.on("data", (chunk: Buffer) => stderrCollector.push(chunk));

    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeoutTimer);
      if (forceKillTimer) clearTimeout(forceKillTimer);
      params.signal?.removeEventListener("abort", onAbort);
      reject(
        new SandboxAnywhereRpcError(
          RPC_ERROR_CODES.INTERNAL_ERROR,
          `Failed to spawn sandboxed command: ${err.message}`,
        ),
      );
    });

    child.on("close", (code, sig) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeoutTimer);
      if (forceKillTimer) clearTimeout(forceKillTimer);
      params.signal?.removeEventListener("abort", onAbort);

      const out = stdoutCollector.finalize();
      const err = stderrCollector.finalize();

      resolve({
        stdout: out.text,
        stderr: err.text,
        exitCode: code ?? (sig ? 128 : 1),
        ...(sig ? { signal: sig } : {}),
        timedOut,
        truncated: out.truncated || err.truncated,
        durationMs: Date.now() - startedAt,
      });
    });
  });
}

interface ManagedProcess {
  info: ProcessInfo;
  child: ChildProcess;
  buffer: Buffer;
  maxBytes: number;
  droppedBytes: number;
  totalBytes: number;
  killRequested: boolean;
}

export class BackgroundProcessManager {
  private readonly processes = new Map<string, ManagedProcess>();
  private readonly limits: ResourceLimits;
  private readonly maxExitedHistory: number;

  constructor(limits: ResourceLimits, maxExitedHistory = 32) {
    this.limits = limits;
    this.maxExitedHistory = maxExitedHistory;
  }

  start(params: {
    driver: IsolationDriver;
    handle: PreparedSandboxHandle;
    command: string;
    virtualCwd: string;
    processCwd: string;
    env?: Record<string, string>;
  }): ProcessInfo {
    const runningCount = Array.from(this.processes.values()).filter(
      (p) => p.info.status === "running",
    ).length;

    if (runningCount >= this.limits.maxConcurrentProcesses) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.LIMIT_EXCEEDED,
        `Maximum concurrent background processes (${this.limits.maxConcurrentProcesses}) reached`,
      );
    }

    const spawnSpec = params.driver.buildSpawnSpec(params.handle, params.command, {
      cwd: params.processCwd,
      env: params.env,
    });
    const [bin, ...args] = spawnSpec.argv;
    if (!bin) {
      throw new SandboxAnywhereRpcError(RPC_ERROR_CODES.INTERNAL_ERROR, "Empty spawn argv");
    }

    const processId = `proc_${crypto.randomBytes(6).toString("hex")}`;
    const child = spawn(bin, args, {
      cwd: spawnSpec.cwd,
      env: spawnSpec.env,
      detached: true,
      stdio: ["pipe", "pipe", "pipe"],
    });

    // Prevent unhandled EPIPE stream errors when a process exits before writeStdin finishes
    child.stdin?.on("error", () => {});

    const managed: ManagedProcess = {
      info: {
        processId,
        command: params.command,
        cwd: params.virtualCwd,
        status: "running",
        exitCode: null,
        signal: null,
        startedAt: new Date().toISOString(),
      },
      child,
      buffer: Buffer.alloc(0),
      maxBytes: this.limits.maxProcessLogBytes,
      droppedBytes: 0,
      totalBytes: 0,
      killRequested: false,
    };

    const appendOutput = (chunk: Buffer) => {
      managed.totalBytes += chunk.length;
      const combined = Buffer.concat([managed.buffer, chunk]);
      if (combined.length > managed.maxBytes) {
        const overflow = combined.length - managed.maxBytes;
        managed.buffer = combined.subarray(overflow);
        managed.droppedBytes += overflow;
      } else {
        managed.buffer = combined;
      }
    };

    child.stdout?.on("data", appendOutput);
    child.stderr?.on("data", appendOutput);

    child.on("close", (code, sig) => {
      managed.info.status = managed.killRequested ? "killed" : "exited";
      managed.info.exitCode = code;
      managed.info.signal = sig;
      managed.info.endedAt = new Date().toISOString();
      this.evictOldExited();
    });

    child.on("error", (err) => {
      appendOutput(Buffer.from(`\n[sandbox-anywhere spawn error: ${err.message}]\n`, "utf8"));
      managed.info.status = "exited";
      managed.info.exitCode = 1;
      managed.info.endedAt = new Date().toISOString();
      this.evictOldExited();
    });

    this.processes.set(processId, managed);
    this.evictOldExited();
    return { ...managed.info };
  }

  private evictOldExited(): void {
    const exitedIds: string[] = [];
    for (const [id, proc] of this.processes.entries()) {
      if (proc.info.status !== "running") {
        exitedIds.push(id);
      }
    }
    const overflow = exitedIds.length - this.maxExitedHistory;
    if (overflow > 0) {
      for (let i = 0; i < overflow; i++) {
        this.processes.delete(exitedIds[i]!);
      }
    }
  }

  list(): ProcessInfo[] {
    return Array.from(this.processes.values()).map((p) => ({ ...p.info }));
  }

  logs(req: ProcessLogsRequest): ProcessLogsResult {
    const managed = this.processes.get(req.processId);
    if (!managed) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.PROCESS_NOT_FOUND,
        `Process "${req.processId}" not found`,
      );
    }

    const requestedOffset = req.offset ?? managed.droppedBytes;
    const effectiveOffset = Math.max(requestedOffset, managed.droppedBytes);
    const localStart = Math.max(0, effectiveOffset - managed.droppedBytes);
    const limit = req.limit ?? 65_536;
    const slice = managed.buffer.subarray(localStart, localStart + limit);

    return {
      processId: managed.info.processId,
      status: managed.info.status,
      exitCode: managed.info.exitCode,
      signal: managed.info.signal,
      output: slice.toString("utf8"),
      offset: effectiveOffset,
      nextOffset: effectiveOffset + slice.length,
      droppedBytes: managed.droppedBytes,
    };
  }

  writeStdin(req: ProcessWriteStdinRequest): void {
    const managed = this.processes.get(req.processId);
    if (!managed) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.PROCESS_NOT_FOUND,
        `Process "${req.processId}" not found`,
      );
    }
    if (managed.info.status !== "running" || !managed.child.stdin || managed.child.stdin.destroyed) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Process "${req.processId}" stdin is not writable (status: ${managed.info.status})`,
      );
    }

    if (req.input.length > 0) {
      managed.child.stdin.write(req.input, "utf8");
    }
    if (req.eof) {
      managed.child.stdin.end();
    }
  }

  kill(req: ProcessKillRequest): void {
    const managed = this.processes.get(req.processId);
    if (!managed) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.PROCESS_NOT_FOUND,
        `Process "${req.processId}" not found`,
      );
    }

    if (managed.info.status !== "running") return;
    managed.killRequested = true;
    const sig = req.signal ?? "SIGTERM";
    killProcessGroup(managed.child.pid, sig);

    if (sig !== "SIGKILL") {
      const pid = managed.child.pid;
      const timer = setTimeout(() => {
        if (managed.info.status === "running") {
          killProcessGroup(pid, "SIGKILL");
        }
      }, 2000);
      timer.unref?.();
    }
  }

  async killAll(): Promise<void> {
    const running = Array.from(this.processes.values()).filter(
      (p) => p.info.status === "running",
    );

    for (const proc of running) {
      proc.killRequested = true;
      killProcessGroup(proc.child.pid, "SIGTERM");
    }

    if (running.length > 0) {
      await new Promise((r) => setTimeout(r, 300));
      for (const proc of running) {
        if (proc.info.status === "running") {
          killProcessGroup(proc.child.pid, "SIGKILL");
        }
      }
    }

    this.processes.clear();
  }
}
