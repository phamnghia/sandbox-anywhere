import path from "node:path";
import {
  resolveExecCwd,
  type IsolationDriver,
  type PreparedSandboxHandle,
} from "@sandbox-anywhere/isolation";
import {
  BrowserContentRequestSchema,
  BrowserScreenshotRequestSchema,
  BrowserScriptRequestSchema,
  BrowserSwitchModeRequestSchema,
  BrowserTabsRequestSchema,
  DEFAULT_RESOURCE_LIMITS,
  EditFileRequestSchema,
  ExecRequestSchema,
  SandboxAnywhereRpcError,
  ListFilesRequestSchema,
  ProcessKillRequestSchema,
  ProcessLogsRequestSchema,
  ProcessStartRequestSchema,
  ProcessWriteStdinRequestSchema,
  RPC_ERROR_CODES,
  ReadFileRequestSchema,
  RemoveFileRequestSchema,
  WriteFileRequestSchema,
  type BrowserPolicy,
  type CommandPolicyConfig,
  type HostAgentMode,
  type MountSpec,
  type NetworkPolicy,
  type RedactionConfig,
  type ResourceLimits,
  type SandboxInfo,
} from "@sandbox-anywhere/protocol";
import {
  BrowserController,
  resolveBrowserPolicy,
  toBrowserInfoSummary,
} from "./browser-use/index.js";
import {
  sandboxEditFile,
  sandboxListFiles,
  sandboxReadFile,
  sandboxRemoveFile,
  sandboxWriteFile,
} from "./file-ops.js";
import { AuditLogger, CommandPolicyEnforcer } from "./guardrails.js";
import { BackgroundProcessManager, runStatelessExec } from "./process-manager.js";
import { SecretRedactor } from "./redaction.js";

export interface CreateSandboxRuntimeOptions {
  sandboxId: string;
  nodeId?: string;
  mode: HostAgentMode;
  driver: IsolationDriver;
  mounts: MountSpec[];
  allowedRoots?: string[];
  extraBinDirs?: string[];
  network: NetworkPolicy;
  browser?: BrowserPolicy;
  limits?: Partial<ResourceLimits>;
  commandPolicy?: CommandPolicyConfig;
  redaction?: RedactionConfig;
  baseEnv?: Record<string, string>;
  metadata?: Record<string, string>;
  auditLogger?: AuditLogger;
}

export class SandboxRuntime {
  private _sandboxId: string;
  private readonly driver: IsolationDriver;
  private readonly handle: PreparedSandboxHandle;
  private readonly limits: ResourceLimits;
  private readonly defaultCwd: string;
  private readonly policy: CommandPolicyEnforcer;
  private readonly redactor: SecretRedactor;
  private readonly audit: AuditLogger;
  private readonly procManager: BackgroundProcessManager;
  private readonly browserController: BrowserController | null;
  private readonly info: SandboxInfo;
  private activeExecs = 0;
  private closed = false;

  get sandboxId(): string {
    return this._sandboxId;
  }

  /**
   * Updates the authoritative sandboxId once assigned by the Relay during ephemeral pairing.
   */
  setSandboxId(newSandboxId: string): void {
    this._sandboxId = newSandboxId;
    this.handle.sandboxId = newSandboxId;
    this.info.sandboxId = newSandboxId;
    this.browserController?.setSandboxId(newSandboxId);
  }

  private constructor(params: {
    sandboxId: string;
    driver: IsolationDriver;
    handle: PreparedSandboxHandle;
    limits: ResourceLimits;
    defaultCwd: string;
    policy: CommandPolicyEnforcer;
    redactor: SecretRedactor;
    audit: AuditLogger;
    browserController: BrowserController | null;
    info: SandboxInfo;
  }) {
    this._sandboxId = params.sandboxId;
    this.driver = params.driver;
    this.handle = params.handle;
    this.limits = params.limits;
    this.defaultCwd = params.defaultCwd;
    this.policy = params.policy;
    this.redactor = params.redactor;
    this.audit = params.audit;
    this.browserController = params.browserController;
    this.info = params.info;
    this.procManager = new BackgroundProcessManager(params.limits);
  }

  static async create(options: CreateSandboxRuntimeOptions): Promise<SandboxRuntime> {
    const limits: ResourceLimits = {
      ...DEFAULT_RESOURCE_LIMITS,
      ...(options.limits ?? {}),
    };

    const redactor = new SecretRedactor(options.redaction, options.baseEnv);
    const audit = options.auditLogger ?? new AuditLogger({ redactor });
    const browserPolicy = resolveBrowserPolicy(options.browser, options.network);

    let handleRef: PreparedSandboxHandle | null = null;
    let browserController: BrowserController | null = null;
    let brokerIsolation: {
      extraAllowedLoopbackPorts?: number[];
      extraUnixSockets?: Array<{ hostPath: string; sandboxPath: string }>;
    } = {};

    const extraBinDirs = [...(options.extraBinDirs ?? [])];
    if (browserPolicy.enabled) {
      const runtimeBinDir = path.dirname(process.execPath);
      if (!extraBinDirs.includes(runtimeBinDir)) {
        extraBinDirs.push(runtimeBinDir);
      }
      browserController = new BrowserController({
        sandboxId: options.sandboxId,
        policy: browserPolicy,
        driver: options.driver,
        getHandle: () => {
          if (!handleRef) throw new Error("Sandbox handle is not initialized yet");
          return handleRef;
        },
        mounts: [],
        defaultCwd: "",
        limits,
        redactor,
        audit,
      });
      brokerIsolation = await browserController.startBroker();
    }

    let handle: PreparedSandboxHandle;
    try {
      handle = await options.driver.prepareSandbox({
        sandboxId: options.sandboxId,
        mounts: options.mounts,
        allowedRoots: options.allowedRoots,
        extraBinDirs: extraBinDirs.length > 0 ? extraBinDirs : undefined,
        network: options.network,
        onProxyDecision: (decision) => {
          if (!decision.allowed) {
            audit.log(handleRef?.sandboxId ?? options.sandboxId, "network.proxy_blocked", {
              host: decision.host,
              port: decision.port,
              method: decision.method,
              reason: decision.reason,
            });
          }
        },
        extraAllowedLoopbackPorts: brokerIsolation.extraAllowedLoopbackPorts,
        extraUnixSockets: brokerIsolation.extraUnixSockets,
        baseEnv: options.baseEnv,
        maxMemoryMb: limits.maxMemoryMb,
      });
    } catch (err) {
      await browserController?.close().catch(() => {});
      throw err;
    }

    handleRef = handle;
    const defaultCwd = handle.mounts[0]!.virtualPath;
    browserController?.setResolvedContext({
      mounts: handle.mounts,
      defaultCwd,
    });

    const hostOs =
      process.platform === "linux"
        ? "linux"
        : process.platform === "darwin"
          ? "darwin"
          : "other";

    const info: SandboxInfo = {
      sandboxId: options.sandboxId,
      ...(options.nodeId ? { nodeId: options.nodeId } : {}),
      mode: options.mode,
      os: hostOs,
      arch: process.arch,
      driver: options.driver.name,
      unsafe: options.driver.unsafe,
      mounts: handle.mounts.map((m) => ({
        alias: m.alias,
        virtualPath: m.virtualPath,
        mode: m.mode,
      })),
      defaultCwd,
      network: {
        mode: options.network.mode,
        ...(options.network.allowedDomains
          ? { allowedDomains: options.network.allowedDomains }
          : {}),
      },
      limits,
      redaction: {
        enabled: options.redaction?.enabled !== false,
      },
      browser: toBrowserInfoSummary(browserPolicy),
      ...(options.metadata ? { metadata: options.metadata } : {}),
      createdAt: new Date().toISOString(),
    };

    audit.log(options.sandboxId, "sandbox.start", {
      driver: info.driver,
      unsafe: info.unsafe,
      mounts: info.mounts,
      network: info.network,
      ...(browserPolicy.enabled ? { browser: info.browser } : {}),
    });

    return new SandboxRuntime({
      sandboxId: options.sandboxId,
      driver: options.driver,
      handle,
      limits,
      defaultCwd,
      policy: new CommandPolicyEnforcer(options.commandPolicy),
      redactor,
      audit,
      browserController,
      info,
    });
  }

  getInfo(): SandboxInfo {
    return structuredClone(this.info);
  }

  isClosed(): boolean {
    return this.closed;
  }

  async handleRpc(
    method: string,
    rawParams: unknown,
    signal?: AbortSignal,
  ): Promise<unknown> {
    try {
      return await this.dispatchRpc(method, rawParams, signal);
    } catch (err) {
      if (
        err instanceof SandboxAnywhereRpcError &&
        (err.code === RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX ||
          err.code === RPC_ERROR_CODES.READ_ONLY_MOUNT ||
          err.code === RPC_ERROR_CODES.POLICY_DENIED)
      ) {
        this.audit.log(this.sandboxId, "security.violation", {
          method,
          code: err.code,
          message: err.message,
        });
      }
      throw err;
    }
  }

  private async dispatchRpc(
    method: string,
    rawParams: unknown,
    signal?: AbortSignal,
  ): Promise<unknown> {
    if (this.closed) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.SANDBOX_NOT_FOUND,
        `Sandbox "${this.sandboxId}" is already closed`,
      );
    }

    const fileCtx = {
      mounts: this.handle.mounts,
      defaultCwd: this.defaultCwd,
      stateDir: this.handle.stateDir,
      limits: this.limits,
    };

    switch (method) {
      case "sandbox.info":
        this.audit.log(this.sandboxId, "sandbox.info");
        return this.getInfo();

      case "sandbox.close":
        await this.close();
        return { closed: true };

      case "exec.run": {
        const req = ExecRequestSchema.parse(rawParams);
        if (this.activeExecs >= this.limits.maxConcurrentProcesses) {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.LIMIT_EXCEEDED,
            `Maximum concurrent exec invocations (${this.limits.maxConcurrentProcesses}) reached`,
          );
        }
        try {
          this.policy.assertAllowed(req.command);
        } catch (err) {
          this.audit.log(this.sandboxId, "policy.denied", { command: req.command });
          throw err;
        }
        const { virtualCwd, processCwd } = await resolveExecCwd(req.cwd, this.handle.mounts, {
          defaultCwd: this.defaultCwd,
          workspaceDirOnHost: this.handle.workspaceDir,
          useSymlinkWorkspace: this.handle.useSymlinkWorkspace,
        });
        this.audit.log(this.sandboxId, "exec.run", { command: req.command, cwd: virtualCwd });
        this.activeExecs++;
        let result;
        try {
          result = await runStatelessExec({
            driver: this.driver,
            handle: this.handle,
            command: req.command,
            processCwd,
            env: req.env,
            timeoutMs: req.timeoutMs,
            limits: this.limits,
            signal,
          });
        } finally {
          this.activeExecs--;
        }
        this.audit.log(this.sandboxId, "exec.done", {
          command: req.command,
          exitCode: result.exitCode,
          timedOut: result.timedOut,
          truncated: result.truncated,
          durationMs: result.durationMs,
        });
        return {
          ...result,
          stdout: this.redactor.redactText(result.stdout),
          stderr: this.redactor.redactText(result.stderr),
        };
      }

      case "proc.start": {
        const req = ProcessStartRequestSchema.parse(rawParams);
        try {
          this.policy.assertAllowed(req.command);
        } catch (err) {
          this.audit.log(this.sandboxId, "policy.denied", { command: req.command });
          throw err;
        }
        const { virtualCwd, processCwd } = await resolveExecCwd(req.cwd, this.handle.mounts, {
          defaultCwd: this.defaultCwd,
          workspaceDirOnHost: this.handle.workspaceDir,
          useSymlinkWorkspace: this.handle.useSymlinkWorkspace,
        });
        const procInfo = this.procManager.start({
          driver: this.driver,
          handle: this.handle,
          command: req.command,
          virtualCwd,
          processCwd,
          env: req.env,
        });
        this.audit.log(this.sandboxId, "proc.start", {
          processId: procInfo.processId,
          command: req.command,
          cwd: virtualCwd,
        });
        return {
          ...procInfo,
          command: this.redactor.redactText(procInfo.command),
        };
      }

      case "proc.list": {
        const processes = this.procManager.list();
        this.audit.log(this.sandboxId, "proc.list", { count: processes.length });
        return {
          processes: processes.map((p) => ({
            ...p,
            command: this.redactor.redactText(p.command),
          })),
        };
      }

      case "proc.logs": {
        const req = ProcessLogsRequestSchema.parse(rawParams);
        const result = this.procManager.logs(req);
        this.audit.log(this.sandboxId, "proc.logs", {
          processId: req.processId,
          status: result.status,
          offset: result.offset,
          bytes: Buffer.byteLength(result.output, "utf8"),
        });
        return {
          ...result,
          output: this.redactor.redactText(result.output),
        };
      }

      case "proc.writeStdin": {
        const req = ProcessWriteStdinRequestSchema.parse(rawParams);
        this.procManager.writeStdin(req);
        this.audit.log(this.sandboxId, "proc.writeStdin", {
          processId: req.processId,
          bytes: Buffer.byteLength(req.input, "utf8"),
          eof: Boolean(req.eof),
        });
        return { ok: true };
      }

      case "proc.kill": {
        const req = ProcessKillRequestSchema.parse(rawParams);
        this.procManager.kill(req);
        this.audit.log(this.sandboxId, "proc.kill", {
          processId: req.processId,
          signal: req.signal ?? "SIGTERM",
        });
        return { ok: true };
      }

      case "fs.read": {
        const req = ReadFileRequestSchema.parse(rawParams);
        const result = await sandboxReadFile(fileCtx, req);
        this.audit.log(this.sandboxId, "fs.read", {
          path: result.path,
          startLine: result.startLine,
          endLine: result.endLine,
          truncated: result.truncated,
        });
        return {
          ...result,
          content: this.redactor.redactText(result.content, { filePath: result.path }),
        };
      }

      case "fs.write": {
        const req = WriteFileRequestSchema.parse(rawParams);
        const result = await sandboxWriteFile(fileCtx, req);
        this.audit.log(this.sandboxId, "fs.write", result);
        return result;
      }

      case "fs.edit": {
        const req = EditFileRequestSchema.parse(rawParams);
        const result = await sandboxEditFile(fileCtx, req);
        this.audit.log(this.sandboxId, "fs.edit", { ...result });
        return result;
      }

      case "fs.list": {
        const req = ListFilesRequestSchema.parse(rawParams ?? {});
        const result = await sandboxListFiles(fileCtx, req);
        this.audit.log(this.sandboxId, "fs.list", {
          path: result.path,
          entries: result.entries.length,
          recursive: Boolean(req.recursive),
        });
        return result;
      }

      case "fs.remove": {
        const req = RemoveFileRequestSchema.parse(rawParams);
        const result = await sandboxRemoveFile(fileCtx, req);
        this.audit.log(this.sandboxId, "fs.remove", result);
        return result;
      }

      case "browser.tabs": {
        if (!this.browserController) {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.POLICY_DENIED,
            "Browser tools are disabled for this sandbox (enable with --browser isolated|cdp)",
          );
        }
        const req = BrowserTabsRequestSchema.parse(rawParams);
        return this.browserController.handleTabs(req);
      }

      case "browser.content": {
        if (!this.browserController) {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.POLICY_DENIED,
            "Browser tools are disabled for this sandbox (enable with --browser isolated|cdp)",
          );
        }
        const req = BrowserContentRequestSchema.parse(rawParams ?? {});
        return this.browserController.handleContent(req);
      }

      case "browser.screenshot": {
        if (!this.browserController) {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.POLICY_DENIED,
            "Browser tools are disabled for this sandbox (enable with --browser isolated|cdp)",
          );
        }
        const req = BrowserScreenshotRequestSchema.parse(rawParams ?? {});
        return this.browserController.handleScreenshot(req);
      }

      case "browser.script": {
        if (!this.browserController) {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.POLICY_DENIED,
            "Browser tools are disabled for this sandbox (enable with --browser isolated|cdp)",
          );
        }
        const req = BrowserScriptRequestSchema.parse(rawParams);
        return this.browserController.runScript(req, signal);
      }

      case "browser.switchMode": {
        if (!this.browserController) {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.POLICY_DENIED,
            "Browser tools are disabled for this sandbox (enable with --browser isolated)",
          );
        }
        const req = BrowserSwitchModeRequestSchema.parse(rawParams);
        return this.browserController.switchMode(req);
      }

      default:
        throw new SandboxAnywhereRpcError(
          RPC_ERROR_CODES.METHOD_NOT_FOUND,
          `Unknown sandbox RPC method "${method}"`,
        );
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    await this.browserController?.close().catch(() => {});
    await this.procManager.killAll();
    await this.driver.cleanupSandbox(this.handle);
    this.audit.log(this.sandboxId, "sandbox.close");
  }
}
