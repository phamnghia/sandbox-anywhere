import type {
  BrowserContentRequest,
  BrowserContentResult,
  BrowserScreenshotRequest,
  BrowserScreenshotResult,
  BrowserScriptRequest,
  BrowserScriptResult,
  BrowserSwitchModeRequest,
  BrowserSwitchModeResult,
  BrowserTabsRequest,
  BrowserTabsResult,
  EditFileRequest,
  EditFileResult,
  ExecRequest,
  ExecResult,
  FileEntry,
  HostAgentMode,
  ListFilesRequest,
  McpConnectionInfo,
  NodeCapabilities,
  ProcessInfo,
  ProcessKillRequest,
  ProcessLogsRequest,
  ProcessLogsResult,
  ProcessStartRequest,
  ProcessWriteStdinRequest,
  ReadFileRequest,
  ReadFileResult,
  RemoveFileRequest,
  SandboxInfo,
  SpawnSandboxRequest,
  WriteFileRequest,
} from "./types.js";

export const RPC_ERROR_CODES = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
  UNAUTHORIZED: -32001,
  POLICY_DENIED: -32002,
  PATH_OUTSIDE_SANDBOX: -32003,
  READ_ONLY_MOUNT: -32004,
  SANDBOX_NOT_FOUND: -32005,
  SANDBOX_OFFLINE: -32006,
  PROCESS_NOT_FOUND: -32007,
  LIMIT_EXCEEDED: -32008,
  CANCELLED: -32009,
} as const;

export type RpcErrorCode = (typeof RPC_ERROR_CODES)[keyof typeof RPC_ERROR_CODES];

export interface RpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export class SandboxAnywhereRpcError extends Error {
  readonly code: number;
  readonly data?: unknown;

  constructor(code: number, message: string, data?: unknown) {
    super(message);
    this.name = "SandboxAnywhereRpcError";
    this.code = code;
    this.data = data;
  }

  toRpcError(): RpcErrorObject {
    return {
      code: this.code,
      message: this.message,
      ...(this.data !== undefined ? { data: this.data } : {}),
    };
  }
}

export interface RpcRequestFrame {
  jsonrpc: "2.0";
  id: string;
  method: string;
  sandboxId?: string;
  params?: unknown;
}

export interface RpcSuccessFrame {
  jsonrpc: "2.0";
  id: string;
  result: unknown;
}

export interface RpcErrorFrame {
  jsonrpc: "2.0";
  id: string;
  error: RpcErrorObject;
}

export interface RpcNotificationFrame {
  jsonrpc: "2.0";
  method: string;
  params?: unknown;
}

export type RpcFrame =
  | RpcRequestFrame
  | RpcSuccessFrame
  | RpcErrorFrame
  | RpcNotificationFrame;

export interface HostHelloParams {
  mode: HostAgentMode;
  /** Pairing joinToken or nodeToken (legacy / pre-allocated flow). */
  token?: string;
  /** Relay routing API key (`sbaw_...`) for self-initializing sandboxes or daemon nodes. */
  apiKey?: string;
  sessionToken?: string;
  sandboxInfo?: SandboxInfo;
  nodeCapabilities?: NodeCapabilities;
}

export interface HostHelloResult {
  accepted: true;
  sessionToken: string;
  sandboxId?: string;
  nodeId?: string;
  /** Routing API key ID that owns this sandbox or daemon node. */
  apiKeyId?: string;
  /** Returned when the Relay self-initializes an ephemeral sandbox session. */
  mcp?: McpConnectionInfo;
  heartbeatIntervalMs: number;
}

export interface RpcMethodMap {
  "sandbox.info": { params: Record<string, never>; result: SandboxInfo };
  "sandbox.close": { params: Record<string, never>; result: { closed: true } };
  "exec.run": { params: ExecRequest; result: ExecResult };
  "proc.start": { params: ProcessStartRequest; result: ProcessInfo };
  "proc.list": { params: Record<string, never>; result: { processes: ProcessInfo[] } };
  "proc.logs": { params: ProcessLogsRequest; result: ProcessLogsResult };
  "proc.writeStdin": { params: ProcessWriteStdinRequest; result: { ok: true } };
  "proc.kill": { params: ProcessKillRequest; result: { ok: true } };
  "fs.read": { params: ReadFileRequest; result: ReadFileResult };
  "fs.write": { params: WriteFileRequest; result: { path: string; bytesWritten: number } };
  "fs.edit": { params: EditFileRequest; result: EditFileResult };
  "fs.list": { params: ListFilesRequest; result: { path: string; entries: FileEntry[] } };
  "fs.remove": { params: RemoveFileRequest; result: { path: string; removed: true } };
  "browser.script": { params: BrowserScriptRequest; result: BrowserScriptResult };
  "browser.tabs": { params: BrowserTabsRequest; result: BrowserTabsResult };
  "browser.screenshot": { params: BrowserScreenshotRequest; result: BrowserScreenshotResult };
  "browser.content": { params: BrowserContentRequest; result: BrowserContentResult };
  "browser.switchMode": { params: BrowserSwitchModeRequest; result: BrowserSwitchModeResult };
  "node.spawnSandbox": { params: SpawnSandboxRequest; result: SandboxInfo };
  "node.destroySandbox": { params: { sandboxId: string }; result: { destroyed: true } };
}

export type RpcMethodName = keyof RpcMethodMap;

export function isRpcRequestFrame(frame: unknown): frame is RpcRequestFrame {
  return (
    typeof frame === "object" &&
    frame !== null &&
    (frame as Partial<RpcRequestFrame>).jsonrpc === "2.0" &&
    typeof (frame as Partial<RpcRequestFrame>).id === "string" &&
    typeof (frame as Partial<RpcRequestFrame>).method === "string"
  );
}

export function isRpcResponseFrame(frame: unknown): frame is RpcSuccessFrame | RpcErrorFrame {
  return (
    typeof frame === "object" &&
    frame !== null &&
    (frame as Partial<RpcSuccessFrame>).jsonrpc === "2.0" &&
    typeof (frame as Partial<RpcSuccessFrame>).id === "string" &&
    ("result" in frame || "error" in frame)
  );
}

export function isRpcNotificationFrame(frame: unknown): frame is RpcNotificationFrame {
  return (
    typeof frame === "object" &&
    frame !== null &&
    (frame as Partial<RpcNotificationFrame>).jsonrpc === "2.0" &&
    !("id" in frame) &&
    typeof (frame as Partial<RpcNotificationFrame>).method === "string"
  );
}
