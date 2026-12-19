import crypto from "node:crypto";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import {
  SandboxAnywhereRpcError,
  type RpcMethodMap,
  type RpcMethodName,
} from "@sandbox-anywhere/protocol";
import { z } from "zod";

export type SandboxRpcCaller = <M extends RpcMethodName>(
  method: M,
  params: RpcMethodMap[M]["params"],
  options?: { signal?: AbortSignal },
) => Promise<RpcMethodMap[M]["result"]>;

export function extractBearerToken(req: Request): string | null {
  const header = req.headers.get("authorization");
  if (!header) return null;
  const match = header.match(/^Bearer\s+(.+)$/i);
  return match?.[1]?.trim() || null;
}

export function safeTokenEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function formatToolResult(payload: unknown) {
  return {
    content: [
      {
        type: "text" as const,
        text: typeof payload === "string" ? payload : JSON.stringify(payload, null, 2),
      },
    ],
  };
}

function formatToolError(err: unknown) {
  const message =
    err instanceof SandboxAnywhereRpcError
      ? `[code ${err.code}] ${err.message}`
      : err instanceof Error
        ? err.message
        : String(err);
  return {
    isError: true,
    content: [{ type: "text" as const, text: message }],
  };
}

export function createScopedSandboxMcpServer(
  sandboxId: string,
  callRpc: SandboxRpcCaller,
): McpServer {
  const server = new McpServer({
    name: `sandbox-anywhere-sandbox-${sandboxId}`,
    version: "0.1.0",
  });

  server.registerTool(
    "sandbox_info",
    {
      description:
        "Inspect sandbox metadata: host OS, isolation driver, mounted directories (/workspace/<alias>, ro/rw), network policy, and resource limits.",
      inputSchema: {},
    },
    async () => {
      try {
        const info = await callRpc("sandbox.info", {});
        return formatToolResult(info);
      } catch (err) {
        return formatToolError(err);
      }
    },
  );

  server.registerTool(
    "bash_exec",
    {
      description:
        "Run a stateless bash command inside the OS-isolated host sandbox. Returns stdout, stderr, exitCode, timedOut, and truncated.",
      inputSchema: {
        command: z.string().min(1).describe("Bash command string to execute"),
        cwd: z
          .string()
          .optional()
          .describe("Working directory inside /workspace/<alias> (defaults to primary mount)"),
        env: z
          .record(z.string(), z.string())
          .optional()
          .describe("Optional environment variables for this command"),
        timeoutMs: z
          .number()
          .int()
          .positive()
          .optional()
          .describe("Command timeout in milliseconds (clamped by host maxTimeoutMs)"),
      },
    },
    async (args, extra) => {
      try {
        const result = await callRpc("exec.run", args, {
          signal: extra.signal,
        });
        return formatToolResult(result);
      } catch (err) {
        return formatToolError(err);
      }
    },
  );

  server.registerTool(
    "process_start",
    {
      description:
        "Start a long-running background CLI process (e.g., dev server, watcher, build) inside the sandbox. Returns a processId for logs/stdin/kill.",
      inputSchema: {
        command: z.string().min(1).describe("Bash command to launch in the background"),
        cwd: z.string().optional().describe("Working directory inside /workspace/<alias>"),
        env: z.record(z.string(), z.string()).optional(),
      },
    },
    async (args) => {
      try {
        const result = await callRpc("proc.start", args);
        return formatToolResult(result);
      } catch (err) {
        return formatToolError(err);
      }
    },
  );

  server.registerTool(
    "process_list",
    {
      description: "List all background processes started in this sandbox and their current status.",
      inputSchema: {},
    },
    async () => {
      try {
        const result = await callRpc("proc.list", {});
        return formatToolResult(result);
      } catch (err) {
        return formatToolError(err);
      }
    },
  );

  server.registerTool(
    "process_logs",
    {
      description: "Read bounded ring-buffer stdout/stderr logs for a background process.",
      inputSchema: {
        processId: z.string().min(1),
        offset: z.number().int().nonnegative().optional(),
        limit: z.number().int().positive().max(512 * 1024).optional(),
      },
    },
    async (args) => {
      try {
        const result = await callRpc("proc.logs", args);
        return formatToolResult(result);
      } catch (err) {
        return formatToolError(err);
      }
    },
  );

  server.registerTool(
    "process_write_stdin",
    {
      description: "Write text input to a running background process's stdin.",
      inputSchema: {
        processId: z.string().min(1),
        input: z.string(),
        eof: z.boolean().optional().describe("Close stdin after writing input"),
      },
    },
    async (args) => {
      try {
        const result = await callRpc("proc.writeStdin", args);
        return formatToolResult(result);
      } catch (err) {
        return formatToolError(err);
      }
    },
  );

  server.registerTool(
    "process_kill",
    {
      description: "Terminate a background process and its entire child process group.",
      inputSchema: {
        processId: z.string().min(1),
        signal: z.enum(["SIGTERM", "SIGKILL", "SIGINT"]).optional(),
      },
    },
    async (args) => {
      try {
        const result = await callRpc("proc.kill", args);
        return formatToolResult(result);
      } catch (err) {
        return formatToolError(err);
      }
    },
  );

  server.registerTool(
    "read_file",
    {
      description:
        "Read a UTF-8 text file inside mounted sandbox directories (/workspace/<alias>/...), with optional 1-based line slicing.",
      inputSchema: {
        path: z.string().min(1),
        startLine: z.number().int().positive().optional(),
        endLine: z.number().int().positive().optional(),
      },
    },
    async (args) => {
      try {
        const result = await callRpc("fs.read", args);
        return formatToolResult(result);
      } catch (err) {
        return formatToolError(err);
      }
    },
  );

  server.registerTool(
    "write_file",
    {
      description: "Create or overwrite a text file inside a read-write mounted directory.",
      inputSchema: {
        path: z.string().min(1),
        content: z.string(),
        createDirs: z.boolean().optional(),
      },
    },
    async (args) => {
      try {
        const result = await callRpc("fs.write", args);
        return formatToolResult(result);
      } catch (err) {
        return formatToolError(err);
      }
    },
  );

  server.registerTool(
    "edit_file",
    {
      description: "Replace an exact string occurrence inside a file in a read-write mount.",
      inputSchema: {
        path: z.string().min(1),
        oldText: z.string().min(1),
        newText: z.string(),
        replaceAll: z.boolean().optional(),
      },
    },
    async (args) => {
      try {
        const result = await callRpc("fs.edit", args);
        return formatToolResult(result);
      } catch (err) {
        return formatToolError(err);
      }
    },
  );

  server.registerTool(
    "list_files",
    {
      description:
        "List files and directories inside /workspace or a specific mounted directory.",
      inputSchema: {
        path: z.string().optional(),
        recursive: z.boolean().optional(),
        maxEntries: z.number().int().positive().max(2000).optional(),
      },
    },
    async (args) => {
      try {
        const result = await callRpc("fs.list", args);
        return formatToolResult(result);
      } catch (err) {
        return formatToolError(err);
      }
    },
  );

  server.registerTool(
    "remove_file",
    {
      description: "Remove a file or directory inside a read-write mounted directory.",
      inputSchema: {
        path: z.string().min(1),
        recursive: z.boolean().optional(),
      },
    },
    async (args) => {
      try {
        const result = await callRpc("fs.remove", args);
        return formatToolResult(result);
      } catch (err) {
        return formatToolError(err);
      }
    },
  );

  return server;
}

export async function handleSandboxMcpHttpRequest(
  req: Request,
  sandboxId: string,
  callRpc: SandboxRpcCaller,
): Promise<Response> {
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });

  const mcpServer = createScopedSandboxMcpServer(sandboxId, callRpc);
  await mcpServer.connect(transport);

  try {
    return await transport.handleRequest(req);
  } finally {
    await transport.close().catch(() => {});
    await mcpServer.close().catch(() => {});
  }
}
