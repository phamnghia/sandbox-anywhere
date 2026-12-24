import { handleSandboxMcpHttpRequest } from "@sandbox-anywhere/mcp";
import { extractBearerToken, safeTokenEqual } from "./auth.js";
import type { TunnelHub } from "./hub.js";
import type { RelayStore } from "./store.js";

export async function handleScopedMcpRequest(
  req: Request,
  sandboxId: string,
  store: RelayStore,
  hub: TunnelHub,
): Promise<Response> {
  const token = extractBearerToken(req);
  if (!token) {
    return Response.json(
      { error: "Missing Authorization: Bearer <mcpToken>" },
      { status: 401 },
    );
  }

  const sandbox = await store.getSandbox(sandboxId);
  if (!sandbox || !safeTokenEqual(token, sandbox.mcpToken)) {
    return Response.json({ error: "Forbidden" }, { status: 403 });
  }

  if (sandbox.apiKeyId) {
    const apiKey = await store.getApiKey(sandbox.apiKeyId);
    if (
      apiKey &&
      (apiKey.revoked || (apiKey.expiresAt !== undefined && Date.now() > apiKey.expiresAt))
    ) {
      return Response.json({ error: "Forbidden" }, { status: 403 });
    }
  }

  if (sandbox.status === "closed") {
    return Response.json({ error: `Sandbox "${sandboxId}" is closed` }, { status: 410 });
  }

  if (sandbox.status === "pending") {
    return Response.json(
      { error: `Sandbox "${sandboxId}" is not connected yet` },
      { status: 503 },
    );
  }

  if (sandbox.status !== "ready" || !hub.hasLiveConnection(sandbox)) {
    return Response.json(
      { error: `Sandbox "${sandboxId}" is currently offline` },
      { status: 503 },
    );
  }

  const browserInfo = sandbox.info?.browser;
  return handleSandboxMcpHttpRequest(
    req,
    sandboxId,
    (method, params, options) => hub.callSandboxRpc(sandboxId, method, params, options),
    {
      browserEnabled: Boolean(browserInfo?.enabled),
      browserAllowHeadful: Boolean(browserInfo?.allowHeadful),
    },
  );
}
