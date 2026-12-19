#!/usr/bin/env bun
import { createRelayServer } from "./server.js";
import { SqliteRelayStore } from "./sqlite-store.js";

function parseArgs(argv: string[]) {
  const out: Record<string, string> = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (!arg.startsWith("--")) continue;
    const next = argv[i + 1];
    if (next && !next.startsWith("--")) {
      out[arg.slice(2)] = next;
      i++;
    } else {
      out[arg.slice(2)] = "true";
    }
  }
  return out;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log(`sandbox-anywhere-relay — Standalone SandboxAnywhere Relay & MCP Streamable HTTP Server (Hono + Bun)

Usage:
  sandbox-anywhere-relay [--port 8787] [--host 127.0.0.1] [--public-url https://...] [--db ./relay.sqlite] [--cors "*"]
`);
    process.exit(0);
  }

  const port = Number.parseInt(args.port ?? process.env.PORT ?? "8787", 10);
  const hostname = args.host ?? process.env.HOST ?? "127.0.0.1";
  const publicUrl = args["public-url"] ?? process.env.SANDBOX_ANYWHERE_PUBLIC_URL;
  const dbPath = args.db ?? process.env.SANDBOX_ANYWHERE_RELAY_DB;
  const corsOrigin = args.cors ?? process.env.SANDBOX_ANYWHERE_CORS_ORIGIN;

  const store = dbPath ? new SqliteRelayStore(dbPath) : undefined;
  const relay = createRelayServer({
    publicUrl,
    store,
    corsOrigin,
  });

  const server = Bun.serve({
    hostname,
    port,
    fetch(req, srv) {
      return relay.fetch(req, srv);
    },
    websocket: relay.websocket,
  });

  const shutdown = () => {
    server.stop(true);
    store?.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);

  console.error(`[sandbox-anywhere-relay] Listening on ${server.url} (Hono)`);
  console.error(`[sandbox-anywhere-relay] Key bootstrap:       POST ${server.url}v1/keys`);
  console.error(`[sandbox-anywhere-relay] Host tunnel WS:      ${server.url.toString().replace(/^http/, "ws")}ws/host`);
  console.error(`[sandbox-anywhere-relay] Scoped MCP endpoint: ${server.url}mcp/<sandboxId>`);
  if (dbPath) {
    console.error(`[sandbox-anywhere-relay] Persistence: SQLite (${dbPath})`);
  }
}

if (import.meta.main) {
  void main();
}
