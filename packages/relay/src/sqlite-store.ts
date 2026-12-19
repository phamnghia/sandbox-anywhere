import { Database } from "bun:sqlite";
import fs from "node:fs";
import type {
  ApiKeyRecord,
  NodeRecord,
  NodeTokenRecord,
  PairingRecord,
  RelayStore,
  SandboxRecord,
} from "./store.js";

/**
 * Persistent SQLite-backed `RelayStore` powered by `bun:sqlite` (zero external dependencies).
 * Routes and persists API keys (hashed only), pairings, node registrations, and sandbox metadata.
 */
export class SqliteRelayStore implements RelayStore {
  private readonly db: Database;
  private closed = false;

  constructor(filename = ":memory:") {
    this.db = new Database(filename, { create: true });
    if (filename !== ":memory:") {
      try {
        fs.chmodSync(filename, 0o600);
      } catch {
        // ignore on filesystems that do not support POSIX chmod
      }
    }
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS api_keys (
        key_id TEXT PRIMARY KEY,
        key_hash TEXT NOT NULL UNIQUE,
        data TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS pairings (
        join_token TEXT PRIMARY KEY,
        sandbox_id TEXT NOT NULL,
        api_key_id TEXT NOT NULL DEFAULT '',
        data TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS node_tokens (
        token TEXT PRIMARY KEY,
        api_key_id TEXT NOT NULL DEFAULT '',
        data TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS nodes (
        node_id TEXT PRIMARY KEY,
        api_key_id TEXT NOT NULL DEFAULT '',
        data TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_nodes_api_key_id ON nodes (api_key_id);
      CREATE TABLE IF NOT EXISTS sandboxes (
        sandbox_id TEXT PRIMARY KEY,
        api_key_id TEXT NOT NULL DEFAULT '',
        data TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_sandboxes_api_key_id ON sandboxes (api_key_id);
    `);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }

  private assertOpen(): boolean {
    return !this.closed;
  }

  async createApiKey(record: ApiKeyRecord): Promise<void> {
    if (!this.assertOpen()) return;
    this.db
      .query("INSERT OR REPLACE INTO api_keys (key_id, key_hash, data) VALUES (?, ?, ?)")
      .run(record.keyId, record.keyHash, JSON.stringify(record));
  }

  async getApiKey(keyId: string): Promise<ApiKeyRecord | undefined> {
    if (!this.assertOpen()) return undefined;
    const row = this.db
      .query<{ data: string }, [string]>("SELECT data FROM api_keys WHERE key_id = ?")
      .get(keyId);
    return row ? (JSON.parse(row.data) as ApiKeyRecord) : undefined;
  }

  async getApiKeyByHash(keyHash: string): Promise<ApiKeyRecord | undefined> {
    if (!this.assertOpen()) return undefined;
    const row = this.db
      .query<{ data: string }, [string]>("SELECT data FROM api_keys WHERE key_hash = ?")
      .get(keyHash);
    return row ? (JSON.parse(row.data) as ApiKeyRecord) : undefined;
  }

  async revokeApiKey(keyId: string): Promise<void> {
    if (!this.assertOpen()) return;
    const existing = await this.getApiKey(keyId);
    if (!existing) return;
    existing.revoked = true;
    await this.createApiKey(existing);
  }

  async touchApiKeyLastUsed(keyId: string, timestamp: number): Promise<void> {
    if (!this.assertOpen()) return;
    const existing = await this.getApiKey(keyId);
    if (!existing) return;
    existing.lastUsedAt = timestamp;
    await this.createApiKey(existing);
  }

  async createPairing(record: PairingRecord): Promise<void> {
    if (!this.assertOpen()) return;
    this.db
      .query(
        "INSERT OR REPLACE INTO pairings (join_token, sandbox_id, api_key_id, data) VALUES (?, ?, ?, ?)",
      )
      .run(record.joinToken, record.sandboxId, record.apiKeyId, JSON.stringify(record));
  }

  async getPairingByJoinToken(joinToken: string): Promise<PairingRecord | undefined> {
    if (!this.assertOpen()) return undefined;
    const row = this.db
      .query<{ data: string }, [string]>("SELECT data FROM pairings WHERE join_token = ?")
      .get(joinToken);
    return row ? (JSON.parse(row.data) as PairingRecord) : undefined;
  }

  async markPairingUsed(joinToken: string): Promise<void> {
    if (!this.assertOpen()) return;
    const existing = await this.getPairingByJoinToken(joinToken);
    if (!existing) return;
    existing.used = true;
    await this.createPairing(existing);
  }

  async createNodeToken(record: NodeTokenRecord): Promise<void> {
    if (!this.assertOpen()) return;
    this.db
      .query("INSERT OR REPLACE INTO node_tokens (token, api_key_id, data) VALUES (?, ?, ?)")
      .run(record.token, record.apiKeyId, JSON.stringify(record));
  }

  async getNodeToken(token: string): Promise<NodeTokenRecord | undefined> {
    if (!this.assertOpen()) return undefined;
    const row = this.db
      .query<{ data: string }, [string]>("SELECT data FROM node_tokens WHERE token = ?")
      .get(token);
    return row ? (JSON.parse(row.data) as NodeTokenRecord) : undefined;
  }

  async upsertNode(record: NodeRecord): Promise<void> {
    if (!this.assertOpen()) return;
    this.db
      .query("INSERT OR REPLACE INTO nodes (node_id, api_key_id, data) VALUES (?, ?, ?)")
      .run(record.nodeId, record.apiKeyId, JSON.stringify(record));
  }

  async getNode(nodeId: string): Promise<NodeRecord | undefined> {
    if (!this.assertOpen()) return undefined;
    const row = this.db
      .query<{ data: string }, [string]>("SELECT data FROM nodes WHERE node_id = ?")
      .get(nodeId);
    return row ? (JSON.parse(row.data) as NodeRecord) : undefined;
  }

  async listNodes(): Promise<NodeRecord[]> {
    if (!this.assertOpen()) return [];
    const rows = this.db.query<{ data: string }, []>("SELECT data FROM nodes").all();
    return rows.map((r) => JSON.parse(r.data) as NodeRecord);
  }

  async listNodesByApiKey(apiKeyId: string): Promise<NodeRecord[]> {
    if (!this.assertOpen()) return [];
    const rows = this.db
      .query<{ data: string }, [string]>("SELECT data FROM nodes WHERE api_key_id = ?")
      .all(apiKeyId);
    return rows.map((r) => JSON.parse(r.data) as NodeRecord);
  }

  async setNodeOffline(nodeId: string): Promise<void> {
    if (!this.assertOpen()) return;
    const existing = await this.getNode(nodeId);
    if (!existing) return;
    existing.status = "offline";
    existing.lastSeenAt = Date.now();
    await this.upsertNode(existing);
  }

  async upsertSandbox(record: SandboxRecord): Promise<void> {
    if (!this.assertOpen()) return;
    this.db
      .query("INSERT OR REPLACE INTO sandboxes (sandbox_id, api_key_id, data) VALUES (?, ?, ?)")
      .run(record.sandboxId, record.apiKeyId, JSON.stringify(record));
  }

  async getSandbox(sandboxId: string): Promise<SandboxRecord | undefined> {
    if (!this.assertOpen()) return undefined;
    const row = this.db
      .query<{ data: string }, [string]>("SELECT data FROM sandboxes WHERE sandbox_id = ?")
      .get(sandboxId);
    return row ? (JSON.parse(row.data) as SandboxRecord) : undefined;
  }

  async listSandboxes(): Promise<SandboxRecord[]> {
    if (!this.assertOpen()) return [];
    const rows = this.db.query<{ data: string }, []>("SELECT data FROM sandboxes").all();
    return rows.map((r) => JSON.parse(r.data) as SandboxRecord);
  }

  async listSandboxesByApiKey(apiKeyId: string): Promise<SandboxRecord[]> {
    if (!this.assertOpen()) return [];
    const rows = this.db
      .query<{ data: string }, [string]>("SELECT data FROM sandboxes WHERE api_key_id = ?")
      .all(apiKeyId);
    return rows.map((r) => JSON.parse(r.data) as SandboxRecord);
  }

  async deleteSandbox(sandboxId: string): Promise<void> {
    if (!this.assertOpen()) return;
    this.db.query("DELETE FROM sandboxes WHERE sandbox_id = ?").run(sandboxId);
  }
}
