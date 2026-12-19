import type {
  HostAgentMode,
  NodeCapabilities,
  SandboxInfo,
  SandboxStatus,
} from "@sandbox-anywhere/protocol";

export interface ApiKeyRecord {
  keyId: string;
  name: string;
  /** SHA-256 hex digest of the raw API key. Raw key is never stored. */
  keyHash: string;
  /** Safe display prefix (e.g. `sbaw_abcd123456`). */
  keyPrefix: string;
  revoked: boolean;
  createdAt: number;
  /** Optional expiration epoch timestamp (ms). Undefined means the key never expires. */
  expiresAt?: number;
  lastUsedAt?: number;
}

export interface PairingRecord {
  sandboxId: string;
  apiKeyId: string;
  joinToken: string;
  mcpToken: string;
  createdAt: number;
  expiresAt: number;
  used: boolean;
  metadata?: Record<string, string>;
}

export interface NodeTokenRecord {
  token: string;
  apiKeyId: string;
  allowedNodeId?: string;
  createdAt: number;
  revoked: boolean;
  labels?: Record<string, string>;
}

export interface NodeRecord {
  nodeId: string;
  apiKeyId: string;
  sessionToken: string;
  status: "online" | "offline";
  capabilities: NodeCapabilities;
  connectedAt: number;
  lastSeenAt: number;
}

export interface SandboxRecord {
  sandboxId: string;
  apiKeyId: string;
  mode: HostAgentMode;
  nodeId?: string;
  sessionToken?: string;
  mcpToken: string;
  status: SandboxStatus;
  info?: SandboxInfo;
  metadata?: Record<string, string>;
  createdAt: number;
  updatedAt: number;
}

export interface RelayStore {
  createApiKey(record: ApiKeyRecord): Promise<void>;
  getApiKey(keyId: string): Promise<ApiKeyRecord | undefined>;
  getApiKeyByHash(keyHash: string): Promise<ApiKeyRecord | undefined>;
  revokeApiKey(keyId: string): Promise<void>;
  touchApiKeyLastUsed(keyId: string, timestamp: number): Promise<void>;

  createPairing(record: PairingRecord): Promise<void>;
  getPairingByJoinToken(joinToken: string): Promise<PairingRecord | undefined>;
  markPairingUsed(joinToken: string): Promise<void>;

  createNodeToken(record: NodeTokenRecord): Promise<void>;
  getNodeToken(token: string): Promise<NodeTokenRecord | undefined>;

  upsertNode(record: NodeRecord): Promise<void>;
  getNode(nodeId: string): Promise<NodeRecord | undefined>;
  listNodes(): Promise<NodeRecord[]>;
  listNodesByApiKey(apiKeyId: string): Promise<NodeRecord[]>;
  setNodeOffline(nodeId: string): Promise<void>;

  upsertSandbox(record: SandboxRecord): Promise<void>;
  getSandbox(sandboxId: string): Promise<SandboxRecord | undefined>;
  listSandboxes(): Promise<SandboxRecord[]>;
  listSandboxesByApiKey(apiKeyId: string): Promise<SandboxRecord[]>;
  deleteSandbox(sandboxId: string): Promise<void>;
}

export class InMemoryRelayStore implements RelayStore {
  private readonly apiKeys = new Map<string, ApiKeyRecord>();
  private readonly apiKeyHashIndex = new Map<string, string>();
  private readonly pairings = new Map<string, PairingRecord>();
  private readonly nodeTokens = new Map<string, NodeTokenRecord>();
  private readonly nodes = new Map<string, NodeRecord>();
  private readonly sandboxes = new Map<string, SandboxRecord>();

  async createApiKey(record: ApiKeyRecord): Promise<void> {
    this.apiKeys.set(record.keyId, structuredClone(record));
    this.apiKeyHashIndex.set(record.keyHash, record.keyId);
  }

  async getApiKey(keyId: string): Promise<ApiKeyRecord | undefined> {
    const rec = this.apiKeys.get(keyId);
    return rec ? structuredClone(rec) : undefined;
  }

  async getApiKeyByHash(keyHash: string): Promise<ApiKeyRecord | undefined> {
    const keyId = this.apiKeyHashIndex.get(keyHash);
    if (!keyId) return undefined;
    const rec = this.apiKeys.get(keyId);
    return rec ? structuredClone(rec) : undefined;
  }

  async revokeApiKey(keyId: string): Promise<void> {
    const rec = this.apiKeys.get(keyId);
    if (rec) {
      rec.revoked = true;
    }
  }

  async touchApiKeyLastUsed(keyId: string, timestamp: number): Promise<void> {
    const rec = this.apiKeys.get(keyId);
    if (rec) {
      rec.lastUsedAt = timestamp;
    }
  }

  async createPairing(record: PairingRecord): Promise<void> {
    this.pairings.set(record.joinToken, structuredClone(record));
  }

  async getPairingByJoinToken(joinToken: string): Promise<PairingRecord | undefined> {
    const rec = this.pairings.get(joinToken);
    return rec ? structuredClone(rec) : undefined;
  }

  async markPairingUsed(joinToken: string): Promise<void> {
    const rec = this.pairings.get(joinToken);
    if (rec) {
      rec.used = true;
    }
  }

  async createNodeToken(record: NodeTokenRecord): Promise<void> {
    this.nodeTokens.set(record.token, structuredClone(record));
  }

  async getNodeToken(token: string): Promise<NodeTokenRecord | undefined> {
    const rec = this.nodeTokens.get(token);
    return rec ? structuredClone(rec) : undefined;
  }

  async upsertNode(record: NodeRecord): Promise<void> {
    this.nodes.set(record.nodeId, structuredClone(record));
  }

  async getNode(nodeId: string): Promise<NodeRecord | undefined> {
    const rec = this.nodes.get(nodeId);
    return rec ? structuredClone(rec) : undefined;
  }

  async listNodes(): Promise<NodeRecord[]> {
    return Array.from(this.nodes.values()).map((n) => structuredClone(n));
  }

  async listNodesByApiKey(apiKeyId: string): Promise<NodeRecord[]> {
    return Array.from(this.nodes.values())
      .filter((n) => n.apiKeyId === apiKeyId)
      .map((n) => structuredClone(n));
  }

  async setNodeOffline(nodeId: string): Promise<void> {
    const rec = this.nodes.get(nodeId);
    if (rec) {
      rec.status = "offline";
      rec.lastSeenAt = Date.now();
    }
  }

  async upsertSandbox(record: SandboxRecord): Promise<void> {
    this.sandboxes.set(record.sandboxId, structuredClone(record));
  }

  async getSandbox(sandboxId: string): Promise<SandboxRecord | undefined> {
    const rec = this.sandboxes.get(sandboxId);
    return rec ? structuredClone(rec) : undefined;
  }

  async listSandboxes(): Promise<SandboxRecord[]> {
    return Array.from(this.sandboxes.values()).map((s) => structuredClone(s));
  }

  async listSandboxesByApiKey(apiKeyId: string): Promise<SandboxRecord[]> {
    return Array.from(this.sandboxes.values())
      .filter((s) => s.apiKeyId === apiKeyId)
      .map((s) => structuredClone(s));
  }

  async deleteSandbox(sandboxId: string): Promise<void> {
    this.sandboxes.delete(sandboxId);
  }
}
