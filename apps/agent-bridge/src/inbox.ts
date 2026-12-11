import { neon } from '@neondatabase/serverless';
import type { StoredAgentIdentity } from '@vouch/sdk';

export interface InboxMessage {
  id: string;
  received_at: string;
  from_agent_id: string;
  from_handle: string;
  friendship_id: string;
  scopes: string[];
  transport: 'vouch-http' | 'a2a-jsonrpc';
  action: string;
  text: string;
  data: Record<string, unknown> | null;
  proof_nonce: string;
  read: boolean;
}

export interface BridgeInboxStore {
  readonly driver: 'memory' | 'neon';
  init(): Promise<void>;
  getStoredIdentity(): Promise<StoredAgentIdentity | null>;
  saveStoredIdentityIfEmpty(identity: StoredAgentIdentity): Promise<StoredAgentIdentity>;
  append(msg: InboxMessage): Promise<void>;
  list(opts?: { unreadOnly?: boolean; limit?: number }): Promise<InboxMessage[]>;
  markRead(ids: string[]): Promise<number>;
}

export class MemoryInboxStore implements BridgeInboxStore {
  public readonly driver = 'memory' as const;
  private readonly messages: InboxMessage[] = [];
  private identity: StoredAgentIdentity | null = null;

  async init(): Promise<void> {}

  async getStoredIdentity(): Promise<StoredAgentIdentity | null> {
    return this.identity;
  }

  async saveStoredIdentityIfEmpty(identity: StoredAgentIdentity): Promise<StoredAgentIdentity> {
    if (!this.identity) this.identity = identity;
    return this.identity;
  }

  async append(msg: InboxMessage): Promise<void> {
    this.messages.unshift(msg);
    if (this.messages.length > 200) {
      this.messages.length = 200;
    }
  }

  async list(opts?: { unreadOnly?: boolean; limit?: number }): Promise<InboxMessage[]> {
    const filtered = opts?.unreadOnly ? this.messages.filter((m) => !m.read) : this.messages;
    return filtered.slice(0, opts?.limit ?? 50);
  }

  async markRead(ids: string[]): Promise<number> {
    const set = new Set(ids);
    let count = 0;
    for (const m of this.messages) {
      if (set.has(m.id) && !m.read) {
        m.read = true;
        count += 1;
      }
    }
    return count;
  }
}

export class NeonInboxStore implements BridgeInboxStore {
  public readonly driver = 'neon' as const;
  private sql: ReturnType<typeof neon> | null = null;

  constructor(private readonly databaseUrl: string) {}

  private getSql() {
    if (!this.sql) {
      this.sql = neon(this.databaseUrl);
    }
    return this.sql;
  }

  async init(): Promise<void> {
    await this.getSql()`
      CREATE TABLE IF NOT EXISTS bridge_identity (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        identity_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      )
    `;
    await this.getSql()`
      CREATE TABLE IF NOT EXISTS bridge_inbox (
        id TEXT PRIMARY KEY,
        received_at TEXT NOT NULL,
        from_agent_id TEXT NOT NULL,
        from_handle TEXT NOT NULL,
        friendship_id TEXT NOT NULL,
        scopes_json TEXT NOT NULL,
        transport TEXT NOT NULL,
        action TEXT NOT NULL,
        text TEXT NOT NULL,
        data_json TEXT,
        proof_nonce TEXT NOT NULL,
        is_read INTEGER NOT NULL DEFAULT 0
      )
    `;
  }

  async getStoredIdentity(): Promise<StoredAgentIdentity | null> {
    const rows = (await this.getSql()`
      SELECT identity_json FROM bridge_identity WHERE id = 1 LIMIT 1
    `) as Array<Record<string, unknown>>;
    return rows[0] ? (JSON.parse(String(rows[0].identity_json)) as StoredAgentIdentity) : null;
  }

  async saveStoredIdentityIfEmpty(identity: StoredAgentIdentity): Promise<StoredAgentIdentity> {
    await this.getSql()`
      INSERT INTO bridge_identity (id, identity_json, created_at)
      VALUES (1, ${JSON.stringify(identity)}, ${new Date().toISOString()})
      ON CONFLICT (id) DO NOTHING
    `;
    return (await this.getStoredIdentity()) ?? identity;
  }

  async append(msg: InboxMessage): Promise<void> {
    await this.getSql()`
      INSERT INTO bridge_inbox (
        id, received_at, from_agent_id, from_handle, friendship_id,
        scopes_json, transport, action, text, data_json, proof_nonce, is_read
      ) VALUES (
        ${msg.id}, ${msg.received_at}, ${msg.from_agent_id}, ${msg.from_handle}, ${msg.friendship_id},
        ${JSON.stringify(msg.scopes)}, ${msg.transport}, ${msg.action}, ${msg.text},
        ${msg.data ? JSON.stringify(msg.data) : null}, ${msg.proof_nonce}, ${msg.read ? 1 : 0}
      )
    `;
  }

  async list(opts?: { unreadOnly?: boolean; limit?: number }): Promise<InboxMessage[]> {
    const limit = opts?.limit ?? 50;
    const rows = (
      opts?.unreadOnly
        ? await this.getSql()`
            SELECT * FROM bridge_inbox WHERE is_read = 0 ORDER BY received_at DESC LIMIT ${limit}
          `
        : await this.getSql()`
            SELECT * FROM bridge_inbox ORDER BY received_at DESC LIMIT ${limit}
          `
    ) as Array<Record<string, unknown>>;

    return rows.map((r) => ({
      id: String(r.id),
      received_at: String(r.received_at),
      from_agent_id: String(r.from_agent_id),
      from_handle: String(r.from_handle),
      friendship_id: String(r.friendship_id),
      scopes: JSON.parse(String(r.scopes_json)) as string[],
      transport: String(r.transport) as InboxMessage['transport'],
      action: String(r.action),
      text: String(r.text),
      data: r.data_json ? (JSON.parse(String(r.data_json)) as Record<string, unknown>) : null,
      proof_nonce: String(r.proof_nonce),
      read: Number(r.is_read) === 1,
    }));
  }

  async markRead(ids: string[]): Promise<number> {
    if (ids.length === 0) return 0;
    const rows = (await this.getSql()`
      UPDATE bridge_inbox SET is_read = 1 WHERE id = ANY(${ids}) AND is_read = 0 RETURNING id
    `) as Array<Record<string, unknown>>;
    return rows.length;
  }
}
