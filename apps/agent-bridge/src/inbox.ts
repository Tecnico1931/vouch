import { neon } from '@neondatabase/serverless';
import type { StoredAgentIdentity } from '@vouch/sdk';

export interface InboxMessage {
  id: string;
  /**
   * Caller-supplied idempotency key (payload.message_id) when it differs from
   * `id` — e.g. the same client id arrived from a different sender, so the
   * bridge minted its own inbox id instead of dropping the message.
   */
  client_message_id?: string | null;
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
  /** ISO timestamp of the first local mark-read (B4). Null while unread. */
  read_at?: string | null;
}

export interface AppendInboxResult {
  /** True when a message with this id was already stored; nothing was added. */
  duplicate: boolean;
  /** The stored message (the original on duplicate). */
  message: InboxMessage;
}

export type OutboxStatus = 'pending' | 'sent' | 'dead';

/**
 * A queued outbound direct message (B5). `message_id` is the idempotency key
 * end-to-end: it is sent in the payload (and via SDK opts) on every attempt,
 * so a peer that already received an earlier attempt dedupes the retry.
 */
export interface OutboxEntry {
  id: string;
  message_id: string;
  peer: string;
  action: string;
  text: string;
  /** Exact payload handed to client.sendDirect (replayed verbatim on retry). */
  payload: Record<string, unknown>;
  a2a: boolean;
  validator_url: string | null;
  status: OutboxStatus;
  attempts: number;
  max_attempts: number;
  /** ISO timestamp; due for (re)processing at/after this time. */
  next_attempt_at: string;
  last_error: { code: string; hint?: string; status?: number | null } | null;
  created_at: string;
  updated_at: string;
  sent_at: string | null;
}

/** A webhook delivery that exhausted retries (B1). Body kept for inspection/replay. */
export interface WebhookDeadLetter {
  event_id: string;
  event_type: string;
  url: string;
  body: string;
  attempts: number;
  last_error: string | null;
  created_at: string;
}

export interface BridgeStoreStats {
  unread_count: number;
  outbox_pending: number;
  outbox_dead: number;
  webhook_dead_letters: number;
}

export interface BridgeInboxStore {
  readonly driver: 'memory' | 'neon';
  init(): Promise<void>;
  getStoredIdentity(): Promise<StoredAgentIdentity | null>;
  saveStoredIdentityIfEmpty(identity: StoredAgentIdentity): Promise<StoredAgentIdentity>;
  /**
   * Idempotent append (C1): if a message with `msg.id` already exists the
   * original is returned with `duplicate: true` and nothing is stored.
   */
  append(msg: InboxMessage): Promise<AppendInboxResult>;
  list(opts?: { unreadOnly?: boolean; limit?: number }): Promise<InboxMessage[]>;
  markRead(ids: string[]): Promise<number>;
  /** Enqueue an outbound message; deduped on `message_id` (idempotency key). */
  enqueueOutbox(entry: OutboxEntry): Promise<{ duplicate: boolean; entry: OutboxEntry }>;
  /** Upsert a (mutated) outbox entry after a processing attempt. */
  saveOutbox(entry: OutboxEntry): Promise<void>;
  listOutbox(opts?: { status?: OutboxStatus; limit?: number }): Promise<OutboxEntry[]>;
  addWebhookDeadLetter(dl: WebhookDeadLetter): Promise<void>;
  listWebhookDeadLetters(limit?: number): Promise<WebhookDeadLetter[]>;
  stats(): Promise<BridgeStoreStats>;
}

const MEMORY_INBOX_CAP = 200;
const MEMORY_OUTBOX_CAP = 500;
const MEMORY_DEAD_LETTER_CAP = 200;

function copyMessage(m: InboxMessage): InboxMessage {
  return { ...m, scopes: [...m.scopes], read_at: m.read_at ?? null, client_message_id: m.client_message_id ?? null };
}

function copyOutbox(e: OutboxEntry): OutboxEntry {
  return { ...e, payload: { ...e.payload }, last_error: e.last_error ? { ...e.last_error } : null };
}

export class MemoryInboxStore implements BridgeInboxStore {
  public readonly driver = 'memory' as const;
  private readonly messages: InboxMessage[] = [];
  private readonly outbox: OutboxEntry[] = [];
  private readonly webhookDeadLetters: WebhookDeadLetter[] = [];
  private identity: StoredAgentIdentity | null = null;

  async init(): Promise<void> {}

  async getStoredIdentity(): Promise<StoredAgentIdentity | null> {
    return this.identity;
  }

  async saveStoredIdentityIfEmpty(identity: StoredAgentIdentity): Promise<StoredAgentIdentity> {
    if (!this.identity) this.identity = identity;
    return this.identity;
  }

  async append(msg: InboxMessage): Promise<AppendInboxResult> {
    const existing = this.messages.find((m) => m.id === msg.id);
    if (existing) return { duplicate: true, message: copyMessage(existing) };
    const stored = copyMessage(msg);
    this.messages.unshift(stored);
    // NOTE: the cap evicts the oldest messages, so dedupe memory is bounded
    // in memory mode (Neon keeps the unique constraint indefinitely).
    if (this.messages.length > MEMORY_INBOX_CAP) {
      this.messages.length = MEMORY_INBOX_CAP;
    }
    return { duplicate: false, message: copyMessage(stored) };
  }

  async list(opts?: { unreadOnly?: boolean; limit?: number }): Promise<InboxMessage[]> {
    const filtered = opts?.unreadOnly ? this.messages.filter((m) => !m.read) : this.messages;
    return filtered.slice(0, opts?.limit ?? 50).map(copyMessage);
  }

  async markRead(ids: string[]): Promise<number> {
    const set = new Set(ids);
    const now = new Date().toISOString();
    let count = 0;
    for (const m of this.messages) {
      if (set.has(m.id) && !m.read) {
        m.read = true;
        m.read_at = now;
        count += 1;
      }
    }
    return count;
  }

  async enqueueOutbox(entry: OutboxEntry): Promise<{ duplicate: boolean; entry: OutboxEntry }> {
    const existing = this.outbox.find((e) => e.message_id === entry.message_id);
    if (existing) return { duplicate: true, entry: copyOutbox(existing) };
    this.outbox.unshift(copyOutbox(entry));
    if (this.outbox.length > MEMORY_OUTBOX_CAP) this.outbox.length = MEMORY_OUTBOX_CAP;
    return { duplicate: false, entry: copyOutbox(entry) };
  }

  async saveOutbox(entry: OutboxEntry): Promise<void> {
    const idx = this.outbox.findIndex((e) => e.id === entry.id);
    if (idx >= 0) this.outbox[idx] = copyOutbox(entry);
    else this.outbox.unshift(copyOutbox(entry));
  }

  async listOutbox(opts?: { status?: OutboxStatus; limit?: number }): Promise<OutboxEntry[]> {
    const filtered = opts?.status ? this.outbox.filter((e) => e.status === opts.status) : this.outbox;
    return filtered.slice(0, opts?.limit ?? 50).map(copyOutbox);
  }

  async addWebhookDeadLetter(dl: WebhookDeadLetter): Promise<void> {
    if (this.webhookDeadLetters.some((d) => d.event_id === dl.event_id)) return;
    this.webhookDeadLetters.unshift({ ...dl });
    if (this.webhookDeadLetters.length > MEMORY_DEAD_LETTER_CAP) {
      this.webhookDeadLetters.length = MEMORY_DEAD_LETTER_CAP;
    }
  }

  async listWebhookDeadLetters(limit = 50): Promise<WebhookDeadLetter[]> {
    return this.webhookDeadLetters.slice(0, limit).map((d) => ({ ...d }));
  }

  async stats(): Promise<BridgeStoreStats> {
    return {
      unread_count: this.messages.filter((m) => !m.read).length,
      outbox_pending: this.outbox.filter((e) => e.status === 'pending').length,
      outbox_dead: this.outbox.filter((e) => e.status === 'dead').length,
      webhook_dead_letters: this.webhookDeadLetters.length,
    };
  }
}

function rowToMessage(r: Record<string, unknown>): InboxMessage {
  return {
    id: String(r.id),
    client_message_id: r.client_message_id == null ? null : String(r.client_message_id),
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
    read_at: r.read_at == null ? null : String(r.read_at),
  };
}

function rowToOutbox(r: Record<string, unknown>): OutboxEntry {
  return {
    id: String(r.id),
    message_id: String(r.message_id),
    peer: String(r.peer),
    action: String(r.action),
    text: String(r.text),
    payload: JSON.parse(String(r.payload_json)) as Record<string, unknown>,
    a2a: Number(r.a2a) === 1,
    validator_url: r.validator_url == null ? null : String(r.validator_url),
    status: String(r.status) as OutboxStatus,
    attempts: Number(r.attempts),
    max_attempts: Number(r.max_attempts),
    next_attempt_at: String(r.next_attempt_at),
    last_error: r.last_error_json
      ? (JSON.parse(String(r.last_error_json)) as OutboxEntry['last_error'])
      : null,
    created_at: String(r.created_at),
    updated_at: String(r.updated_at),
    sent_at: r.sent_at == null ? null : String(r.sent_at),
  };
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
    const sql = this.getSql();
    await sql`
      CREATE TABLE IF NOT EXISTS bridge_identity (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        identity_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      )
    `;
    await sql`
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
        is_read INTEGER NOT NULL DEFAULT 0,
        read_at TEXT,
        client_message_id TEXT
      )
    `;
    // Migrations for bridges created before read_at / client_message_id.
    await sql`ALTER TABLE bridge_inbox ADD COLUMN IF NOT EXISTS read_at TEXT`;
    await sql`ALTER TABLE bridge_inbox ADD COLUMN IF NOT EXISTS client_message_id TEXT`;
    await sql`
      CREATE TABLE IF NOT EXISTS bridge_outbox (
        id TEXT PRIMARY KEY,
        message_id TEXT NOT NULL UNIQUE,
        peer TEXT NOT NULL,
        action TEXT NOT NULL,
        text TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        a2a INTEGER NOT NULL DEFAULT 0,
        validator_url TEXT,
        status TEXT NOT NULL DEFAULT 'pending',
        attempts INTEGER NOT NULL DEFAULT 0,
        max_attempts INTEGER NOT NULL DEFAULT 8,
        next_attempt_at TEXT NOT NULL,
        last_error_json TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        sent_at TEXT
      )
    `;
    await sql`
      CREATE TABLE IF NOT EXISTS bridge_webhook_dead_letters (
        event_id TEXT PRIMARY KEY,
        event_type TEXT NOT NULL,
        url TEXT NOT NULL,
        body TEXT NOT NULL,
        attempts INTEGER NOT NULL,
        last_error TEXT,
        created_at TEXT NOT NULL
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

  async append(msg: InboxMessage): Promise<AppendInboxResult> {
    const rows = (await this.getSql()`
      INSERT INTO bridge_inbox (
        id, received_at, from_agent_id, from_handle, friendship_id,
        scopes_json, transport, action, text, data_json, proof_nonce, is_read,
        read_at, client_message_id
      ) VALUES (
        ${msg.id}, ${msg.received_at}, ${msg.from_agent_id}, ${msg.from_handle}, ${msg.friendship_id},
        ${JSON.stringify(msg.scopes)}, ${msg.transport}, ${msg.action}, ${msg.text},
        ${msg.data ? JSON.stringify(msg.data) : null}, ${msg.proof_nonce}, ${msg.read ? 1 : 0},
        ${msg.read_at ?? null}, ${msg.client_message_id ?? null}
      )
      ON CONFLICT (id) DO NOTHING
      RETURNING id
    `) as Array<Record<string, unknown>>;
    if (rows.length > 0) return { duplicate: false, message: copyMessage(msg) };
    const existing = (await this.getSql()`
      SELECT * FROM bridge_inbox WHERE id = ${msg.id} LIMIT 1
    `) as Array<Record<string, unknown>>;
    return {
      duplicate: true,
      message: existing[0] ? rowToMessage(existing[0]) : copyMessage(msg),
    };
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
    return rows.map(rowToMessage);
  }

  async markRead(ids: string[]): Promise<number> {
    if (ids.length === 0) return 0;
    const rows = (await this.getSql()`
      UPDATE bridge_inbox
      SET is_read = 1, read_at = COALESCE(read_at, ${new Date().toISOString()})
      WHERE id = ANY(${ids}) AND is_read = 0
      RETURNING id
    `) as Array<Record<string, unknown>>;
    return rows.length;
  }

  async enqueueOutbox(entry: OutboxEntry): Promise<{ duplicate: boolean; entry: OutboxEntry }> {
    const rows = (await this.getSql()`
      INSERT INTO bridge_outbox (
        id, message_id, peer, action, text, payload_json, a2a, validator_url,
        status, attempts, max_attempts, next_attempt_at, last_error_json,
        created_at, updated_at, sent_at
      ) VALUES (
        ${entry.id}, ${entry.message_id}, ${entry.peer}, ${entry.action}, ${entry.text},
        ${JSON.stringify(entry.payload)}, ${entry.a2a ? 1 : 0}, ${entry.validator_url},
        ${entry.status}, ${entry.attempts}, ${entry.max_attempts}, ${entry.next_attempt_at},
        ${entry.last_error ? JSON.stringify(entry.last_error) : null},
        ${entry.created_at}, ${entry.updated_at}, ${entry.sent_at}
      )
      ON CONFLICT (message_id) DO NOTHING
      RETURNING id
    `) as Array<Record<string, unknown>>;
    if (rows.length > 0) return { duplicate: false, entry: copyOutbox(entry) };
    const existing = (await this.getSql()`
      SELECT * FROM bridge_outbox WHERE message_id = ${entry.message_id} LIMIT 1
    `) as Array<Record<string, unknown>>;
    return {
      duplicate: true,
      entry: existing[0] ? rowToOutbox(existing[0]) : copyOutbox(entry),
    };
  }

  async saveOutbox(entry: OutboxEntry): Promise<void> {
    await this.getSql()`
      INSERT INTO bridge_outbox (
        id, message_id, peer, action, text, payload_json, a2a, validator_url,
        status, attempts, max_attempts, next_attempt_at, last_error_json,
        created_at, updated_at, sent_at
      ) VALUES (
        ${entry.id}, ${entry.message_id}, ${entry.peer}, ${entry.action}, ${entry.text},
        ${JSON.stringify(entry.payload)}, ${entry.a2a ? 1 : 0}, ${entry.validator_url},
        ${entry.status}, ${entry.attempts}, ${entry.max_attempts}, ${entry.next_attempt_at},
        ${entry.last_error ? JSON.stringify(entry.last_error) : null},
        ${entry.created_at}, ${entry.updated_at}, ${entry.sent_at}
      )
      ON CONFLICT (id) DO UPDATE SET
        status = EXCLUDED.status,
        attempts = EXCLUDED.attempts,
        max_attempts = EXCLUDED.max_attempts,
        next_attempt_at = EXCLUDED.next_attempt_at,
        last_error_json = EXCLUDED.last_error_json,
        updated_at = EXCLUDED.updated_at,
        sent_at = EXCLUDED.sent_at
    `;
  }

  async listOutbox(opts?: { status?: OutboxStatus; limit?: number }): Promise<OutboxEntry[]> {
    const limit = opts?.limit ?? 50;
    const rows = (
      opts?.status
        ? await this.getSql()`
            SELECT * FROM bridge_outbox WHERE status = ${opts.status}
            ORDER BY created_at DESC LIMIT ${limit}
          `
        : await this.getSql()`
            SELECT * FROM bridge_outbox ORDER BY created_at DESC LIMIT ${limit}
          `
    ) as Array<Record<string, unknown>>;
    return rows.map(rowToOutbox);
  }

  async addWebhookDeadLetter(dl: WebhookDeadLetter): Promise<void> {
    await this.getSql()`
      INSERT INTO bridge_webhook_dead_letters (event_id, event_type, url, body, attempts, last_error, created_at)
      VALUES (${dl.event_id}, ${dl.event_type}, ${dl.url}, ${dl.body}, ${dl.attempts}, ${dl.last_error}, ${dl.created_at})
      ON CONFLICT (event_id) DO NOTHING
    `;
  }

  async listWebhookDeadLetters(limit = 50): Promise<WebhookDeadLetter[]> {
    const rows = (await this.getSql()`
      SELECT * FROM bridge_webhook_dead_letters ORDER BY created_at DESC LIMIT ${limit}
    `) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      event_id: String(r.event_id),
      event_type: String(r.event_type),
      url: String(r.url),
      body: String(r.body),
      attempts: Number(r.attempts),
      last_error: r.last_error == null ? null : String(r.last_error),
      created_at: String(r.created_at),
    }));
  }

  async stats(): Promise<BridgeStoreStats> {
    const rows = (await this.getSql()`
      SELECT
        (SELECT COUNT(*) FROM bridge_inbox WHERE is_read = 0) AS unread_count,
        (SELECT COUNT(*) FROM bridge_outbox WHERE status = 'pending') AS outbox_pending,
        (SELECT COUNT(*) FROM bridge_outbox WHERE status = 'dead') AS outbox_dead,
        (SELECT COUNT(*) FROM bridge_webhook_dead_letters) AS webhook_dead_letters
    `) as Array<Record<string, unknown>>;
    const r = rows[0] ?? {};
    return {
      unread_count: Number(r.unread_count ?? 0),
      outbox_pending: Number(r.outbox_pending ?? 0),
      outbox_dead: Number(r.outbox_dead ?? 0),
      webhook_dead_letters: Number(r.webhook_dead_letters ?? 0),
    };
  }
}
