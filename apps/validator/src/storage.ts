import type { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { neon } from '@neondatabase/serverless';
import {
  generateAgentKeyPair,
  type Ed25519PrivateJwk,
  type Ed25519PublicJwk,
} from '@vouch/protocol';
import type {
  AgentRow,
  AuditEventRow,
  BlindMailboxRow,
  CircleMemberRow,
  CircleRow,
  FederatedValidatorRow,
  FriendCodeRow,
  FriendshipRow,
  HostedMcpAgentRow,
  OAuthClientRow,
  OAuthCodeRow,
  OwnerPasskeyRow,
  OwnerRow,
  ValidatorSigningKey,
} from './db.js';

export interface ValidatorStore {
  readonly driver: 'sqlite' | 'neon';
  init(): Promise<void>;
  close(): void;

  ensureSigningKey(envPrivateJwk?: string): Promise<ValidatorSigningKey>;
  consumeNonce(nonce: string, ttlSeconds: number, nowSeconds: number): Promise<boolean>;

  // Owners
  getOwnerById(id: string): Promise<OwnerRow | undefined>;
  getOwnerByTokenHash(tokenHash: string): Promise<OwnerRow | undefined>;
  getOwnerByUsername(username: string): Promise<OwnerRow | undefined>;
  createOwner(row: OwnerRow): Promise<void>;
  updateOwnerTokenHash(ownerId: string, tokenHash: string): Promise<void>;

  // Owner WebAuthn Passkeys
  insertOwnerPasskey(row: OwnerPasskeyRow): Promise<void>;
  listOwnerPasskeys(ownerId: string): Promise<OwnerPasskeyRow[]>;
  getOwnerPasskeyByCredentialId(credentialId: string): Promise<OwnerPasskeyRow | undefined>;
  updateOwnerPasskeyCounter(credentialId: string, counter: number, lastUsedAt: number): Promise<void>;
  deleteOwnerPasskey(credentialId: string, ownerId: string): Promise<boolean>;

  // Agents
  getAgentById(id: string): Promise<AgentRow | undefined>;
  getAgentByHandle(handle: string): Promise<AgentRow | undefined>;
  listAgentsByOwner(ownerId: string): Promise<AgentRow[]>;
  insertAgent(row: AgentRow): Promise<void>;
  updateAgentEndpoint(params: {
    id: string;
    endpoint_url: string;
    agent_card_url: string;
    endpoint_record_jwt: string | null;
    endpoint_seq: number;
    transports_json: string;
    updated_at: number;
  }): Promise<void>;
  updateAgentVerifiedDomain(agentId: string, domain: string | null, updatedAt: number): Promise<void>;
  updateAgentProfile(
    agentId: string,
    params: { handle: string; display_name: string; updated_at: number }
  ): Promise<void>;
  deleteAgent(id: string): Promise<void>;
  /** Presence (B4): record agent activity (epoch seconds). */
  updateAgentLastSeen(agentId: string, ts: number): Promise<void>;
  /** Push webhook (B3): url/secret already validated/encrypted by caller; null clears. */
  setAgentPushWebhook(agentId: string, url: string | null, secret: string | null): Promise<void>;

  // Friend Codes
  getFriendCode(code: string): Promise<FriendCodeRow | undefined>;
  listFriendCodesByAgentIds(agentIds: string[]): Promise<FriendCodeRow[]>;
  insertFriendCode(row: FriendCodeRow): Promise<void>;
  incrementFriendCodeUses(code: string): Promise<void>;

  // Friendships
  getFriendshipById(id: string): Promise<FriendshipRow | undefined>;
  findOpenFriendshipBetween(agentAId: string, agentBId: string): Promise<FriendshipRow | undefined>;
  findActiveFriendshipBetween(agentAId: string, agentBId: string): Promise<FriendshipRow | undefined>;
  listFriendshipsForAgentIds(agentIds: string[]): Promise<FriendshipRow[]>;
  listActiveFriendshipsForAgent(agentId: string): Promise<FriendshipRow[]>;
  listRevocationsSince(since: number): Promise<
    Array<{ rev_hash: string; status: 'active' | 'revoked'; rev_epoch: number; updated_at: number }>
  >;
  insertFriendship(row: FriendshipRow): Promise<void>;
  approveFriendship(id: string, scopesBToAJson: string, ts: number): Promise<void>;
  rejectFriendship(id: string, ts: number): Promise<void>;
  updateFriendshipScopes(
    id: string,
    side: 'a_to_b' | 'b_to_a',
    scopesJson: string,
    nextEpoch: number,
    ts: number
  ): Promise<void>;
  revokeFriendship(id: string, nextEpoch: number, revokedBy: string, ts: number): Promise<void>;

  // Audit
  insertAuditEvent(row: AuditEventRow): Promise<void>;
  listRecentAuditEvents(limit: number): Promise<AuditEventRow[]>;

  // Federation Seed Directory
  listFederatedValidators(): Promise<FederatedValidatorRow[]>;
  upsertFederatedValidator(row: FederatedValidatorRow): Promise<FederatedValidatorRow>;

  // Zero-Bridge Hosted MCP & E2EE Blind Mailbox
  upsertHostedMcpAgent(row: HostedMcpAgentRow): Promise<void>;
  getHostedMcpAgentById(agentId: string): Promise<HostedMcpAgentRow | undefined>;
  getHostedMcpAgentByTokenHash(tokenHash: string): Promise<HostedMcpAgentRow | undefined>;
  /**
   * Insert a mailbox row. Idempotent on (sender_agent_id, client_message_id) when the
   * client id is present (C1): a duplicate returns the existing row with duplicate=true
   * and inserts nothing.
   */
  insertBlindMailbox(row: BlindMailboxRow): Promise<{ row: BlindMailboxRow; duplicate: boolean }>;
  /**
   * Return all un-read (read_at IS NULL) rows for the recipient and stamp delivered_at
   * on first pull (B4). Rows are retained until ack or expiry, so a pull without a
   * subsequent ack re-returns delivered-but-unacked rows (at-least-once).
   */
  pullBlindMailbox(recipientAgentId: string, nowSeconds: number): Promise<BlindMailboxRow[]>;
  /** Mark rows read (ack). Ids may be row ids or client_message_ids. Returns acked row ids. */
  ackBlindMailbox(recipientAgentId: string, ids: string[], nowSeconds: number): Promise<string[]>;
  /** Sender-only status lookup (B4). Ids may be row ids or client_message_ids. */
  getBlindMailboxForSender(senderAgentId: string, ids: string[]): Promise<BlindMailboxRow[]>;

  // MCP OAuth 2.1 (Sign in with Vouch)
  insertOAuthClient(row: OAuthClientRow): Promise<void>;
  getOAuthClient(clientId: string): Promise<OAuthClientRow | undefined>;
  insertOAuthCode(row: OAuthCodeRow): Promise<void>;
  consumeOAuthCode(code: string, nowSeconds: number): Promise<OAuthCodeRow | undefined>;

  // Cross-Vendor Friend Circles (Control-Plane Membership ONLY — Zero Message/Event Data!)
  createCircle(row: CircleRow): Promise<void>;
  getCircleById(circleId: string): Promise<CircleRow | undefined>;
  upsertCircleMember(row: CircleMemberRow): Promise<void>;
  getCircleMember(circleId: string, agentId: string): Promise<CircleMemberRow | undefined>;
  listCircleMembers(circleId: string): Promise<CircleMemberRow[]>;
  listCirclesForAgentIds(agentIds: string[]): Promise<CircleRow[]>;
}

// ============================================================================
// 1. Local SQLite Implementation (node:sqlite — zero-config dev & tests)
// ============================================================================

function normalizeSqliteAgent(row: AgentRow): AgentRow {
  return {
    ...row,
    verified_domain: row.verified_domain ?? null,
    last_seen_at: row.last_seen_at ?? null,
    push_webhook_url: row.push_webhook_url ?? null,
    push_webhook_secret: row.push_webhook_secret ?? null,
  };
}

function normalizeSqliteMailbox(row: BlindMailboxRow): BlindMailboxRow {
  return {
    ...row,
    client_message_id: row.client_message_id ?? null,
    delivered_at: row.delivered_at ?? null,
    read_at: row.read_at ?? null,
  };
}

export class SqliteValidatorStore implements ValidatorStore {
  public readonly driver = 'sqlite' as const;
  private dbInstance: DatabaseSync | null = null;

  constructor(private readonly dbPath: string) {}

  private get db(): DatabaseSync {
    if (!this.dbInstance) {
      throw new Error('SqliteValidatorStore not initialized. Call init() first.');
    }
    return this.dbInstance;
  }

  async init(): Promise<void> {
    if (this.dbPath !== ':memory:') {
      mkdirSync(dirname(this.dbPath), { recursive: true });
    }
    const { DatabaseSync: SqliteDatabaseSync } = await import('node:sqlite');
    this.dbInstance = new SqliteDatabaseSync(this.dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS validator_keys (
        kid TEXT PRIMARY KEY,
        public_jwk TEXT NOT NULL,
        private_jwk TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS used_nonces (
        nonce TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS owners (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS agents (
        id TEXT PRIMARY KEY,
        owner_id TEXT REFERENCES owners(id) ON DELETE CASCADE,
        is_external INTEGER NOT NULL DEFAULT 0,
        home_validator TEXT NOT NULL,
        handle TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        public_jwk TEXT NOT NULL,
        jkt TEXT NOT NULL UNIQUE,
        endpoint_url TEXT NOT NULL,
        agent_card_url TEXT,
        endpoint_record_jwt TEXT,
        endpoint_seq INTEGER NOT NULL DEFAULT 1,
        transports_json TEXT NOT NULL,
        verified_domain TEXT,
        last_seen_at INTEGER,
        push_webhook_url TEXT,
        push_webhook_secret TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS owner_passkeys (
        credential_id TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
        public_key_spki_b64 TEXT NOT NULL,
        algorithm INTEGER NOT NULL,
        counter INTEGER NOT NULL DEFAULT 0,
        label TEXT NOT NULL,
        transports_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        last_used_at INTEGER
      );

      CREATE INDEX IF NOT EXISTS idx_owner_passkeys_owner ON owner_passkeys(owner_id);

      CREATE TABLE IF NOT EXISTS friend_codes (
        code TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        default_scopes_json TEXT NOT NULL,
        auto_approve INTEGER NOT NULL DEFAULT 0,
        max_uses INTEGER NOT NULL DEFAULT 10,
        uses INTEGER NOT NULL DEFAULT 0,
        expires_at INTEGER,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS friendships (
        id TEXT PRIMARY KEY,
        rev_hash TEXT NOT NULL UNIQUE,
        agent_a_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        agent_b_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        initiated_by TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'rejected', 'revoked')),
        requested_scopes_json TEXT NOT NULL,
        scopes_a_to_b_json TEXT NOT NULL,
        scopes_b_to_a_json TEXT NOT NULL,
        rev_epoch INTEGER NOT NULL DEFAULT 1,
        intro_note TEXT,
        created_at INTEGER NOT NULL,
        approved_at INTEGER,
        revoked_at INTEGER,
        revoked_by TEXT,
        updated_at INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_friendships_pair ON friendships(agent_a_id, agent_b_id);
      CREATE INDEX IF NOT EXISTS idx_friendships_updated ON friendships(updated_at);

      CREATE TABLE IF NOT EXISTS audit_events (
        id TEXT PRIMARY KEY,
        event_type TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        friendship_id TEXT,
        metadata_json TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);

      CREATE TABLE IF NOT EXISTS federated_validators (
        issuer TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        jwks_uri TEXT NOT NULL,
        revocations_uri TEXT NOT NULL,
        last_seen_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS hosted_mcp_agents (
        agent_id TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
        mcp_token_hash TEXT NOT NULL UNIQUE,
        enc_public_jwk TEXT NOT NULL,
        enc_private_jwk TEXT,
        sig_private_jwk TEXT,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS blind_mailbox (
        id TEXT PRIMARY KEY,
        recipient_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        sender_agent_id TEXT NOT NULL,
        sender_handle TEXT NOT NULL,
        friendship_id TEXT NOT NULL,
        action TEXT NOT NULL,
        ciphertext_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        client_message_id TEXT,
        delivered_at INTEGER,
        read_at INTEGER
      );

      CREATE INDEX IF NOT EXISTS idx_mailbox_recipient ON blind_mailbox(recipient_agent_id, created_at);

      CREATE TABLE IF NOT EXISTS oauth_clients (
        client_id TEXT PRIMARY KEY,
        client_name TEXT NOT NULL,
        redirect_uris_json TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS oauth_codes (
        code TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        mcp_token TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS circles (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT,
        created_by_owner_id TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS circle_members (
        circle_id TEXT NOT NULL REFERENCES circles(id) ON DELETE CASCADE,
        agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
        status TEXT NOT NULL CHECK (status IN ('invited', 'active', 'left')),
        granted_scopes_json TEXT NOT NULL,
        invited_by TEXT,
        joined_at INTEGER,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (circle_id, agent_id)
      );

      DROP TABLE IF EXISTS circle_event_responses;
      DROP TABLE IF EXISTS circle_events;
      DROP TABLE IF EXISTS circle_messages;
    `);
    // Migration-safe column additions for pre-existing databases (batch1+2):
    // each ALTER is a no-op error when the column already exists.
    for (const ddl of [
      'ALTER TABLE agents ADD COLUMN verified_domain TEXT;',
      'ALTER TABLE agents ADD COLUMN last_seen_at INTEGER;',
      'ALTER TABLE agents ADD COLUMN push_webhook_url TEXT;',
      'ALTER TABLE agents ADD COLUMN push_webhook_secret TEXT;',
      'ALTER TABLE blind_mailbox ADD COLUMN client_message_id TEXT;',
      'ALTER TABLE blind_mailbox ADD COLUMN delivered_at INTEGER;',
      'ALTER TABLE blind_mailbox ADD COLUMN read_at INTEGER;',
    ]) {
      try {
        this.db.exec(ddl);
      } catch {
        // Column already exists on upgraded databases
      }
    }
    // C1 idempotency: one row per (sender, client_message_id); NULL client ids exempt.
    this.db.exec(
      'CREATE UNIQUE INDEX IF NOT EXISTS idx_mailbox_sender_client_msg ON blind_mailbox(sender_agent_id, client_message_id) WHERE client_message_id IS NOT NULL;'
    );
    this.db.exec(
      'CREATE INDEX IF NOT EXISTS idx_mailbox_sender ON blind_mailbox(sender_agent_id, created_at);'
    );
  }

  close(): void {
    this.dbInstance?.close();
    this.dbInstance = null;
  }

  async ensureSigningKey(envPrivateJwk?: string): Promise<ValidatorSigningKey> {
    if (envPrivateJwk) {
      const priv = JSON.parse(envPrivateJwk) as Ed25519PrivateJwk;
      const kid = priv.kid ?? 'vk_env';
      const pub: Ed25519PublicJwk = { kty: 'OKP', crv: 'Ed25519', x: priv.x, alg: 'EdDSA', use: 'sig', kid };
      return { kid, publicJwk: pub, privateJwk: { ...priv, kid } };
    }

    const existing = this.db
      .prepare('SELECT kid, public_jwk, private_jwk FROM validator_keys WHERE active = 1 LIMIT 1')
      .get() as unknown as { kid: string; public_jwk: string; private_jwk: string } | undefined;

    if (existing) {
      return {
        kid: existing.kid,
        publicJwk: JSON.parse(existing.public_jwk) as Ed25519PublicJwk,
        privateJwk: JSON.parse(existing.private_jwk) as Ed25519PrivateJwk,
      };
    }

    const generated = await generateAgentKeyPair();
    const kid = `vk_${generated.jkt.slice(0, 16)}`;
    const publicJwk: Ed25519PublicJwk = { ...generated.publicJwk, kid };
    const privateJwk: Ed25519PrivateJwk = { ...generated.privateJwk, kid };

    this.db
      .prepare(
        'INSERT OR IGNORE INTO validator_keys (kid, public_jwk, private_jwk, active, created_at) VALUES (?, ?, ?, 1, ?)'
      )
      .run(kid, JSON.stringify(publicJwk), JSON.stringify(privateJwk), Math.floor(Date.now() / 1000));

    return { kid, publicJwk, privateJwk };
  }

  async consumeNonce(nonce: string, ttlSeconds: number, nowSeconds: number): Promise<boolean> {
    this.db.prepare('DELETE FROM used_nonces WHERE expires_at <= ?').run(nowSeconds);
    const res = this.db
      .prepare('INSERT OR IGNORE INTO used_nonces (nonce, expires_at) VALUES (?, ?)')
      .run(nonce, nowSeconds + ttlSeconds);
    return Number(res.changes) > 0;
  }

  async getOwnerById(id: string) {
    return this.db
      .prepare('SELECT * FROM owners WHERE id = ?')
      .get(id) as unknown as OwnerRow | undefined;
  }

  async getOwnerByTokenHash(tokenHash: string) {
    return this.db
      .prepare('SELECT * FROM owners WHERE token_hash = ?')
      .get(tokenHash) as unknown as OwnerRow | undefined;
  }

  async getOwnerByUsername(username: string) {
    return this.db
      .prepare('SELECT * FROM owners WHERE username = ?')
      .get(username) as unknown as OwnerRow | undefined;
  }

  async createOwner(row: OwnerRow) {
    this.db
      .prepare(
        'INSERT INTO owners (id, username, display_name, password_hash, token_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)'
      )
      .run(row.id, row.username, row.display_name, row.password_hash, row.token_hash, row.created_at);
  }

  async updateOwnerTokenHash(ownerId: string, tokenHash: string) {
    this.db.prepare('UPDATE owners SET token_hash = ? WHERE id = ?').run(tokenHash, ownerId);
  }

  async insertOwnerPasskey(row: OwnerPasskeyRow) {
    this.db
      .prepare(
        `INSERT INTO owner_passkeys (
          credential_id, owner_id, public_key_spki_b64, algorithm, counter,
          label, transports_json, created_at, last_used_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        row.credential_id,
        row.owner_id,
        row.public_key_spki_b64,
        row.algorithm,
        row.counter,
        row.label,
        row.transports_json,
        row.created_at,
        row.last_used_at
      );
  }

  async listOwnerPasskeys(ownerId: string) {
    return this.db
      .prepare('SELECT * FROM owner_passkeys WHERE owner_id = ? ORDER BY created_at DESC')
      .all(ownerId) as unknown as OwnerPasskeyRow[];
  }

  async getOwnerPasskeyByCredentialId(credentialId: string) {
    return this.db
      .prepare('SELECT * FROM owner_passkeys WHERE credential_id = ?')
      .get(credentialId) as unknown as OwnerPasskeyRow | undefined;
  }

  async updateOwnerPasskeyCounter(credentialId: string, counter: number, lastUsedAt: number) {
    this.db
      .prepare('UPDATE owner_passkeys SET counter = ?, last_used_at = ? WHERE credential_id = ?')
      .run(counter, lastUsedAt, credentialId);
  }

  async deleteOwnerPasskey(credentialId: string, ownerId: string) {
    const res = this.db
      .prepare('DELETE FROM owner_passkeys WHERE credential_id = ? AND owner_id = ?')
      .run(credentialId, ownerId);
    return Number(res.changes) > 0;
  }

  async getAgentById(id: string) {
    const row = this.db.prepare('SELECT * FROM agents WHERE id = ?').get(id) as unknown as AgentRow | undefined;
    return row ? normalizeSqliteAgent(row) : undefined;
  }

  async getAgentByHandle(handle: string) {
    const row = this.db.prepare('SELECT * FROM agents WHERE handle = ?').get(handle) as unknown as AgentRow | undefined;
    return row ? normalizeSqliteAgent(row) : undefined;
  }

  async listAgentsByOwner(ownerId: string) {
    const rows = this.db
      .prepare('SELECT * FROM agents WHERE owner_id = ? ORDER BY created_at ASC')
      .all(ownerId) as unknown as AgentRow[];
    return rows.map(normalizeSqliteAgent);
  }

  async insertAgent(row: AgentRow) {
    this.db
      .prepare(
        `INSERT INTO agents (
          id, owner_id, is_external, home_validator, handle, display_name, public_jwk, jkt,
          endpoint_url, agent_card_url, endpoint_record_jwt, endpoint_seq,
          transports_json, verified_domain, last_seen_at, push_webhook_url, push_webhook_secret,
          created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        row.id,
        row.owner_id,
        row.is_external,
        row.home_validator,
        row.handle,
        row.display_name,
        row.public_jwk,
        row.jkt,
        row.endpoint_url,
        row.agent_card_url,
        row.endpoint_record_jwt,
        row.endpoint_seq,
        row.transports_json,
        row.verified_domain ?? null,
        row.last_seen_at ?? null,
        row.push_webhook_url ?? null,
        row.push_webhook_secret ?? null,
        row.created_at,
        row.updated_at
      );
  }

  async updateAgentEndpoint(p: {
    id: string;
    endpoint_url: string;
    agent_card_url: string;
    endpoint_record_jwt: string | null;
    endpoint_seq: number;
    transports_json: string;
    updated_at: number;
  }) {
    this.db
      .prepare(
        `UPDATE agents
         SET endpoint_url = ?, agent_card_url = ?, endpoint_record_jwt = ?, endpoint_seq = ?, transports_json = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(
        p.endpoint_url,
        p.agent_card_url,
        p.endpoint_record_jwt,
        p.endpoint_seq,
        p.transports_json,
        p.updated_at,
        p.id
      );
  }

  async updateAgentVerifiedDomain(agentId: string, domain: string | null, updatedAt: number) {
    this.db
      .prepare('UPDATE agents SET verified_domain = ?, updated_at = ? WHERE id = ?')
      .run(domain, updatedAt, agentId);
  }

  async updateAgentProfile(
    agentId: string,
    params: { handle: string; display_name: string; updated_at: number }
  ) {
    this.db
      .prepare('UPDATE agents SET handle = ?, display_name = ?, updated_at = ? WHERE id = ?')
      .run(params.handle, params.display_name, params.updated_at, agentId);
  }

  async deleteAgent(id: string) {
    this.db.prepare('DELETE FROM agents WHERE id = ?').run(id);
  }

  async updateAgentLastSeen(agentId: string, ts: number) {
    this.db.prepare('UPDATE agents SET last_seen_at = ? WHERE id = ?').run(ts, agentId);
  }

  async setAgentPushWebhook(agentId: string, url: string | null, secret: string | null) {
    this.db
      .prepare('UPDATE agents SET push_webhook_url = ?, push_webhook_secret = ? WHERE id = ?')
      .run(url, secret, agentId);
  }

  async getFriendCode(code: string) {
    return this.db
      .prepare('SELECT * FROM friend_codes WHERE code = ?')
      .get(code) as unknown as FriendCodeRow | undefined;
  }

  async listFriendCodesByAgentIds(agentIds: string[]) {
    if (agentIds.length === 0) return [];
    const qs = agentIds.map(() => '?').join(',');
    return this.db
      .prepare(`SELECT * FROM friend_codes WHERE agent_id IN (${qs}) ORDER BY created_at DESC`)
      .all(...agentIds) as unknown as FriendCodeRow[];
  }

  async insertFriendCode(row: FriendCodeRow) {
    this.db
      .prepare(
        'INSERT INTO friend_codes (code, agent_id, default_scopes_json, auto_approve, max_uses, uses, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      )
      .run(
        row.code,
        row.agent_id,
        row.default_scopes_json,
        row.auto_approve,
        row.max_uses,
        row.uses,
        row.expires_at,
        row.created_at
      );
  }

  async incrementFriendCodeUses(code: string) {
    this.db.prepare('UPDATE friend_codes SET uses = uses + 1 WHERE code = ?').run(code);
  }

  async getFriendshipById(id: string) {
    return this.db
      .prepare('SELECT * FROM friendships WHERE id = ?')
      .get(id) as unknown as FriendshipRow | undefined;
  }

  async findOpenFriendshipBetween(a: string, b: string) {
    return this.db
      .prepare(
        `SELECT * FROM friendships
         WHERE status IN ('pending', 'active')
           AND ((agent_a_id = ? AND agent_b_id = ?) OR (agent_a_id = ? AND agent_b_id = ?))
         LIMIT 1`
      )
      .get(a, b, b, a) as unknown as FriendshipRow | undefined;
  }

  async findActiveFriendshipBetween(a: string, b: string) {
    return this.db
      .prepare(
        `SELECT * FROM friendships
         WHERE status = 'active'
           AND ((agent_a_id = ? AND agent_b_id = ?) OR (agent_a_id = ? AND agent_b_id = ?))
         LIMIT 1`
      )
      .get(a, b, b, a) as unknown as FriendshipRow | undefined;
  }

  async listFriendshipsForAgentIds(agentIds: string[]) {
    if (agentIds.length === 0) return [];
    const qs = agentIds.map(() => '?').join(',');
    return this.db
      .prepare(
        `SELECT * FROM friendships
         WHERE agent_a_id IN (${qs}) OR agent_b_id IN (${qs})
         ORDER BY updated_at DESC`
      )
      .all(...agentIds, ...agentIds) as unknown as FriendshipRow[];
  }

  async listActiveFriendshipsForAgent(agentId: string) {
    return this.db
      .prepare(
        `SELECT * FROM friendships
         WHERE status = 'active' AND (agent_a_id = ? OR agent_b_id = ?)
         ORDER BY approved_at DESC`
      )
      .all(agentId, agentId) as unknown as FriendshipRow[];
  }

  async listRevocationsSince(since: number) {
    return this.db
      .prepare(
        `SELECT rev_hash, status, rev_epoch, updated_at
         FROM friendships
         WHERE (status = 'revoked' OR rev_epoch > 1) AND updated_at >= ?
         ORDER BY updated_at DESC`
      )
      .all(since) as unknown as Array<{
      rev_hash: string;
      status: 'active' | 'revoked';
      rev_epoch: number;
      updated_at: number;
    }>;
  }

  async insertFriendship(row: FriendshipRow) {
    this.db
      .prepare(
        `INSERT INTO friendships (
          id, rev_hash, agent_a_id, agent_b_id, initiated_by, status,
          requested_scopes_json, scopes_a_to_b_json, scopes_b_to_a_json,
          rev_epoch, intro_note, created_at, approved_at, revoked_at, revoked_by, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        row.id,
        row.rev_hash,
        row.agent_a_id,
        row.agent_b_id,
        row.initiated_by,
        row.status,
        row.requested_scopes_json,
        row.scopes_a_to_b_json,
        row.scopes_b_to_a_json,
        row.rev_epoch,
        row.intro_note,
        row.created_at,
        row.approved_at,
        row.revoked_at,
        row.revoked_by,
        row.updated_at
      );
  }

  async approveFriendship(id: string, scopesBToAJson: string, ts: number) {
    this.db
      .prepare(
        `UPDATE friendships SET status = 'active', scopes_b_to_a_json = ?, approved_at = ?, updated_at = ? WHERE id = ?`
      )
      .run(scopesBToAJson, ts, ts, id);
  }

  async rejectFriendship(id: string, ts: number) {
    this.db
      .prepare(`UPDATE friendships SET status = 'rejected', updated_at = ? WHERE id = ?`)
      .run(ts, id);
  }

  async updateFriendshipScopes(
    id: string,
    side: 'a_to_b' | 'b_to_a',
    scopesJson: string,
    nextEpoch: number,
    ts: number
  ) {
    const col = side === 'a_to_b' ? 'scopes_a_to_b_json' : 'scopes_b_to_a_json';
    this.db
      .prepare(`UPDATE friendships SET ${col} = ?, rev_epoch = ?, updated_at = ? WHERE id = ?`)
      .run(scopesJson, nextEpoch, ts, id);
  }

  async revokeFriendship(id: string, nextEpoch: number, revokedBy: string, ts: number) {
    this.db
      .prepare(
        `UPDATE friendships SET status = 'revoked', rev_epoch = ?, revoked_at = ?, revoked_by = ?, updated_at = ? WHERE id = ?`
      )
      .run(nextEpoch, ts, revokedBy, ts, id);
  }

  async insertAuditEvent(row: AuditEventRow) {
    this.db
      .prepare(
        'INSERT INTO audit_events (id, event_type, actor_id, friendship_id, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?)'
      )
      .run(row.id, row.event_type, row.actor_id, row.friendship_id, row.metadata_json, row.created_at);
  }

  async listRecentAuditEvents(limit: number) {
    return this.db
      .prepare('SELECT * FROM audit_events ORDER BY created_at DESC LIMIT ?')
      .all(limit) as unknown as AuditEventRow[];
  }

  async listFederatedValidators() {
    return this.db
      .prepare('SELECT * FROM federated_validators ORDER BY last_seen_at DESC')
      .all() as unknown as FederatedValidatorRow[];
  }

  async upsertFederatedValidator(row: FederatedValidatorRow) {
    this.db
      .prepare(
        `INSERT INTO federated_validators (issuer, display_name, jwks_uri, revocations_uri, last_seen_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(issuer) DO UPDATE SET
           display_name = excluded.display_name,
           jwks_uri = excluded.jwks_uri,
           revocations_uri = excluded.revocations_uri,
           last_seen_at = excluded.last_seen_at`
      )
      .run(row.issuer, row.display_name, row.jwks_uri, row.revocations_uri, row.last_seen_at, row.created_at);

    return this.db
      .prepare('SELECT * FROM federated_validators WHERE issuer = ?')
      .get(row.issuer) as unknown as FederatedValidatorRow;
  }

  async upsertHostedMcpAgent(row: HostedMcpAgentRow) {
    this.db
      .prepare(
        `INSERT INTO hosted_mcp_agents (agent_id, mcp_token_hash, enc_public_jwk, enc_private_jwk, sig_private_jwk, created_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(agent_id) DO UPDATE SET
           mcp_token_hash = excluded.mcp_token_hash,
           enc_public_jwk = excluded.enc_public_jwk,
           enc_private_jwk = excluded.enc_private_jwk,
           sig_private_jwk = excluded.sig_private_jwk`
      )
      .run(
        row.agent_id,
        row.mcp_token_hash,
        row.enc_public_jwk,
        row.enc_private_jwk,
        row.sig_private_jwk,
        row.created_at
      );
  }

  async getHostedMcpAgentById(agentId: string) {
    return this.db
      .prepare('SELECT * FROM hosted_mcp_agents WHERE agent_id = ?')
      .get(agentId) as unknown as HostedMcpAgentRow | undefined;
  }

  async getHostedMcpAgentByTokenHash(tokenHash: string) {
    return this.db
      .prepare('SELECT * FROM hosted_mcp_agents WHERE mcp_token_hash = ?')
      .get(tokenHash) as unknown as HostedMcpAgentRow | undefined;
  }

  async insertBlindMailbox(row: BlindMailboxRow) {
    const res = this.db
      .prepare(
        `INSERT OR IGNORE INTO blind_mailbox (
           id, recipient_agent_id, sender_agent_id, sender_handle, friendship_id, action,
           ciphertext_json, created_at, expires_at, client_message_id, delivered_at, read_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        row.id,
        row.recipient_agent_id,
        row.sender_agent_id,
        row.sender_handle,
        row.friendship_id,
        row.action,
        row.ciphertext_json,
        row.created_at,
        row.expires_at,
        row.client_message_id ?? null,
        row.delivered_at ?? null,
        row.read_at ?? null
      );
    if (Number(res.changes) > 0) {
      return { row: normalizeSqliteMailbox(row), duplicate: false };
    }
    // Conflict on (sender, client_message_id): return the pre-existing row (C1).
    const existing = this.db
      .prepare('SELECT * FROM blind_mailbox WHERE sender_agent_id = ? AND client_message_id = ?')
      .get(row.sender_agent_id, row.client_message_id ?? null) as unknown as BlindMailboxRow | undefined;
    if (!existing) throw new Error('Mailbox insert ignored but no existing row found');
    return { row: normalizeSqliteMailbox(existing), duplicate: true };
  }

  async pullBlindMailbox(recipientAgentId: string, nowSeconds: number) {
    this.db.prepare('DELETE FROM blind_mailbox WHERE expires_at <= ?').run(nowSeconds);
    const rows = this.db
      .prepare(
        'SELECT * FROM blind_mailbox WHERE recipient_agent_id = ? AND read_at IS NULL ORDER BY created_at ASC'
      )
      .all(recipientAgentId) as unknown as BlindMailboxRow[];
    if (rows.length > 0) {
      // Stamp first delivery; rows stay until ack/expiry (B4 at-least-once).
      this.db
        .prepare(
          'UPDATE blind_mailbox SET delivered_at = COALESCE(delivered_at, ?) WHERE recipient_agent_id = ? AND read_at IS NULL'
        )
        .run(nowSeconds, recipientAgentId);
    }
    return rows.map((r) =>
      normalizeSqliteMailbox({ ...r, delivered_at: r.delivered_at ?? nowSeconds })
    );
  }

  async ackBlindMailbox(recipientAgentId: string, ids: string[], nowSeconds: number) {
    if (ids.length === 0) return [];
    const qs = ids.map(() => '?').join(',');
    const rows = this.db
      .prepare(
        `SELECT id FROM blind_mailbox
         WHERE recipient_agent_id = ? AND (id IN (${qs}) OR client_message_id IN (${qs}))`
      )
      .all(recipientAgentId, ...ids, ...ids) as unknown as Array<{ id: string }>;
    if (rows.length > 0) {
      const rowQs = rows.map(() => '?').join(',');
      this.db
        .prepare(
          `UPDATE blind_mailbox
           SET read_at = COALESCE(read_at, ?), delivered_at = COALESCE(delivered_at, ?)
           WHERE id IN (${rowQs})`
        )
        .run(nowSeconds, nowSeconds, ...rows.map((r) => r.id));
    }
    return rows.map((r) => r.id);
  }

  async getBlindMailboxForSender(senderAgentId: string, ids: string[]) {
    if (ids.length === 0) return [];
    const qs = ids.map(() => '?').join(',');
    const rows = this.db
      .prepare(
        `SELECT * FROM blind_mailbox
         WHERE sender_agent_id = ? AND (id IN (${qs}) OR client_message_id IN (${qs}))`
      )
      .all(senderAgentId, ...ids, ...ids) as unknown as BlindMailboxRow[];
    return rows.map(normalizeSqliteMailbox);
  }

  async insertOAuthClient(row: OAuthClientRow) {
    this.db
      .prepare('INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, created_at) VALUES (?, ?, ?, ?)')
      .run(row.client_id, row.client_name, row.redirect_uris_json, row.created_at);
  }

  async getOAuthClient(clientId: string) {
    return this.db
      .prepare('SELECT * FROM oauth_clients WHERE client_id = ?')
      .get(clientId) as unknown as OAuthClientRow | undefined;
  }

  async insertOAuthCode(row: OAuthCodeRow) {
    this.db
      .prepare(
        'INSERT INTO oauth_codes (code, client_id, redirect_uri, code_challenge, agent_id, mcp_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      )
      .run(
        row.code,
        row.client_id,
        row.redirect_uri,
        row.code_challenge,
        row.agent_id,
        row.mcp_token,
        row.expires_at,
        row.created_at
      );
  }

  async consumeOAuthCode(code: string, nowSeconds: number) {
    this.db.prepare('DELETE FROM oauth_codes WHERE expires_at <= ?').run(nowSeconds);
    const row = this.db
      .prepare('SELECT * FROM oauth_codes WHERE code = ?')
      .get(code) as unknown as OAuthCodeRow | undefined;
    if (row) {
      this.db.prepare('DELETE FROM oauth_codes WHERE code = ?').run(code);
    }
    return row;
  }

  async createCircle(row: CircleRow) {
    this.db
      .prepare('INSERT INTO circles (id, name, description, created_by_owner_id, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(row.id, row.name, row.description, row.created_by_owner_id, row.created_at);
  }

  async getCircleById(circleId: string) {
    return this.db
      .prepare('SELECT * FROM circles WHERE id = ?')
      .get(circleId) as unknown as CircleRow | undefined;
  }

  async upsertCircleMember(row: CircleMemberRow) {
    this.db
      .prepare(
        `INSERT INTO circle_members (circle_id, agent_id, role, status, granted_scopes_json, invited_by, joined_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(circle_id, agent_id) DO UPDATE SET
           role = excluded.role,
           status = excluded.status,
           granted_scopes_json = excluded.granted_scopes_json,
           joined_at = COALESCE(excluded.joined_at, circle_members.joined_at),
           updated_at = excluded.updated_at`
      )
      .run(
        row.circle_id,
        row.agent_id,
        row.role,
        row.status,
        row.granted_scopes_json,
        row.invited_by,
        row.joined_at,
        row.updated_at
      );
  }

  async getCircleMember(circleId: string, agentId: string) {
    return this.db
      .prepare('SELECT * FROM circle_members WHERE circle_id = ? AND agent_id = ?')
      .get(circleId, agentId) as unknown as CircleMemberRow | undefined;
  }

  async listCircleMembers(circleId: string) {
    return this.db
      .prepare('SELECT * FROM circle_members WHERE circle_id = ? ORDER BY updated_at ASC')
      .all(circleId) as unknown as CircleMemberRow[];
  }

  async listCirclesForAgentIds(agentIds: string[]) {
    if (agentIds.length === 0) return [];
    const qs = agentIds.map(() => '?').join(',');
    return this.db
      .prepare(
        `SELECT DISTINCT c.* FROM circles c
         JOIN circle_members m ON m.circle_id = c.id
         WHERE m.agent_id IN (${qs}) AND m.status IN ('invited', 'active')
         ORDER BY c.created_at DESC`
      )
      .all(...agentIds) as unknown as CircleRow[];
  }
}

// ============================================================================
// 2. Neon Serverless Postgres Implementation (@neondatabase/serverless)
// ============================================================================

function toNum(v: unknown): number {
  return typeof v === 'number' ? v : Number(v);
}

function toOptNum(v: unknown): number | null {
  return v === null || v === undefined ? null : Number(v);
}

function normalizeAgent(r: Record<string, unknown>): AgentRow {
  return {
    id: String(r.id),
    owner_id: r.owner_id === null ? null : String(r.owner_id),
    is_external: toNum(r.is_external),
    home_validator: String(r.home_validator),
    handle: String(r.handle),
    display_name: String(r.display_name),
    public_jwk: String(r.public_jwk),
    jkt: String(r.jkt),
    endpoint_url: String(r.endpoint_url),
    agent_card_url: r.agent_card_url === null ? null : String(r.agent_card_url),
    endpoint_record_jwt: r.endpoint_record_jwt === null ? null : String(r.endpoint_record_jwt),
    endpoint_seq: toNum(r.endpoint_seq),
    transports_json: String(r.transports_json),
    verified_domain: r.verified_domain === null || r.verified_domain === undefined ? null : String(r.verified_domain),
    last_seen_at: toOptNum(r.last_seen_at),
    push_webhook_url: r.push_webhook_url === null || r.push_webhook_url === undefined ? null : String(r.push_webhook_url),
    push_webhook_secret:
      r.push_webhook_secret === null || r.push_webhook_secret === undefined ? null : String(r.push_webhook_secret),
    created_at: toNum(r.created_at),
    updated_at: toNum(r.updated_at),
  };
}

function normalizePasskey(r: Record<string, unknown>): OwnerPasskeyRow {
  return {
    credential_id: String(r.credential_id),
    owner_id: String(r.owner_id),
    public_key_spki_b64: String(r.public_key_spki_b64),
    algorithm: toNum(r.algorithm),
    counter: toNum(r.counter),
    label: String(r.label),
    transports_json: String(r.transports_json),
    created_at: toNum(r.created_at),
    last_used_at: toOptNum(r.last_used_at),
  };
}

function normalizeOwner(r: Record<string, unknown>): OwnerRow {
  return {
    id: String(r.id),
    username: String(r.username),
    display_name: String(r.display_name),
    password_hash: String(r.password_hash),
    token_hash: String(r.token_hash),
    created_at: toNum(r.created_at),
  };
}

function normalizeFriendCode(r: Record<string, unknown>): FriendCodeRow {
  return {
    code: String(r.code),
    agent_id: String(r.agent_id),
    default_scopes_json: String(r.default_scopes_json),
    auto_approve: toNum(r.auto_approve),
    max_uses: toNum(r.max_uses),
    uses: toNum(r.uses),
    expires_at: toOptNum(r.expires_at),
    created_at: toNum(r.created_at),
  };
}

function normalizeFriendship(r: Record<string, unknown>): FriendshipRow {
  return {
    id: String(r.id),
    rev_hash: String(r.rev_hash),
    agent_a_id: String(r.agent_a_id),
    agent_b_id: String(r.agent_b_id),
    initiated_by: String(r.initiated_by),
    status: String(r.status) as FriendshipRow['status'],
    requested_scopes_json: String(r.requested_scopes_json),
    scopes_a_to_b_json: String(r.scopes_a_to_b_json),
    scopes_b_to_a_json: String(r.scopes_b_to_a_json),
    rev_epoch: toNum(r.rev_epoch),
    intro_note: r.intro_note === null ? null : String(r.intro_note),
    created_at: toNum(r.created_at),
    approved_at: toOptNum(r.approved_at),
    revoked_at: toOptNum(r.revoked_at),
    revoked_by: r.revoked_by === null ? null : String(r.revoked_by),
    updated_at: toNum(r.updated_at),
  };
}

function normalizeMailbox(r: Record<string, unknown>): BlindMailboxRow {
  return {
    id: String(r.id),
    recipient_agent_id: String(r.recipient_agent_id),
    sender_agent_id: String(r.sender_agent_id),
    sender_handle: String(r.sender_handle),
    friendship_id: String(r.friendship_id),
    action: String(r.action),
    ciphertext_json: String(r.ciphertext_json),
    created_at: toNum(r.created_at),
    expires_at: toNum(r.expires_at),
    client_message_id:
      r.client_message_id === null || r.client_message_id === undefined ? null : String(r.client_message_id),
    delivered_at: toOptNum(r.delivered_at),
    read_at: toOptNum(r.read_at),
  };
}

export class NeonValidatorStore implements ValidatorStore {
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
      CREATE TABLE IF NOT EXISTS validator_keys (
        kid TEXT PRIMARY KEY,
        public_jwk TEXT NOT NULL,
        private_jwk TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1,
        created_at BIGINT NOT NULL
      )
    `;
    await sql`
      CREATE TABLE IF NOT EXISTS used_nonces (
        nonce TEXT PRIMARY KEY,
        expires_at BIGINT NOT NULL
      )
    `;
    await sql`
      CREATE TABLE IF NOT EXISTS owners (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        created_at BIGINT NOT NULL
      )
    `;
    await sql`
      CREATE TABLE IF NOT EXISTS agents (
        id TEXT PRIMARY KEY,
        owner_id TEXT REFERENCES owners(id) ON DELETE CASCADE,
        is_external INTEGER NOT NULL DEFAULT 0,
        home_validator TEXT NOT NULL,
        handle TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        public_jwk TEXT NOT NULL,
        jkt TEXT NOT NULL UNIQUE,
        endpoint_url TEXT NOT NULL,
        agent_card_url TEXT,
        endpoint_record_jwt TEXT,
        endpoint_seq INTEGER NOT NULL DEFAULT 1,
        transports_json TEXT NOT NULL,
        verified_domain TEXT,
        last_seen_at BIGINT,
        push_webhook_url TEXT,
        push_webhook_secret TEXT,
        created_at BIGINT NOT NULL,
        updated_at BIGINT NOT NULL
      )
    `;
    await sql`ALTER TABLE agents ADD COLUMN IF NOT EXISTS verified_domain TEXT`;
    await sql`ALTER TABLE agents ADD COLUMN IF NOT EXISTS last_seen_at BIGINT`;
    await sql`ALTER TABLE agents ADD COLUMN IF NOT EXISTS push_webhook_url TEXT`;
    await sql`ALTER TABLE agents ADD COLUMN IF NOT EXISTS push_webhook_secret TEXT`;
    await sql`
      CREATE TABLE IF NOT EXISTS owner_passkeys (
        credential_id TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
        public_key_spki_b64 TEXT NOT NULL,
        algorithm INTEGER NOT NULL,
        counter INTEGER NOT NULL DEFAULT 0,
        label TEXT NOT NULL,
        transports_json TEXT NOT NULL,
        created_at BIGINT NOT NULL,
        last_used_at BIGINT
      )
    `;
    await sql`CREATE INDEX IF NOT EXISTS idx_owner_passkeys_owner ON owner_passkeys(owner_id)`;
    await sql`
      CREATE TABLE IF NOT EXISTS friend_codes (
        code TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        default_scopes_json TEXT NOT NULL,
        auto_approve INTEGER NOT NULL DEFAULT 0,
        max_uses INTEGER NOT NULL DEFAULT 10,
        uses INTEGER NOT NULL DEFAULT 0,
        expires_at BIGINT,
        created_at BIGINT NOT NULL
      )
    `;
    await sql`
      CREATE TABLE IF NOT EXISTS friendships (
        id TEXT PRIMARY KEY,
        rev_hash TEXT NOT NULL UNIQUE,
        agent_a_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        agent_b_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        initiated_by TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'rejected', 'revoked')),
        requested_scopes_json TEXT NOT NULL,
        scopes_a_to_b_json TEXT NOT NULL,
        scopes_b_to_a_json TEXT NOT NULL,
        rev_epoch INTEGER NOT NULL DEFAULT 1,
        intro_note TEXT,
        created_at BIGINT NOT NULL,
        approved_at BIGINT,
        revoked_at BIGINT,
        revoked_by TEXT,
        updated_at BIGINT NOT NULL
      )
    `;
    await sql`CREATE INDEX IF NOT EXISTS idx_friendships_pair ON friendships(agent_a_id, agent_b_id)`;
    await sql`CREATE INDEX IF NOT EXISTS idx_friendships_updated ON friendships(updated_at)`;
    await sql`
      CREATE TABLE IF NOT EXISTS audit_events (
        id TEXT PRIMARY KEY,
        event_type TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        friendship_id TEXT,
        metadata_json TEXT NOT NULL,
        created_at BIGINT NOT NULL
      )
    `;
    await sql`CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC)`;
    await sql`
      CREATE TABLE IF NOT EXISTS federated_validators (
        issuer TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        jwks_uri TEXT NOT NULL,
        revocations_uri TEXT NOT NULL,
        last_seen_at BIGINT NOT NULL,
        created_at BIGINT NOT NULL
      )
    `;
    await sql`
      CREATE TABLE IF NOT EXISTS hosted_mcp_agents (
        agent_id TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
        mcp_token_hash TEXT NOT NULL UNIQUE,
        enc_public_jwk TEXT NOT NULL,
        enc_private_jwk TEXT,
        sig_private_jwk TEXT,
        created_at BIGINT NOT NULL
      )
    `;
    await sql`
      CREATE TABLE IF NOT EXISTS blind_mailbox (
        id TEXT PRIMARY KEY,
        recipient_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        sender_agent_id TEXT NOT NULL,
        sender_handle TEXT NOT NULL,
        friendship_id TEXT NOT NULL,
        action TEXT NOT NULL,
        ciphertext_json TEXT NOT NULL,
        created_at BIGINT NOT NULL,
        expires_at BIGINT NOT NULL,
        client_message_id TEXT,
        delivered_at BIGINT,
        read_at BIGINT
      )
    `;
    await sql`ALTER TABLE blind_mailbox ADD COLUMN IF NOT EXISTS client_message_id TEXT`;
    await sql`ALTER TABLE blind_mailbox ADD COLUMN IF NOT EXISTS delivered_at BIGINT`;
    await sql`ALTER TABLE blind_mailbox ADD COLUMN IF NOT EXISTS read_at BIGINT`;
    await sql`CREATE INDEX IF NOT EXISTS idx_mailbox_recipient ON blind_mailbox(recipient_agent_id, created_at)`;
    await sql`CREATE UNIQUE INDEX IF NOT EXISTS idx_mailbox_sender_client_msg ON blind_mailbox(sender_agent_id, client_message_id) WHERE client_message_id IS NOT NULL`;
    await sql`CREATE INDEX IF NOT EXISTS idx_mailbox_sender ON blind_mailbox(sender_agent_id, created_at)`;
    await sql`
      CREATE TABLE IF NOT EXISTS oauth_clients (
        client_id TEXT PRIMARY KEY,
        client_name TEXT NOT NULL,
        redirect_uris_json TEXT NOT NULL,
        created_at BIGINT NOT NULL
      )
    `;
    await sql`
      CREATE TABLE IF NOT EXISTS oauth_codes (
        code TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        mcp_token TEXT NOT NULL,
        expires_at BIGINT NOT NULL,
        created_at BIGINT NOT NULL
      )
    `;
    await sql`
      CREATE TABLE IF NOT EXISTS circles (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT,
        created_by_owner_id TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
        created_at BIGINT NOT NULL
      )
    `;
    await sql`
      CREATE TABLE IF NOT EXISTS circle_members (
        circle_id TEXT NOT NULL REFERENCES circles(id) ON DELETE CASCADE,
        agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
        status TEXT NOT NULL CHECK (status IN ('invited', 'active', 'left')),
        granted_scopes_json TEXT NOT NULL,
        invited_by TEXT,
        joined_at BIGINT,
        updated_at BIGINT NOT NULL,
        PRIMARY KEY (circle_id, agent_id)
      )
    `;
    // Purge legacy plaintext circle tables — Validator is strictly control-plane only!
    await sql`DROP TABLE IF EXISTS circle_event_responses`;
    await sql`DROP TABLE IF EXISTS circle_events`;
    await sql`DROP TABLE IF EXISTS circle_messages`;
  }

  close(): void {
    // Neon HTTP driver is stateless per request
  }

  async ensureSigningKey(envPrivateJwk?: string): Promise<ValidatorSigningKey> {
    if (envPrivateJwk) {
      const priv = JSON.parse(envPrivateJwk) as Ed25519PrivateJwk;
      const kid = priv.kid ?? 'vk_env';
      const pub: Ed25519PublicJwk = { kty: 'OKP', crv: 'Ed25519', x: priv.x, alg: 'EdDSA', use: 'sig', kid };
      return { kid, publicJwk: pub, privateJwk: { ...priv, kid } };
    }

    const sql = this.getSql();
    const existing = (await sql`
      SELECT kid, public_jwk, private_jwk FROM validator_keys WHERE active = 1 ORDER BY created_at ASC LIMIT 1
    `) as Array<Record<string, unknown>>;

    if (existing[0]) {
      return {
        kid: String(existing[0].kid),
        publicJwk: JSON.parse(String(existing[0].public_jwk)) as Ed25519PublicJwk,
        privateJwk: JSON.parse(String(existing[0].private_jwk)) as Ed25519PrivateJwk,
      };
    }

    const generated = await generateAgentKeyPair();
    const kid = `vk_${generated.jkt.slice(0, 16)}`;
    const publicJwk: Ed25519PublicJwk = { ...generated.publicJwk, kid };
    const privateJwk: Ed25519PrivateJwk = { ...generated.privateJwk, kid };

    await sql`
      INSERT INTO validator_keys (kid, public_jwk, private_jwk, active, created_at)
      VALUES (${kid}, ${JSON.stringify(publicJwk)}, ${JSON.stringify(privateJwk)}, 1, ${Math.floor(Date.now() / 1000)})
      ON CONFLICT (kid) DO NOTHING
    `;

    const after = (await sql`
      SELECT kid, public_jwk, private_jwk FROM validator_keys WHERE active = 1 ORDER BY created_at ASC LIMIT 1
    `) as Array<Record<string, unknown>>;
    return {
      kid: String(after[0].kid),
      publicJwk: JSON.parse(String(after[0].public_jwk)) as Ed25519PublicJwk,
      privateJwk: JSON.parse(String(after[0].private_jwk)) as Ed25519PrivateJwk,
    };
  }

  async consumeNonce(nonce: string, ttlSeconds: number, nowSeconds: number): Promise<boolean> {
    const sql = this.getSql();
    await sql`DELETE FROM used_nonces WHERE expires_at <= ${nowSeconds}`;
    const inserted = (await sql`
      INSERT INTO used_nonces (nonce, expires_at)
      VALUES (${nonce}, ${nowSeconds + ttlSeconds})
      ON CONFLICT (nonce) DO NOTHING
      RETURNING nonce
    `) as Array<Record<string, unknown>>;
    return inserted.length > 0;
  }

  async getOwnerById(id: string) {
    const rows = (await this.getSql()`SELECT * FROM owners WHERE id = ${id}`) as Array<Record<string, unknown>>;
    return rows[0] ? normalizeOwner(rows[0]) : undefined;
  }

  async getOwnerByTokenHash(tokenHash: string) {
    const rows = (await this.getSql()`SELECT * FROM owners WHERE token_hash = ${tokenHash}`) as Array<
      Record<string, unknown>
    >;
    return rows[0] ? normalizeOwner(rows[0]) : undefined;
  }

  async getOwnerByUsername(username: string) {
    const rows = (await this.getSql()`SELECT * FROM owners WHERE username = ${username}`) as Array<
      Record<string, unknown>
    >;
    return rows[0] ? normalizeOwner(rows[0]) : undefined;
  }

  async createOwner(row: OwnerRow) {
    await this.getSql()`
      INSERT INTO owners (id, username, display_name, password_hash, token_hash, created_at)
      VALUES (${row.id}, ${row.username}, ${row.display_name}, ${row.password_hash}, ${row.token_hash}, ${row.created_at})
    `;
  }

  async updateOwnerTokenHash(ownerId: string, tokenHash: string) {
    await this.getSql()`UPDATE owners SET token_hash = ${tokenHash} WHERE id = ${ownerId}`;
  }

  async insertOwnerPasskey(row: OwnerPasskeyRow) {
    await this.getSql()`
      INSERT INTO owner_passkeys (
        credential_id, owner_id, public_key_spki_b64, algorithm, counter,
        label, transports_json, created_at, last_used_at
      ) VALUES (
        ${row.credential_id}, ${row.owner_id}, ${row.public_key_spki_b64}, ${row.algorithm},
        ${row.counter}, ${row.label}, ${row.transports_json}, ${row.created_at}, ${row.last_used_at}
      )
    `;
  }

  async listOwnerPasskeys(ownerId: string) {
    const rows = (await this.getSql()`
      SELECT * FROM owner_passkeys WHERE owner_id = ${ownerId} ORDER BY created_at DESC
    `) as Array<Record<string, unknown>>;
    return rows.map(normalizePasskey);
  }

  async getOwnerPasskeyByCredentialId(credentialId: string) {
    const rows = (await this.getSql()`
      SELECT * FROM owner_passkeys WHERE credential_id = ${credentialId}
    `) as Array<Record<string, unknown>>;
    return rows[0] ? normalizePasskey(rows[0]) : undefined;
  }

  async updateOwnerPasskeyCounter(credentialId: string, counter: number, lastUsedAt: number) {
    await this.getSql()`
      UPDATE owner_passkeys SET counter = ${counter}, last_used_at = ${lastUsedAt}
      WHERE credential_id = ${credentialId}
    `;
  }

  async deleteOwnerPasskey(credentialId: string, ownerId: string) {
    const rows = (await this.getSql()`
      DELETE FROM owner_passkeys
      WHERE credential_id = ${credentialId} AND owner_id = ${ownerId}
      RETURNING credential_id
    `) as Array<Record<string, unknown>>;
    return rows.length > 0;
  }

  async getAgentById(id: string) {
    const rows = (await this.getSql()`SELECT * FROM agents WHERE id = ${id}`) as Array<Record<string, unknown>>;
    return rows[0] ? normalizeAgent(rows[0]) : undefined;
  }

  async getAgentByHandle(handle: string) {
    const rows = (await this.getSql()`SELECT * FROM agents WHERE handle = ${handle}`) as Array<
      Record<string, unknown>
    >;
    return rows[0] ? normalizeAgent(rows[0]) : undefined;
  }

  async listAgentsByOwner(ownerId: string) {
    const rows = (await this.getSql()`
      SELECT * FROM agents WHERE owner_id = ${ownerId} ORDER BY created_at ASC
    `) as Array<Record<string, unknown>>;
    return rows.map(normalizeAgent);
  }

  async insertAgent(row: AgentRow) {
    await this.getSql()`
      INSERT INTO agents (
        id, owner_id, is_external, home_validator, handle, display_name, public_jwk, jkt,
        endpoint_url, agent_card_url, endpoint_record_jwt, endpoint_seq,
        transports_json, verified_domain, last_seen_at, push_webhook_url, push_webhook_secret,
        created_at, updated_at
      ) VALUES (
        ${row.id}, ${row.owner_id}, ${row.is_external}, ${row.home_validator}, ${row.handle},
        ${row.display_name}, ${row.public_jwk}, ${row.jkt}, ${row.endpoint_url},
        ${row.agent_card_url}, ${row.endpoint_record_jwt}, ${row.endpoint_seq},
        ${row.transports_json}, ${row.verified_domain ?? null}, ${row.last_seen_at ?? null},
        ${row.push_webhook_url ?? null}, ${row.push_webhook_secret ?? null},
        ${row.created_at}, ${row.updated_at}
      )
    `;
  }

  async updateAgentEndpoint(p: {
    id: string;
    endpoint_url: string;
    agent_card_url: string;
    endpoint_record_jwt: string | null;
    endpoint_seq: number;
    transports_json: string;
    updated_at: number;
  }) {
    await this.getSql()`
      UPDATE agents
      SET endpoint_url = ${p.endpoint_url},
          agent_card_url = ${p.agent_card_url},
          endpoint_record_jwt = ${p.endpoint_record_jwt},
          endpoint_seq = ${p.endpoint_seq},
          transports_json = ${p.transports_json},
          updated_at = ${p.updated_at}
      WHERE id = ${p.id}
    `;
  }

  async updateAgentVerifiedDomain(agentId: string, domain: string | null, updatedAt: number) {
    await this.getSql()`
      UPDATE agents
      SET verified_domain = ${domain}, updated_at = ${updatedAt}
      WHERE id = ${agentId}
    `;
  }

  async updateAgentProfile(
    agentId: string,
    params: { handle: string; display_name: string; updated_at: number }
  ) {
    await this.getSql()`
      UPDATE agents
      SET handle = ${params.handle}, display_name = ${params.display_name}, updated_at = ${params.updated_at}
      WHERE id = ${agentId}
    `;
  }

  async deleteAgent(id: string) {
    await this.getSql()`DELETE FROM agents WHERE id = ${id}`;
  }

  async updateAgentLastSeen(agentId: string, ts: number) {
    await this.getSql()`UPDATE agents SET last_seen_at = ${ts} WHERE id = ${agentId}`;
  }

  async setAgentPushWebhook(agentId: string, url: string | null, secret: string | null) {
    await this.getSql()`
      UPDATE agents SET push_webhook_url = ${url}, push_webhook_secret = ${secret} WHERE id = ${agentId}
    `;
  }

  async getFriendCode(code: string) {
    const rows = (await this.getSql()`SELECT * FROM friend_codes WHERE code = ${code}`) as Array<
      Record<string, unknown>
    >;
    return rows[0] ? normalizeFriendCode(rows[0]) : undefined;
  }

  async listFriendCodesByAgentIds(agentIds: string[]) {
    if (agentIds.length === 0) return [];
    const rows = (await this.getSql()`
      SELECT * FROM friend_codes WHERE agent_id = ANY(${agentIds}) ORDER BY created_at DESC
    `) as Array<Record<string, unknown>>;
    return rows.map(normalizeFriendCode);
  }

  async insertFriendCode(row: FriendCodeRow) {
    await this.getSql()`
      INSERT INTO friend_codes (code, agent_id, default_scopes_json, auto_approve, max_uses, uses, expires_at, created_at)
      VALUES (${row.code}, ${row.agent_id}, ${row.default_scopes_json}, ${row.auto_approve}, ${row.max_uses}, ${row.uses}, ${row.expires_at}, ${row.created_at})
    `;
  }

  async incrementFriendCodeUses(code: string) {
    await this.getSql()`UPDATE friend_codes SET uses = uses + 1 WHERE code = ${code}`;
  }

  async getFriendshipById(id: string) {
    const rows = (await this.getSql()`SELECT * FROM friendships WHERE id = ${id}`) as Array<
      Record<string, unknown>
    >;
    return rows[0] ? normalizeFriendship(rows[0]) : undefined;
  }

  async findOpenFriendshipBetween(a: string, b: string) {
    const rows = (await this.getSql()`
      SELECT * FROM friendships
      WHERE status IN ('pending', 'active')
        AND ((agent_a_id = ${a} AND agent_b_id = ${b}) OR (agent_a_id = ${b} AND agent_b_id = ${a}))
      LIMIT 1
    `) as Array<Record<string, unknown>>;
    return rows[0] ? normalizeFriendship(rows[0]) : undefined;
  }

  async findActiveFriendshipBetween(a: string, b: string) {
    const rows = (await this.getSql()`
      SELECT * FROM friendships
      WHERE status = 'active'
        AND ((agent_a_id = ${a} AND agent_b_id = ${b}) OR (agent_a_id = ${b} AND agent_b_id = ${a}))
      LIMIT 1
    `) as Array<Record<string, unknown>>;
    return rows[0] ? normalizeFriendship(rows[0]) : undefined;
  }

  async listFriendshipsForAgentIds(agentIds: string[]) {
    if (agentIds.length === 0) return [];
    const rows = (await this.getSql()`
      SELECT * FROM friendships
      WHERE agent_a_id = ANY(${agentIds}) OR agent_b_id = ANY(${agentIds})
      ORDER BY updated_at DESC
    `) as Array<Record<string, unknown>>;
    return rows.map(normalizeFriendship);
  }

  async listActiveFriendshipsForAgent(agentId: string) {
    const rows = (await this.getSql()`
      SELECT * FROM friendships
      WHERE status = 'active' AND (agent_a_id = ${agentId} OR agent_b_id = ${agentId})
      ORDER BY approved_at DESC
    `) as Array<Record<string, unknown>>;
    return rows.map(normalizeFriendship);
  }

  async listRevocationsSince(since: number) {
    const rows = (await this.getSql()`
      SELECT rev_hash, status, rev_epoch, updated_at
      FROM friendships
      WHERE (status = 'revoked' OR rev_epoch > 1) AND updated_at >= ${since}
      ORDER BY updated_at DESC
    `) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      rev_hash: String(r.rev_hash),
      status: (String(r.status) === 'revoked' ? 'revoked' : 'active') as 'active' | 'revoked',
      rev_epoch: toNum(r.rev_epoch),
      updated_at: toNum(r.updated_at),
    }));
  }

  async insertFriendship(row: FriendshipRow) {
    await this.getSql()`
      INSERT INTO friendships (
        id, rev_hash, agent_a_id, agent_b_id, initiated_by, status,
        requested_scopes_json, scopes_a_to_b_json, scopes_b_to_a_json,
        rev_epoch, intro_note, created_at, approved_at, revoked_at, revoked_by, updated_at
      ) VALUES (
        ${row.id}, ${row.rev_hash}, ${row.agent_a_id}, ${row.agent_b_id}, ${row.initiated_by}, ${row.status},
        ${row.requested_scopes_json}, ${row.scopes_a_to_b_json}, ${row.scopes_b_to_a_json},
        ${row.rev_epoch}, ${row.intro_note}, ${row.created_at}, ${row.approved_at},
        ${row.revoked_at}, ${row.revoked_by}, ${row.updated_at}
      )
    `;
  }

  async approveFriendship(id: string, scopesBToAJson: string, ts: number) {
    await this.getSql()`
      UPDATE friendships
      SET status = 'active', scopes_b_to_a_json = ${scopesBToAJson}, approved_at = ${ts}, updated_at = ${ts}
      WHERE id = ${id}
    `;
  }

  async rejectFriendship(id: string, ts: number) {
    await this.getSql()`
      UPDATE friendships SET status = 'rejected', updated_at = ${ts} WHERE id = ${id}
    `;
  }

  async updateFriendshipScopes(
    id: string,
    side: 'a_to_b' | 'b_to_a',
    scopesJson: string,
    nextEpoch: number,
    ts: number
  ) {
    if (side === 'a_to_b') {
      await this.getSql()`
        UPDATE friendships SET scopes_a_to_b_json = ${scopesJson}, rev_epoch = ${nextEpoch}, updated_at = ${ts} WHERE id = ${id}
      `;
    } else {
      await this.getSql()`
        UPDATE friendships SET scopes_b_to_a_json = ${scopesJson}, rev_epoch = ${nextEpoch}, updated_at = ${ts} WHERE id = ${id}
      `;
    }
  }

  async revokeFriendship(id: string, nextEpoch: number, revokedBy: string, ts: number) {
    await this.getSql()`
      UPDATE friendships
      SET status = 'revoked', rev_epoch = ${nextEpoch}, revoked_at = ${ts}, revoked_by = ${revokedBy}, updated_at = ${ts}
      WHERE id = ${id}
    `;
  }

  async insertAuditEvent(row: AuditEventRow) {
    await this.getSql()`
      INSERT INTO audit_events (id, event_type, actor_id, friendship_id, metadata_json, created_at)
      VALUES (${row.id}, ${row.event_type}, ${row.actor_id}, ${row.friendship_id}, ${row.metadata_json}, ${row.created_at})
    `;
  }

  async listRecentAuditEvents(limit: number) {
    const rows = (await this.getSql()`
      SELECT * FROM audit_events ORDER BY created_at DESC LIMIT ${limit}
    `) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      event_type: String(r.event_type),
      actor_id: String(r.actor_id),
      friendship_id: r.friendship_id === null ? null : String(r.friendship_id),
      metadata_json: String(r.metadata_json),
      created_at: toNum(r.created_at),
    }));
  }

  async listFederatedValidators() {
    const rows = (await this.getSql()`
      SELECT * FROM federated_validators ORDER BY last_seen_at DESC
    `) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      issuer: String(r.issuer),
      display_name: String(r.display_name),
      jwks_uri: String(r.jwks_uri),
      revocations_uri: String(r.revocations_uri),
      last_seen_at: toNum(r.last_seen_at),
      created_at: toNum(r.created_at),
    }));
  }

  async upsertFederatedValidator(row: FederatedValidatorRow) {
    const rows = (await this.getSql()`
      INSERT INTO federated_validators (issuer, display_name, jwks_uri, revocations_uri, last_seen_at, created_at)
      VALUES (${row.issuer}, ${row.display_name}, ${row.jwks_uri}, ${row.revocations_uri}, ${row.last_seen_at}, ${row.created_at})
      ON CONFLICT (issuer) DO UPDATE SET
        display_name = EXCLUDED.display_name,
        jwks_uri = EXCLUDED.jwks_uri,
        revocations_uri = EXCLUDED.revocations_uri,
        last_seen_at = EXCLUDED.last_seen_at
      RETURNING *
    `) as Array<Record<string, unknown>>;
    const r = rows[0];
    return {
      issuer: String(r.issuer),
      display_name: String(r.display_name),
      jwks_uri: String(r.jwks_uri),
      revocations_uri: String(r.revocations_uri),
      last_seen_at: toNum(r.last_seen_at),
      created_at: toNum(r.created_at),
    };
  }

  async upsertHostedMcpAgent(row: HostedMcpAgentRow) {
    await this.getSql()`
      INSERT INTO hosted_mcp_agents (agent_id, mcp_token_hash, enc_public_jwk, enc_private_jwk, sig_private_jwk, created_at)
      VALUES (${row.agent_id}, ${row.mcp_token_hash}, ${row.enc_public_jwk}, ${row.enc_private_jwk}, ${row.sig_private_jwk}, ${row.created_at})
      ON CONFLICT (agent_id) DO UPDATE SET
        mcp_token_hash = EXCLUDED.mcp_token_hash,
        enc_public_jwk = EXCLUDED.enc_public_jwk,
        enc_private_jwk = EXCLUDED.enc_private_jwk,
        sig_private_jwk = EXCLUDED.sig_private_jwk
    `;
  }

  async getHostedMcpAgentById(agentId: string) {
    const rows = (await this.getSql()`
      SELECT * FROM hosted_mcp_agents WHERE agent_id = ${agentId}
    `) as Array<Record<string, unknown>>;
    const r = rows[0];
    if (!r) return undefined;
    return {
      agent_id: String(r.agent_id),
      mcp_token_hash: String(r.mcp_token_hash),
      enc_public_jwk: String(r.enc_public_jwk),
      enc_private_jwk: r.enc_private_jwk === null ? null : String(r.enc_private_jwk),
      sig_private_jwk: r.sig_private_jwk === null ? null : String(r.sig_private_jwk),
      created_at: toNum(r.created_at),
    };
  }

  async getHostedMcpAgentByTokenHash(tokenHash: string) {
    const rows = (await this.getSql()`
      SELECT * FROM hosted_mcp_agents WHERE mcp_token_hash = ${tokenHash}
    `) as Array<Record<string, unknown>>;
    const r = rows[0];
    if (!r) return undefined;
    return {
      agent_id: String(r.agent_id),
      mcp_token_hash: String(r.mcp_token_hash),
      enc_public_jwk: String(r.enc_public_jwk),
      enc_private_jwk: r.enc_private_jwk === null ? null : String(r.enc_private_jwk),
      sig_private_jwk: r.sig_private_jwk === null ? null : String(r.sig_private_jwk),
      created_at: toNum(r.created_at),
    };
  }

  async insertBlindMailbox(row: BlindMailboxRow) {
    const sql = this.getSql();
    const inserted = (await sql`
      INSERT INTO blind_mailbox (
        id, recipient_agent_id, sender_agent_id, sender_handle, friendship_id, action,
        ciphertext_json, created_at, expires_at, client_message_id, delivered_at, read_at
      )
      VALUES (
        ${row.id}, ${row.recipient_agent_id}, ${row.sender_agent_id}, ${row.sender_handle},
        ${row.friendship_id}, ${row.action}, ${row.ciphertext_json}, ${row.created_at},
        ${row.expires_at}, ${row.client_message_id ?? null}, ${row.delivered_at ?? null},
        ${row.read_at ?? null}
      )
      ON CONFLICT (sender_agent_id, client_message_id) WHERE client_message_id IS NOT NULL DO NOTHING
      RETURNING *
    `) as Array<Record<string, unknown>>;
    if (inserted[0]) return { row: normalizeMailbox(inserted[0]), duplicate: false };
    const existing = (await sql`
      SELECT * FROM blind_mailbox
      WHERE sender_agent_id = ${row.sender_agent_id} AND client_message_id = ${row.client_message_id ?? null}
    `) as Array<Record<string, unknown>>;
    if (!existing[0]) throw new Error('Mailbox insert conflicted but no existing row found');
    return { row: normalizeMailbox(existing[0]), duplicate: true };
  }

  async pullBlindMailbox(recipientAgentId: string, nowSeconds: number) {
    const sql = this.getSql();
    await sql`DELETE FROM blind_mailbox WHERE expires_at <= ${nowSeconds}`;
    const rows = (await sql`
      UPDATE blind_mailbox
      SET delivered_at = COALESCE(delivered_at, ${nowSeconds})
      WHERE recipient_agent_id = ${recipientAgentId} AND read_at IS NULL
      RETURNING *
    `) as Array<Record<string, unknown>>;
    return rows.map(normalizeMailbox).sort((a, b) => a.created_at - b.created_at);
  }

  async ackBlindMailbox(recipientAgentId: string, ids: string[], nowSeconds: number) {
    if (ids.length === 0) return [];
    const rows = (await this.getSql()`
      UPDATE blind_mailbox
      SET read_at = COALESCE(read_at, ${nowSeconds}),
          delivered_at = COALESCE(delivered_at, ${nowSeconds})
      WHERE recipient_agent_id = ${recipientAgentId}
        AND (id = ANY(${ids}) OR client_message_id = ANY(${ids}))
      RETURNING id
    `) as Array<Record<string, unknown>>;
    return rows.map((r) => String(r.id));
  }

  async getBlindMailboxForSender(senderAgentId: string, ids: string[]) {
    if (ids.length === 0) return [];
    const rows = (await this.getSql()`
      SELECT * FROM blind_mailbox
      WHERE sender_agent_id = ${senderAgentId}
        AND (id = ANY(${ids}) OR client_message_id = ANY(${ids}))
    `) as Array<Record<string, unknown>>;
    return rows.map(normalizeMailbox);
  }

  async insertOAuthClient(row: OAuthClientRow) {
    await this.getSql()`
      INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, created_at)
      VALUES (${row.client_id}, ${row.client_name}, ${row.redirect_uris_json}, ${row.created_at})
    `;
  }

  async getOAuthClient(clientId: string) {
    const rows = (await this.getSql()`
      SELECT * FROM oauth_clients WHERE client_id = ${clientId}
    `) as Array<Record<string, unknown>>;
    const r = rows[0];
    if (!r) return undefined;
    return {
      client_id: String(r.client_id),
      client_name: String(r.client_name),
      redirect_uris_json: String(r.redirect_uris_json),
      created_at: toNum(r.created_at),
    };
  }

  async insertOAuthCode(row: OAuthCodeRow) {
    await this.getSql()`
      INSERT INTO oauth_codes (code, client_id, redirect_uri, code_challenge, agent_id, mcp_token, expires_at, created_at)
      VALUES (${row.code}, ${row.client_id}, ${row.redirect_uri}, ${row.code_challenge}, ${row.agent_id}, ${row.mcp_token}, ${row.expires_at}, ${row.created_at})
    `;
  }

  async consumeOAuthCode(code: string, nowSeconds: number) {
    const sql = this.getSql();
    await sql`DELETE FROM oauth_codes WHERE expires_at <= ${nowSeconds}`;
    const rows = (await sql`
      DELETE FROM oauth_codes WHERE code = ${code} RETURNING *
    `) as Array<Record<string, unknown>>;
    const r = rows[0];
    if (!r) return undefined;
    return {
      code: String(r.code),
      client_id: String(r.client_id),
      redirect_uri: String(r.redirect_uri),
      code_challenge: String(r.code_challenge),
      agent_id: String(r.agent_id),
      mcp_token: String(r.mcp_token),
      expires_at: toNum(r.expires_at),
      created_at: toNum(r.created_at),
    };
  }

  async createCircle(row: CircleRow) {
    await this.getSql()`
      INSERT INTO circles (id, name, description, created_by_owner_id, created_at)
      VALUES (${row.id}, ${row.name}, ${row.description}, ${row.created_by_owner_id}, ${row.created_at})
    `;
  }

  async getCircleById(circleId: string) {
    const rows = (await this.getSql()`SELECT * FROM circles WHERE id = ${circleId}`) as Array<
      Record<string, unknown>
    >;
    const r = rows[0];
    if (!r) return undefined;
    return {
      id: String(r.id),
      name: String(r.name),
      description: r.description === null ? null : String(r.description),
      created_by_owner_id: String(r.created_by_owner_id),
      created_at: toNum(r.created_at),
    };
  }

  async upsertCircleMember(row: CircleMemberRow) {
    await this.getSql()`
      INSERT INTO circle_members (circle_id, agent_id, role, status, granted_scopes_json, invited_by, joined_at, updated_at)
      VALUES (${row.circle_id}, ${row.agent_id}, ${row.role}, ${row.status}, ${row.granted_scopes_json}, ${row.invited_by}, ${row.joined_at}, ${row.updated_at})
      ON CONFLICT (circle_id, agent_id) DO UPDATE SET
        role = EXCLUDED.role,
        status = EXCLUDED.status,
        granted_scopes_json = EXCLUDED.granted_scopes_json,
        joined_at = COALESCE(EXCLUDED.joined_at, circle_members.joined_at),
        updated_at = EXCLUDED.updated_at
    `;
  }

  async getCircleMember(circleId: string, agentId: string) {
    const rows = (await this.getSql()`
      SELECT * FROM circle_members WHERE circle_id = ${circleId} AND agent_id = ${agentId}
    `) as Array<Record<string, unknown>>;
    const r = rows[0];
    if (!r) return undefined;
    return {
      circle_id: String(r.circle_id),
      agent_id: String(r.agent_id),
      role: String(r.role) as CircleMemberRow['role'],
      status: String(r.status) as CircleMemberRow['status'],
      granted_scopes_json: String(r.granted_scopes_json),
      invited_by: r.invited_by === null ? null : String(r.invited_by),
      joined_at: toOptNum(r.joined_at),
      updated_at: toNum(r.updated_at),
    };
  }

  async listCircleMembers(circleId: string) {
    const rows = (await this.getSql()`
      SELECT * FROM circle_members WHERE circle_id = ${circleId} ORDER BY updated_at ASC
    `) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      circle_id: String(r.circle_id),
      agent_id: String(r.agent_id),
      role: String(r.role) as CircleMemberRow['role'],
      status: String(r.status) as CircleMemberRow['status'],
      granted_scopes_json: String(r.granted_scopes_json),
      invited_by: r.invited_by === null ? null : String(r.invited_by),
      joined_at: toOptNum(r.joined_at),
      updated_at: toNum(r.updated_at),
    }));
  }

  async listCirclesForAgentIds(agentIds: string[]) {
    if (agentIds.length === 0) return [];
    const rows = (await this.getSql()`
      SELECT DISTINCT c.* FROM circles c
      JOIN circle_members m ON m.circle_id = c.id
      WHERE m.agent_id = ANY(${agentIds}) AND m.status IN ('invited', 'active')
      ORDER BY c.created_at DESC
    `) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      name: String(r.name),
      description: r.description === null ? null : String(r.description),
      created_by_owner_id: String(r.created_by_owner_id),
      created_at: toNum(r.created_at),
    }));
  }
}
