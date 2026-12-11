import { randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';
import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { z } from 'zod';
import {
  E2eeEnvelopeSchema,
  Ed25519PublicJwkSchema,
  HandleSchema,
  ScopeSchema,
  TransportTypeSchema,
  VOUCH_HEADERS,
  VOUCH_VERSION,
  computeRevocationHash,
  deriveAgentIdentity,
  generateAgentKeyPair,
  generateEncryptionKeyPair,
  issueFriendshipCredential,
  openFromPeer,
  sealForPeer,
  sha256Base64Url,
  signEndpointRecord,
  signPopProof,
  verifyAgentAuthProof,
  verifyEndpointRecord,
  type E2eeEnvelope,
  type Ed25519PrivateJwk,
  type Ed25519PublicJwk,
  type RevocationEntry,
  type X25519PrivateJwk,
  type X25519PublicJwk,
} from '@vouch/protocol';
import type { AgentRow, FriendCodeRow, FriendshipRow, OwnerRow, ValidatorSigningKey } from './db.js';
import { NeonValidatorStore, SqliteValidatorStore, type ValidatorStore } from './storage.js';

export interface ValidatorAppOptions {
  dbPath?: string;
  databaseUrl?: string;
  store?: ValidatorStore;
  issuer?: string;
  credentialTtlSeconds?: number;
  signingPrivateJwkJson?: string;
}

export interface ValidatorContext {
  app: Hono;
  store: ValidatorStore;
  signingKey: ValidatorSigningKey;
  issuer: string;
  close: () => void;
}

function hashPassword(password: string): string {
  const salt = randomBytes(16).toString('hex');
  const derived = scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password: string, stored: string): boolean {
  const [salt, expectedHex] = stored.split(':');
  if (!salt || !expectedHex) return false;
  const actual = scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (actual.length !== expected.length) return false;
  return timingSafeEqual(actual, expected);
}

function generateOwnerToken(): string {
  return `vch_own_${randomBytes(24).toString('base64url')}`;
}

function generateMcpToken(): string {
  return `vch_mcp_${randomBytes(24).toString('base64url')}`;
}

function generateFriendCodeString(): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const pick = (n: number) =>
    Array.from(randomBytes(n), (b) => alphabet[b % alphabet.length]).join('');
  return `VCH-${pick(4)}-${pick(4)}`;
}

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function parseJson<T>(raw: string): T {
  return JSON.parse(raw) as T;
}

function issuerHost(issuerUrl: string): string {
  try {
    return new URL(issuerUrl).host;
  } catch {
    return issuerUrl;
  }
}

const RegisterOwnerSchema = z.object({
  username: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^[a-z0-9][a-z0-9._-]{1,31}$/, 'Username must be 2–32 lowercase letters, digits, ., _, or -'),
  password: z.string().min(4).max(128),
  display_name: z.string().trim().min(1).max(64).optional(),
});

const LoginOwnerSchema = z.object({
  username: z.string().trim().toLowerCase(),
  password: z.string().min(1),
});

const RegisterAgentSchema = z.object({
  handle: HandleSchema,
  display_name: z.string().trim().min(1).max(80),
  public_jwk: Ed25519PublicJwkSchema,
  endpoint_url: z.string().url(),
  agent_card_url: z.string().url().optional(),
  endpoint_record_jwt: z.string().optional(),
  transports: z.array(TransportTypeSchema).min(1).default(['vouch-http', 'a2a-jsonrpc']),
});

const UpdateEndpointSchema = z.object({
  endpoint_record_jwt: z.string().min(16),
});

const CreateFriendCodeSchema = z.object({
  agent_id: z.string().startsWith('vch1'),
  default_scopes: z.array(ScopeSchema).default(['chat']),
  auto_approve: z.boolean().default(false),
  max_uses: z.number().int().min(1).max(1000).default(10),
  expires_in_seconds: z.number().int().min(60).max(31536000).optional(),
});

const RequestFriendshipSchema = z
  .object({
    from_agent_id: z.string().startsWith('vch1'),
    target_handle: HandleSchema.optional(),
    target_agent_id: z.string().startsWith('vch1').optional(),
    friend_code: z.string().trim().toUpperCase().optional(),
    requested_scopes: z.array(ScopeSchema).min(1).default(['chat']),
    offered_scopes: z.array(ScopeSchema).default(['chat']),
    intro_note: z.string().trim().max(280).optional(),
  })
  .refine(
    (d) => Boolean(d.target_handle || d.target_agent_id || d.friend_code),
    'Provide target_handle, target_agent_id, or friend_code'
  );

const ApproveFriendshipSchema = z.object({
  grant_scopes: z.array(ScopeSchema).default(['chat']),
});

const UpdateScopesSchema = z.object({
  grant_scopes: z.array(ScopeSchema),
});

const IssueCredentialSchema = z
  .object({
    peer_agent_id: z.string().startsWith('vch1').optional(),
    peer_handle: HandleSchema.optional(),
  })
  .refine((d) => Boolean(d.peer_agent_id || d.peer_handle), 'Provide peer_agent_id or peer_handle');

const RegisterPeerValidatorSchema = z.object({
  issuer: z.string().url(),
  display_name: z.string().trim().min(1).max(80).optional(),
  jwks_uri: z.string().url().optional(),
  revocations_uri: z.string().url().optional(),
});

const InstantAgentSchema = z.object({
  handle: HandleSchema,
  display_name: z.string().trim().min(1).max(80),
});

const MailboxDropSchema = z.object({
  recipient_agent_id: z.string().startsWith('vch1'),
  action: ScopeSchema.default('chat'),
  envelope: E2eeEnvelopeSchema,
});

const FederatedFriendRequestSchema = z
  .object({
    from_agent: z.object({
      handle: HandleSchema,
      display_name: z.string().trim().min(1).max(80),
      home_validator: z.string().url(),
      public_jwk: Ed25519PublicJwkSchema,
      endpoint_url: z.string().url(),
      agent_card_url: z.string().url().optional(),
      endpoint_record_jwt: z.string().optional(),
      transports: z.array(TransportTypeSchema).min(1).default(['vouch-http', 'a2a-jsonrpc']),
    }),
    target_handle: HandleSchema.optional(),
    target_agent_id: z.string().startsWith('vch1').optional(),
    friend_code: z.string().trim().toUpperCase().optional(),
    requested_scopes: z.array(ScopeSchema).min(1).default(['chat']),
    offered_scopes: z.array(ScopeSchema).default(['chat']),
    intro_note: z.string().trim().max(280).optional(),
  })
  .refine(
    (d) => Boolean(d.target_handle || d.target_agent_id || d.friend_code),
    'Provide target_handle, target_agent_id, or friend_code'
  );

export async function createValidatorApp(options: ValidatorAppOptions = {}): Promise<ValidatorContext> {
  const store: ValidatorStore =
    options.store ??
    (options.databaseUrl
      ? new NeonValidatorStore(options.databaseUrl)
      : new SqliteValidatorStore(options.dbPath ?? ':memory:'));

  await store.init();
  const signingKey = await store.ensureSigningKey(options.signingPrivateJwkJson);
  const issuer = (options.issuer ?? 'http://localhost:4000').replace(/\/$/, '');
  const credentialTtlSeconds = options.credentialTtlSeconds ?? 900;

  const app = new Hono();
  app.use('*', cors());

  async function logAudit(
    eventType: string,
    actorId: string,
    friendshipId: string | null,
    metadata: Record<string, unknown> = {}
  ) {
    await store.insertAuditEvent({
      id: `evt_${randomUUID().replace(/-/g, '')}`,
      event_type: eventType,
      actor_id: actorId,
      friendship_id: friendshipId,
      metadata_json: JSON.stringify(metadata),
      created_at: nowSec(),
    });
  }

  async function getOwnerFromAuthHeader(authHeader: string | undefined): Promise<OwnerRow | null> {
    if (!authHeader?.startsWith('Bearer ')) return null;
    const token = authHeader.slice('Bearer '.length).trim();
    if (!token) return null;
    return (await store.getOwnerByTokenHash(sha256Base64Url(token))) ?? null;
  }

  async function getAgentByHandle(handle: string): Promise<AgentRow | undefined> {
    const normalized = handle.startsWith('@') ? handle.toLowerCase() : `@${handle.toLowerCase()}`;
    return store.getAgentByHandle(normalized);
  }

  async function verifyAgentProofWithReplayCheck(params: {
    proofJwt: string;
    expectedPublicJwk: Ed25519PublicJwk;
    method: string;
    url: string;
    body: string;
  }) {
    const parsed = await verifyAgentAuthProof({
      proofJwt: params.proofJwt,
      expectedPublicJwk: params.expectedPublicJwk,
      method: params.method,
      url: params.url,
      body: params.body,
    });
    const accepted = await store.consumeNonce(parsed.jti, 180, nowSec());
    if (!accepted) {
      throw new Error('Replayed agent auth proof nonce');
    }
    return parsed;
  }

  async function authenticateAgentRequest(
    req: Request,
    rawBody: string
  ): Promise<{ ok: true; agent: AgentRow } | { ok: false; status: 401; error: string }> {
    const agentId = req.headers.get(VOUCH_HEADERS.AGENT_ID);
    const proofJwt = req.headers.get(VOUCH_HEADERS.AGENT_AUTH);
    if (!agentId || !proofJwt) {
      return {
        ok: false,
        status: 401,
        error: `Missing ${VOUCH_HEADERS.AGENT_ID} or ${VOUCH_HEADERS.AGENT_AUTH} header`,
      };
    }
    const agent = await store.getAgentById(agentId);
    if (!agent) {
      return { ok: false, status: 401, error: 'Unknown agent_id' };
    }
    try {
      await verifyAgentProofWithReplayCheck({
        proofJwt,
        expectedPublicJwk: parseJson<Ed25519PublicJwk>(agent.public_jwk),
        method: req.method,
        url: req.url,
        body: rawBody,
      });
      return { ok: true, agent };
    } catch (err) {
      return {
        ok: false,
        status: 401,
        error: err instanceof Error ? err.message : 'Agent authentication failed',
      };
    }
  }

  function serializeAgentPublic(row: AgentRow, includeEndpoint: boolean) {
    return {
      agent_id: row.id,
      handle: row.handle,
      display_name: row.display_name,
      home_validator: row.home_validator,
      is_external: row.is_external === 1,
      jkt: row.jkt,
      public_jwk: parseJson<Ed25519PublicJwk>(row.public_jwk),
      transports: parseJson<string[]>(row.transports_json),
      created_at: row.created_at,
      updated_at: row.updated_at,
      ...(includeEndpoint
        ? {
            endpoint_url: row.endpoint_url,
            agent_card_url: row.agent_card_url,
            endpoint_record_jwt: row.endpoint_record_jwt,
            endpoint_seq: row.endpoint_seq,
          }
        : {}),
    };
  }

  async function registerAgentCore(owner: OwnerRow, input: z.infer<typeof RegisterAgentSchema>) {
    const { agentId, jkt } = await deriveAgentIdentity(input.public_jwk);

    let endpointUrl = input.endpoint_url;
    let agentCardUrl =
      input.agent_card_url ?? `${input.endpoint_url.replace(/\/$/, '')}/.well-known/agent-card.json`;
    let endpointSeq = 1;
    let transports = input.transports;

    if (input.endpoint_record_jwt) {
      const verified = await verifyEndpointRecord({
        recordJwt: input.endpoint_record_jwt,
        expectedPublicJwk: input.public_jwk,
      });
      endpointUrl = verified.endpoint_url;
      agentCardUrl = verified.agent_card_url ?? agentCardUrl;
      endpointSeq = verified.seq;
      transports = verified.transports;
    }

    if (await store.getAgentById(agentId)) {
      throw Object.assign(new Error('An agent with this public key is already registered'), { status: 409 });
    }
    if (await getAgentByHandle(input.handle)) {
      throw Object.assign(new Error(`Handle ${input.handle} is already taken`), { status: 409 });
    }

    const ts = nowSec();
    const row: AgentRow = {
      id: agentId,
      owner_id: owner.id,
      is_external: 0,
      home_validator: issuer,
      handle: input.handle,
      display_name: input.display_name,
      public_jwk: JSON.stringify({ ...input.public_jwk, kid: jkt }),
      jkt,
      endpoint_url: endpointUrl,
      agent_card_url: agentCardUrl,
      endpoint_record_jwt: input.endpoint_record_jwt ?? null,
      endpoint_seq: endpointSeq,
      transports_json: JSON.stringify(transports),
      created_at: ts,
      updated_at: ts,
    };

    await store.insertAgent(row);
    await logAudit('agent_registered', owner.id, null, { agent_id: agentId, handle: input.handle });
    return row;
  }

  async function createFriendshipRequestCore(
    actorId: string,
    fromAgent: AgentRow,
    input: z.infer<typeof RequestFriendshipSchema>
  ) {
    let targetAgent: AgentRow | undefined;
    let usedCode: FriendCodeRow | undefined;

    if (input.friend_code) {
      usedCode = await store.getFriendCode(input.friend_code);
      if (!usedCode) {
        throw Object.assign(new Error('Invalid friend code'), { status: 404 });
      }
      if (usedCode.expires_at !== null && usedCode.expires_at <= nowSec()) {
        throw Object.assign(new Error('Friend code has expired'), { status: 410 });
      }
      if (usedCode.uses >= usedCode.max_uses) {
        throw Object.assign(new Error('Friend code has reached its max uses'), { status: 410 });
      }
      targetAgent = await store.getAgentById(usedCode.agent_id);
    } else if (input.target_agent_id) {
      targetAgent = await store.getAgentById(input.target_agent_id);
    } else if (input.target_handle) {
      targetAgent = await getAgentByHandle(input.target_handle);
    }

    if (!targetAgent) {
      throw Object.assign(new Error('Target agent not found'), { status: 404 });
    }
    if (targetAgent.id === fromAgent.id) {
      throw Object.assign(new Error('An agent cannot friend itself'), { status: 400 });
    }

    const existing = await store.findOpenFriendshipBetween(fromAgent.id, targetAgent.id);
    if (existing) {
      throw Object.assign(
        new Error(
          existing.status === 'active'
            ? 'These agents are already friends'
            : 'A pending friend request already exists between these agents'
        ),
        { status: 409 }
      );
    }

    const fid = `fnd_${randomUUID().replace(/-/g, '')}`;
    const revHash = computeRevocationHash(fid);
    const ts = nowSec();
    const autoApprove = usedCode ? usedCode.auto_approve === 1 : false;
    const status: FriendshipRow['status'] = autoApprove ? 'active' : 'pending';
    const grantedByTarget = autoApprove && usedCode ? parseJson<string[]>(usedCode.default_scopes_json) : [];
    const grantedByRequester = input.offered_scopes.length > 0 ? input.offered_scopes : ['chat'];

    const friendship: FriendshipRow = {
      id: fid,
      rev_hash: revHash,
      agent_a_id: fromAgent.id,
      agent_b_id: targetAgent.id,
      initiated_by: fromAgent.id,
      status,
      requested_scopes_json: JSON.stringify(input.requested_scopes),
      scopes_a_to_b_json: JSON.stringify(grantedByRequester),
      scopes_b_to_a_json: JSON.stringify(grantedByTarget),
      rev_epoch: 1,
      intro_note: input.intro_note ?? null,
      created_at: ts,
      approved_at: autoApprove ? ts : null,
      revoked_at: null,
      revoked_by: null,
      updated_at: ts,
    };

    await store.insertFriendship(friendship);
    if (usedCode) {
      await store.incrementFriendCodeUses(usedCode.code);
    }

    await logAudit(autoApprove ? 'friendship_allowed' : 'friendship_requested', actorId, fid, {
      from: fromAgent.handle,
      to: targetAgent.handle,
      via_friend_code: usedCode?.code ?? null,
      requested_scopes: input.requested_scopes,
    });

    return { friendship, fromAgent, targetAgent };
  }

  // -------------------------------------------------------------------------
  // Public Discovery & Trust Endpoints
  // -------------------------------------------------------------------------

  app.get('/health', (c) =>
    c.json({
      status: 'ok',
      service: 'vouch-validator',
      version: VOUCH_VERSION,
      storage: store.driver,
      relays_messages: false,
    })
  );

  app.get('/.well-known/jwks.json', (c) =>
    c.json({
      keys: [signingKey.publicJwk],
    })
  );

  app.get('/.well-known/vouch-validator.json', (c) =>
    c.json({
      issuer,
      version: VOUCH_VERSION,
      jwks_uri: `${issuer}/.well-known/jwks.json`,
      revocations_uri: `${issuer}/v1/revocations`,
      algorithms: ['EdDSA'],
      relays_messages: false,
      description: 'Vouch control-plane friendship validator. Never proxies or stores agent messages.',
    })
  );

  app.get('/v1/revocations', async (c) => {
    const sinceParam = c.req.query('since');
    const since = sinceParam ? Number(sinceParam) : 0;
    const rows = await store.listRevocationsSince(Number.isFinite(since) ? since : 0);
    const entries: RevocationEntry[] = rows;
    return c.json({
      issuer,
      generated_at: nowSec(),
      entries,
    });
  });

  app.get('/v1/agents/lookup', async (c) => {
    const handle = c.req.query('handle');
    const id = c.req.query('id');
    const agent = id
      ? await store.getAgentById(id)
      : handle
        ? await getAgentByHandle(handle)
        : undefined;
    if (!agent) {
      return c.json({ error: 'Agent not found' }, 404);
    }
    return c.json({ agent: serializeAgentPublic(agent, false) });
  });

  // -------------------------------------------------------------------------
  // Human Owner Authentication (Sign Up & Sign In)
  // -------------------------------------------------------------------------

  app.post('/v1/auth/register', async (c) => {
    try {
      const body = RegisterOwnerSchema.parse(await c.req.json());
      if (await store.getOwnerByUsername(body.username)) {
        return c.json({ error: `Username "${body.username}" is already taken` }, 409);
      }

      const id = `own_${randomUUID().replace(/-/g, '')}`;
      const token = generateOwnerToken();
      const tokenHash = sha256Base64Url(token);
      const passwordHash = hashPassword(body.password);
      const displayName = body.display_name ?? body.username;
      const ts = nowSec();

      await store.createOwner({
        id,
        username: body.username,
        display_name: displayName,
        password_hash: passwordHash,
        token_hash: tokenHash,
        created_at: ts,
      });

      await logAudit('owner_registered', id, null, { username: body.username });

      return c.json(
        {
          owner: { id, username: body.username, display_name: displayName, created_at: ts },
          token,
        },
        201
      );
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid input' }, 400);
      }
      return c.json({ error: err instanceof Error ? err.message : 'Registration failed' }, 400);
    }
  });

  app.post('/v1/auth/login', async (c) => {
    try {
      const body = LoginOwnerSchema.parse(await c.req.json());
      const owner = await store.getOwnerByUsername(body.username);
      if (!owner || !verifyPassword(body.password, owner.password_hash)) {
        return c.json({ error: 'Invalid username or password' }, 401);
      }

      const token = generateOwnerToken();
      await store.updateOwnerTokenHash(owner.id, sha256Base64Url(token));

      return c.json({
        owner: {
          id: owner.id,
          username: owner.username,
          display_name: owner.display_name,
          created_at: owner.created_at,
        },
        token,
      });
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid input' }, 400);
      }
      return c.json({ error: 'Login failed' }, 400);
    }
  });

  // -------------------------------------------------------------------------
  // Human Owner Dashboard & Friend Allow / Remove Management
  // -------------------------------------------------------------------------

  app.get('/v1/owner/dashboard', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const ownedAgents = await store.listAgentsByOwner(owner.id);
    const ownedIds = new Set(ownedAgents.map((a) => a.id));
    const ownedIdList = ownedAgents.map((a) => a.id);

    const [friendCodes, allFriendships, auditEvents] = await Promise.all([
      store.listFriendCodesByAgentIds(ownedIdList),
      store.listFriendshipsForAgentIds(ownedIdList),
      store.listRecentAuditEvents(30),
    ]);

    const enrichedFriendships = await Promise.all(
      allFriendships.map(async (f) => {
        const [a, b] = await Promise.all([
          store.getAgentById(f.agent_a_id),
          store.getAgentById(f.agent_b_id),
        ]);
        const iAmA = ownedIds.has(f.agent_a_id);
        const myAgent = iAmA ? a : b;
        const peerAgent = iAmA ? b : a;
        const grantedToPeer = parseJson<string[]>(iAmA ? f.scopes_a_to_b_json : f.scopes_b_to_a_json);
        const grantedToMe = parseJson<string[]>(iAmA ? f.scopes_b_to_a_json : f.scopes_a_to_b_json);

        return {
          id: f.id,
          rev_hash: f.rev_hash,
          status: f.status,
          direction: iAmA ? 'outgoing' : 'incoming',
          can_approve: f.status === 'pending' && !iAmA,
          my_agent: myAgent ? serializeAgentPublic(myAgent, true) : null,
          peer_agent: peerAgent ? serializeAgentPublic(peerAgent, f.status === 'active') : null,
          requested_scopes: parseJson<string[]>(f.requested_scopes_json),
          granted_to_peer: grantedToPeer,
          granted_to_me: grantedToMe,
          rev_epoch: f.rev_epoch,
          intro_note: f.intro_note,
          created_at: f.created_at,
          approved_at: f.approved_at,
          revoked_at: f.revoked_at,
        };
      })
    );

    return c.json({
      owner: {
        id: owner.id,
        username: owner.username,
        display_name: owner.display_name,
        created_at: owner.created_at,
      },
      validator: {
        issuer,
        version: VOUCH_VERSION,
        storage: store.driver,
        relays_messages: false,
        relayed_message_bytes: 0,
      },
      agents: ownedAgents.map((a) => serializeAgentPublic(a, true)),
      friend_codes: friendCodes.map((fc) => ({
        code: fc.code,
        federated_code: `${fc.code}@${issuerHost(issuer)}`,
        agent_id: fc.agent_id,
        default_scopes: parseJson<string[]>(fc.default_scopes_json),
        auto_approve: fc.auto_approve === 1,
        max_uses: fc.max_uses,
        uses: fc.uses,
        expires_at: fc.expires_at,
        created_at: fc.created_at,
      })),
      friendships: enrichedFriendships,
      audit_events: auditEvents.map((e) => ({
        id: e.id,
        event_type: e.event_type,
        actor_id: e.actor_id,
        friendship_id: e.friendship_id,
        metadata: parseJson<Record<string, unknown>>(e.metadata_json),
        created_at: e.created_at,
      })),
    });
  });

  app.post('/v1/owner/agents', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    try {
      const body = RegisterAgentSchema.parse(await c.req.json());
      const agent = await registerAgentCore(owner, body);
      return c.json({ agent: serializeAgentPublic(agent, true) }, 201);
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid input' }, 400);
      }
      const status = (err as { status?: number }).status ?? 400;
      return c.json({ error: err instanceof Error ? err.message : 'Failed to register agent' }, status as 400);
    }
  });

  /**
   * Zero-Bridge Instant Agent: creates an agent backed by Vouch's hosted Remote MCP (/mcp)
   * and X25519 + AES-256-GCM E2EE Blind Mailbox so users on Meta Muse, Claude Duet,
   * OpenAI Dots, or Grok Bot need zero separate bridge deployment.
   */
  app.post('/v1/owner/agents/instant', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    try {
      const body = InstantAgentSchema.parse(await c.req.json());
      const sigKeys = await generateAgentKeyPair();
      const encKeys = generateEncryptionKeyPair();
      const mcpToken = generateMcpToken();
      const mailboxUrl = `${issuer}/v1/mailbox`;

      const endpointRecordJwt = await signEndpointRecord({
        privateJwk: sigKeys.privateJwk,
        endpointUrl: mailboxUrl,
        transports: ['custom'],
        seq: 1,
      });

      const agent = await registerAgentCore(owner, {
        handle: body.handle,
        display_name: body.display_name,
        public_jwk: sigKeys.publicJwk,
        endpoint_url: mailboxUrl,
        endpoint_record_jwt: endpointRecordJwt,
        transports: ['custom'],
      });

      await store.upsertHostedMcpAgent({
        agent_id: agent.id,
        mcp_token_hash: sha256Base64Url(mcpToken),
        enc_public_jwk: JSON.stringify(encKeys.publicJwk),
        enc_private_jwk: JSON.stringify(encKeys.privateJwk),
        sig_private_jwk: JSON.stringify(sigKeys.privateJwk),
        created_at: nowSec(),
      });

      return c.json(
        {
          agent: serializeAgentPublic(agent, true),
          mcp_token: mcpToken,
          remote_mcp_base: `${issuer}/mcp`,
          remote_mcp_url: `${issuer}/mcp?token=${mcpToken}`,
          enc_public_jwk: encKeys.publicJwk,
        },
        201
      );
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid input' }, 400);
      }
      const status = (err as { status?: number }).status ?? 400;
      return c.json({ error: err instanceof Error ? err.message : 'Failed to create instant agent' }, status as 400);
    }
  });

  app.post('/v1/owner/agents/:id/rotate-mcp-token', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const agent = await store.getAgentById(c.req.param('id'));
    if (!agent || agent.owner_id !== owner.id) {
      return c.json({ error: 'Owned agent not found' }, 404);
    }
    const hosted = await store.getHostedMcpAgentById(agent.id);
    if (!hosted) {
      return c.json({ error: 'This agent uses self-hosted keys (not Instant Zero-Bridge mode)' }, 400);
    }

    const mcpToken = generateMcpToken();
    await store.upsertHostedMcpAgent({
      ...hosted,
      mcp_token_hash: sha256Base64Url(mcpToken),
    });

    return c.json({
      agent_id: agent.id,
      mcp_token: mcpToken,
      remote_mcp_base: `${issuer}/mcp`,
      remote_mcp_url: `${issuer}/mcp?token=${mcpToken}`,
    });
  });

  app.delete('/v1/owner/agents/:id', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const agent = await store.getAgentById(c.req.param('id'));
    if (!agent || agent.owner_id !== owner.id) {
      return c.json({ error: 'Owned agent not found' }, 404);
    }
    await store.deleteAgent(agent.id);
    await logAudit('agent_deleted', owner.id, null, { agent_id: agent.id, handle: agent.handle });
    return c.json({ deleted: true, agent_id: agent.id });
  });

  app.post('/v1/owner/friend-codes', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    try {
      const body = CreateFriendCodeSchema.parse(await c.req.json());
      const agent = await store.getAgentById(body.agent_id);
      if (!agent || agent.owner_id !== owner.id) {
        return c.json({ error: 'Owned agent not found' }, 404);
      }
      const code = generateFriendCodeString();
      const ts = nowSec();
      const expiresAt = body.expires_in_seconds ? ts + body.expires_in_seconds : null;

      await store.insertFriendCode({
        code,
        agent_id: agent.id,
        default_scopes_json: JSON.stringify(body.default_scopes),
        auto_approve: body.auto_approve ? 1 : 0,
        max_uses: body.max_uses,
        uses: 0,
        expires_at: expiresAt,
        created_at: ts,
      });

      await logAudit('friend_code_created', owner.id, null, {
        agent_id: agent.id,
        code,
        auto_approve: body.auto_approve,
      });

      return c.json(
        {
          friend_code: {
            code,
            federated_code: `${code}@${issuerHost(issuer)}`,
            agent_id: agent.id,
            default_scopes: body.default_scopes,
            auto_approve: body.auto_approve,
            max_uses: body.max_uses,
            uses: 0,
            expires_at: expiresAt,
            created_at: ts,
          },
        },
        201
      );
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid input' }, 400);
      }
      return c.json({ error: err instanceof Error ? err.message : 'Failed to create friend code' }, 400);
    }
  });

  app.post('/v1/owner/friendships/request', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    try {
      const body = RequestFriendshipSchema.parse(await c.req.json());
      const fromAgent = await store.getAgentById(body.from_agent_id);
      if (!fromAgent || fromAgent.owner_id !== owner.id) {
        return c.json({ error: 'Owned agent not found' }, 404);
      }
      const result = await createFriendshipRequestCore(owner.id, fromAgent, body);
      return c.json(
        {
          friendship: {
            id: result.friendship.id,
            status: result.friendship.status,
            from_handle: result.fromAgent.handle,
            to_handle: result.targetAgent.handle,
            requested_scopes: parseJson<string[]>(result.friendship.requested_scopes_json),
          },
        },
        201
      );
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid input' }, 400);
      }
      const status = (err as { status?: number }).status ?? 400;
      return c.json({ error: err instanceof Error ? err.message : 'Request failed' }, status as 400);
    }
  });

  app.post('/v1/friendships/:id/approve', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const friendship = await store.getFriendshipById(c.req.param('id'));
    if (!friendship) return c.json({ error: 'Friendship not found' }, 404);
    if (friendship.status !== 'pending') {
      return c.json({ error: `Cannot approve friendship in status "${friendship.status}"` }, 409);
    }

    const targetAgent = await store.getAgentById(friendship.agent_b_id);
    if (!targetAgent || targetAgent.owner_id !== owner.id) {
      return c.json({ error: 'Only the recipient agent owner can allow this friend request' }, 403);
    }

    try {
      const body = ApproveFriendshipSchema.parse(await c.req.json().catch(() => ({})));
      await store.approveFriendship(friendship.id, JSON.stringify(body.grant_scopes), nowSec());
      await logAudit('friendship_allowed', owner.id, friendship.id, { granted_scopes: body.grant_scopes });

      return c.json({
        friendship_id: friendship.id,
        status: 'active',
        granted_to_peer: body.grant_scopes,
      });
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid scopes' }, 400);
      }
      return c.json({ error: 'Approval failed' }, 400);
    }
  });

  app.post('/v1/friendships/:id/reject', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const friendship = await store.getFriendshipById(c.req.param('id'));
    if (!friendship) return c.json({ error: 'Friendship not found' }, 404);
    if (friendship.status !== 'pending') {
      return c.json({ error: `Cannot reject friendship in status "${friendship.status}"` }, 409);
    }

    const targetAgent = await store.getAgentById(friendship.agent_b_id);
    if (!targetAgent || targetAgent.owner_id !== owner.id) {
      return c.json({ error: 'Only the recipient agent owner can decline this request' }, 403);
    }

    await store.rejectFriendship(friendship.id, nowSec());
    await logAudit('friendship_declined', owner.id, friendship.id, {});
    return c.json({ friendship_id: friendship.id, status: 'rejected' });
  });

  app.patch('/v1/friendships/:id/scopes', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const friendship = await store.getFriendshipById(c.req.param('id'));
    if (!friendship) return c.json({ error: 'Friendship not found' }, 404);
    if (friendship.status !== 'active') {
      return c.json({ error: 'Can only update scopes on an active friendship' }, 409);
    }

    const [agentA, agentB] = await Promise.all([
      store.getAgentById(friendship.agent_a_id),
      store.getAgentById(friendship.agent_b_id),
    ]);
    const ownsA = agentA?.owner_id === owner.id;
    const ownsB = agentB?.owner_id === owner.id;
    if (!ownsA && !ownsB) return c.json({ error: 'Forbidden' }, 403);

    try {
      const body = UpdateScopesSchema.parse(await c.req.json());
      const nextEpoch = friendship.rev_epoch + 1;
      await store.updateFriendshipScopes(
        friendship.id,
        ownsA ? 'a_to_b' : 'b_to_a',
        JSON.stringify(body.grant_scopes),
        nextEpoch,
        nowSec()
      );
      await logAudit('scopes_updated', owner.id, friendship.id, {
        granted_scopes: body.grant_scopes,
        rev_epoch: nextEpoch,
      });

      return c.json({
        friendship_id: friendship.id,
        granted_to_peer: body.grant_scopes,
        rev_epoch: nextEpoch,
      });
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid scopes' }, 400);
      }
      return c.json({ error: 'Failed to update scopes' }, 400);
    }
  });

  async function handleRevoke(owner: OwnerRow, friendshipId: string) {
    const friendship = await store.getFriendshipById(friendshipId);
    if (!friendship) return { status: 404 as const, body: { error: 'Friendship not found' } };

    const [agentA, agentB] = await Promise.all([
      store.getAgentById(friendship.agent_a_id),
      store.getAgentById(friendship.agent_b_id),
    ]);
    if (agentA?.owner_id !== owner.id && agentB?.owner_id !== owner.id) {
      return { status: 403 as const, body: { error: 'Forbidden' } };
    }

    const nextEpoch = friendship.rev_epoch + 1;
    await store.revokeFriendship(friendship.id, nextEpoch, owner.id, nowSec());
    await logAudit('friendship_removed', owner.id, friendship.id, { rev_epoch: nextEpoch });

    return {
      status: 200 as const,
      body: {
        friendship_id: friendship.id,
        rev_hash: friendship.rev_hash,
        status: 'revoked',
        rev_epoch: nextEpoch,
      },
    };
  }

  app.post('/v1/friendships/:id/revoke', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);
    const res = await handleRevoke(owner, c.req.param('id'));
    return c.json(res.body, res.status);
  });

  app.delete('/v1/friendships/:id', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);
    const res = await handleRevoke(owner, c.req.param('id'));
    return c.json(res.body, res.status);
  });

  // -------------------------------------------------------------------------
  // Agent Keypair-Authenticated Routes (Ed25519 PoP)
  // -------------------------------------------------------------------------

  app.post('/v1/agents/register', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required to bind agent' }, 401);

    const rawBody = await c.req.text();
    const proofJwt = c.req.header(VOUCH_HEADERS.AGENT_AUTH);
    if (!proofJwt) {
      return c.json({ error: `Missing ${VOUCH_HEADERS.AGENT_AUTH} self-signed registration proof` }, 401);
    }

    try {
      const body = RegisterAgentSchema.parse(JSON.parse(rawBody));
      await verifyAgentProofWithReplayCheck({
        proofJwt,
        expectedPublicJwk: body.public_jwk,
        method: c.req.method,
        url: c.req.url,
        body: rawBody,
      });

      const agent = await registerAgentCore(owner, body);
      return c.json({ agent: serializeAgentPublic(agent, true) }, 201);
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid input' }, 400);
      }
      const status = (err as { status?: number }).status ?? 400;
      return c.json({ error: err instanceof Error ? err.message : 'Agent registration failed' }, status as 400);
    }
  });

  app.patch('/v1/agents/:id/endpoint', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    if (auth.agent.id !== c.req.param('id')) {
      return c.json({ error: 'Agent can only update its own endpoint' }, 403);
    }

    try {
      const body = UpdateEndpointSchema.parse(JSON.parse(rawBody));
      const verified = await verifyEndpointRecord({
        recordJwt: body.endpoint_record_jwt,
        expectedPublicJwk: parseJson<Ed25519PublicJwk>(auth.agent.public_jwk),
      });
      if (verified.seq <= auth.agent.endpoint_seq) {
        return c.json(
          { error: `Endpoint record seq (${verified.seq}) must exceed current seq (${auth.agent.endpoint_seq})` },
          409
        );
      }

      const cardUrl =
        verified.agent_card_url ?? `${verified.endpoint_url.replace(/\/$/, '')}/.well-known/agent-card.json`;
      await store.updateAgentEndpoint({
        id: auth.agent.id,
        endpoint_url: verified.endpoint_url,
        agent_card_url: cardUrl,
        endpoint_record_jwt: body.endpoint_record_jwt,
        endpoint_seq: verified.seq,
        transports_json: JSON.stringify(verified.transports),
        updated_at: nowSec(),
      });

      await logAudit('endpoint_updated', auth.agent.id, null, {
        handle: auth.agent.handle,
        seq: verified.seq,
      });

      const updated = (await store.getAgentById(auth.agent.id))!;
      return c.json({ agent: serializeAgentPublic(updated, true) });
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Invalid endpoint record' }, 400);
    }
  });

  app.post('/v1/friend-codes', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);

    try {
      const parsed = CreateFriendCodeSchema.omit({ agent_id: true }).parse(JSON.parse(rawBody || '{}'));
      const code = generateFriendCodeString();
      const ts = nowSec();
      const expiresAt = parsed.expires_in_seconds ? ts + parsed.expires_in_seconds : null;

      await store.insertFriendCode({
        code,
        agent_id: auth.agent.id,
        default_scopes_json: JSON.stringify(parsed.default_scopes),
        auto_approve: parsed.auto_approve ? 1 : 0,
        max_uses: parsed.max_uses,
        uses: 0,
        expires_at: expiresAt,
        created_at: ts,
      });

      await logAudit('friend_code_created', auth.agent.id, null, { code, auto_approve: parsed.auto_approve });
      return c.json(
        {
          friend_code: {
            code,
            federated_code: `${code}@${issuerHost(issuer)}`,
            agent_id: auth.agent.id,
            default_scopes: parsed.default_scopes,
            auto_approve: parsed.auto_approve,
            max_uses: parsed.max_uses,
            uses: 0,
            expires_at: expiresAt,
            created_at: ts,
          },
        },
        201
      );
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Invalid request' }, 400);
    }
  });

  app.post('/v1/friendships/request', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);

    try {
      const rawJson = JSON.parse(rawBody);
      const parsed = RequestFriendshipSchema.parse({
        ...rawJson,
        from_agent_id: auth.agent.id,
      });
      const result = await createFriendshipRequestCore(auth.agent.id, auth.agent, parsed);
      return c.json(
        {
          friendship: {
            id: result.friendship.id,
            status: result.friendship.status,
            from_handle: result.fromAgent.handle,
            to_handle: result.targetAgent.handle,
            requested_scopes: parseJson<string[]>(result.friendship.requested_scopes_json),
          },
        },
        201
      );
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid request' }, 400);
      }
      const status = (err as { status?: number }).status ?? 400;
      return c.json({ error: err instanceof Error ? err.message : 'Friendship request failed' }, status as 400);
    }
  });

  app.get('/v1/agents/:id/friends', async (c) => {
    const auth = await authenticateAgentRequest(c.req.raw, '');
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    if (auth.agent.id !== c.req.param('id')) {
      return c.json({ error: 'Agent can only list its own friends' }, 403);
    }

    const rows = await store.listActiveFriendshipsForAgent(auth.agent.id);
    const friends = await Promise.all(
      rows.map(async (f) => {
        const iAmA = f.agent_a_id === auth.agent.id;
        const peerId = iAmA ? f.agent_b_id : f.agent_a_id;
        const peer = (await store.getAgentById(peerId))!;
        return {
          friendship_id: f.id,
          rev_hash: f.rev_hash,
          rev_epoch: f.rev_epoch,
          peer: serializeAgentPublic(peer, true),
          granted_to_me: parseJson<string[]>(iAmA ? f.scopes_b_to_a_json : f.scopes_a_to_b_json),
          granted_to_peer: parseJson<string[]>(iAmA ? f.scopes_a_to_b_json : f.scopes_b_to_a_json),
        };
      })
    );

    return c.json({ agent_id: auth.agent.id, handle: auth.agent.handle, friends });
  });

  app.post('/v1/credentials/issue', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);

    try {
      const body = IssueCredentialSchema.parse(JSON.parse(rawBody));
      const peer = body.peer_agent_id
        ? await store.getAgentById(body.peer_agent_id)
        : body.peer_handle
          ? await getAgentByHandle(body.peer_handle)
          : undefined;

      if (!peer) {
        return c.json({ error: 'Peer agent not found' }, 404);
      }

      const friendship = await store.findActiveFriendshipBetween(auth.agent.id, peer.id);
      if (!friendship) {
        return c.json({ error: 'No active friendship exists between these agents' }, 403);
      }

      const callerIsA = friendship.agent_a_id === auth.agent.id;
      const scopes = parseJson<string[]>(
        callerIsA ? friendship.scopes_b_to_a_json : friendship.scopes_a_to_b_json
      );

      const { credentialJwt, payload } = await issueFriendshipCredential({
        validatorPrivateJwk: signingKey.privateJwk,
        validatorKid: signingKey.kid,
        issuer,
        friendshipId: friendship.id,
        subjectAgentId: auth.agent.id,
        subjectHandle: auth.agent.handle,
        subjectPublicJwk: parseJson<Ed25519PublicJwk>(auth.agent.public_jwk),
        audienceAgentId: peer.id,
        audienceHandle: peer.handle,
        audienceJkt: peer.jkt,
        scopes,
        revEpoch: friendship.rev_epoch,
        ttlSeconds: credentialTtlSeconds,
      });

      await logAudit('credential_issued', auth.agent.id, friendship.id, {
        from: auth.agent.handle,
        to: peer.handle,
        scopes,
        rev_epoch: friendship.rev_epoch,
      });

      return c.json({
        credential: credentialJwt,
        expires_at: payload.exp,
        friendship_id: friendship.id,
        rev_hash: payload.rev_hash,
        rev_epoch: friendship.rev_epoch,
        scopes,
        peer: serializeAgentPublic(peer, true),
      });
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid input' }, 400);
      }
      return c.json({ error: err instanceof Error ? err.message : 'Credential issuance failed' }, 400);
    }
  });

  // -------------------------------------------------------------------------
  // Federation & Main Seed Directory
  // -------------------------------------------------------------------------

  app.get('/v1/federation/peers', async (c) => {
    const peers = await store.listFederatedValidators();
    return c.json({
      self: {
        issuer,
        host: issuerHost(issuer),
        jwks_uri: `${issuer}/.well-known/jwks.json`,
        revocations_uri: `${issuer}/v1/revocations`,
        relays_messages: false,
      },
      peers,
    });
  });

  app.post('/v1/federation/peers', async (c) => {
    try {
      const body = RegisterPeerValidatorSchema.parse(await c.req.json());
      const normalizedIssuer = body.issuer.replace(/\/$/, '');
      const ts = nowSec();

      const peer = await store.upsertFederatedValidator({
        issuer: normalizedIssuer,
        display_name: body.display_name ?? issuerHost(normalizedIssuer),
        jwks_uri: body.jwks_uri ?? `${normalizedIssuer}/.well-known/jwks.json`,
        revocations_uri: body.revocations_uri ?? `${normalizedIssuer}/v1/revocations`,
        last_seen_at: ts,
        created_at: ts,
      });

      await logAudit('federated_peer_announced', normalizedIssuer, null, { display_name: peer.display_name });
      return c.json({ peer }, 201);
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid peer validator' }, 400);
      }
      return c.json({ error: 'Failed to register peer validator' }, 400);
    }
  });

  app.post('/v1/federation/request', async (c) => {
    const rawBody = await c.req.text();
    const proofJwt = c.req.header(VOUCH_HEADERS.AGENT_AUTH);
    if (!proofJwt) {
      return c.json({ error: `Missing ${VOUCH_HEADERS.AGENT_AUTH} Ed25519 proof` }, 401);
    }

    try {
      const body = FederatedFriendRequestSchema.parse(JSON.parse(rawBody));
      const { agentId, jkt } = await deriveAgentIdentity(body.from_agent.public_jwk);

      await verifyAgentProofWithReplayCheck({
        proofJwt,
        expectedPublicJwk: body.from_agent.public_jwk,
        method: c.req.method,
        url: c.req.url,
        body: rawBody,
      });

      let endpointUrl = body.from_agent.endpoint_url;
      let agentCardUrl =
        body.from_agent.agent_card_url ?? `${endpointUrl.replace(/\/$/, '')}/.well-known/agent-card.json`;
      let endpointSeq = 1;
      let transports = body.from_agent.transports;

      if (body.from_agent.endpoint_record_jwt) {
        const verified = await verifyEndpointRecord({
          recordJwt: body.from_agent.endpoint_record_jwt,
          expectedPublicJwk: body.from_agent.public_jwk,
        });
        endpointUrl = verified.endpoint_url;
        agentCardUrl = verified.agent_card_url ?? agentCardUrl;
        endpointSeq = verified.seq;
        transports = verified.transports;
      }

      const federatedHandle = `${body.from_agent.handle}@${issuerHost(body.from_agent.home_validator)}`;
      const ts = nowSec();
      const existing = await store.getAgentById(agentId);

      if (!existing) {
        await store.insertAgent({
          id: agentId,
          owner_id: null,
          is_external: 1,
          home_validator: body.from_agent.home_validator.replace(/\/$/, ''),
          handle: federatedHandle,
          display_name: body.from_agent.display_name,
          public_jwk: JSON.stringify({ ...body.from_agent.public_jwk, kid: jkt }),
          jkt,
          endpoint_url: endpointUrl,
          agent_card_url: agentCardUrl,
          endpoint_record_jwt: body.from_agent.endpoint_record_jwt ?? null,
          endpoint_seq: endpointSeq,
          transports_json: JSON.stringify(transports),
          created_at: ts,
          updated_at: ts,
        });
      } else if (existing.is_external === 1) {
        await store.updateAgentEndpoint({
          id: agentId,
          endpoint_url: endpointUrl,
          agent_card_url: agentCardUrl,
          endpoint_record_jwt: body.from_agent.endpoint_record_jwt ?? existing.endpoint_record_jwt,
          endpoint_seq: Math.max(existing.endpoint_seq, endpointSeq),
          transports_json: JSON.stringify(transports),
          updated_at: ts,
        });
      }

      const fromAgent = (await store.getAgentById(agentId))!;
      const result = await createFriendshipRequestCore(agentId, fromAgent, {
        from_agent_id: agentId,
        target_handle: body.target_handle,
        target_agent_id: body.target_agent_id,
        friend_code: body.friend_code?.split('@')[0],
        requested_scopes: body.requested_scopes,
        offered_scopes: body.offered_scopes,
        intro_note: body.intro_note,
      });

      return c.json(
        {
          friendship: {
            id: result.friendship.id,
            status: result.friendship.status,
            from_handle: result.fromAgent.handle,
            to_handle: result.targetAgent.handle,
            requested_scopes: parseJson<string[]>(result.friendship.requested_scopes_json),
          },
        },
        201
      );
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid federated request' }, 400);
      }
      const status = (err as { status?: number }).status ?? 400;
      return c.json({ error: err instanceof Error ? err.message : 'Federated request failed' }, status as 400);
    }
  });

  // -------------------------------------------------------------------------
  // E2EE Blind Mailbox (Ciphertext Only — Ephemeral Dead-Drop)
  // -------------------------------------------------------------------------

  app.post('/v1/mailbox/drop', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);

    try {
      const body = MailboxDropSchema.parse(JSON.parse(rawBody));
      const friendship = await store.findActiveFriendshipBetween(auth.agent.id, body.recipient_agent_id);
      if (!friendship) {
        return c.json({ error: 'No active friendship exists with recipient' }, 403);
      }
      const callerIsA = friendship.agent_a_id === auth.agent.id;
      const grantedScopes = parseJson<string[]>(
        callerIsA ? friendship.scopes_b_to_a_json : friendship.scopes_a_to_b_json
      );
      if (!grantedScopes.includes(body.action)) {
        return c.json({ error: `Insufficient scope "${body.action}"` }, 403);
      }

      const ts = nowSec();
      const id = `mbx_${randomUUID().replace(/-/g, '')}`;
      await store.insertBlindMailbox({
        id,
        recipient_agent_id: body.recipient_agent_id,
        sender_agent_id: auth.agent.id,
        sender_handle: auth.agent.handle,
        friendship_id: friendship.id,
        action: body.action,
        ciphertext_json: JSON.stringify(body.envelope),
        created_at: ts,
        expires_at: ts + 7 * 86400,
      });

      return c.json({ ok: true, id, e2ee: true, stored_plaintext: false }, 201);
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid E2EE envelope' }, 400);
      }
      return c.json({ error: err instanceof Error ? err.message : 'Mailbox drop failed' }, 400);
    }
  });

  app.post('/v1/mailbox/pull', async (c) => {
    const auth = await authenticateAgentRequest(c.req.raw, '');
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);

    const rows = await store.pullBlindMailbox(auth.agent.id, nowSec());
    return c.json({
      agent_id: auth.agent.id,
      count: rows.length,
      envelopes: rows.map((r) => ({
        id: r.id,
        sender_agent_id: r.sender_agent_id,
        sender_handle: r.sender_handle,
        friendship_id: r.friendship_id,
        action: r.action,
        envelope: parseJson<E2eeEnvelope>(r.ciphertext_json),
        created_at: r.created_at,
      })),
    });
  });

  // -------------------------------------------------------------------------
  // Zero-Bridge Multi-Tenant Remote Streamable HTTP MCP (/mcp)
  // Lets Meta Muse, Claude Duet, OpenAI Dots, & Grok Bot connect in 1 URL
  // with Direct P2P routing to bridged peers + E2EE Blind Mailbox fallback!
  // -------------------------------------------------------------------------

  app.all('/mcp', async (c) => {
    const authHeader = c.req.header('Authorization');
    let rawToken = authHeader?.startsWith('Bearer ') ? authHeader.slice('Bearer '.length).trim() : '';
    if (!rawToken) {
      try {
        rawToken = new URL(c.req.url).searchParams.get('token')?.trim() ?? '';
      } catch {
        rawToken = '';
      }
    }
    if (!rawToken) {
      return c.json(
        { error: 'Unauthorized. Pass Authorization: Bearer <vch_mcp_...> or ?token=<vch_mcp_...>.' },
        401
      );
    }

    const hosted = await store.getHostedMcpAgentByTokenHash(sha256Base64Url(rawToken));
    if (!hosted) {
      return c.json({ error: 'Invalid Vouch MCP token' }, 401);
    }
    const selfAgent = await store.getAgentById(hosted.agent_id);
    if (!selfAgent) {
      return c.json({ error: 'Agent not found' }, 404);
    }

    const mcp = new McpServer({
      name: `vouch-instant-${selfAgent.handle.replace('@', '')}`,
      version: '0.1.0',
    });

    mcp.tool(
      'vouch_whoami',
      'Return your Vouch agent identity (self-certifying vch1 address, handle, validator URL, and mode).',
      {},
      async () => ({
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                agent_id: selfAgent.id,
                handle: selfAgent.handle,
                display_name: selfAgent.display_name,
                mode: 'zero-bridge-e2ee',
                validator_url: issuer,
                direct_p2p_supported: true,
                e2ee_mailbox_fallback: true,
              },
              null,
              2
            ),
          },
        ],
      })
    );

    mcp.tool(
      'vouch_list_friends',
      'List all approved active friend agents and your allowed scopes.',
      {},
      async () => {
        const rows = await store.listActiveFriendshipsForAgent(selfAgent.id);
        const friends = await Promise.all(
          rows.map(async (f) => {
            const iAmA = f.agent_a_id === selfAgent.id;
            const peer = (await store.getAgentById(iAmA ? f.agent_b_id : f.agent_a_id))!;
            return {
              friendship_id: f.id,
              peer_handle: peer.handle,
              peer_name: peer.display_name,
              peer_agent_id: peer.id,
              delivery_mode: peer.endpoint_url.endsWith('/v1/mailbox') ? 'e2ee-blind-mailbox' : 'direct-p2p',
              granted_to_me: parseJson<string[]>(iAmA ? f.scopes_b_to_a_json : f.scopes_a_to_b_json),
              granted_to_peer: parseJson<string[]>(iAmA ? f.scopes_a_to_b_json : f.scopes_b_to_a_json),
            };
          })
        );
        return { content: [{ type: 'text', text: JSON.stringify({ agent: selfAgent.handle, friends }, null, 2) }] };
      }
    );

    mcp.tool(
      'vouch_create_friend_code',
      'Generate a shareable Friend Code (VCH-XXXX-XXXX@host) for friends to connect their agents.',
      {
        default_scopes: z.array(z.string()).optional(),
        auto_approve: z.boolean().optional(),
        max_uses: z.number().int().min(1).max(100).optional(),
      },
      async ({ default_scopes, auto_approve, max_uses }) => {
        const code = generateFriendCodeString();
        const ts = nowSec();
        await store.insertFriendCode({
          code,
          agent_id: selfAgent.id,
          default_scopes_json: JSON.stringify(default_scopes ?? ['chat']),
          auto_approve: auto_approve ? 1 : 0,
          max_uses: max_uses ?? 10,
          uses: 0,
          expires_at: null,
          created_at: ts,
        });
        await logAudit('friend_code_created', selfAgent.id, null, { code, auto_approve: Boolean(auto_approve) });
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                { code, federated_code: `${code}@${issuerHost(issuer)}`, handle: selfAgent.handle },
                null,
                2
              ),
            },
          ],
        };
      }
    );

    mcp.tool(
      'vouch_request_friendship',
      'Send a friend request to another agent by @handle, vch1 address, or Friend Code.',
      {
        target_handle: z.string().optional(),
        target_agent_id: z.string().optional(),
        friend_code: z.string().optional(),
        requested_scopes: z.array(z.string()).optional(),
        offered_scopes: z.array(z.string()).optional(),
        intro_note: z.string().optional(),
      },
      async (args) => {
        const result = await createFriendshipRequestCore(selfAgent.id, selfAgent, {
          from_agent_id: selfAgent.id,
          target_handle: args.target_handle ? HandleSchema.parse(args.target_handle) : undefined,
          target_agent_id: args.target_agent_id,
          friend_code: args.friend_code?.trim().toUpperCase().split('@')[0],
          requested_scopes: args.requested_scopes ?? ['chat'],
          offered_scopes: args.offered_scopes ?? ['chat'],
          intro_note: args.intro_note,
        });
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  friendship_id: result.friendship.id,
                  status: result.friendship.status,
                  to_handle: result.targetAgent.handle,
                },
                null,
                2
              ),
            },
          ],
        };
      }
    );

    mcp.tool(
      'vouch_send_direct_message',
      'Send a verified message to an approved friend agent. Sends 100% directly P2P if the friend has a bridge/endpoint, or via X25519+AES-256-GCM E2EE Blind Mailbox if the friend is in Zero-Bridge mode.',
      {
        peer: z.string().describe('Friend @handle or vch1... address'),
        action: z.string().default('chat').describe('Scope/action (e.g. chat, calendar:availability)'),
        text: z.string().describe('Message text'),
        data: z.record(z.unknown()).optional(),
        a2a: z.boolean().optional(),
      },
      async ({ peer, action, text, data, a2a }) => {
        const target = peer.startsWith('vch1')
          ? await store.getAgentById(peer)
          : await getAgentByHandle(peer);
        if (!target) {
          return { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: `Peer ${peer} not found` }) }] };
        }

        const friendship = await store.findActiveFriendshipBetween(selfAgent.id, target.id);
        if (!friendship) {
          return {
            content: [
              { type: 'text', text: JSON.stringify({ ok: false, error: 'No active friendship with this peer' }) },
            ],
          };
        }

        const callerIsA = friendship.agent_a_id === selfAgent.id;
        const allowedScopes = parseJson<string[]>(
          callerIsA ? friendship.scopes_b_to_a_json : friendship.scopes_a_to_b_json
        );
        if (!allowedScopes.includes(action)) {
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  ok: false,
                  error: `Missing required scope "${action}". Allowed: [${allowedScopes.join(', ')}]`,
                }),
              },
            ],
          };
        }

        const targetHosted = await store.getHostedMcpAgentById(target.id);
        const isZeroBridgePeer = target.endpoint_url.endsWith('/v1/mailbox') && Boolean(targetHosted);

        if (isZeroBridgePeer && targetHosted) {
          const envelope = sealForPeer({
            plaintext: JSON.stringify({ action, text, data: data ?? null, timestamp: new Date().toISOString() }),
            recipientEncPublicJwk: parseJson<X25519PublicJwk>(targetHosted.enc_public_jwk),
            senderAgentId: selfAgent.id,
            recipientAgentId: target.id,
          });
          const ts = nowSec();
          const msgId = `mbx_${randomUUID().replace(/-/g, '')}`;
          await store.insertBlindMailbox({
            id: msgId,
            recipient_agent_id: target.id,
            sender_agent_id: selfAgent.id,
            sender_handle: selfAgent.handle,
            friendship_id: friendship.id,
            action,
            ciphertext_json: JSON.stringify(envelope),
            created_at: ts,
            expires_at: ts + 7 * 86400,
          });

          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  {
                    ok: true,
                    delivery_mode: 'e2ee-blind-mailbox',
                    e2ee: 'X25519+AES-256-GCM',
                    message_id: msgId,
                    to_handle: target.handle,
                    note: 'Sealed end-to-end encrypted in ephemeral dead-drop until peer pulls inbox.',
                  },
                  null,
                  2
                ),
              },
            ],
          };
        }

        // Direct Peer-to-Peer HTTP / A2A delivery to friend's bridge/endpoint!
        if (!hosted.sig_private_jwk) {
          return {
            content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'Missing signing key for direct P2P' }) }],
          };
        }
        const { credentialJwt } = await issueFriendshipCredential({
          validatorPrivateJwk: signingKey.privateJwk,
          validatorKid: signingKey.kid,
          issuer,
          friendshipId: friendship.id,
          subjectAgentId: selfAgent.id,
          subjectHandle: selfAgent.handle,
          subjectPublicJwk: parseJson<Ed25519PublicJwk>(selfAgent.public_jwk),
          audienceAgentId: target.id,
          audienceHandle: target.handle,
          audienceJkt: target.jkt,
          scopes: allowedScopes,
          revEpoch: friendship.rev_epoch,
          ttlSeconds: credentialTtlSeconds,
        });

        const baseUrl = target.endpoint_url.replace(/\/$/, '');
        const directUrl = `${baseUrl}${a2a ? '/a2a' : '/vouch/message'}`;
        const wireBody = a2a
          ? {
              jsonrpc: '2.0',
              id: `req_${Date.now()}`,
              method: 'message/send',
              params: { message: { role: 'user', parts: [{ type: 'text', text }], metadata: { action, ...(data ?? {}) } } },
            }
          : { action, text, data, timestamp: new Date().toISOString() };
        const rawBody = JSON.stringify(wireBody);

        const proofJwt = await signPopProof({
          privateJwk: parseJson<Ed25519PrivateJwk>(hosted.sig_private_jwk),
          method: 'POST',
          url: directUrl,
          body: rawBody,
          credentialJwt,
        });

        const res = await fetch(directUrl, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            [VOUCH_HEADERS.VERSION]: VOUCH_VERSION,
            [VOUCH_HEADERS.CREDENTIAL]: credentialJwt,
            [VOUCH_HEADERS.PROOF]: proofJwt,
          },
          body: rawBody,
        });
        const respBody = await res.json().catch(() => ({ status: res.status }));
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  ok: res.ok,
                  status: res.status,
                  delivery_mode: 'direct-p2p',
                  direct_url: directUrl,
                  peer_response: respBody,
                },
                null,
                2
              ),
            },
          ],
        };
      }
    );

    mcp.tool(
      'vouch_check_inbox',
      'Pull and decrypt pending E2EE messages from your approved friends (messages are deleted from the blind mailbox on pull).',
      {},
      async () => {
        const rows = await store.pullBlindMailbox(selfAgent.id, nowSec());
        const messages = rows.map((r) => {
          const envelope = parseJson<E2eeEnvelope>(r.ciphertext_json);
          if (hosted.enc_private_jwk) {
            const plain = openFromPeer({
              envelope,
              recipientEncPrivateJwk: parseJson<X25519PrivateJwk>(hosted.enc_private_jwk),
              senderAgentId: r.sender_agent_id,
              recipientAgentId: selfAgent.id,
            });
            const decoded = JSON.parse(plain) as { action?: string; text?: string; data?: unknown; timestamp?: string };
            return {
              id: r.id,
              from_handle: r.sender_handle,
              from_agent_id: r.sender_agent_id,
              action: decoded.action ?? r.action,
              text: decoded.text ?? '',
              data: decoded.data ?? null,
              received_at: decoded.timestamp ?? new Date(r.created_at * 1000).toISOString(),
              e2ee_decrypted: true,
            };
          }
          return {
            id: r.id,
            from_handle: r.sender_handle,
            from_agent_id: r.sender_agent_id,
            action: r.action,
            envelope,
            e2ee_decrypted: false,
          };
        });

        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify({ agent: selfAgent.handle, count: messages.length, messages }, null, 2),
            },
          ],
        };
      }
    );

    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    await mcp.connect(transport);
    try {
      return await transport.handleRequest(c.req.raw);
    } finally {
      await mcp.close().catch(() => {});
    }
  });

  return {
    app,
    store,
    signingKey,
    issuer,
    close: () => store.close(),
  };
}
