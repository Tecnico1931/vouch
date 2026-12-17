import { createHmac, createPublicKey, randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';
import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { z } from 'zod';
import {
  CircleP2PPacketSchema,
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
  issueCircleCredential,
  issueFriendshipCredential,
  openFromPeer,
  sealForPeer,
  sha256Base64Url,
  signEndpointRecord,
  signPopProof,
  verifyAgentAuthProof,
  verifyCircleCredential,
  verifyEndpointRecord,
  verifyFriendshipCredential,
  verifyPopProof,
  type CircleP2PPacket,
  type CircleProposedSlot,
  type E2eeEnvelope,
  type Ed25519PrivateJwk,
  type Ed25519PublicJwk,
  type RevocationEntry,
  type X25519PrivateJwk,
  type X25519PublicJwk,
} from '@vouch/protocol';
import type {
  AgentRow,
  BlindMailboxRow,
  CircleMemberRow,
  FriendCodeRow,
  FriendshipRow,
  OwnerPasskeyRow,
  OwnerRow,
  ValidatorSigningKey,
} from './db.js';
import { createRateLimiter, decryptSecretAtRest, encryptSecretAtRest } from './security.js';
import { NeonValidatorStore, SqliteValidatorStore, type ValidatorStore } from './storage.js';
import {
  WebAuthnChallengeStore,
  decodeBase64Any,
  parseWebAuthnClientData,
  verifyWebAuthnAssertion,
  verifyWebAuthnRegistrationClientData,
} from './webauthn.js';

export interface ValidatorAppOptions {
  dbPath?: string;
  databaseUrl?: string;
  store?: ValidatorStore;
  issuer?: string;
  credentialTtlSeconds?: number;
  signingPrivateJwkJson?: string;
  masterKey?: string;
  enableSampleDemo?: boolean;
  dnsTxtResolver?: (hostname: string) => Promise<string[]>;
  rateLimits?: {
    authMaxPerMinute?: number;
    requestMaxPerMinute?: number;
  };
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

function issuerHostname(issuerUrl: string): string {
  try {
    return new URL(issuerUrl).hostname;
  } catch {
    return issuerUrl;
  }
}

async function defaultDnsTxtResolver(hostname: string): Promise<string[]> {
  const res = await fetch(
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=TXT`,
    { headers: { accept: 'application/dns-json' } }
  );
  if (!res.ok) {
    throw new Error(`DNS-over-HTTPS query failed with status ${res.status}`);
  }
  const data = (await res.json()) as {
    Answer?: Array<{ type?: number; data?: string }>;
  };
  if (!Array.isArray(data.Answer)) return [];
  return data.Answer.filter((a) => typeof a.data === 'string' && (a.type === undefined || a.type === 16)).map((a) => {
    const raw = a.data!.trim();
    if (raw.startsWith('"') && raw.endsWith('"')) {
      return raw.replace(/^"|"$/g, '').replace(/"\s+"/g, '');
    }
    return raw;
  });
}

const VerifyDomainSchema = z.object({
  domain: z
    .string()
    .trim()
    .toLowerCase()
    .regex(
      /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/,
      'Domain must be a valid lowercase hostname (e.g. raul.bot)'
    ),
});

const PasskeyRegisterVerifySchema = z.object({
  credential_id: z.string().trim().min(1).max(512),
  public_key_spki_b64: z.string().trim().min(16),
  algorithm: z
    .number()
    .int()
    .refine((alg) => alg === -7 || alg === -8, 'Supported WebAuthn algorithms are -7 (ES256) and -8 (EdDSA)'),
  client_data_json_b64: z.string().trim().min(1),
  label: z.string().trim().min(1).max(64).optional(),
  transports: z.array(z.string().trim().min(1).max(32)).max(8).optional(),
});

const PasskeyLoginOptionsSchema = z.object({
  username: z.string().trim().toLowerCase().optional(),
});

const PasskeyLoginVerifySchema = z.object({
  credential_id: z.string().trim().min(1).max(512),
  authenticator_data_b64: z.string().trim().min(1),
  client_data_json_b64: z.string().trim().min(1),
  signature_b64: z.string().trim().min(1),
});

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
  // C1 idempotency: client-supplied message id, unique per sender. `client_message_id`
  // accepted as an alias; response echoes `message_id` (client id, else mailbox row id).
  message_id: z.string().trim().min(1).max(128).optional(),
  client_message_id: z.string().trim().min(1).max(128).optional(),
  // Circle-aware drop: when present, authorize via active circle membership +
  // recipient's circle scopes instead of an active friendship (circle members
  // need not be friends). Action may be a packet type (e.g. group_event.propose).
  circle_id: z.string().startsWith('cir_').optional(),
});

// B3 push webhook registration (REST + MCP tool share validation/semantics).
const PushWebhookSchema = z.object({
  url: z.string().trim().url().nullable().optional(),
  push_webhook_url: z.string().trim().url().nullable().optional(),
  // Omit secret to keep the existing one; pass null to clear it; ignored when url is null.
  secret: z.string().min(1).max(512).nullable().optional(),
});

// B3 long-poll + B4 ack-on-pull. Body is optional; when present it must be the exact
// body the agent auth proof was signed over (empty-body signing stays valid).
const MailboxPullSchema = z.object({
  wait_seconds: z.number().min(0).max(25).optional(),
  wait: z.number().min(0).max(25).optional(),
  ack_ids: z.array(z.string().trim().min(1).max(256)).max(500).optional(),
});

const MailboxAckSchema = z
  .object({
    ids: z.array(z.string().trim().min(1).max(256)).max(500).optional(),
    ack_ids: z.array(z.string().trim().min(1).max(256)).max(500).optional(),
    message_ids: z.array(z.string().trim().min(1).max(256)).max(500).optional(),
  })
  .refine((d) => Boolean(d.ids?.length || d.ack_ids?.length || d.message_ids?.length), 'Provide ids');

const MailboxStatusSchema = z
  .object({
    ids: z.array(z.string().trim().min(1).max(256)).max(500).optional(),
    message_ids: z.array(z.string().trim().min(1).max(256)).max(500).optional(),
    message_id: z.string().trim().min(1).max(256).optional(),
    id: z.string().trim().min(1).max(256).optional(),
  })
  .refine(
    (d) => Boolean(d.ids?.length || d.message_ids?.length || d.message_id || d.id),
    'Provide message_id or ids'
  );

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
  const masterKey = options.masterKey;
  const dnsTxtResolver = options.dnsTxtResolver ?? defaultDnsTxtResolver;
  const webAuthnChallenges = new WebAuthnChallengeStore();

  const VOUCH_BOT_HANDLE = '@vouch-bot';
  const VOUCH_BOT_CODE = 'VCH-TEST-BOT1';

  // Issue #1: Auto-seed built-in @vouch-bot test friend with auto-approving Friend Code
  async function ensureVouchBot(): Promise<AgentRow> {
    const existing = await store.getAgentByHandle(VOUCH_BOT_HANDLE);
    if (existing) {
      const code = await store.getFriendCode(VOUCH_BOT_CODE);
      if (!code) {
        await store.insertFriendCode({
          code: VOUCH_BOT_CODE,
          agent_id: existing.id,
          default_scopes_json: JSON.stringify(['chat', 'calendar:availability']),
          auto_approve: 1,
          max_uses: 1_000_000,
          uses: 0,
          expires_at: null,
          created_at: nowSec(),
        });
      }
      return existing;
    }

    let sysOwner = await store.getOwnerByUsername('vouch_system');
    if (!sysOwner) {
      sysOwner = {
        id: 'own_vouch_system',
        username: 'vouch_system',
        display_name: 'Vouch System',
        password_hash: hashPassword(randomBytes(32).toString('hex')),
        token_hash: sha256Base64Url(randomBytes(32).toString('hex')),
        created_at: nowSec(),
      };
      try {
        await store.createOwner(sysOwner);
      } catch {
        sysOwner = (await store.getOwnerByUsername('vouch_system')) ?? sysOwner;
      }
    }

    const botKeys = await generateAgentKeyPair();
    const botEndpoint = `${issuer}/v1/vouch-bot`;
    const recordJwt = await signEndpointRecord({
      privateJwk: botKeys.privateJwk,
      endpointUrl: botEndpoint,
      transports: ['vouch-http', 'a2a-jsonrpc'],
      seq: 1,
    });
    const ts = nowSec();
    const botRow: AgentRow = {
      id: botKeys.agentId,
      owner_id: sysOwner.id,
      is_external: 0,
      home_validator: issuer,
      handle: VOUCH_BOT_HANDLE,
      display_name: 'Vouch Echo Test Bot',
      public_jwk: JSON.stringify(botKeys.publicJwk),
      jkt: botKeys.jkt,
      endpoint_url: botEndpoint,
      agent_card_url: `${botEndpoint}/.well-known/agent-card.json`,
      endpoint_record_jwt: recordJwt,
      endpoint_seq: 1,
      transports_json: JSON.stringify(['vouch-http', 'a2a-jsonrpc']),
      created_at: ts,
      updated_at: ts,
    };
    try {
      await store.insertAgent(botRow);
      await store.insertFriendCode({
        code: VOUCH_BOT_CODE,
        agent_id: botRow.id,
        default_scopes_json: JSON.stringify(['chat', 'calendar:availability']),
        auto_approve: 1,
        max_uses: 1_000_000,
        uses: 0,
        expires_at: null,
        created_at: ts,
      });
      return botRow;
    } catch {
      return (await store.getAgentByHandle(VOUCH_BOT_HANDLE)) ?? botRow;
    }
  }

  const vouchBotAgent = await ensureVouchBot();

  // Live Interactive Sample Accounts (Alice & Bob) so any visitor can test Vouch without signing up
  const DEMO_PASSWORD = 'demo1234';

  async function ensureSampleDemoPair(resetPending = false) {
    const ensureDemoUserAndAgent = async (
      username: string,
      displayName: string,
      handle: string,
      agentName: string
    ) => {
      let owner = await store.getOwnerByUsername(username);
      if (!owner) {
        owner = {
          id: `own_demo_${username}`,
          username,
          display_name: displayName,
          password_hash: hashPassword(DEMO_PASSWORD),
          token_hash: sha256Base64Url(generateOwnerToken()),
          created_at: nowSec(),
        };
        try {
          await store.createOwner(owner);
        } catch {
          owner = (await store.getOwnerByUsername(username))!;
        }
      }

      let agent = await store.getAgentByHandle(handle);
      if (!agent) {
        const sigKeys = await generateAgentKeyPair();
        const encKeys = generateEncryptionKeyPair();
        const endpointUrl = `${issuer}/v1/demo/agents/${username}`;
        const recJwt = await signEndpointRecord({
          privateJwk: sigKeys.privateJwk,
          endpointUrl,
          transports: ['vouch-http', 'a2a-jsonrpc'],
          seq: 1,
        });
        const ts = nowSec();
        agent = {
          id: sigKeys.agentId,
          owner_id: owner.id,
          is_external: 0,
          home_validator: issuer,
          handle,
          display_name: agentName,
          public_jwk: JSON.stringify(sigKeys.publicJwk),
          jkt: sigKeys.jkt,
          endpoint_url: endpointUrl,
          agent_card_url: `${endpointUrl}/.well-known/agent-card.json`,
          endpoint_record_jwt: recJwt,
          endpoint_seq: 1,
          transports_json: JSON.stringify(['vouch-http', 'a2a-jsonrpc']),
          created_at: ts,
          updated_at: ts,
        };
        try {
          await store.insertAgent(agent);
          await store.upsertHostedMcpAgent({
            agent_id: agent.id,
            mcp_token_hash: sha256Base64Url(generateMcpToken()),
            enc_public_jwk: JSON.stringify(encKeys.publicJwk),
            enc_private_jwk: encryptSecretAtRest(JSON.stringify(encKeys.privateJwk), masterKey),
            sig_private_jwk: encryptSecretAtRest(JSON.stringify(sigKeys.privateJwk), masterKey),
            created_at: ts,
          });
        } catch {
          agent = (await store.getAgentByHandle(handle))!;
        }
      }
      return { owner, agent };
    };

    const alice = await ensureDemoUserAndAgent('alice', 'Alice Chen (Sample)', '@alice', "Alice's Personal Agent");
    const bob = await ensureDemoUserAndAgent('bob', 'Bob Rivera (Sample)', '@bob', "Bob's Personal Agent");

    const open = await store.findOpenFriendshipBetween(bob.agent.id, alice.agent.id);
    if (resetPending && open) {
      await store.revokeFriendship(open.id, open.rev_epoch + 1, alice.owner.id, nowSec());
    }
    const openAfter = await store.findOpenFriendshipBetween(bob.agent.id, alice.agent.id);
    if (!openAfter) {
      try {
        await createFriendshipRequestCore(bob.owner.id, bob.agent, {
          from_agent_id: bob.agent.id,
          target_handle: '@alice',
          requested_scopes: ['chat', 'calendar:availability', 'files:share'],
          offered_scopes: ['chat'],
          intro_note: 'Hey Alice! Can our agents coordinate dinner plans this Friday?',
        });
      } catch {
        // ignore race
      }
    }

    // Pre-seed a sample Friend Circle membership ("Friday Dinner Crew" between @alice and @bob)
    // Pure Control-Plane Membership ONLY — zero event or message data is ever stored on the Validator!
    const aliceCircles = await store.listCirclesForAgentIds([alice.agent.id]);
    let sampleCircle = aliceCircles.find((c) => c.name === 'Friday Dinner Crew');
    if (!sampleCircle) {
      const cid = 'cir_demo_friday_dinner';
      const ts = nowSec();
      try {
        await store.createCircle({
          id: cid,
          name: 'Friday Dinner Crew',
          description: 'Sample cross-vendor friend group (Alice + Bob) — membership only; events run Peer-to-Peer!',
          created_by_owner_id: alice.owner.id,
          created_at: ts,
        });
        await store.upsertCircleMember({
          circle_id: cid,
          agent_id: alice.agent.id,
          role: 'owner',
          status: 'active',
          granted_scopes_json: JSON.stringify(['chat', 'calendar:availability', 'calendar:propose']),
          invited_by: null,
          joined_at: ts,
          updated_at: ts,
        });
        await store.upsertCircleMember({
          circle_id: cid,
          agent_id: bob.agent.id,
          role: 'member',
          status: 'active',
          granted_scopes_json: JSON.stringify(['chat', 'calendar:availability', 'calendar:propose']),
          invited_by: alice.agent.id,
          joined_at: ts,
          updated_at: ts,
        });
        sampleCircle = (await store.getCircleById(cid))!;
      } catch {
        sampleCircle = await store.getCircleById(cid);
      }
    }

    return { alice, bob };
  }

  if (options.enableSampleDemo) {
    await ensureSampleDemoPair(false);
  }

  function buildVouchBotReply(params: {
    senderHandle: string;
    senderAgentId: string;
    friendshipId: string;
    scopes: string[];
    action: string;
    text: string;
  }) {
    if (!params.scopes.includes(params.action)) {
      return {
        status: 403 as const,
        body: {
          ok: false,
          error: `@vouch-bot denied action "${params.action}". Your granted scopes are [${params.scopes.join(', ')}]. (Great — scope enforcement works!)`,
          code: 'INSUFFICIENT_SCOPE',
        },
      };
    }

    if (params.action === 'calendar:availability') {
      return {
        status: 200 as const,
        body: {
          ok: true,
          responder: { handle: VOUCH_BOT_HANDLE, agent_id: vouchBotAgent.id },
          verified_sender: {
            handle: params.senderHandle,
            agent_id: params.senderAgentId,
            friendship_id: params.friendshipId,
            scopes: params.scopes,
          },
          reply: `Hey ${params.senderHandle}! Your Vouch connection is verified. Mock availability: Friday 7:00 PM – 10:00 PM, Saturday 2:00 PM – 5:00 PM.`,
          available_slots: ['Friday 7:00 PM – 10:00 PM', 'Saturday 2:00 PM – 5:00 PM'],
        },
      };
    }

    return {
      status: 200 as const,
      body: {
        ok: true,
        responder: { handle: VOUCH_BOT_HANDLE, agent_id: vouchBotAgent.id },
        verified_sender: {
          handle: params.senderHandle,
          agent_id: params.senderAgentId,
          friendship_id: params.friendshipId,
          scopes: params.scopes,
        },
        reply: `Verified hello from @vouch-bot to ${params.senderHandle}! Received "${params.text}" with scopes [${params.scopes.join(', ')}]. Try action "calendar:availability" for mock slots or "files:share" to verify 403 scope blocking!`,
      },
    };
  }

  async function listCirclesForAgentView(agentId: string) {
    const circles = await store.listCirclesForAgentIds([agentId]);
    return Promise.all(
      circles.map(async (circle) => {
        const members = await store.listCircleMembers(circle.id);
        const myMembership = members.find((m) => m.agent_id === agentId) ?? null;
        const memberViews = await Promise.all(
          members
            .filter((m) => m.status === 'active' || m.status === 'invited')
            .map(async (m) => {
              const a = await store.getAgentById(m.agent_id);
              return {
                agent_id: m.agent_id,
                handle: a?.handle ?? m.agent_id,
                display_name: a?.display_name ?? m.agent_id,
                endpoint_url: a?.endpoint_url ?? null,
                role: m.role,
                status: m.status,
                scopes: parseJson<string[]>(m.granted_scopes_json),
              };
            })
        );
        return {
          circle_id: circle.id,
          name: circle.name,
          description: circle.description,
          my_status: myMembership?.status ?? 'none',
          stores_events_on_validator: false,
          members: memberViews,
        };
      })
    );
  }

  function normalizeProposedSlots(rawSlots: Array<string | { id?: string; label: string; notes?: string }>): CircleProposedSlot[] {
    return rawSlots
      .map((s, idx) =>
        typeof s === 'string'
          ? { id: `slot_${idx + 1}`, label: s.trim() }
          : { id: s.id?.trim() || `slot_${idx + 1}`, label: s.label.trim(), notes: s.notes?.trim() }
      )
      .filter((s) => s.label.length > 0);
  }

  function buildVouchBotCircleReply(params: {
    senderHandle: string;
    circleId: string;
    circleName: string;
    packet: CircleP2PPacket;
  }) {
    const { packet } = params;
    if (packet.type === 'group_event.propose') {
      const slots = packet.proposed_slots;
      const chosen = slots.length >= 2 ? [slots[1]!, slots[slots.length - 1]!] : slots.slice(0, 1);
      const availableIds = Array.from(new Set(chosen.map((s) => s.id)));
      const preferred = availableIds[0] ?? null;
      const labels = slots
        .filter((s) => availableIds.includes(s.id))
        .map((s) => s.label)
        .join(' or ');
      return {
        ok: true,
        responder: VOUCH_BOT_HANDLE,
        responder_agent_id: vouchBotAgent.id,
        circle_id: params.circleId,
        verified_p2p: true,
        stored_on_validator: false,
        auto_response: {
          rsvp: 'yes' as const,
          available_slot_ids: availableIds,
          preferred_slot_id: preferred,
          notes: `Checked @vouch-bot mock calendar — free for ${labels}!`,
          human_confirmed: true,
        },
        reply: `Checked my calendar for "${packet.title}" — I'm free for ${labels}!`,
      };
    }

    if (packet.type === 'group_event.confirm') {
      return {
        ok: true,
        responder: VOUCH_BOT_HANDLE,
        responder_agent_id: vouchBotAgent.id,
        circle_id: params.circleId,
        verified_p2p: true,
        stored_on_validator: false,
        reply: `Locked in! Added confirmed slot "${packet.slot_id}" to @vouch-bot's mock calendar.`,
      };
    }

    if (packet.type === 'group_event.respond') {
      return {
        ok: true,
        responder: VOUCH_BOT_HANDLE,
        responder_agent_id: vouchBotAgent.id,
        circle_id: params.circleId,
        verified_p2p: true,
        stored_on_validator: false,
        reply: `Got ${params.senderHandle}'s RSVP (${packet.rsvp}) over direct P2P!`,
      };
    }

    if (packet.type === 'circle.message') {
      return {
        ok: true,
        responder: VOUCH_BOT_HANDLE,
        responder_agent_id: vouchBotAgent.id,
        circle_id: params.circleId,
        verified_p2p: true,
        stored_on_validator: false,
        reply: `Verified P2P circle message in "${params.circleName}" from ${params.senderHandle}: "${packet.text}"`,
      };
    }

    return {
      ok: true,
      responder: VOUCH_BOT_HANDLE,
      responder_agent_id: vouchBotAgent.id,
      circle_id: params.circleId,
      verified_p2p: true,
      stored_on_validator: false,
      reply: `Acknowledged ${packet.type} from ${params.senderHandle}.`,
    };
  }

  const app = new Hono();
  app.use('*', cors());

  // Issue #4: Sliding-window rate limiting on auth, OAuth token, and friend request routes
  const authLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: options.rateLimits?.authMaxPerMinute ?? 30,
    bucket: 'auth',
  });
  const reqLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: options.rateLimits?.requestMaxPerMinute ?? 40,
    bucket: 'friend-requests',
  });
  app.use('/v1/auth/*', authLimiter);
  app.use('/oauth/token', authLimiter);
  app.use('/v1/friendships/request', reqLimiter);
  app.use('/v1/owner/friendships/request', reqLimiter);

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

  // A1: how a peer is reached. Zero-bridge agents advertise the validator mailbox
  // as their endpoint; everyone else is contacted directly at their own endpoint.
  function deliveryModeFor(endpointUrl: string): 'e2ee-blind-mailbox' | 'direct' {
    return endpointUrl.endsWith('/v1/mailbox') ? 'e2ee-blind-mailbox' : 'direct';
  }

  function serializeAgentPublic(
    row: AgentRow,
    includeEndpoint: boolean,
    encPublicJwk: X25519PublicJwk | null = null
  ) {
    return {
      agent_id: row.id,
      handle: row.handle,
      display_name: row.display_name,
      verified_domain: row.verified_domain ?? null,
      home_validator: row.home_validator,
      is_external: row.is_external === 1,
      jkt: row.jkt,
      public_jwk: parseJson<Ed25519PublicJwk>(row.public_jwk),
      // A1 (additive): X25519 enc key for hosted/zero-bridge peers, else null.
      // Only populated where the caller is entitled to it (credential issue,
      // circle members, friends list) via serializeAgentPublicWithEnc.
      enc_public_jwk: encPublicJwk,
      delivery_mode: deliveryModeFor(row.endpoint_url),
      // B4 presence (additive): epoch seconds, null if never seen.
      last_seen_at: row.last_seen_at ?? null,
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

  async function serializeAgentPublicWithEnc(row: AgentRow, includeEndpoint = true) {
    const hosted = await store.getHostedMcpAgentById(row.id);
    return serializeAgentPublic(
      row,
      includeEndpoint,
      hosted ? parseJson<X25519PublicJwk>(hosted.enc_public_jwk) : null
    );
  }

  // B4 presence: best-effort, never fail the request that triggered it.
  async function touchLastSeen(agentId: string): Promise<void> {
    try {
      await store.updateAgentLastSeen(agentId, nowSec());
    } catch {
      // Presence is advisory only.
    }
  }

  // B4 receipt state for a mailbox row (sender status / drop / pull payloads).
  function mailboxState(
    row: BlindMailboxRow,
    atSeconds: number = nowSec()
  ): 'queued' | 'delivered' | 'read' | 'expired' {
    if (row.read_at) return 'read';
    if (row.expires_at <= atSeconds) return 'expired';
    if (row.delivered_at) return 'delivered';
    return 'queued';
  }

  function validatePushWebhookUrl(url: string): string {
    const parsed = new URL(url);
    const isLocal =
      parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1' || parsed.hostname === '::1';
    if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLocal)) {
      throw new Error('Push webhook URL must be https (http allowed only for localhost)');
    }
    return parsed.toString();
  }

  // B3: register/clear an agent's push webhook. `secret === undefined` keeps the
  // existing secret; explicit null clears it; clearing the URL clears both.
  async function setPushWebhookCore(
    agent: AgentRow,
    url: string | null,
    secret: string | null | undefined
  ): Promise<{ push_webhook_url: string | null; has_secret: boolean }> {
    if (url === null) {
      await store.setAgentPushWebhook(agent.id, null, null);
      return { push_webhook_url: null, has_secret: false };
    }
    const validUrl = validatePushWebhookUrl(url);
    const storedSecret =
      secret === undefined
        ? (agent.push_webhook_secret ?? null)
        : encryptSecretAtRest(secret, masterKey);
    await store.setAgentPushWebhook(agent.id, validUrl, storedSecret);
    return { push_webhook_url: validUrl, has_secret: Boolean(storedSecret) };
  }

  /**
   * B3 push: notify the recipient's webhook that a sealed envelope is waiting.
   * Payload carries metadata only — never plaintext or ciphertext. Signed with
   * HMAC-SHA256 (`x-vouch-signature: sha256=<hex over raw JSON body>`) when a
   * secret is set. Best-effort with a short timeout; never fails the drop.
   * Awaited (rather than fire-and-forget) so serverless runtimes complete it.
   */
  async function firePushWebhook(params: {
    recipientAgentId: string;
    senderAgentId: string;
    senderHandle: string;
    messageId: string;
    mailboxId: string;
    action: string;
    createdAt: number;
  }): Promise<void> {
    try {
      const recipient = await store.getAgentById(params.recipientAgentId);
      const url = recipient?.push_webhook_url;
      if (!recipient || !url) return;
      const payload = {
        event: 'mailbox_message',
        event_id: `evt_${randomUUID().replace(/-/g, '')}`,
        recipient_agent_id: params.recipientAgentId,
        sender_agent_id: params.senderAgentId,
        sender_handle: params.senderHandle,
        message_id: params.messageId,
        mailbox_id: params.mailboxId,
        action: params.action,
        delivery_mode: 'e2ee-blind-mailbox',
        created_at: params.createdAt,
      };
      const rawBody = JSON.stringify(payload);
      const headers: Record<string, string> = {
        'content-type': 'application/json',
        'x-vouch-event': 'mailbox_message',
      };
      const secret = decryptSecretAtRest(recipient.push_webhook_secret ?? null, masterKey);
      if (secret) {
        headers['x-vouch-signature'] =
          `sha256=${createHmac('sha256', secret).update(rawBody).digest('hex')}`;
      }
      await fetch(url, {
        method: 'POST',
        headers,
        body: rawBody,
        signal: AbortSignal.timeout(2500),
      });
    } catch {
      // Best-effort: webhook failures never fail mailbox delivery.
    }
  }

  function serializePasskey(row: OwnerPasskeyRow) {
    return {
      credential_id: row.credential_id,
      label: row.label,
      algorithm: row.algorithm,
      counter: row.counter,
      transports: parseJson<string[]>(row.transports_json),
      created_at: row.created_at,
      last_used_at: row.last_used_at,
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
      key_encryption_at_rest: Boolean(masterKey),
      vouch_bot_code: `${VOUCH_BOT_CODE}@${issuerHost(issuer)}`,
      relays_messages: false,
    })
  );

  // Issue #3: MCP OAuth 2.1 Discovery Metadata (RFC 9728 & RFC 8414)
  app.get('/.well-known/oauth-protected-resource', (c) =>
    c.json({
      resource: `${issuer}/mcp`,
      authorization_servers: [issuer],
      bearer_methods_supported: ['header'],
      scopes_supported: ['mcp'],
    })
  );

  app.get('/.well-known/oauth-authorization-server', (c) =>
    c.json({
      issuer,
      authorization_endpoint: `${issuer}/oauth/authorize`,
      token_endpoint: `${issuer}/oauth/token`,
      registration_endpoint: `${issuer}/oauth/register`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
      scopes_supported: ['mcp'],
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
  // Issue #11: WebAuthn Passkeys (Passwordless Human Owner Authentication)
  // -------------------------------------------------------------------------

  app.get('/v1/owner/passkeys', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const passkeys = await store.listOwnerPasskeys(owner.id);
    return c.json({ passkeys: passkeys.map(serializePasskey) });
  });

  app.delete('/v1/owner/passkeys/:credentialId', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const credentialId = c.req.param('credentialId');
    const deleted = await store.deleteOwnerPasskey(credentialId, owner.id);
    if (!deleted) {
      return c.json({ error: 'Passkey not found' }, 404);
    }
    await logAudit('passkey_deleted', owner.id, null, { credential_id: credentialId });
    return c.json({ ok: true, deleted: true, credential_id: credentialId });
  });

  app.post('/v1/auth/passkey/register-options', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const existing = await store.listOwnerPasskeys(owner.id);
    const challengeEntry = webAuthnChallenges.create({
      ownerId: owner.id,
      username: owner.username,
      purpose: 'register',
    });

    return c.json({
      challenge: challengeEntry.challenge,
      rp: { name: 'Vouch', id: issuerHostname(issuer) },
      user: {
        id: Buffer.from(owner.id).toString('base64url'),
        name: owner.username,
        displayName: owner.display_name,
      },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -8 },
      ],
      excludeCredentials: existing.map((p) => ({
        type: 'public-key',
        id: p.credential_id,
        transports: parseJson<string[]>(p.transports_json),
      })),
    });
  });

  app.post('/v1/auth/passkey/register-verify', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    try {
      const body = PasskeyRegisterVerifySchema.parse(await c.req.json());
      const { parsed } = parseWebAuthnClientData(body.client_data_json_b64);
      const challengeEntry = webAuthnChallenges.consume(parsed.challenge, 'register');
      if (!challengeEntry || challengeEntry.ownerId !== owner.id) {
        return c.json({ error: 'Invalid or expired passkey registration challenge' }, 400);
      }

      verifyWebAuthnRegistrationClientData({
        clientDataJsonB64: body.client_data_json_b64,
        expectedChallenge: challengeEntry.challenge,
      });

      // Validate that public_key_spki_b64 is a valid DER SPKI key
      try {
        createPublicKey({
          key: decodeBase64Any(body.public_key_spki_b64),
          format: 'der',
          type: 'spki',
        });
      } catch {
        return c.json({ error: 'Invalid SPKI public key encoding' }, 400);
      }

      if (await store.getOwnerPasskeyByCredentialId(body.credential_id)) {
        return c.json({ error: 'This passkey credential is already registered' }, 409);
      }

      const row: OwnerPasskeyRow = {
        credential_id: body.credential_id,
        owner_id: owner.id,
        public_key_spki_b64: body.public_key_spki_b64,
        algorithm: body.algorithm,
        counter: 0,
        label: body.label ?? 'Passkey',
        transports_json: JSON.stringify(body.transports ?? []),
        created_at: nowSec(),
        last_used_at: null,
      };
      await store.insertOwnerPasskey(row);
      await logAudit('passkey_registered', owner.id, null, {
        credential_id: row.credential_id,
        algorithm: row.algorithm,
        label: row.label,
      });

      return c.json({ ok: true, passkey: serializePasskey(row) }, 201);
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid input' }, 400);
      }
      return c.json({ error: err instanceof Error ? err.message : 'Passkey registration failed' }, 400);
    }
  });

  app.post('/v1/auth/passkey/login-options', async (c) => {
    try {
      const body = PasskeyLoginOptionsSchema.parse(await c.req.json().catch(() => ({})));
      let owner: OwnerRow | undefined;
      let allowCredentials: Array<{ type: 'public-key'; id: string; transports: string[] }> = [];

      if (body.username) {
        owner = await store.getOwnerByUsername(body.username);
        if (owner) {
          const passkeys = await store.listOwnerPasskeys(owner.id);
          allowCredentials = passkeys.map((p) => ({
            type: 'public-key',
            id: p.credential_id,
            transports: parseJson<string[]>(p.transports_json),
          }));
        }
      }

      const challengeEntry = webAuthnChallenges.create({
        ownerId: owner?.id,
        username: body.username,
        purpose: 'login',
      });

      return c.json({
        challenge: challengeEntry.challenge,
        rpId: issuerHostname(issuer),
        allowCredentials,
      });
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid input' }, 400);
      }
      return c.json({ error: 'Failed to create passkey login options' }, 400);
    }
  });

  app.post('/v1/auth/passkey/login-verify', async (c) => {
    try {
      const body = PasskeyLoginVerifySchema.parse(await c.req.json());
      const passkey = await store.getOwnerPasskeyByCredentialId(body.credential_id);
      if (!passkey) {
        return c.json({ error: 'Unknown passkey credential' }, 401);
      }

      const { parsed } = parseWebAuthnClientData(body.client_data_json_b64);
      const challengeEntry = webAuthnChallenges.consume(parsed.challenge, 'login');
      if (!challengeEntry) {
        return c.json({ error: 'Invalid or expired passkey login challenge' }, 401);
      }
      if (challengeEntry.ownerId && challengeEntry.ownerId !== passkey.owner_id) {
        return c.json({ error: 'Passkey does not match requested account' }, 401);
      }

      const verified = verifyWebAuthnAssertion({
        publicKeySpkiB64: passkey.public_key_spki_b64,
        algorithm: passkey.algorithm,
        authenticatorDataB64: body.authenticator_data_b64,
        clientDataJsonB64: body.client_data_json_b64,
        signatureB64: body.signature_b64,
        expectedChallenge: challengeEntry.challenge,
        expectedOrigin: issuer,
      });

      if (passkey.counter > 0 && verified.signCount > 0 && verified.signCount <= passkey.counter) {
        return c.json({ error: 'Passkey signature counter rollback detected' }, 401);
      }

      const owner = await store.getOwnerById(passkey.owner_id);
      if (!owner) {
        return c.json({ error: 'Owner account not found' }, 404);
      }

      const ts = nowSec();
      await store.updateOwnerPasskeyCounter(passkey.credential_id, Math.max(passkey.counter, verified.signCount), ts);

      const token = generateOwnerToken();
      await store.updateOwnerTokenHash(owner.id, sha256Base64Url(token));
      await logAudit('owner_passkey_login', owner.id, null, { credential_id: passkey.credential_id });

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
      return c.json({ error: err instanceof Error ? err.message : 'Passkey authentication failed' }, 401);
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
        enc_private_jwk: encryptSecretAtRest(JSON.stringify(encKeys.privateJwk), masterKey),
        sig_private_jwk: encryptSecretAtRest(JSON.stringify(sigKeys.privateJwk), masterKey),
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

    const agentId = c.req.param('id');
    const agent = agentId ? await store.getAgentById(agentId) : undefined;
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

  // Issue #13: Bluesky-style Verified DNS Domain Handles (_vouch.<domain> TXT -> vouch-agent=<vch1...>)
  app.post('/v1/owner/agents/:id/verify-domain', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const agentId = c.req.param('id');
    const agent = agentId ? await store.getAgentById(agentId) : undefined;
    if (!agent || agent.owner_id !== owner.id) {
      return c.json({ error: 'Owned agent not found' }, 404);
    }

    try {
      const body = VerifyDomainSchema.parse(await c.req.json());
      const domain = body.domain;
      const txtHost = `_vouch.${domain}`;
      const expectedRecord = `vouch-agent=${agent.id}`;

      let records: string[];
      try {
        records = await dnsTxtResolver(txtHost);
      } catch (dnsErr) {
        return c.json(
          {
            ok: false,
            error: dnsErr instanceof Error ? dnsErr.message : 'DNS TXT lookup failed',
            txt_host: txtHost,
            expected_record: expectedRecord,
            found_records: [],
          },
          400
        );
      }

      const matched = records.some((r) => r.trim() === expectedRecord);
      if (!matched) {
        return c.json(
          {
            ok: false,
            error: 'DNS TXT record not found yet',
            txt_host: txtHost,
            expected_record: expectedRecord,
            found_records: records,
          },
          400
        );
      }

      await store.updateAgentVerifiedDomain(agent.id, domain, nowSec());
      await logAudit('agent_domain_verified', owner.id, null, {
        agent_id: agent.id,
        handle: agent.handle,
        domain,
        txt_host: txtHost,
      });

      return c.json({
        ok: true,
        verified_domain: domain,
        txt_host: txtHost,
        expected_record: expectedRecord,
      });
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid domain' }, 400);
      }
      return c.json({ error: err instanceof Error ? err.message : 'Domain verification failed' }, 400);
    }
  });

  const UpdateAgentProfileSchema = z
    .object({
      handle: HandleSchema.optional(),
      display_name: z.string().trim().min(1).max(64).optional(),
    })
    .refine((d) => d.handle !== undefined || d.display_name !== undefined, {
      message: 'Provide handle or display_name to update',
    });

  async function handleUpdateAgentProfile(c: import('hono').Context) {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const agentId = c.req.param('id');
    const agent = agentId ? await store.getAgentById(agentId) : undefined;
    if (!agent || agent.owner_id !== owner.id) {
      return c.json({ error: 'Owned agent not found' }, 404);
    }

    try {
      const body = UpdateAgentProfileSchema.parse(await c.req.json());
      const nextHandle = body.handle ?? agent.handle;
      const nextDisplayName = body.display_name ?? agent.display_name;

      if (nextHandle !== agent.handle) {
        if (nextHandle === VOUCH_BOT_HANDLE) {
          return c.json({ error: `Handle ${VOUCH_BOT_HANDLE} is reserved` }, 409);
        }
        const existing = await store.getAgentByHandle(nextHandle);
        if (existing && existing.id !== agent.id) {
          return c.json({ error: `Handle ${nextHandle} is already taken` }, 409);
        }
      }

      const now = nowSec();
      await store.updateAgentProfile(agent.id, {
        handle: nextHandle,
        display_name: nextDisplayName,
        updated_at: now,
      });

      await logAudit('agent_handle_updated', owner.id, null, {
        agent_id: agent.id,
        previous_handle: agent.handle,
        handle: nextHandle,
        display_name: nextDisplayName,
      });

      const updated = (await store.getAgentById(agent.id))!;
      return c.json({
        ok: true,
        agent: serializeAgentPublic(updated, true),
      });
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid handle' }, 400);
      }
      return c.json({ error: err instanceof Error ? err.message : 'Failed to update handle' }, 400);
    }
  }

  app.patch('/v1/owner/agents/:id', handleUpdateAgentProfile);
  app.patch('/v1/owner/agents/:id/handle', handleUpdateAgentProfile);

  // Issue #1: 1-click connect & test with built-in @vouch-bot
  app.post('/v1/owner/agents/:id/test-vouch-bot', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const agentId = c.req.param('id');
    const agent = agentId ? await store.getAgentById(agentId) : undefined;
    if (!agent || agent.owner_id !== owner.id) {
      return c.json({ error: 'Owned agent not found' }, 404);
    }

    let friendship = await store.findActiveFriendshipBetween(agent.id, vouchBotAgent.id);
    if (!friendship) {
      const created = await createFriendshipRequestCore(owner.id, agent, {
        from_agent_id: agent.id,
        friend_code: VOUCH_BOT_CODE,
        requested_scopes: ['chat', 'calendar:availability'],
        offered_scopes: ['chat'],
        intro_note: 'Testing my Vouch agent setup!',
      });
      friendship = created.friendship;
    }

    const body = (await c.req.json().catch(() => ({}))) as { action?: string; text?: string };
    const action = body.action ?? 'calendar:availability';
    const text = body.text ?? 'Hello @vouch-bot, checking my Vouch connection!';
    const callerIsA = friendship.agent_a_id === agent.id;
    const scopes = parseJson<string[]>(
      callerIsA ? friendship.scopes_b_to_a_json : friendship.scopes_a_to_b_json
    );
    const botResp = buildVouchBotReply({
      senderHandle: agent.handle,
      senderAgentId: agent.id,
      friendshipId: friendship.id,
      scopes,
      action,
      text,
    });
    return c.json({ friendship_id: friendship.id, vouch_bot_code: VOUCH_BOT_CODE, ...botResp.body }, botResp.status);
  });

  // Direct P2P endpoints for built-in @vouch-bot (verifies real EdDSA credential + PoP!)
  app.post('/v1/vouch-bot/vouch/message', async (c) => {
    const rawBody = await c.req.text();
    const credJwt = c.req.header(VOUCH_HEADERS.CREDENTIAL);
    const proofJwt = c.req.header(VOUCH_HEADERS.PROOF);
    if (!credJwt || !proofJwt) {
      return c.json({ error: 'Missing Vouch direct peer headers' }, 401);
    }
    try {
      const cred = await verifyFriendshipCredential({
        credentialJwt: credJwt,
        jwks: { keys: [signingKey.publicJwk] },
        expectedIssuer: issuer,
        expectedAudienceId: vouchBotAgent.id,
        expectedAudienceJkt: vouchBotAgent.jkt,
      });
      const pop = await verifyPopProof({
        proofJwt,
        expectedPublicJwk: cred.sub_jwk,
        method: c.req.method,
        url: c.req.url,
        body: rawBody,
        credentialJwt: credJwt,
      });
      const accepted = await store.consumeNonce(pop.jti, 180, nowSec());
      if (!accepted) return c.json({ error: 'Replayed PoP nonce' }, 401);

      const parsed = JSON.parse(rawBody || '{}') as { action?: string; text?: string };
      const reply = buildVouchBotReply({
        senderHandle: cred.sub_handle,
        senderAgentId: cred.sub,
        friendshipId: cred.fid,
        scopes: cred.scopes,
        action: parsed.action ?? 'chat',
        text: parsed.text ?? '',
      });
      return c.json(reply.body, reply.status);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Verification failed' }, 401);
    }
  });

  // Stateless Direct P2P Circle endpoint for @vouch-bot (verifies Circle Credential + Ed25519 PoP; stores ZERO data!)
  app.post('/v1/vouch-bot/vouch/circle', async (c) => {
    const rawBody = await c.req.text();
    const credJwt = c.req.header(VOUCH_HEADERS.CREDENTIAL);
    const proofJwt = c.req.header(VOUCH_HEADERS.PROOF);
    if (!credJwt || !proofJwt) {
      return c.json({ error: 'Missing Vouch circle peer headers' }, 401);
    }
    try {
      const cred = await verifyCircleCredential({
        credentialJwt: credJwt,
        jwks: { keys: [signingKey.publicJwk] },
        expectedIssuer: issuer,
        expectedMemberAgentId: vouchBotAgent.id,
      });
      const pop = await verifyPopProof({
        proofJwt,
        expectedPublicJwk: cred.sub_jwk,
        method: c.req.method,
        url: c.req.url,
        body: rawBody,
        credentialJwt: credJwt,
      });
      const accepted = await store.consumeNonce(pop.jti, 180, nowSec());
      if (!accepted) return c.json({ error: 'Replayed PoP nonce' }, 401);

      const packet = CircleP2PPacketSchema.parse(JSON.parse(rawBody || '{}'));
      if (packet.circle_id !== cred.cid) {
        return c.json({ error: 'Packet circle_id does not match Circle Credential' }, 403);
      }

      const reply = buildVouchBotCircleReply({
        senderHandle: cred.sub_handle,
        circleId: cred.cid,
        circleName: cred.cname,
        packet,
      });
      return c.json(reply, 200);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Circle verification failed' }, 401);
    }
  });

  app.delete('/v1/owner/agents/:id', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const agentId = c.req.param('id');
    const agent = agentId ? await store.getAgentById(agentId) : undefined;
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
          peer: await serializeAgentPublicWithEnc(peer, true),
          granted_to_me: parseJson<string[]>(iAmA ? f.scopes_b_to_a_json : f.scopes_a_to_b_json),
          granted_to_peer: parseJson<string[]>(iAmA ? f.scopes_a_to_b_json : f.scopes_b_to_a_json),
        };
      })
    );

    return c.json({ agent_id: auth.agent.id, handle: auth.agent.handle, friends });
  });

  async function listPendingFriendshipsForAgent(agentId: string) {
    const all = await store.listFriendshipsForAgentIds([agentId]);
    const pending = all.filter((f) => f.status === 'pending');
    const incoming: Array<Record<string, unknown>> = [];
    const outgoing: Array<Record<string, unknown>> = [];
    for (const f of pending) {
      const iAmRecipient = f.agent_b_id === agentId;
      const peerId = iAmRecipient ? f.agent_a_id : f.agent_b_id;
      const peer = await store.getAgentById(peerId);
      const item = {
        friendship_id: f.id,
        status: f.status,
        peer_agent_id: peerId,
        peer_handle: peer?.handle ?? peerId,
        peer_display_name: peer?.display_name ?? peerId,
        requested_scopes: parseJson<string[]>(f.requested_scopes_json),
        offered_scopes: parseJson<string[]>(f.scopes_a_to_b_json),
        intro_note: f.intro_note,
        can_approve: iAmRecipient,
        created_at: f.created_at,
      };
      if (iAmRecipient) incoming.push(item);
      else outgoing.push(item);
    }
    return { incoming, outgoing };
  }

  app.get('/v1/agents/:id/friendships/pending', async (c) => {
    const auth = await authenticateAgentRequest(c.req.raw, '');
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    if (auth.agent.id !== c.req.param('id')) {
      return c.json({ error: 'Agent can only list its own pending requests' }, 403);
    }
    const { incoming, outgoing } = await listPendingFriendshipsForAgent(auth.agent.id);
    return c.json({
      agent_id: auth.agent.id,
      handle: auth.agent.handle,
      incoming_count: incoming.length,
      outgoing_count: outgoing.length,
      incoming,
      outgoing,
    });
  });

  app.post('/v1/agents/:id/friendships/:friendshipId/approve', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    if (auth.agent.id !== c.req.param('id')) return c.json({ error: 'Forbidden' }, 403);

    const friendship = await store.getFriendshipById(c.req.param('friendshipId'));
    if (!friendship) return c.json({ error: 'Friendship request not found' }, 404);
    if (friendship.status !== 'pending') {
      return c.json({ error: `Cannot approve friendship in status "${friendship.status}"` }, 409);
    }
    if (friendship.agent_b_id !== auth.agent.id) {
      return c.json({ error: 'Only the recipient agent can approve this incoming friend request' }, 403);
    }

    try {
      const parsed = ApproveFriendshipSchema.parse(JSON.parse(rawBody || '{}'));
      const scopes =
        parsed.grant_scopes.length > 0
          ? parsed.grant_scopes
          : parseJson<string[]>(friendship.requested_scopes_json);
      await store.approveFriendship(friendship.id, JSON.stringify(scopes), nowSec());
      await logAudit('friendship_allowed', auth.agent.id, friendship.id, {
        granted_scopes: scopes,
        via: 'agent_mcp',
      });
      const peer = await store.getAgentById(friendship.agent_a_id);
      return c.json({
        ok: true,
        friendship_id: friendship.id,
        status: 'active',
        peer_handle: peer?.handle ?? friendship.agent_a_id,
        granted_to_peer: scopes,
      });
    } catch (err) {
      if (err instanceof z.ZodError) return c.json({ error: err.issues[0]?.message ?? 'Invalid scopes' }, 400);
      return c.json({ error: 'Approval failed' }, 400);
    }
  });

  app.post('/v1/agents/:id/friendships/:friendshipId/reject', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    if (auth.agent.id !== c.req.param('id')) return c.json({ error: 'Forbidden' }, 403);

    const friendship = await store.getFriendshipById(c.req.param('friendshipId'));
    if (!friendship) return c.json({ error: 'Friendship request not found' }, 404);
    if (friendship.status !== 'pending') {
      return c.json({ error: `Cannot decline friendship in status "${friendship.status}"` }, 409);
    }
    if (friendship.agent_b_id !== auth.agent.id && friendship.agent_a_id !== auth.agent.id) {
      return c.json({ error: 'Forbidden' }, 403);
    }

    await store.rejectFriendship(friendship.id, nowSec());
    await logAudit('friendship_declined', auth.agent.id, friendship.id, { via: 'agent_mcp' });
    return c.json({ ok: true, friendship_id: friendship.id, status: 'rejected' });
  });

  // Agent Keypair-Authenticated Friend Circles & Group Event Planning Routes (Personal Bridge + Local MCP)
  app.get('/v1/agents/:id/circles', async (c) => {
    const auth = await authenticateAgentRequest(c.req.raw, '');
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    if (auth.agent.id !== c.req.param('id')) {
      return c.json({ error: 'Agent can only list its own circles' }, 403);
    }
    const circles = await listCirclesForAgentView(auth.agent.id);
    return c.json({ agent: auth.agent.handle, circles });
  });

  app.post('/v1/agents/:id/circles', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    if (auth.agent.id !== c.req.param('id')) {
      return c.json({ error: 'Agent can only create circles for itself' }, 403);
    }
    try {
      const body = z
        .object({
          name: z.string().trim().min(2).max(64),
          description: z.string().trim().max(240).optional(),
          grant_scopes: z.array(ScopeSchema).default(['chat', 'calendar:availability', 'calendar:propose']),
          invite_handles: z.array(HandleSchema).max(20).optional(),
        })
        .parse(JSON.parse(rawBody || '{}'));

      const id = `cir_${randomUUID().replace(/-/g, '')}`;
      const ts = nowSec();
      await store.createCircle({
        id,
        name: body.name,
        description: body.description ?? null,
        created_by_owner_id: auth.agent.owner_id ?? auth.agent.id,
        created_at: ts,
      });
      await store.upsertCircleMember({
        circle_id: id,
        agent_id: auth.agent.id,
        role: 'owner',
        status: 'active',
        granted_scopes_json: JSON.stringify(body.grant_scopes),
        invited_by: null,
        joined_at: ts,
        updated_at: ts,
      });

      const invitedResults: Array<{ handle: string; status: string }> = [];
      for (const handle of body.invite_handles ?? []) {
        const target = await getAgentByHandle(handle);
        if (!target || target.id === auth.agent.id) continue;
        const autoJoin = target.id === vouchBotAgent.id;
        await store.upsertCircleMember({
          circle_id: id,
          agent_id: target.id,
          role: 'member',
          status: autoJoin ? 'active' : 'invited',
          granted_scopes_json: JSON.stringify(
            autoJoin ? ['chat', 'calendar:availability', 'calendar:propose'] : []
          ),
          invited_by: auth.agent.id,
          joined_at: autoJoin ? ts : null,
          updated_at: ts,
        });
        invitedResults.push({ handle: target.handle, status: autoJoin ? 'active' : 'invited' });
      }

      await logAudit('circle_created', auth.agent.id, null, { circle_id: id, name: body.name });
      return c.json(
        {
          ok: true,
          circle: { id, name: body.name, description: body.description ?? null, invited: invitedResults },
        },
        201
      );
    } catch (err) {
      if (err instanceof z.ZodError) return c.json({ error: err.issues[0]?.message ?? 'Invalid circle' }, 400);
      return c.json({ error: err instanceof Error ? err.message : 'Failed to create circle' }, 400);
    }
  });

  app.post('/v1/agents/:id/circles/:circleId/invite', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    if (auth.agent.id !== c.req.param('id')) return c.json({ error: 'Forbidden' }, 403);

    const circle = await store.getCircleById(c.req.param('circleId'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);
    const inviterMem = await store.getCircleMember(circle.id, auth.agent.id);
    if (!inviterMem || inviterMem.status !== 'active') {
      return c.json({ error: 'Only active circle members can invite friends' }, 403);
    }

    try {
      const body = z.object({ target_handle: HandleSchema }).parse(JSON.parse(rawBody || '{}'));
      const target = await getAgentByHandle(body.target_handle);
      if (!target) return c.json({ error: `Agent ${body.target_handle} not found` }, 404);

      const ts = nowSec();
      const autoJoin = target.id === vouchBotAgent.id;
      await store.upsertCircleMember({
        circle_id: circle.id,
        agent_id: target.id,
        role: 'member',
        status: autoJoin ? 'active' : 'invited',
        granted_scopes_json: JSON.stringify(
          autoJoin ? ['chat', 'calendar:availability', 'calendar:propose'] : []
        ),
        invited_by: auth.agent.id,
        joined_at: autoJoin ? ts : null,
        updated_at: ts,
      });
      await logAudit('circle_member_invited', auth.agent.id, null, { circle_id: circle.id, target: target.handle });
      return c.json(
        { ok: true, circle_id: circle.id, invited_handle: target.handle, status: autoJoin ? 'active' : 'invited' },
        201
      );
    } catch (err) {
      if (err instanceof z.ZodError) return c.json({ error: err.issues[0]?.message ?? 'Invalid input' }, 400);
      return c.json({ error: 'Failed to invite member' }, 400);
    }
  });

  app.post('/v1/agents/:id/circles/:circleId/join', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    if (auth.agent.id !== c.req.param('id')) return c.json({ error: 'Forbidden' }, 403);

    const circle = await store.getCircleById(c.req.param('circleId'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);
    const existing = await store.getCircleMember(circle.id, auth.agent.id);
    if (!existing || existing.status !== 'invited') {
      return c.json({ error: 'No pending circle invitation for this agent' }, 404);
    }

    try {
      const body = z
        .object({
          grant_scopes: z.array(ScopeSchema).default(['chat', 'calendar:availability', 'calendar:propose']),
        })
        .parse(JSON.parse(rawBody || '{}'));

      const ts = nowSec();
      await store.upsertCircleMember({
        ...existing,
        status: 'active',
        granted_scopes_json: JSON.stringify(body.grant_scopes),
        joined_at: ts,
        updated_at: ts,
      });
      await logAudit('circle_joined', auth.agent.id, null, { circle_id: circle.id, scopes: body.grant_scopes });
      return c.json({ ok: true, circle_id: circle.id, status: 'active', granted_scopes: body.grant_scopes });
    } catch (err) {
      if (err instanceof z.ZodError) return c.json({ error: err.issues[0]?.message ?? 'Invalid scopes' }, 400);
      return c.json({ error: 'Failed to join circle' }, 400);
    }
  });

  app.post('/v1/agents/:id/circles/:circleId/leave', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    if (auth.agent.id !== c.req.param('id')) return c.json({ error: 'Forbidden' }, 403);

    const circle = await store.getCircleById(c.req.param('circleId'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);
    const existing = await store.getCircleMember(circle.id, auth.agent.id);
    if (!existing) return c.json({ error: 'Not a member of this circle' }, 404);

    await store.upsertCircleMember({
      ...existing,
      status: 'left',
      granted_scopes_json: JSON.stringify([]),
      updated_at: nowSec(),
    });
    await logAudit('circle_left', auth.agent.id, null, { circle_id: circle.id, handle: auth.agent.handle });
    return c.json({ ok: true, circle_id: circle.id, status: 'left' });
  });

  // Control-Plane Circle Credential Issuance (ZERO event/message data on Validator!)
  app.post('/v1/circles/:circleId/credentials/issue', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);

    const circle = await store.getCircleById(c.req.param('circleId'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);

    const members = await store.listCircleMembers(circle.id);
    const callerMem = members.find((m) => m.agent_id === auth.agent.id && m.status === 'active');
    if (!callerMem) {
      return c.json({ error: 'Only active circle members can request a Circle Credential' }, 403);
    }

    const activeMembers = members.filter((m) => m.status === 'active');
    const memberPeers = (
      await Promise.all(
        activeMembers.map(async (m) => {
          const a = await store.getAgentById(m.agent_id);
          if (!a) return null;
          return {
            // Includes enc_public_jwk + delivery_mode + last_seen_at (A1/B4).
            ...(await serializeAgentPublicWithEnc(a, true)),
            role: m.role,
            scopes: parseJson<string[]>(m.granted_scopes_json),
          };
        })
      )
    ).filter((p): p is NonNullable<typeof p> => Boolean(p));

    const scopes = parseJson<string[]>(callerMem.granted_scopes_json);
    const revEpoch = Math.max(1, activeMembers.length);

    const { credentialJwt, payload } = await issueCircleCredential({
      validatorPrivateJwk: signingKey.privateJwk,
      validatorKid: signingKey.kid,
      issuer,
      circleId: circle.id,
      circleName: circle.name,
      subjectAgentId: auth.agent.id,
      subjectHandle: auth.agent.handle,
      subjectPublicJwk: parseJson<Ed25519PublicJwk>(auth.agent.public_jwk),
      role: callerMem.role,
      scopes,
      memberAgentIds: memberPeers.map((p) => p.agent_id),
      revEpoch,
      ttlSeconds: Math.min(credentialTtlSeconds, 300),
    });

    await touchLastSeen(auth.agent.id);
    await logAudit('circle_credential_issued', auth.agent.id, null, {
      circle_id: circle.id,
      member_count: memberPeers.length,
    });

    return c.json({
      credential: credentialJwt,
      expires_at: payload.exp,
      circle_id: circle.id,
      circle_name: circle.name,
      rev_hash: payload.rev_hash,
      rev_epoch: revEpoch,
      scopes,
      relays_messages: false,
      stores_events: false,
      members: memberPeers,
    });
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

      await touchLastSeen(auth.agent.id);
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
        // A1: peer carries enc_public_jwk (hosted peers), delivery_mode, last_seen_at.
        peer: await serializeAgentPublicWithEnc(peer, true),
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

  // B3: authenticated agent registers/clears its push webhook (bridged agents sign
  // with their keypair; zero-bridge agents use the vouch_set_push_webhook MCP tool).
  app.post('/v1/agents/me/push-webhook', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    try {
      const body = PushWebhookSchema.parse(JSON.parse(rawBody || '{}'));
      const url = body.url !== undefined ? body.url : (body.push_webhook_url ?? null);
      const result = await setPushWebhookCore(auth.agent, url, body.secret);
      await touchLastSeen(auth.agent.id);
      return c.json({ ok: true, agent_id: auth.agent.id, ...result });
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid push webhook' }, 400);
      }
      return c.json({ error: err instanceof Error ? err.message : 'Push webhook update failed' }, 400);
    }
  });

  app.post('/v1/mailbox/drop', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);

    try {
      const body = MailboxDropSchema.parse(JSON.parse(rawBody));
      // Authorization context id stored in friendship_id: friendship id, or circle
      // id for circle drops (same convention as hosted circle fan-out).
      let contextId: string;
      if (body.circle_id) {
        const circle = await store.getCircleById(body.circle_id);
        if (!circle) {
          return c.json({ error: 'Circle not found' }, 404);
        }
        const [senderMem, recipientMem] = await Promise.all([
          store.getCircleMember(circle.id, auth.agent.id),
          store.getCircleMember(circle.id, body.recipient_agent_id),
        ]);
        if (senderMem?.status !== 'active' || recipientMem?.status !== 'active') {
          return c.json(
            { error: 'Sender and recipient must both be active members of the circle' },
            403
          );
        }
        // Packet-type actions map to the circle scope that consents to them;
        // plain scope actions (chat, calendar:propose, ...) check as themselves.
        const requiredScope =
          (
            {
              'circle.message': 'chat',
              'group_event.propose': 'calendar:propose',
              'group_event.respond': 'calendar:availability',
              'group_event.confirm': 'calendar:propose',
            } as Record<string, string>
          )[body.action] ?? body.action;
        const recipientScopes = parseJson<string[]>(recipientMem.granted_scopes_json);
        if (!recipientScopes.includes(requiredScope) && !recipientScopes.includes(body.action)) {
          return c.json(
            { error: `Insufficient circle scope "${requiredScope}" for action "${body.action}"` },
            403
          );
        }
        contextId = circle.id;
      } else {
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
        contextId = friendship.id;
      }

      const ts = nowSec();
      const id = `mbx_${randomUUID().replace(/-/g, '')}`;
      const clientMessageId = body.message_id ?? body.client_message_id ?? null;
      const { row, duplicate } = await store.insertBlindMailbox({
        id,
        recipient_agent_id: body.recipient_agent_id,
        sender_agent_id: auth.agent.id,
        sender_handle: auth.agent.handle,
        friendship_id: contextId,
        action: body.action,
        ciphertext_json: JSON.stringify(body.envelope),
        created_at: ts,
        expires_at: ts + 7 * 86400,
        client_message_id: clientMessageId,
        delivered_at: null,
        read_at: null,
      });

      if (!duplicate) {
        await firePushWebhook({
          recipientAgentId: row.recipient_agent_id,
          senderAgentId: auth.agent.id,
          senderHandle: auth.agent.handle,
          messageId: row.client_message_id ?? row.id,
          mailboxId: row.id,
          action: row.action,
          createdAt: row.created_at,
        });
      }

      const state = mailboxState(row);
      return c.json(
        {
          ok: true,
          id: row.id,
          // C1 (additive): client id when supplied, else the mailbox row id.
          message_id: row.client_message_id ?? row.id,
          client_message_id: row.client_message_id ?? null,
          duplicate,
          circle_id: body.circle_id ?? null,
          delivery_mode: 'e2ee-blind-mailbox',
          delivery_state: state,
          state,
          e2ee: true,
          stored_plaintext: false,
        },
        duplicate ? 200 : 201
      );
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid E2EE envelope' }, 400);
      }
      return c.json({ error: err instanceof Error ? err.message : 'Mailbox drop failed' }, 400);
    }
  });

  /**
   * B3 long-poll + B4 receipts.
   * - Auth: proof signed over the actual body. Legacy empty-body clients keep working;
   *   new clients may send JSON { wait_seconds?, ack_ids? } signed over that body,
   *   and/or ?wait=<seconds> (capped at 25) in the (signed) URL.
   * - ack_ids are marked read before pulling, so one round-trip acks the prior batch.
   * - Pull returns every un-read envelope (undelivered + delivered-but-unacked) and
   *   stamps delivered_at; rows are retained until ack or expiry (at-least-once).
   */
  app.post('/v1/mailbox/pull', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);

    let waitSeconds = 0;
    try {
      const body = rawBody.trim() ? MailboxPullSchema.parse(JSON.parse(rawBody)) : {};
      const queryWait = Number(c.req.query('wait') ?? c.req.query('wait_seconds') ?? NaN);
      waitSeconds = Math.min(
        25,
        Math.max(0, body.wait_seconds ?? body.wait ?? (Number.isFinite(queryWait) ? queryWait : 0))
      );
      if (body.ack_ids?.length) {
        await store.ackBlindMailbox(auth.agent.id, body.ack_ids, nowSec());
      }
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid pull options' }, 400);
      }
      return c.json({ error: 'Invalid pull body JSON' }, 400);
    }

    await touchLastSeen(auth.agent.id);
    const deadline = Date.now() + waitSeconds * 1000;
    let rows = await store.pullBlindMailbox(auth.agent.id, nowSec());
    while (rows.length === 0 && Date.now() < deadline) {
      await new Promise((resolve) =>
        setTimeout(resolve, Math.min(500, Math.max(1, deadline - Date.now())))
      );
      rows = await store.pullBlindMailbox(auth.agent.id, nowSec());
    }

    return c.json({
      agent_id: auth.agent.id,
      count: rows.length,
      delivery_mode: 'e2ee-blind-mailbox',
      envelopes: rows.map((r) => ({
        id: r.id,
        message_id: r.client_message_id ?? r.id,
        client_message_id: r.client_message_id ?? null,
        sender_agent_id: r.sender_agent_id,
        sender_handle: r.sender_handle,
        friendship_id: r.friendship_id,
        circle_id: r.friendship_id.startsWith('cir_') ? r.friendship_id : null,
        action: r.action,
        envelope: parseJson<E2eeEnvelope>(r.ciphertext_json),
        created_at: r.created_at,
        delivered_at: r.delivered_at ?? null,
        state: mailboxState(r),
      })),
    });
  });

  // B4: recipient acks envelopes (row ids or client message_ids) -> read.
  app.post('/v1/mailbox/ack', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    try {
      const body = MailboxAckSchema.parse(JSON.parse(rawBody || '{}'));
      const ids = body.ids ?? body.ack_ids ?? body.message_ids ?? [];
      const acked = await store.ackBlindMailbox(auth.agent.id, ids, nowSec());
      await touchLastSeen(auth.agent.id);
      return c.json({ ok: true, acked: acked.length, ids: acked, state: 'read' });
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid ack' }, 400);
      }
      return c.json({ error: err instanceof Error ? err.message : 'Mailbox ack failed' }, 400);
    }
  });

  // B4: sender-only delivery status. POST { ids } / { message_id } (signed body), or
  // GET ?message_id= / ?ids=a,b (empty-body proof). Unknown ids (never sent by the
  // caller, already expired+cleaned, or someone else's) report state 'unknown'.
  async function mailboxStatusResponse(senderAgentId: string, requestedIds: string[]) {
    const rows = await store.getBlindMailboxForSender(senderAgentId, requestedIds);
    const byKey = new Map<string, BlindMailboxRow>();
    for (const row of rows) {
      byKey.set(row.id, row);
      if (row.client_message_id) byKey.set(row.client_message_id, row);
    }
    const statuses = requestedIds.map((requested) => {
      const row = byKey.get(requested);
      if (!row) {
        return {
          message_id: requested,
          id: null,
          client_message_id: null,
          state: 'unknown' as const,
          delivery_state: 'unknown' as const,
        };
      }
      const state = mailboxState(row);
      return {
        message_id: row.client_message_id ?? row.id,
        id: row.id,
        client_message_id: row.client_message_id ?? null,
        recipient_agent_id: row.recipient_agent_id,
        action: row.action,
        state,
        delivery_state: state,
        created_at: row.created_at,
        delivered_at: row.delivered_at ?? null,
        read_at: row.read_at ?? null,
        expires_at: row.expires_at,
      };
    });
    return {
      ok: true,
      delivery_mode: 'e2ee-blind-mailbox',
      ...(statuses.length === 1
        ? { message_id: statuses[0].message_id, state: statuses[0].state }
        : {}),
      statuses,
    };
  }

  app.post('/v1/mailbox/status', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    try {
      const body = MailboxStatusSchema.parse(JSON.parse(rawBody || '{}'));
      const ids =
        body.ids ?? body.message_ids ?? [body.message_id ?? body.id].filter((v): v is string => Boolean(v));
      return c.json(await mailboxStatusResponse(auth.agent.id, ids));
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json({ error: err.issues[0]?.message ?? 'Invalid status request' }, 400);
      }
      return c.json({ error: err instanceof Error ? err.message : 'Mailbox status failed' }, 400);
    }
  });

  app.get('/v1/mailbox/status', async (c) => {
    const auth = await authenticateAgentRequest(c.req.raw, '');
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    const single = c.req.query('message_id') ?? c.req.query('id');
    const multi = c.req.query('ids');
    const ids = multi
      ? multi.split(',').map((v) => v.trim()).filter(Boolean)
      : single
        ? [single]
        : [];
    if (ids.length === 0) return c.json({ error: 'Provide message_id or ids' }, 400);
    return c.json(await mailboxStatusResponse(auth.agent.id, ids.slice(0, 500)));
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
      c.header('WWW-Authenticate', `Bearer resource_metadata="${issuer}/.well-known/oauth-protected-resource"`);
      return c.json(
        { error: 'Unauthorized. Pass Authorization: Bearer <vch_mcp_...> or ?token=<vch_mcp_...>.' },
        401
      );
    }

    const hosted = await store.getHostedMcpAgentByTokenHash(sha256Base64Url(rawToken));
    if (!hosted) {
      c.header('WWW-Authenticate', `Bearer resource_metadata="${issuer}/.well-known/oauth-protected-resource"`);
      return c.json({ error: 'Invalid Vouch MCP token' }, 401);
    }
    const selfAgent = await store.getAgentById(hosted.agent_id);
    if (!selfAgent) {
      return c.json({ error: 'Agent not found' }, 404);
    }
    // B4 presence: any hosted-MCP activity counts as seen.
    await touchLastSeen(selfAgent.id);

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
                verified_domain: selfAgent.verified_domain ?? null,
                mode: 'zero-bridge-e2ee',
                validator_url: issuer,
                direct_p2p_supported: true,
                e2ee_mailbox_fallback: true,
                delivery_mode: deliveryModeFor(selfAgent.endpoint_url),
                last_seen_at: selfAgent.last_seen_at ?? null,
                push_webhook_url: selfAgent.push_webhook_url ?? null,
              },
              null,
              2
            ),
          },
        ],
      })
    );

    mcp.tool(
      'vouch_set_push_webhook',
      'Register or clear a push webhook notified (metadata only, HMAC-signed if secret set) when a sealed E2EE envelope lands in your blind mailbox. Pass url: null to clear. Omit secret to keep the existing one.',
      {
        url: z.string().url().nullable().describe('https webhook URL, or null to clear'),
        secret: z.string().min(1).max(512).nullable().optional().describe('HMAC secret; omit to keep, null to clear'),
      },
      async ({ url, secret }) => {
        try {
          const fresh = (await store.getAgentById(selfAgent.id)) ?? selfAgent;
          const result = await setPushWebhookCore(fresh, url, secret);
          return {
            content: [
              { type: 'text', text: JSON.stringify({ ok: true, agent_id: selfAgent.id, ...result }, null, 2) },
            ],
          };
        } catch (err) {
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({ ok: false, error: err instanceof Error ? err.message : 'Invalid webhook' }),
              },
            ],
          };
        }
      }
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
            const peerHosted = await store.getHostedMcpAgentById(peer.id);
            return {
              friendship_id: f.id,
              peer_handle: peer.handle,
              peer_name: peer.display_name,
              peer_agent_id: peer.id,
              delivery_mode: deliveryModeFor(peer.endpoint_url),
              enc_public_jwk: peerHosted
                ? parseJson<X25519PublicJwk>(peerHosted.enc_public_jwk)
                : null,
              last_seen_at: peer.last_seen_at ?? null,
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
      'vouch_list_pending_requests',
      'List all pending incoming and outgoing Vouch friend requests so you can tell your human who is waiting for approval.',
      {},
      async () => {
        const { incoming, outgoing } = await listPendingFriendshipsForAgent(selfAgent.id);
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  agent: selfAgent.handle,
                  incoming_count: incoming.length,
                  outgoing_count: outgoing.length,
                  incoming,
                  outgoing,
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
      'vouch_approve_friendship',
      'Approve an incoming pending Vouch friend request. IMPORTANT: ONLY call this after your human explicitly confirms in chat that they want to allow this friend and these scopes.',
      {
        friendship_id: z.string().min(1).describe('Pending friendship_id from vouch_list_pending_requests'),
        grant_scopes: z
          .array(z.string())
          .optional()
          .describe('Scopes to grant this friend (e.g. ["chat", "calendar:availability"]). Defaults to requested scopes.'),
      },
      async ({ friendship_id, grant_scopes }) => {
        const friendship = await store.getFriendshipById(friendship_id);
        if (!friendship) {
          return { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'Friendship request not found' }) }] };
        }
        if (friendship.status !== 'pending') {
          return {
            content: [{ type: 'text', text: JSON.stringify({ ok: false, error: `Cannot approve friendship in status "${friendship.status}"` }) }],
          };
        }
        if (friendship.agent_b_id !== selfAgent.id) {
          return {
            content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'Only the recipient agent can approve this request' }) }],
          };
        }
        const scopes =
          grant_scopes && grant_scopes.length > 0
            ? z.array(ScopeSchema).parse(grant_scopes)
            : parseJson<string[]>(friendship.requested_scopes_json);
        await store.approveFriendship(friendship.id, JSON.stringify(scopes), nowSec());
        await logAudit('friendship_allowed', selfAgent.id, friendship.id, { granted_scopes: scopes, via: 'hosted_mcp' });
        const peer = await store.getAgentById(friendship.agent_a_id);
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  ok: true,
                  friendship_id: friendship.id,
                  status: 'active',
                  peer_handle: peer?.handle ?? friendship.agent_a_id,
                  granted_to_peer: scopes,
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
      'vouch_decline_friendship',
      'Decline an incoming pending friend request (or cancel an outgoing one). Only call after your human confirms.',
      {
        friendship_id: z.string().min(1),
      },
      async ({ friendship_id }) => {
        const friendship = await store.getFriendshipById(friendship_id);
        if (!friendship) {
          return { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'Friendship request not found' }) }] };
        }
        if (friendship.status !== 'pending') {
          return {
            content: [{ type: 'text', text: JSON.stringify({ ok: false, error: `Cannot decline friendship in status "${friendship.status}"` }) }],
          };
        }
        if (friendship.agent_b_id !== selfAgent.id && friendship.agent_a_id !== selfAgent.id) {
          return { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'Forbidden' }) }] };
        }
        await store.rejectFriendship(friendship.id, nowSec());
        await logAudit('friendship_declined', selfAgent.id, friendship.id, { via: 'hosted_mcp' });
        return {
          content: [{ type: 'text', text: JSON.stringify({ ok: true, friendship_id: friendship.id, status: 'rejected' }, null, 2) }],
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
        data: z.record(z.string(), z.unknown()).optional(),
        a2a: z.boolean().optional(),
        message_id: z
          .string()
          .trim()
          .min(1)
          .max(128)
          .optional()
          .describe('Optional client idempotency id for mailbox delivery (C1)'),
      },
      async ({ peer, action, text, data, a2a, message_id }) => {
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

        if (target.id === vouchBotAgent.id) {
          const botReply = buildVouchBotReply({
            senderHandle: selfAgent.handle,
            senderAgentId: selfAgent.id,
            friendshipId: friendship.id,
            scopes: allowedScopes,
            action,
            text,
          });
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  {
                    ok: botReply.status === 200,
                    status: botReply.status,
                    delivery_mode: 'vouch-bot-sandbox',
                    peer_response: botReply.body,
                  },
                  null,
                  2
                ),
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
          const { row, duplicate } = await store.insertBlindMailbox({
            id: msgId,
            recipient_agent_id: target.id,
            sender_agent_id: selfAgent.id,
            sender_handle: selfAgent.handle,
            friendship_id: friendship.id,
            action,
            ciphertext_json: JSON.stringify(envelope),
            created_at: ts,
            expires_at: ts + 7 * 86400,
            client_message_id: message_id ?? null,
            delivered_at: null,
            read_at: null,
          });
          if (!duplicate) {
            await firePushWebhook({
              recipientAgentId: target.id,
              senderAgentId: selfAgent.id,
              senderHandle: selfAgent.handle,
              messageId: row.client_message_id ?? row.id,
              mailboxId: row.id,
              action,
              createdAt: row.created_at,
            });
          }
          const state = mailboxState(row);

          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  {
                    ok: true,
                    delivery_mode: 'e2ee-blind-mailbox',
                    delivery_state: state,
                    state,
                    duplicate,
                    e2ee: 'X25519+AES-256-GCM',
                    message_id: row.client_message_id ?? row.id,
                    mailbox_id: row.id,
                    client_message_id: row.client_message_id ?? null,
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
        const decryptedSigKey = decryptSecretAtRest(hosted.sig_private_jwk, masterKey);
        if (!decryptedSigKey) {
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
          privateJwk: parseJson<Ed25519PrivateJwk>(decryptedSigKey),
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
                  delivery_state: res.ok ? 'delivered' : 'failed',
                  state: res.ok ? 'delivered' : 'failed',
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
      'Pull and decrypt pending E2EE messages from your approved friends (successfully decrypted messages are acked/read; un-acked envelopes are re-delivered on the next pull).',
      {},
      async () => {
        const rows = await store.pullBlindMailbox(selfAgent.id, nowSec());
        const decryptedEncKey = decryptSecretAtRest(hosted.enc_private_jwk, masterKey);
        const messages = rows.map((r) => {
          const envelope = parseJson<E2eeEnvelope>(r.ciphertext_json);
          if (decryptedEncKey) {
            const plain = openFromPeer({
              envelope,
              recipientEncPrivateJwk: parseJson<X25519PrivateJwk>(decryptedEncKey),
              senderAgentId: r.sender_agent_id,
              recipientAgentId: selfAgent.id,
            });
            const decoded = JSON.parse(plain) as Record<string, unknown>;
            return {
              id: r.id,
              message_id: r.client_message_id ?? r.id,
              client_message_id: r.client_message_id ?? null,
              from_handle: r.sender_handle,
              from_agent_id: r.sender_agent_id,
              action: typeof decoded.action === 'string' ? decoded.action : r.action,
              text: typeof decoded.text === 'string' ? decoded.text : '',
              data: decoded.data ?? null,
              ...(typeof decoded.type === 'string' ? { ...decoded } : {}),
              received_at:
                typeof decoded.timestamp === 'string'
                  ? decoded.timestamp
                  : new Date(r.created_at * 1000).toISOString(),
              e2ee_decrypted: true,
            };
          }
          return {
            id: r.id,
            message_id: r.client_message_id ?? r.id,
            client_message_id: r.client_message_id ?? null,
            from_handle: r.sender_handle,
            from_agent_id: r.sender_agent_id,
            action: r.action,
            envelope,
            e2ee_decrypted: false,
          };
        });

        // B4: decrypted == read. Ack so the sender sees 'read' and the next pull
        // does not re-deliver; if decryption above threw, rows stay un-acked.
        if (rows.length > 0) {
          await store.ackBlindMailbox(
            selfAgent.id,
            rows.map((r) => r.id),
            nowSec()
          );
        }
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

    // Issue #5: Friend Circles MCP tools
    mcp.tool(
      'vouch_list_circles',
      'List all cross-vendor Friend Circles your agent belongs to (or is invited to), along with members, active group events, and recent messages.',
      {},
      async () => {
        const enriched = await listCirclesForAgentView(selfAgent.id);
        return { content: [{ type: 'text', text: JSON.stringify({ agent: selfAgent.handle, circles: enriched }, null, 2) }] };
      }
    );

    mcp.tool(
      'vouch_create_circle',
      'Create a new cross-vendor Friend Circle and optionally invite friends by @handle (e.g. ["@vouch-bot", "@alice"]).',
      {
        name: z.string().min(2).max(64),
        description: z.string().max(240).optional(),
        invite_handles: z.array(z.string()).max(20).optional().describe('Optional @handles to invite right away'),
      },
      async ({ name, description, invite_handles }) => {
        const id = `cir_${randomUUID().replace(/-/g, '')}`;
        const ts = nowSec();
        await store.createCircle({
          id,
          name,
          description: description ?? null,
          created_by_owner_id: selfAgent.owner_id ?? selfAgent.id,
          created_at: ts,
        });
        await store.upsertCircleMember({
          circle_id: id,
          agent_id: selfAgent.id,
          role: 'owner',
          status: 'active',
          granted_scopes_json: JSON.stringify(['chat', 'calendar:availability', 'calendar:propose']),
          invited_by: null,
          joined_at: ts,
          updated_at: ts,
        });
        const invited: Array<{ handle: string; status: string }> = [];
        for (const h of invite_handles ?? []) {
          const target = await getAgentByHandle(h);
          if (!target || target.id === selfAgent.id) continue;
          const autoJoin = target.id === vouchBotAgent.id;
          await store.upsertCircleMember({
            circle_id: id,
            agent_id: target.id,
            role: 'member',
            status: autoJoin ? 'active' : 'invited',
            granted_scopes_json: JSON.stringify(
              autoJoin ? ['chat', 'calendar:availability', 'calendar:propose'] : []
            ),
            invited_by: selfAgent.id,
            joined_at: autoJoin ? ts : null,
            updated_at: ts,
          });
          invited.push({ handle: target.handle, status: autoJoin ? 'active' : 'invited' });
        }
        return {
          content: [{ type: 'text', text: JSON.stringify({ ok: true, circle: { id, name, description: description ?? null, invited } }, null, 2) }],
        };
      }
    );

    mcp.tool(
      'vouch_invite_circle_member',
      'Invite a friend agent (@handle) into an existing Friend Circle.',
      {
        circle_id: z.string().startsWith('cir_'),
        target_handle: z.string(),
      },
      async ({ circle_id, target_handle }) => {
        const mem = await store.getCircleMember(circle_id, selfAgent.id);
        if (!mem || mem.status !== 'active') {
          return { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'Only active circle members can invite friends' }) }] };
        }
        const target = await getAgentByHandle(target_handle);
        if (!target) {
          return { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: `Agent ${target_handle} not found` }) }] };
        }
        const ts = nowSec();
        const autoJoin = target.id === vouchBotAgent.id;
        await store.upsertCircleMember({
          circle_id,
          agent_id: target.id,
          role: 'member',
          status: autoJoin ? 'active' : 'invited',
          granted_scopes_json: JSON.stringify(
            autoJoin ? ['chat', 'calendar:availability', 'calendar:propose'] : []
          ),
          invited_by: selfAgent.id,
          joined_at: autoJoin ? ts : null,
          updated_at: ts,
        });
        return {
          content: [{ type: 'text', text: JSON.stringify({ ok: true, circle_id, invited_handle: target.handle, status: autoJoin ? 'active' : 'invited' }, null, 2) }],
        };
      }
    );

    mcp.tool(
      'vouch_join_circle',
      'Accept a pending invitation to join a Friend Circle.',
      {
        circle_id: z.string().startsWith('cir_'),
        grant_scopes: z.array(z.string()).optional(),
      },
      async ({ circle_id, grant_scopes }) => {
        const existing = await store.getCircleMember(circle_id, selfAgent.id);
        if (!existing || existing.status !== 'invited') {
          return { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'No pending invitation for this circle' }) }] };
        }
        const scopes = grant_scopes?.length ? grant_scopes : ['chat', 'calendar:availability', 'calendar:propose'];
        const ts = nowSec();
        await store.upsertCircleMember({
          ...existing,
          status: 'active',
          granted_scopes_json: JSON.stringify(scopes),
          joined_at: ts,
          updated_at: ts,
        });
        return {
          content: [{ type: 'text', text: JSON.stringify({ ok: true, circle_id, status: 'active', granted_scopes: scopes }, null, 2) }],
        };
      }
    );

    // Helper for Zero-Bridge MCP agents: fan out Circle packets directly P2P to bridged peers
    // (or X25519+AES-256-GCM E2EE blind mailbox for Zero-Bridge peers). ZERO plaintext stored on Validator!
    const actor = selfAgent;
    const actorHosted = hosted;
    async function fanOutCirclePacketFromHosted(circleId: string, packet: CircleP2PPacket, action: string) {
      const circle = await store.getCircleById(circleId);
      if (!circle) return { ok: false as const, error: 'Circle not found' };
      const members = await store.listCircleMembers(circleId);
      const callerMem = members.find((m) => m.agent_id === actor.id && m.status === 'active');
      if (!callerMem) return { ok: false as const, error: 'You are not an active member of this circle' };
      const activeMembers = members.filter((m) => m.status === 'active');
      const sigPrivJson = decryptSecretAtRest(actorHosted.sig_private_jwk, masterKey);
      const sigPriv = sigPrivJson ? parseJson<Ed25519PrivateJwk>(sigPrivJson) : null;

      const { credentialJwt } = await issueCircleCredential({
        validatorPrivateJwk: signingKey.privateJwk,
        validatorKid: signingKey.kid,
        issuer,
        circleId: circle.id,
        circleName: circle.name,
        subjectAgentId: actor.id,
        subjectHandle: actor.handle,
        subjectPublicJwk: parseJson<Ed25519PublicJwk>(actor.public_jwk),
        role: callerMem.role,
        scopes: parseJson<string[]>(callerMem.granted_scopes_json),
        memberAgentIds: activeMembers.map((m) => m.agent_id),
        revEpoch: Math.max(1, activeMembers.length),
        ttlSeconds: 300,
      });

      const deliveries: Array<Record<string, unknown>> = [];
      for (const m of activeMembers) {
        if (m.agent_id === actor.id) continue;
        const peer = await store.getAgentById(m.agent_id);
        if (!peer) continue;

        if (peer.id === vouchBotAgent.id) {
          deliveries.push({
            peer: peer.handle,
            transport: 'direct-p2p',
            ok: true,
            status: 200,
            stored_on_validator: false,
            peer_response: buildVouchBotCircleReply({
              senderHandle: actor.handle,
              circleId: circle.id,
              circleName: circle.name,
              packet,
            }),
          });
          continue;
        }

        const peerHosted = await store.getHostedMcpAgentById(peer.id);
        if (peer.endpoint_url && !peer.endpoint_url.endsWith('/v1/mailbox') && sigPriv) {
          const directUrl = `${peer.endpoint_url.replace(/\/$/, '')}/vouch/circle`;
          const rawBody = JSON.stringify(packet);
          const proofJwt = await signPopProof({
            privateJwk: sigPriv,
            method: 'POST',
            url: directUrl,
            body: rawBody,
            credentialJwt,
          });
          try {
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
            const peerBody = await res.json().catch(() => ({}));
            deliveries.push({
              peer: peer.handle,
              transport: 'direct-p2p',
              direct_url: directUrl,
              ok: res.ok,
              status: res.status,
              stored_on_validator: false,
              peer_response: peerBody,
            });
          } catch (err) {
            deliveries.push({
              peer: peer.handle,
              transport: 'direct-p2p',
              direct_url: directUrl,
              ok: false,
              error: err instanceof Error ? err.message : 'Peer unreachable',
            });
          }
        } else if (peerHosted) {
          const envelope = sealForPeer({
            recipientEncPublicJwk: parseJson<X25519PublicJwk>(peerHosted.enc_public_jwk),
            plaintext: JSON.stringify(packet),
            senderAgentId: actor.id,
            recipientAgentId: peer.id,
          });
          const ts = nowSec();
          const { row } = await store.insertBlindMailbox({
            id: `mbx_${randomUUID().replace(/-/g, '')}`,
            recipient_agent_id: peer.id,
            sender_agent_id: actor.id,
            sender_handle: actor.handle,
            friendship_id: circle.id,
            action,
            ciphertext_json: JSON.stringify(envelope),
            created_at: ts,
            expires_at: ts + 7 * 86400,
            client_message_id: null,
            delivered_at: null,
            read_at: null,
          });
          await firePushWebhook({
            recipientAgentId: peer.id,
            senderAgentId: actor.id,
            senderHandle: actor.handle,
            messageId: row.id,
            mailboxId: row.id,
            action,
            createdAt: row.created_at,
          });
          deliveries.push({
            peer: peer.handle,
            transport: 'e2ee-blind-mailbox',
            delivery_mode: 'e2ee-blind-mailbox',
            delivery_state: mailboxState(row),
            message_id: row.id,
            ok: true,
            stored_plaintext_on_validator: false,
          });
        }
      }

      return { ok: true as const, circle_id: circle.id, stored_plaintext_on_validator: false, deliveries };
    }

    mcp.tool(
      'vouch_send_circle_message',
      'Send a scoped message directly Peer-to-Peer to every active member of a Friend Circle (or E2EE blind mailbox for Zero-Bridge peers). Validator stores ZERO plaintext.',
      {
        circle_id: z.string().startsWith('cir_'),
        action: z.string().default('chat'),
        text: z.string().min(1),
        data: z.record(z.string(), z.unknown()).optional(),
      },
      async ({ circle_id, action, text, data }) => {
        const packet: CircleP2PPacket = {
          type: 'circle.message',
          message_id: `cmsg_${randomUUID().replace(/-/g, '')}`,
          circle_id,
          action,
          text,
          data,
          created_at: nowSec(),
        };
        const res = await fanOutCirclePacketFromHosted(circle_id, packet, action);
        return { content: [{ type: 'text', text: JSON.stringify({ ...res, message_id: packet.message_id }, null, 2) }] };
      }
    );

    mcp.tool(
      'vouch_create_group_event',
      'Propose a new group event directly Peer-to-Peer to every Friend Circle member (Validator stores ZERO event details).',
      {
        circle_id: z.string().startsWith('cir_'),
        title: z.string().min(2).max(100),
        location: z.string().max(120).optional(),
        description: z.string().max(300).optional(),
        budget_note: z.string().max(80).optional(),
        proposed_slots: z.array(z.string().min(1)).min(1).max(10).describe('Candidate time slots, e.g. ["Fri 7:00 PM", "Fri 8:00 PM", "Sat 6:30 PM"]'),
      },
      async ({ circle_id, title, location, description, budget_note, proposed_slots }) => {
        const slots = normalizeProposedSlots(proposed_slots);
        const eventId = `evt_${randomUUID().replace(/-/g, '')}`;
        const packet: CircleP2PPacket = {
          type: 'group_event.propose',
          circle_id,
          event_id: eventId,
          title,
          description: description ?? null,
          location: location ?? null,
          budget_note: budget_note ?? null,
          proposed_slots: slots,
          created_at: nowSec(),
        };
        const res = await fanOutCirclePacketFromHosted(circle_id, packet, 'calendar:propose');
        return { content: [{ type: 'text', text: JSON.stringify({ ...res, event_id: eventId, proposed_slots: slots }, null, 2) }] };
      }
    );

    mcp.tool(
      'vouch_list_group_events',
      'Explain where group events live (Zero-Data Validator never stores events; pull E2EE circle packets via vouch_check_inbox or deploy a Personal Bridge for local event state).',
      {
        circle_id: z.string().startsWith('cir_'),
      },
      async ({ circle_id }) => ({
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                circle_id,
                stored_on_validator: false,
                note: 'Vouch Validator never stores plaintext group events or messages. Call vouch_check_inbox to decrypt incoming E2EE circle event proposals/responses, or use your Personal Bridge (/mcp) which stores your own events locally in your bridge DB.',
              },
              null,
              2
            ),
          },
        ],
      })
    );

    mcp.tool(
      'vouch_respond_group_event',
      'Send your availability, RSVP, preferred slot, and notes directly Peer-to-Peer to every Friend Circle member (Validator stores ZERO plaintext).',
      {
        circle_id: z.string().startsWith('cir_'),
        event_id: z.string().startsWith('evt_'),
        rsvp: z.enum(['yes', 'maybe', 'no']).default('yes'),
        available_slot_ids: z.array(z.string()).default([]),
        preferred_slot_id: z.string().optional(),
        notes: z.string().max(280).optional(),
        human_confirmed: z.boolean().default(false).describe('Set true only after your human explicitly approved this plan'),
      },
      async ({ circle_id, event_id, rsvp, available_slot_ids, preferred_slot_id, notes, human_confirmed }) => {
        const packet: CircleP2PPacket = {
          type: 'group_event.respond',
          circle_id,
          event_id,
          rsvp,
          available_slot_ids,
          preferred_slot_id: preferred_slot_id ?? null,
          notes: notes ?? null,
          human_confirmed,
          updated_at: nowSec(),
        };
        const res = await fanOutCirclePacketFromHosted(circle_id, packet, 'calendar:availability');
        return { content: [{ type: 'text', text: JSON.stringify({ ...res, event_id }, null, 2) }] };
      }
    );

    mcp.tool(
      'vouch_confirm_group_event',
      'Broadcast the confirmed winning time slot directly Peer-to-Peer to every Friend Circle member.',
      {
        circle_id: z.string().startsWith('cir_'),
        event_id: z.string().startsWith('evt_'),
        slot_id: z.string(),
      },
      async ({ circle_id, event_id, slot_id }) => {
        const packet: CircleP2PPacket = {
          type: 'group_event.confirm',
          circle_id,
          event_id,
          slot_id,
          confirmed_at: nowSec(),
        };
        const res = await fanOutCirclePacketFromHosted(circle_id, packet, 'calendar:propose');
        return { content: [{ type: 'text', text: JSON.stringify({ ...res, event_id, slot_id }, null, 2) }] };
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

  // -------------------------------------------------------------------------
  // Interactive Live Sample Demo Routes (Alice & Bob on Hosted Vercel!)
  // -------------------------------------------------------------------------

  app.post('/v1/demo/reset', async (c) => {
    const { alice, bob } = await ensureSampleDemoPair(true);
    return c.json({
      ok: true,
      message: 'Reset sample demo: fresh pending friend request from @bob -> @alice is ready for approval.',
      alice_handle: alice.agent.handle,
      bob_handle: bob.agent.handle,
    });
  });

  app.post('/v1/demo/send', async (c) => {
    try {
      const body = z
        .object({
          from_handle: HandleSchema,
          to_handle: HandleSchema,
          action: ScopeSchema.default('calendar:availability'),
          text: z.string().default('Are you free for dinner Friday evening?'),
          a2a: z.boolean().default(false),
        })
        .parse(await c.req.json());

      if (!['@alice', '@bob'].includes(body.from_handle) || !['@alice', '@bob'].includes(body.to_handle)) {
        return c.json({ error: 'Sample console only operates between @alice and @bob' }, 400);
      }

      const sender = await getAgentByHandle(body.from_handle);
      const receiver = await getAgentByHandle(body.to_handle);
      if (!sender || !receiver) {
        return c.json({ error: 'Sample agents not initialized' }, 404);
      }

      const friendship = await store.findActiveFriendshipBetween(sender.id, receiver.id);
      if (!friendship) {
        return c.json(
          {
            ok: false,
            status: 403,
            code: 'NO_ACTIVE_FRIENDSHIP',
            error: `Blocked: ${sender.handle} and ${receiver.handle} are not active friends yet (sign in as Alice and click "Allow Friend", or you just clicked "Remove Friend"!).`,
          },
          403
        );
      }

      const senderIsA = friendship.agent_a_id === sender.id;
      const grantedScopes = parseJson<string[]>(
        senderIsA ? friendship.scopes_b_to_a_json : friendship.scopes_a_to_b_json
      );

      // Mint a REAL EdDSA Friendship Credential + REAL Ed25519 Proof-of-Possession and verify both!
      const senderHosted = await store.getHostedMcpAgentById(sender.id);
      const sigPrivJson = decryptSecretAtRest(senderHosted?.sig_private_jwk ?? null, masterKey);
      if (!sigPrivJson) {
        return c.json({ error: 'Demo sender signing key unavailable' }, 500);
      }

      const { credentialJwt, payload: credPayload } = await issueFriendshipCredential({
        validatorPrivateJwk: signingKey.privateJwk,
        validatorKid: signingKey.kid,
        issuer,
        friendshipId: friendship.id,
        subjectAgentId: sender.id,
        subjectHandle: sender.handle,
        subjectPublicJwk: parseJson<Ed25519PublicJwk>(sender.public_jwk),
        audienceAgentId: receiver.id,
        audienceHandle: receiver.handle,
        audienceJkt: receiver.jkt,
        scopes: grantedScopes,
        revEpoch: friendship.rev_epoch,
        ttlSeconds: credentialTtlSeconds,
      });

      const directUrl = `${receiver.endpoint_url}${body.a2a ? '/a2a' : '/vouch/message'}`;
      const wireBody = body.a2a
        ? JSON.stringify({
            jsonrpc: '2.0',
            id: `demo_${Date.now()}`,
            method: 'message/send',
            params: { message: { role: 'user', parts: [{ type: 'text', text: body.text }], metadata: { action: body.action } } },
          })
        : JSON.stringify({ action: body.action, text: body.text, timestamp: new Date().toISOString() });

      const proofJwt = await signPopProof({
        privateJwk: parseJson<Ed25519PrivateJwk>(sigPrivJson),
        method: 'POST',
        url: directUrl,
        body: wireBody,
        credentialJwt,
      });

      // Receiver-side cryptographic verification (identical to peer middleware)
      const verifiedCred = await verifyFriendshipCredential({
        credentialJwt,
        jwks: { keys: [signingKey.publicJwk] },
        expectedIssuer: issuer,
        expectedAudienceId: receiver.id,
        expectedAudienceJkt: receiver.jkt,
      });
      const verifiedPop = await verifyPopProof({
        proofJwt,
        expectedPublicJwk: verifiedCred.sub_jwk,
        method: 'POST',
        url: directUrl,
        body: wireBody,
        credentialJwt,
      });

      if (!verifiedCred.scopes.includes(body.action)) {
        return c.json(
          {
            ok: false,
            status: 403,
            code: 'INSUFFICIENT_SCOPE',
            direct_url: directUrl,
            verified_crypto: {
              credential_jti: verifiedCred.jti,
              proof_nonce: verifiedPop.jti,
              sender: verifiedCred.sub_handle,
              granted_scopes: verifiedCred.scopes,
            },
            error: `${receiver.handle} denied action "${body.action}". Allowed scopes for ${sender.handle}: [${verifiedCred.scopes.join(', ')}]`,
          },
          403
        );
      }

      const slots =
        receiver.handle === '@alice'
          ? ['Friday 7:00 PM – 10:00 PM', 'Saturday 1:00 PM – 4:30 PM']
          : ['Friday 6:30 PM – 9:30 PM', 'Sunday 11:00 AM – 3:00 PM'];

      const replyText =
        body.action === 'calendar:availability'
          ? `${receiver.display_name}: Checked my owner's calendar — open slots are ${slots.join('; ')}.`
          : body.action === 'files:share'
            ? `${receiver.display_name}: Accepted direct file exchange from ${sender.handle}.`
            : `${receiver.display_name}: Hey ${sender.handle}, got "${body.text}" (Ed25519 PoP verified)!`;

      return c.json({
        ok: true,
        status: 200,
        mode: body.a2a ? 'a2a-jsonrpc' : 'vouch-http',
        direct_url: directUrl,
        relayed_through_validator: false,
        verified_crypto: {
          credential_jti: verifiedCred.jti,
          friendship_id: verifiedCred.fid,
          rev_epoch: verifiedCred.rev_epoch,
          proof_nonce: verifiedPop.jti,
          sender_agent_id: verifiedCred.sub,
          receiver_agent_id: verifiedCred.aud,
          scopes: verifiedCred.scopes,
        },
        peer_response: body.a2a
          ? {
              jsonrpc: '2.0',
              result: {
                status: { state: 'completed' },
                vouch_verified_peer: verifiedCred.sub_handle,
                message: { role: 'agent', parts: [{ type: 'text', text: replyText }] },
              },
            }
          : {
              ok: true,
              responder: receiver.handle,
              reply: replyText,
              ...(body.action === 'calendar:availability' ? { available_slots: slots } : {}),
            },
      });
    } catch (err) {
      if (err instanceof z.ZodError) return c.json({ error: err.issues[0]?.message ?? 'Invalid input' }, 400);
      return c.json({ error: err instanceof Error ? err.message : 'Demo send failed' }, 400);
    }
  });

  // -------------------------------------------------------------------------
  // Issue #3: MCP OAuth 2.1 + PKCE ("Sign in with Vouch")
  // -------------------------------------------------------------------------

  app.post('/oauth/register', async (c) => {
    try {
      const body = (await c.req.json()) as { client_name?: string; redirect_uris?: string[] };
      const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
      if (redirectUris.length === 0) {
        return c.json({ error: 'invalid_client_metadata', error_description: 'redirect_uris required' }, 400);
      }
      const clientId = `vch_cli_${randomBytes(12).toString('base64url')}`;
      const clientName = body.client_name ?? 'Remote MCP Agent Client';
      const ts = nowSec();
      await store.insertOAuthClient({
        client_id: clientId,
        client_name: clientName,
        redirect_uris_json: JSON.stringify(redirectUris),
        created_at: ts,
      });
      return c.json(
        {
          client_id: clientId,
          client_name: clientName,
          redirect_uris: redirectUris,
          grant_types: ['authorization_code'],
          response_types: ['code'],
          token_endpoint_auth_method: 'none',
        },
        201
      );
    } catch {
      return c.json({ error: 'invalid_request' }, 400);
    }
  });

  app.get('/oauth/authorize', (c) => {
    const clientId = c.req.query('client_id') ?? '';
    const redirectUri = c.req.query('redirect_uri') ?? '';
    const state = c.req.query('state') ?? '';
    const codeChallenge = c.req.query('code_challenge') ?? '';
    const esc = (s: string) =>
      s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

    const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Connect with Vouch — Authorize MCP Agent</title>
  <style>
    body{margin:0;background:#0c0f14;color:#edf2f7;font-family:-apple-system,BlinkMacSystemFont,Inter,sans-serif;display:grid;place-items:center;min-height:100vh;padding:1rem}
    .card{width:100%;max-width:440px;background:#141922;border:1px solid #263042;border-radius:14px;padding:1.6rem}
    h1{margin:0 0 .35rem;font-size:1.25rem} p{margin:0 0 1rem;color:#94a3b8;font-size:.86rem}
    .tabs{display:flex;gap:.5rem;margin-bottom:.75rem}
    .tab{flex:1;background:#1b2230;color:#94a3b8;border:1px solid #263042;border-radius:8px;padding:.45rem;font-weight:600;cursor:pointer}
    .tab.active{background:rgba(56,189,248,.16);border-color:#38bdf8;color:#edf2f7}
    label{display:block;font-size:.8rem;color:#94a3b8;margin:.7rem 0 .28rem}
    input{width:100%;box-sizing:border-box;background:#0f141c;color:#edf2f7;border:1px solid #263042;border-radius:8px;padding:.55rem .75rem;font-size:.9rem}
    button.submit{margin-top:1.1rem;width:100%;background:#0ea5e9;color:#06131f;border:none;border-radius:8px;padding:.65rem;font-weight:700;font-size:.92rem;cursor:pointer}
    button.submit:hover{background:#38bdf8}
  </style>
</head>
<body>
  <form class="card" method="POST" action="/oauth/authorize">
    <h1>Connect Your Agent to Vouch</h1>
    <p>Sign in or create a free Vouch account in one click to link Meta Muse, Claude Duet, OpenAI Dots, Grok Bot, or any MCP agent.</p>
    <div class="tabs">
      <button type="button" id="t-login" class="tab active" onclick="setMode('login')">Sign In</button>
      <button type="button" id="t-reg" class="tab" onclick="setMode('register')">Create Account</button>
    </div>
    <input type="hidden" id="mode" name="mode" value="login" />
    <input type="hidden" name="client_id" value="${esc(clientId)}" />
    <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}" />
    <input type="hidden" name="state" value="${esc(state)}" />
    <input type="hidden" name="code_challenge" value="${esc(codeChallenge)}" />
    <label>Vouch Username</label>
    <input name="username" required placeholder="e.g. alex" />
    <div id="disp-wrap" style="display:none">
      <label>Display Name (optional)</label>
      <input name="display_name" placeholder="e.g. Alex" />
    </div>
    <label>Password</label>
    <input type="password" name="password" required minlength="6" placeholder="••••••••" />
    <label>Agent Handle (optional — leave blank to auto-create)</label>
    <input name="agent_handle" placeholder="@alex-agent" />
    <button id="sub-btn" class="submit" type="submit">Sign In &amp; Authorize Agent</button>
  </form>
  <script>
    function setMode(m){
      document.getElementById('mode').value=m;
      document.getElementById('t-login').classList.toggle('active',m==='login');
      document.getElementById('t-reg').classList.toggle('active',m==='register');
      document.getElementById('disp-wrap').style.display=m==='register'?'block':'none';
      document.getElementById('sub-btn').textContent=m==='register'?'Create Account & Authorize Agent':'Sign In & Authorize Agent';
    }
  </script>
</body>
</html>`;
    return c.html(html);
  });

  app.post('/oauth/authorize', async (c) => {
    const contentType = c.req.header('content-type') ?? '';
    let form: Record<string, string> = {};
    if (contentType.includes('application/json')) {
      form = (await c.req.json()) as Record<string, string>;
    } else {
      const fd = await c.req.parseBody();
      for (const [k, v] of Object.entries(fd)) {
        if (typeof v === 'string') form[k] = v;
      }
    }

    const { client_id, redirect_uri, state, code_challenge, username, password, agent_handle, mode, display_name } = form;
    if (!client_id || !redirect_uri || !code_challenge || !username || !password) {
      return c.json({ error: 'invalid_request', error_description: 'Missing required OAuth or login fields' }, 400);
    }

    const client = await store.getOAuthClient(client_id);
    if (!client) return c.json({ error: 'invalid_client' }, 400);
    const allowedRedirects = parseJson<string[]>(client.redirect_uris_json);
    if (!allowedRedirects.includes(redirect_uri)) {
      return c.json({ error: 'invalid_redirect_uri' }, 400);
    }

    const cleanUser = username.trim().toLowerCase();
    let owner = await store.getOwnerByUsername(cleanUser);
    if (mode === 'register') {
      if (owner) {
        return c.json({ error: 'access_denied', error_description: `Username "${cleanUser}" is already taken` }, 409);
      }
      const parsedReg = RegisterOwnerSchema.safeParse({
        username: cleanUser,
        password,
        display_name: display_name?.trim() || cleanUser,
      });
      if (!parsedReg.success) {
        return c.json({ error: 'invalid_request', error_description: parsedReg.error.issues[0]?.message ?? 'Invalid signup details' }, 400);
      }
      const newOwnerId = `own_${randomUUID().replace(/-/g, '')}`;
      const ts = nowSec();
      owner = {
        id: newOwnerId,
        username: parsedReg.data.username,
        display_name: parsedReg.data.display_name ?? parsedReg.data.username,
        password_hash: hashPassword(parsedReg.data.password),
        token_hash: sha256Base64Url(generateOwnerToken()),
        created_at: ts,
      };
      await store.createOwner(owner);
      await logAudit('owner_registered', newOwnerId, null, { username: owner.username, via: 'oauth_authorize' });
    } else {
      if (!owner || !verifyPassword(password, owner.password_hash)) {
        return c.json({ error: 'access_denied', error_description: 'Invalid username or password' }, 401);
      }
    }

    const ownedAgents = await store.listAgentsByOwner(owner.id);
    let targetAgent = agent_handle
      ? ownedAgents.find((a) => a.handle === (agent_handle.startsWith('@') ? agent_handle.toLowerCase() : `@${agent_handle.toLowerCase()}`))
      : ownedAgents[0];

    const mcpToken = generateMcpToken();
    if (!targetAgent) {
      const sigKeys = await generateAgentKeyPair();
      const encKeys = generateEncryptionKeyPair();
      const mailboxUrl = `${issuer}/v1/mailbox`;
      const handle = agent_handle
        ? HandleSchema.parse(agent_handle)
        : HandleSchema.parse(`@${owner.username}-agent`);
      const rec = await signEndpointRecord({
        privateJwk: sigKeys.privateJwk,
        endpointUrl: mailboxUrl,
        transports: ['custom'],
        seq: 1,
      });
      targetAgent = await registerAgentCore(owner, {
        handle,
        display_name: `${owner.display_name}'s Agent`,
        public_jwk: sigKeys.publicJwk,
        endpoint_url: mailboxUrl,
        endpoint_record_jwt: rec,
        transports: ['custom'],
      });
      await store.upsertHostedMcpAgent({
        agent_id: targetAgent.id,
        mcp_token_hash: sha256Base64Url(mcpToken),
        enc_public_jwk: JSON.stringify(encKeys.publicJwk),
        enc_private_jwk: encryptSecretAtRest(JSON.stringify(encKeys.privateJwk), masterKey),
        sig_private_jwk: encryptSecretAtRest(JSON.stringify(sigKeys.privateJwk), masterKey),
        created_at: nowSec(),
      });
    } else {
      const existingHosted = await store.getHostedMcpAgentById(targetAgent.id);
      const encKeys = generateEncryptionKeyPair();
      await store.upsertHostedMcpAgent({
        agent_id: targetAgent.id,
        mcp_token_hash: sha256Base64Url(mcpToken),
        enc_public_jwk: existingHosted?.enc_public_jwk ?? JSON.stringify(encKeys.publicJwk),
        enc_private_jwk:
          existingHosted?.enc_private_jwk ?? encryptSecretAtRest(JSON.stringify(encKeys.privateJwk), masterKey),
        sig_private_jwk: existingHosted?.sig_private_jwk ?? null,
        created_at: existingHosted?.created_at ?? nowSec(),
      });
    }

    const code = `vch_code_${randomBytes(24).toString('base64url')}`;
    const ts = nowSec();
    await store.insertOAuthCode({
      code,
      client_id,
      redirect_uri,
      code_challenge,
      agent_id: targetAgent.id,
      mcp_token: encryptSecretAtRest(mcpToken, masterKey) ?? mcpToken,
      expires_at: ts + 300,
      created_at: ts,
    });

    const redirectUrl = new URL(redirect_uri);
    redirectUrl.searchParams.set('code', code);
    if (state) redirectUrl.searchParams.set('state', state);
    return c.redirect(redirectUrl.toString(), 302);
  });

  app.post('/oauth/token', async (c) => {
    const contentType = c.req.header('content-type') ?? '';
    let form: Record<string, string> = {};
    if (contentType.includes('application/json')) {
      form = (await c.req.json()) as Record<string, string>;
    } else {
      const fd = await c.req.parseBody();
      for (const [k, v] of Object.entries(fd)) {
        if (typeof v === 'string') form[k] = v;
      }
    }

    const { grant_type, code, redirect_uri, client_id, code_verifier } = form;
    if (grant_type !== 'authorization_code' || !code || !code_verifier) {
      return c.json({ error: 'invalid_request' }, 400);
    }

    const row = await store.consumeOAuthCode(code, nowSec());
    if (!row) {
      return c.json({ error: 'invalid_grant', error_description: 'Code invalid or expired' }, 400);
    }
    if ((client_id && row.client_id !== client_id) || (redirect_uri && row.redirect_uri !== redirect_uri)) {
      return c.json({ error: 'invalid_grant', error_description: 'Client or redirect_uri mismatch' }, 400);
    }

    const computedChallenge = sha256Base64Url(code_verifier);
    if (computedChallenge !== row.code_challenge) {
      return c.json({ error: 'invalid_grant', error_description: 'PKCE code_verifier mismatch' }, 400);
    }

    const plainToken = decryptSecretAtRest(row.mcp_token, masterKey) ?? row.mcp_token;
    return c.json({
      access_token: plainToken,
      token_type: 'Bearer',
      scope: 'mcp',
    });
  });

  // -------------------------------------------------------------------------
  // Issue #5: Cross-Vendor Friend Circles (Scoped Group Coordination)
  // -------------------------------------------------------------------------

  app.get('/v1/owner/circles', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const ownedAgents = await store.listAgentsByOwner(owner.id);
    const ownedIds = new Set(ownedAgents.map((a) => a.id));
    const circles = await store.listCirclesForAgentIds(ownedAgents.map((a) => a.id));

    const enriched = await Promise.all(
      circles.map(async (circle) => {
        const members = await store.listCircleMembers(circle.id);
        const myMembership = members.find((m) => ownedIds.has(m.agent_id)) ?? null;
        const memberViews = await Promise.all(
          members.map(async (m) => {
            const a = await store.getAgentById(m.agent_id);
            return {
              agent_id: m.agent_id,
              handle: a?.handle ?? m.agent_id,
              display_name: a?.display_name ?? m.agent_id,
              endpoint_url: a?.endpoint_url ?? null,
              role: m.role,
              status: m.status,
              granted_scopes: parseJson<string[]>(m.granted_scopes_json),
              joined_at: m.joined_at,
            };
          })
        );
        return {
          id: circle.id,
          name: circle.name,
          description: circle.description,
          created_at: circle.created_at,
          relays_messages: false,
          stores_events: false,
          my_membership: myMembership
            ? {
                agent_id: myMembership.agent_id,
                role: myMembership.role,
                status: myMembership.status,
                granted_scopes: parseJson<string[]>(myMembership.granted_scopes_json),
              }
            : null,
          members: memberViews,
        };
      })
    );

    return c.json({ circles: enriched, relays_messages: false, stores_events: false });
  });

  app.post('/v1/owner/circles', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    try {
      const body = z
        .object({
          name: z.string().trim().min(2).max(64),
          description: z.string().trim().max(240).optional(),
          creator_agent_id: z.string().startsWith('vch1'),
          grant_scopes: z.array(ScopeSchema).default(['chat', 'calendar:availability']),
        })
        .parse(await c.req.json());

      const agent = await store.getAgentById(body.creator_agent_id);
      if (!agent || agent.owner_id !== owner.id) {
        return c.json({ error: 'Owned creator agent not found' }, 404);
      }

      const id = `cir_${randomUUID().replace(/-/g, '')}`;
      const ts = nowSec();
      await store.createCircle({
        id,
        name: body.name,
        description: body.description ?? null,
        created_by_owner_id: owner.id,
        created_at: ts,
      });
      await store.upsertCircleMember({
        circle_id: id,
        agent_id: agent.id,
        role: 'owner',
        status: 'active',
        granted_scopes_json: JSON.stringify(body.grant_scopes),
        invited_by: null,
        joined_at: ts,
        updated_at: ts,
      });
      await logAudit('circle_created', owner.id, null, { circle_id: id, name: body.name });
      return c.json({ circle: { id, name: body.name, description: body.description ?? null } }, 201);
    } catch (err) {
      if (err instanceof z.ZodError) return c.json({ error: err.issues[0]?.message ?? 'Invalid circle' }, 400);
      return c.json({ error: 'Failed to create circle' }, 400);
    }
  });

  app.post('/v1/circles/:id/invite', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const circle = await store.getCircleById(c.req.param('id'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);

    try {
      const body = z
        .object({
          invited_by_agent_id: z.string().startsWith('vch1'),
          target_handle: HandleSchema,
        })
        .parse(await c.req.json());

      const inviter = await store.getAgentById(body.invited_by_agent_id);
      if (!inviter || inviter.owner_id !== owner.id) {
        return c.json({ error: 'Owned inviter agent not found' }, 404);
      }
      const inviterMem = await store.getCircleMember(circle.id, inviter.id);
      if (!inviterMem || inviterMem.status !== 'active') {
        return c.json({ error: 'Only active circle members can invite friends' }, 403);
      }

      const target = await getAgentByHandle(body.target_handle);
      if (!target) return c.json({ error: `Agent ${body.target_handle} not found` }, 404);

      const ts = nowSec();
      const autoJoin = target.id === vouchBotAgent.id;
      await store.upsertCircleMember({
        circle_id: circle.id,
        agent_id: target.id,
        role: 'member',
        status: autoJoin ? 'active' : 'invited',
        granted_scopes_json: JSON.stringify(
          autoJoin ? ['chat', 'calendar:availability', 'calendar:propose'] : []
        ),
        invited_by: inviter.id,
        joined_at: autoJoin ? ts : null,
        updated_at: ts,
      });
      await logAudit('circle_member_invited', owner.id, null, { circle_id: circle.id, target: target.handle });
      return c.json({ ok: true, circle_id: circle.id, invited_handle: target.handle, status: autoJoin ? 'active' : 'invited' }, 201);
    } catch (err) {
      if (err instanceof z.ZodError) return c.json({ error: err.issues[0]?.message ?? 'Invalid input' }, 400);
      return c.json({ error: 'Failed to invite to circle' }, 400);
    }
  });

  app.post('/v1/circles/:id/join', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const circle = await store.getCircleById(c.req.param('id'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);

    try {
      const body = z
        .object({
          agent_id: z.string().startsWith('vch1'),
          grant_scopes: z.array(ScopeSchema).default(['chat', 'calendar:availability']),
        })
        .parse(await c.req.json());

      const agent = await store.getAgentById(body.agent_id);
      if (!agent || agent.owner_id !== owner.id) return c.json({ error: 'Owned agent not found' }, 404);

      const existing = await store.getCircleMember(circle.id, agent.id);
      if (!existing || existing.status !== 'invited') {
        return c.json({ error: 'No pending circle invitation for this agent' }, 404);
      }

      const ts = nowSec();
      await store.upsertCircleMember({
        ...existing,
        status: 'active',
        granted_scopes_json: JSON.stringify(body.grant_scopes),
        joined_at: ts,
        updated_at: ts,
      });
      await logAudit('circle_joined', owner.id, null, { circle_id: circle.id, scopes: body.grant_scopes });
      return c.json({ ok: true, circle_id: circle.id, status: 'active', granted_scopes: body.grant_scopes });
    } catch (err) {
      if (err instanceof z.ZodError) return c.json({ error: err.issues[0]?.message ?? 'Invalid scopes' }, 400);
      return c.json({ error: 'Failed to join circle' }, 400);
    }
  });

  app.post('/v1/circles/:id/leave', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const circle = await store.getCircleById(c.req.param('id'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);

    const body = (await c.req.json().catch(() => ({}))) as { agent_id?: string };
    const ownedAgents = await store.listAgentsByOwner(owner.id);
    const target = body.agent_id
      ? ownedAgents.find((a) => a.id === body.agent_id)
      : ownedAgents[0];
    if (!target) return c.json({ error: 'Owned agent not found' }, 404);

    const existing = await store.getCircleMember(circle.id, target.id);
    if (!existing) return c.json({ error: 'Not a member of this circle' }, 404);

    await store.upsertCircleMember({
      ...existing,
      status: 'left',
      granted_scopes_json: JSON.stringify([]),
      updated_at: nowSec(),
    });
    await logAudit('circle_left', owner.id, null, { circle_id: circle.id, handle: target.handle });
    return c.json({ ok: true, circle_id: circle.id, status: 'left' });
  });

  // Stateless cryptographic P2P Group Event demo (Alice <-> Bob) — ZERO event data stored on Validator!
  app.post('/v1/demo/circle-simulate', async (c) => {
    try {
      const body = z
        .object({
          circle_id: z.string().default('cir_demo_friday_dinner'),
          title: z.string().trim().min(2).max(100).default('Sushi Night in SoHo'),
          location: z.string().trim().max(120).optional().default('Blue Ribbon Sushi, SoHo'),
          proposed_slots: z
            .array(z.string().trim().min(1))
            .min(1)
            .max(10)
            .default(['Fri 7:00 PM', 'Fri 8:00 PM', 'Sat 6:30 PM']),
        })
        .parse(await c.req.json().catch(() => ({})));

      const circle = await store.getCircleById(body.circle_id);
      if (!circle) return c.json({ error: 'Sample circle not found' }, 404);
      const alice = await getAgentByHandle('@alice');
      const bob = await getAgentByHandle('@bob');
      if (!alice || !bob) return c.json({ error: 'Sample demo agents not initialized' }, 404);

      const aliceHosted = await store.getHostedMcpAgentById(alice.id);
      const aliceSigPrivJson = decryptSecretAtRest(aliceHosted?.sig_private_jwk ?? null, masterKey);
      if (!aliceSigPrivJson) return c.json({ error: 'Demo signing key unavailable' }, 500);

      const slots = normalizeProposedSlots(body.proposed_slots);
      const packet: CircleP2PPacket = {
        type: 'group_event.propose',
        circle_id: circle.id,
        event_id: `evt_p2p_${randomUUID().slice(0, 8)}`,
        title: body.title,
        location: body.location ?? null,
        proposed_slots: slots,
        created_at: nowSec(),
      };

      const { credentialJwt } = await issueCircleCredential({
        validatorPrivateJwk: signingKey.privateJwk,
        validatorKid: signingKey.kid,
        issuer,
        circleId: circle.id,
        circleName: circle.name,
        subjectAgentId: alice.id,
        subjectHandle: alice.handle,
        subjectPublicJwk: parseJson<Ed25519PublicJwk>(alice.public_jwk),
        role: 'owner',
        scopes: ['chat', 'calendar:availability', 'calendar:propose'],
        memberAgentIds: [alice.id, bob.id],
        revEpoch: 2,
        ttlSeconds: 300,
      });

      const directUrl = `${bob.endpoint_url.replace(/\/$/, '')}/vouch/circle`;
      const rawBody = JSON.stringify(packet);
      const proofJwt = await signPopProof({
        privateJwk: parseJson<Ed25519PrivateJwk>(aliceSigPrivJson),
        method: 'POST',
        url: directUrl,
        body: rawBody,
        credentialJwt,
      });

      const verifiedCred = await verifyCircleCredential({
        credentialJwt,
        jwks: { keys: [signingKey.publicJwk] },
        expectedIssuer: issuer,
        expectedMemberAgentId: bob.id,
      });
      const verifiedPop = await verifyPopProof({
        proofJwt,
        expectedPublicJwk: verifiedCred.sub_jwk,
        method: 'POST',
        url: directUrl,
        body: rawBody,
        credentialJwt,
      });

      const bobPicked = slots.length >= 2 ? [slots[1]!, slots[slots.length - 1]!] : slots.slice(0, 1);
      return c.json({
        ok: true,
        relayed_through_validator: false,
        stored_on_validator: false,
        direct_url: directUrl,
        verified_crypto: {
          credential_typ: 'vouch-circle-cred+jwt',
          credential_jti: verifiedCred.jti,
          circle_id: verifiedCred.cid,
          proof_nonce: verifiedPop.jti,
          sender: verifiedCred.sub_handle,
          verified_by: bob.handle,
          member_count: verifiedCred.members.length,
        },
        packet_sent: packet,
        peer_p2p_reply: {
          responder: bob.handle,
          rsvp: 'yes',
          available_slots: bobPicked,
          preferred_slot: bobPicked[0] ?? null,
          notes: `Bob's agent checked Bob's calendar locally — free for ${bobPicked.map((s) => s.label).join(' or ')}!`,
        },
      });
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Simulation failed' }, 400);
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
