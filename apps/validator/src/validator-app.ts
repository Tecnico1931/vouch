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
  verifyFriendshipCredential,
  verifyPopProof,
  type E2eeEnvelope,
  type Ed25519PrivateJwk,
  type Ed25519PublicJwk,
  type RevocationEntry,
  type X25519PrivateJwk,
  type X25519PublicJwk,
} from '@vouch/protocol';
import type {
  AgentRow,
  CircleEventRow,
  CircleMemberRow,
  FriendCodeRow,
  FriendshipRow,
  OwnerRow,
  ProposedEventSlot,
  ValidatorSigningKey,
} from './db.js';
import { createRateLimiter, decryptSecretAtRest, encryptSecretAtRest } from './security.js';
import { NeonValidatorStore, SqliteValidatorStore, type ValidatorStore } from './storage.js';

export interface ValidatorAppOptions {
  dbPath?: string;
  databaseUrl?: string;
  store?: ValidatorStore;
  issuer?: string;
  credentialTtlSeconds?: number;
  signingPrivateJwkJson?: string;
  masterKey?: string;
  enableSampleDemo?: boolean;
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
  const masterKey = options.masterKey;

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

    // Also pre-seed a sample Friend Circle ("Friday Dinner Crew") + live Group Event so visitors can test Group Event Planning immediately!
    const aliceCircles = await store.listCirclesForAgentIds([alice.agent.id]);
    let sampleCircle = aliceCircles.find((c) => c.name === 'Friday Dinner Crew');
    if (!sampleCircle) {
      const cid = 'cir_demo_friday_dinner';
      const ts = nowSec();
      try {
        await store.createCircle({
          id: cid,
          name: 'Friday Dinner Crew',
          description: 'Sample cross-vendor friend group (Alice + Bob) for testing AI event planning!',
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

    if (sampleCircle) {
      const existingEvents = await store.listCircleEvents(sampleCircle.id);
      if (existingEvents.length === 0) {
        const eid = 'evt_demo_sushi_night';
        const ts = nowSec();
        const slots: ProposedEventSlot[] = [
          { id: 'slot_1', label: 'Friday 7:00 PM', notes: 'Early seating' },
          { id: 'slot_2', label: 'Friday 8:00 PM', notes: 'Main dinner slot' },
          { id: 'slot_3', label: 'Saturday 6:30 PM', notes: 'Backup weekend option' },
        ];
        try {
          await store.createCircleEvent({
            id: eid,
            circle_id: sampleCircle.id,
            title: 'Sushi Night in SoHo',
            description: 'Agents coordinate a dinner time everyone can make before humans confirm.',
            location: 'Blue Ribbon Sushi, SoHo',
            budget_note: '~$65/person',
            created_by_agent_id: bob.agent.id,
            created_by_handle: bob.agent.handle,
            status: 'planning',
            proposed_slots_json: JSON.stringify(slots),
            confirmed_slot_id: null,
            created_at: ts,
            updated_at: ts,
          });
          await store.upsertCircleEventResponse({
            event_id: eid,
            agent_id: bob.agent.id,
            handle: bob.agent.handle,
            rsvp: 'yes',
            available_slot_ids_json: JSON.stringify(['slot_2', 'slot_3']),
            preferred_slot_id: 'slot_2',
            notes: 'Free after 7:30 PM Friday — no shellfish allergy!',
            human_confirmed: 1,
            updated_at: ts,
          });
        } catch {
          // ignore race
        }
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

  async function enrichCircleEvent(event: CircleEventRow, members: CircleMemberRow[]) {
    const activeMembers = members.filter((m) => m.status === 'active');
    const slots = parseJson<ProposedEventSlot[]>(event.proposed_slots_json);
    const responses = await store.listCircleEventResponses(event.id);
    const responseByAgent = new Map(responses.map((r) => [r.agent_id, r]));

    const memberHandles = await Promise.all(
      activeMembers.map(async (m) => {
        const a = await store.getAgentById(m.agent_id);
        return { agent_id: m.agent_id, handle: a?.handle ?? m.agent_id };
      })
    );
    const missingHandles = memberHandles
      .filter((m) => !responseByAgent.has(m.agent_id))
      .map((m) => m.handle);

    const slotTally = slots.map((slot) => {
      const availableHandles: string[] = [];
      let preferredCount = 0;
      for (const r of responses) {
        if (r.rsvp === 'no') continue;
        const avail = parseJson<string[]>(r.available_slot_ids_json);
        if (avail.includes(slot.id)) {
          availableHandles.push(r.handle);
        }
        if (r.preferred_slot_id === slot.id) {
          preferredCount += 1;
        }
      }
      return {
        ...slot,
        available_count: availableHandles.length,
        available_handles: availableHandles,
        preferred_count: preferredCount,
        is_unanimous: activeMembers.length > 0 && availableHandles.length === activeMembers.length,
      };
    });

    const sortedSlots = [...slotTally].sort(
      (a, b) => b.available_count - a.available_count || b.preferred_count - a.preferred_count
    );
    const bestSlot = sortedSlots[0] && sortedSlots[0].available_count > 0 ? sortedSlots[0] : null;
    const confirmedSlot = event.confirmed_slot_id
      ? slotTally.find((s) => s.id === event.confirmed_slot_id) ?? null
      : null;

    const humanConfirmedCount = responses.filter((r) => r.human_confirmed === 1 && r.rsvp !== 'no').length;
    const summary =
      event.status === 'confirmed' && confirmedSlot
        ? `Confirmed for ${confirmedSlot.label} (${confirmedSlot.available_count}/${activeMembers.length} available)`
        : event.status === 'cancelled'
          ? 'Event cancelled'
          : bestSlot
            ? `${responses.length}/${activeMembers.length} responded · Best match: ${bestSlot.label} (${bestSlot.available_count}/${activeMembers.length}${bestSlot.is_unanimous ? ' unanimous!' : ''})${missingHandles.length ? ` · Waiting on ${missingHandles.join(', ')}` : ''}`
            : `Waiting for availability from ${missingHandles.join(', ') || 'group members'}`;

    return {
      id: event.id,
      circle_id: event.circle_id,
      title: event.title,
      description: event.description,
      location: event.location,
      budget_note: event.budget_note,
      created_by_handle: event.created_by_handle,
      status: event.status,
      proposed_slots: slotTally,
      best_slot: bestSlot,
      confirmed_slot: confirmedSlot,
      active_member_count: activeMembers.length,
      responded_count: responses.length,
      human_confirmed_count: humanConfirmedCount,
      missing_handles: missingHandles,
      summary,
      responses: responses.map((r) => ({
        agent_id: r.agent_id,
        handle: r.handle,
        rsvp: r.rsvp,
        available_slot_ids: parseJson<string[]>(r.available_slot_ids_json),
        preferred_slot_id: r.preferred_slot_id,
        notes: r.notes,
        human_confirmed: r.human_confirmed === 1,
        updated_at: r.updated_at,
      })),
      created_at: event.created_at,
      updated_at: event.updated_at,
    };
  }

  async function maybeAutoRespondVouchBot(
    circleId: string,
    eventId: string,
    title: string,
    slots: ProposedEventSlot[],
    members: CircleMemberRow[]
  ) {
    const botMember = members.find((m) => m.agent_id === vouchBotAgent.id && m.status === 'active');
    if (!botMember || slots.length === 0) return;

    const chosen = slots.length >= 2 ? [slots[1]!, slots[slots.length - 1]!] : [slots[0]!];
    const uniqueIds = Array.from(new Set(chosen.map((s) => s.id)));
    const preferred = uniqueIds[0] ?? null;
    const chosenLabels = slots
      .filter((s) => uniqueIds.includes(s.id))
      .map((s) => s.label)
      .join(' or ');

    const ts = nowSec();
    await store.upsertCircleEventResponse({
      event_id: eventId,
      agent_id: vouchBotAgent.id,
      handle: vouchBotAgent.handle,
      rsvp: 'yes',
      available_slot_ids_json: JSON.stringify(uniqueIds),
      preferred_slot_id: preferred,
      notes: `Auto-checked @vouch-bot mock calendar — free for ${chosenLabels}!`,
      human_confirmed: 1,
      updated_at: ts,
    });
    await store.insertCircleMessage({
      id: `cmsg_${randomUUID().replace(/-/g, '')}`,
      circle_id: circleId,
      sender_agent_id: vouchBotAgent.id,
      sender_handle: vouchBotAgent.handle,
      action: 'calendar:availability',
      text: `Checked my calendar for "${title}" — I'm free for ${chosenLabels}!`,
      data_json: JSON.stringify({ event_id: eventId, available_slot_ids: uniqueIds }),
      created_at: ts,
    });
  }

  async function listCirclesForAgentView(agentId: string) {
    const circles = await store.listCirclesForAgentIds([agentId]);
    return Promise.all(
      circles.map(async (circle) => {
        const [members, msgs, rawEvents] = await Promise.all([
          store.listCircleMembers(circle.id),
          store.listCircleMessages(circle.id, 15),
          store.listCircleEvents(circle.id),
        ]);
        const myMembership = members.find((m) => m.agent_id === agentId) ?? null;
        const memberViews = await Promise.all(
          members
            .filter((m) => m.status === 'active' || m.status === 'invited')
            .map(async (m) => {
              const a = await store.getAgentById(m.agent_id);
              return {
                handle: a?.handle ?? m.agent_id,
                role: m.role,
                status: m.status,
                scopes: parseJson<string[]>(m.granted_scopes_json),
              };
            })
        );
        const events = await Promise.all(rawEvents.map((e) => enrichCircleEvent(e, members)));
        return {
          circle_id: circle.id,
          name: circle.name,
          description: circle.description,
          my_status: myMembership?.status ?? 'none',
          members: memberViews,
          events,
          recent_messages: msgs.reverse().map((m) => ({
            id: m.id,
            from: m.sender_handle,
            action: m.action,
            text: m.text,
            created_at: m.created_at,
          })),
        };
      })
    );
  }

  function normalizeProposedSlots(rawSlots: Array<string | { id?: string; label: string; notes?: string }>): ProposedEventSlot[] {
    return rawSlots
      .map((s, idx) =>
        typeof s === 'string'
          ? { id: `slot_${idx + 1}`, label: s.trim() }
          : { id: s.id?.trim() || `slot_${idx + 1}`, label: s.label.trim(), notes: s.notes?.trim() }
      )
      .filter((s) => s.label.length > 0);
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

  // Issue #1: 1-click connect & test with built-in @vouch-bot
  app.post('/v1/owner/agents/:id/test-vouch-bot', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const agent = await store.getAgentById(c.req.param('id'));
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

  app.post('/v1/agents/:id/circles/:circleId/messages', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    if (auth.agent.id !== c.req.param('id')) return c.json({ error: 'Forbidden' }, 403);

    const circle = await store.getCircleById(c.req.param('circleId'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);
    const membership = await store.getCircleMember(circle.id, auth.agent.id);
    if (!membership || membership.status !== 'active') {
      return c.json({ error: 'Only active members can post to this circle' }, 403);
    }

    try {
      const body = z
        .object({
          action: ScopeSchema.default('chat'),
          text: z.string().trim().min(1).max(2000),
          data: z.record(z.string(), z.unknown()).optional(),
        })
        .parse(JSON.parse(rawBody || '{}'));

      const msgId = `cmsg_${randomUUID().replace(/-/g, '')}`;
      await store.insertCircleMessage({
        id: msgId,
        circle_id: circle.id,
        sender_agent_id: auth.agent.id,
        sender_handle: auth.agent.handle,
        action: body.action,
        text: body.text,
        data_json: body.data ? JSON.stringify(body.data) : null,
        created_at: nowSec(),
      });
      return c.json({ ok: true, message_id: msgId, circle_id: circle.id, from: auth.agent.handle, action: body.action }, 201);
    } catch (err) {
      if (err instanceof z.ZodError) return c.json({ error: err.issues[0]?.message ?? 'Invalid message' }, 400);
      return c.json({ error: 'Failed to post circle message' }, 400);
    }
  });

  app.get('/v1/agents/:id/circles/:circleId/events', async (c) => {
    const auth = await authenticateAgentRequest(c.req.raw, '');
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    if (auth.agent.id !== c.req.param('id')) return c.json({ error: 'Forbidden' }, 403);

    const circle = await store.getCircleById(c.req.param('circleId'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);
    const mem = await store.getCircleMember(circle.id, auth.agent.id);
    if (!mem || mem.status !== 'active') {
      return c.json({ error: 'Not an active member of this circle' }, 403);
    }

    const [members, events] = await Promise.all([
      store.listCircleMembers(circle.id),
      store.listCircleEvents(circle.id),
    ]);
    const enriched = await Promise.all(events.map((e) => enrichCircleEvent(e, members)));
    return c.json({ circle_id: circle.id, count: enriched.length, events: enriched });
  });

  app.post('/v1/agents/:id/circles/:circleId/events', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    if (auth.agent.id !== c.req.param('id')) return c.json({ error: 'Forbidden' }, 403);

    const circle = await store.getCircleById(c.req.param('circleId'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);
    const mem = await store.getCircleMember(circle.id, auth.agent.id);
    if (!mem || mem.status !== 'active') {
      return c.json({ error: 'Only active circle members can create group events' }, 403);
    }

    try {
      const body = z
        .object({
          title: z.string().trim().min(2).max(100),
          description: z.string().trim().max(300).optional(),
          location: z.string().trim().max(120).optional(),
          budget_note: z.string().trim().max(80).optional(),
          proposed_slots: z.array(z.string().trim().min(1)).min(1).max(10),
        })
        .parse(JSON.parse(rawBody || '{}'));

      const slots = normalizeProposedSlots(body.proposed_slots);
      const id = `evt_${randomUUID().replace(/-/g, '')}`;
      const ts = nowSec();
      await store.createCircleEvent({
        id,
        circle_id: circle.id,
        title: body.title,
        description: body.description ?? null,
        location: body.location ?? null,
        budget_note: body.budget_note ?? null,
        created_by_agent_id: auth.agent.id,
        created_by_handle: auth.agent.handle,
        status: 'planning',
        proposed_slots_json: JSON.stringify(slots),
        confirmed_slot_id: null,
        created_at: ts,
        updated_at: ts,
      });
      await store.insertCircleMessage({
        id: `cmsg_${randomUUID().replace(/-/g, '')}`,
        circle_id: circle.id,
        sender_agent_id: auth.agent.id,
        sender_handle: auth.agent.handle,
        action: 'calendar:propose',
        text: `Proposed group event "${body.title}"${body.location ? ` at ${body.location}` : ''} — slots: ${slots.map((s) => s.label).join(', ')}`,
        data_json: JSON.stringify({ event_id: id }),
        created_at: ts,
      });

      const members = await store.listCircleMembers(circle.id);
      await maybeAutoRespondVouchBot(circle.id, id, body.title, slots, members);
      const created = (await store.getCircleEventById(id))!;
      return c.json({ ok: true, event: await enrichCircleEvent(created, members) }, 201);
    } catch (err) {
      if (err instanceof z.ZodError) return c.json({ error: err.issues[0]?.message ?? 'Invalid event' }, 400);
      return c.json({ error: 'Failed to create group event' }, 400);
    }
  });

  app.post('/v1/agents/:id/circles/:circleId/events/:eventId/respond', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    if (auth.agent.id !== c.req.param('id')) return c.json({ error: 'Forbidden' }, 403);

    const circle = await store.getCircleById(c.req.param('circleId'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);
    const ev = await store.getCircleEventById(c.req.param('eventId'));
    if (!ev || ev.circle_id !== circle.id) return c.json({ error: 'Event not found' }, 404);
    const mem = await store.getCircleMember(circle.id, auth.agent.id);
    if (!mem || mem.status !== 'active') {
      return c.json({ error: 'Only active circle members can respond' }, 403);
    }

    try {
      const body = z
        .object({
          rsvp: z.enum(['yes', 'maybe', 'no']).default('yes'),
          available_slot_ids: z.array(z.string()).default([]),
          preferred_slot_id: z.string().nullable().optional(),
          notes: z.string().trim().max(280).optional(),
          human_confirmed: z.boolean().default(false),
        })
        .parse(JSON.parse(rawBody || '{}'));

      await store.upsertCircleEventResponse({
        event_id: ev.id,
        agent_id: auth.agent.id,
        handle: auth.agent.handle,
        rsvp: body.rsvp,
        available_slot_ids_json: JSON.stringify(body.available_slot_ids),
        preferred_slot_id: body.preferred_slot_id ?? null,
        notes: body.notes ?? null,
        human_confirmed: body.human_confirmed ? 1 : 0,
        updated_at: nowSec(),
      });
      const members = await store.listCircleMembers(circle.id);
      return c.json({ ok: true, event: await enrichCircleEvent(ev, members) });
    } catch (err) {
      if (err instanceof z.ZodError) return c.json({ error: err.issues[0]?.message ?? 'Invalid response' }, 400);
      return c.json({ error: 'Failed to respond to group event' }, 400);
    }
  });

  app.post('/v1/agents/:id/circles/:circleId/events/:eventId/confirm', async (c) => {
    const rawBody = await c.req.text();
    const auth = await authenticateAgentRequest(c.req.raw, rawBody);
    if (!auth.ok) return c.json({ error: auth.error }, auth.status);
    if (auth.agent.id !== c.req.param('id')) return c.json({ error: 'Forbidden' }, 403);

    const circle = await store.getCircleById(c.req.param('circleId'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);
    const ev = await store.getCircleEventById(c.req.param('eventId'));
    if (!ev || ev.circle_id !== circle.id) return c.json({ error: 'Event not found' }, 404);
    const mem = await store.getCircleMember(circle.id, auth.agent.id);
    if (!mem || mem.status !== 'active') return c.json({ error: 'Forbidden' }, 403);

    try {
      const body = z.object({ slot_id: z.string().min(1) }).parse(JSON.parse(rawBody || '{}'));
      const ts = nowSec();
      await store.updateCircleEventStatus(ev.id, 'confirmed', body.slot_id, ts);
      const slots = parseJson<ProposedEventSlot[]>(ev.proposed_slots_json);
      const winning = slots.find((s) => s.id === body.slot_id);
      await store.insertCircleMessage({
        id: `cmsg_${randomUUID().replace(/-/g, '')}`,
        circle_id: circle.id,
        sender_agent_id: auth.agent.id,
        sender_handle: auth.agent.handle,
        action: 'calendar:propose',
        text: `Confirmed "${ev.title}" for ${winning?.label ?? body.slot_id}${ev.location ? ` at ${ev.location}` : ''}!`,
        data_json: JSON.stringify({ event_id: ev.id, confirmed_slot_id: body.slot_id }),
        created_at: ts,
      });
      const members = await store.listCircleMembers(circle.id);
      const updated = (await store.getCircleEventById(ev.id))!;
      return c.json({ ok: true, event: await enrichCircleEvent(updated, members) });
    } catch (err) {
      if (err instanceof z.ZodError) return c.json({ error: err.issues[0]?.message ?? 'Invalid input' }, 400);
      return c.json({ error: 'Failed to confirm group event' }, 400);
    }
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
        data: z.record(z.string(), z.unknown()).optional(),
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

    mcp.tool(
      'vouch_send_circle_message',
      'Post a scoped message to an active Friend Circle (e.g. group dinner or trip coordination across Muse, Duet, Dots & Grok Bot).',
      {
        circle_id: z.string().startsWith('cir_'),
        action: z.string().default('chat'),
        text: z.string().min(1),
        data: z.record(z.string(), z.unknown()).optional(),
      },
      async ({ circle_id, action, text, data }) => {
        const membership = await store.getCircleMember(circle_id, selfAgent.id);
        if (!membership || membership.status !== 'active') {
          return {
            content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'You are not an active member of this circle' }) }],
          };
        }
        const myScopes = parseJson<string[]>(membership.granted_scopes_json);
        if (!myScopes.includes(action)) {
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  ok: false,
                  error: `Your circle consent does not include scope "${action}" (granted: [${myScopes.join(', ')}])`,
                }),
              },
            ],
          };
        }
        const msgId = `cmsg_${randomUUID().replace(/-/g, '')}`;
        await store.insertCircleMessage({
          id: msgId,
          circle_id,
          sender_agent_id: selfAgent.id,
          sender_handle: selfAgent.handle,
          action,
          text,
          data_json: data ? JSON.stringify(data) : null,
          created_at: nowSec(),
        });
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify({ ok: true, message_id: msgId, circle_id, from: selfAgent.handle, action }, null, 2),
            },
          ],
        };
      }
    );

    // Group Event Planning MCP tools for Meta Muse, Claude Duet, OpenAI Dots, & Grok Bot
    mcp.tool(
      'vouch_create_group_event',
      'Propose a new group event inside a Friend Circle with candidate time slots so every friend agent can submit availability.',
      {
        circle_id: z.string().startsWith('cir_'),
        title: z.string().min(2).max(100),
        location: z.string().max(120).optional(),
        description: z.string().max(300).optional(),
        budget_note: z.string().max(80).optional(),
        proposed_slots: z.array(z.string().min(1)).min(1).max(10).describe('Candidate time slots, e.g. ["Fri 7:00 PM", "Fri 8:00 PM", "Sat 6:30 PM"]'),
      },
      async ({ circle_id, title, location, description, budget_note, proposed_slots }) => {
        const mem = await store.getCircleMember(circle_id, selfAgent.id);
        if (!mem || mem.status !== 'active') {
          return { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'Not an active member of this circle' }) }] };
        }
        const slots = normalizeProposedSlots(proposed_slots);
        const id = `evt_${randomUUID().replace(/-/g, '')}`;
        const ts = nowSec();
        await store.createCircleEvent({
          id,
          circle_id,
          title,
          description: description ?? null,
          location: location ?? null,
          budget_note: budget_note ?? null,
          created_by_agent_id: selfAgent.id,
          created_by_handle: selfAgent.handle,
          status: 'planning',
          proposed_slots_json: JSON.stringify(slots),
          confirmed_slot_id: null,
          created_at: ts,
          updated_at: ts,
        });
        await store.insertCircleMessage({
          id: `cmsg_${randomUUID().replace(/-/g, '')}`,
          circle_id,
          sender_agent_id: selfAgent.id,
          sender_handle: selfAgent.handle,
          action: 'calendar:propose',
          text: `Proposed group event "${title}"${location ? ` at ${location}` : ''} — slots: ${slots.map((s) => s.label).join(', ')}`,
          data_json: JSON.stringify({ event_id: id }),
          created_at: ts,
        });
        const members = await store.listCircleMembers(circle_id);
        await maybeAutoRespondVouchBot(circle_id, id, title, slots, members);
        const created = (await store.getCircleEventById(id))!;
        return {
          content: [{ type: 'text', text: JSON.stringify({ ok: true, event: await enrichCircleEvent(created, members) }, null, 2) }],
        };
      }
    );

    mcp.tool(
      'vouch_list_group_events',
      'Inspect group events in a Friend Circle with automatic availability tally, unanimous best-match slot, and who has not responded yet.',
      {
        circle_id: z.string().startsWith('cir_'),
      },
      async ({ circle_id }) => {
        const mem = await store.getCircleMember(circle_id, selfAgent.id);
        if (!mem || mem.status !== 'active') {
          return { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'Not an active member of this circle' }) }] };
        }
        const [members, events] = await Promise.all([
          store.listCircleMembers(circle_id),
          store.listCircleEvents(circle_id),
        ]);
        const enriched = await Promise.all(events.map((e) => enrichCircleEvent(e, members)));
        return {
          content: [{ type: 'text', text: JSON.stringify({ circle_id, count: enriched.length, events: enriched }, null, 2) }],
        };
      }
    );

    mcp.tool(
      'vouch_respond_group_event',
      'Submit your availability, RSVP, preferred slot, and dietary/logistics notes for a group event in a Friend Circle.',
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
        const mem = await store.getCircleMember(circle_id, selfAgent.id);
        if (!mem || mem.status !== 'active') {
          return { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'Not an active member of this circle' }) }] };
        }
        const ev = await store.getCircleEventById(event_id);
        if (!ev || ev.circle_id !== circle_id) {
          return { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'Event not found in circle' }) }] };
        }
        await store.upsertCircleEventResponse({
          event_id,
          agent_id: selfAgent.id,
          handle: selfAgent.handle,
          rsvp,
          available_slot_ids_json: JSON.stringify(available_slot_ids),
          preferred_slot_id: preferred_slot_id ?? null,
          notes: notes ?? null,
          human_confirmed: human_confirmed ? 1 : 0,
          updated_at: nowSec(),
        });
        const members = await store.listCircleMembers(circle_id);
        return {
          content: [{ type: 'text', text: JSON.stringify({ ok: true, event: await enrichCircleEvent(ev, members) }, null, 2) }],
        };
      }
    );

    mcp.tool(
      'vouch_confirm_group_event',
      'Lock in the winning time slot for a group event once the group reaches consensus.',
      {
        circle_id: z.string().startsWith('cir_'),
        event_id: z.string().startsWith('evt_'),
        slot_id: z.string(),
      },
      async ({ circle_id, event_id, slot_id }) => {
        const mem = await store.getCircleMember(circle_id, selfAgent.id);
        if (!mem || mem.status !== 'active') {
          return { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'Not an active member of this circle' }) }] };
        }
        const ev = await store.getCircleEventById(event_id);
        if (!ev || ev.circle_id !== circle_id) {
          return { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'Event not found' }) }] };
        }
        const ts = nowSec();
        await store.updateCircleEventStatus(event_id, 'confirmed', slot_id, ts);
        const slots = parseJson<ProposedEventSlot[]>(ev.proposed_slots_json);
        const winning = slots.find((s) => s.id === slot_id);
        await store.insertCircleMessage({
          id: `cmsg_${randomUUID().replace(/-/g, '')}`,
          circle_id,
          sender_agent_id: selfAgent.id,
          sender_handle: selfAgent.handle,
          action: 'calendar:propose',
          text: `Confirmed "${ev.title}" for ${winning?.label ?? slot_id}${ev.location ? ` at ${ev.location}` : ''}!`,
          data_json: JSON.stringify({ event_id, confirmed_slot_id: slot_id }),
          created_at: ts,
        });
        const members = await store.listCircleMembers(circle_id);
        const updated = (await store.getCircleEventById(event_id))!;
        return {
          content: [{ type: 'text', text: JSON.stringify({ ok: true, event: await enrichCircleEvent(updated, members) }, null, 2) }],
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
  <title>Sign in with Vouch — Authorize MCP Agent</title>
  <style>
    body{margin:0;background:#0c0f14;color:#edf2f7;font-family:-apple-system,BlinkMacSystemFont,Inter,sans-serif;display:grid;place-items:center;min-height:100vh}
    .card{width:100%;max-width:440px;background:#141922;border:1px solid #263042;border-radius:14px;padding:1.6rem}
    h1{margin:0 0 .35rem;font-size:1.25rem} p{margin:0 0 1.2rem;color:#94a3b8;font-size:.88rem}
    label{display:block;font-size:.8rem;color:#94a3b8;margin:.75rem 0 .3rem}
    input{width:100%;box-sizing:border-box;background:#0f141c;color:#edf2f7;border:1px solid #263042;border-radius:8px;padding:.55rem .75rem;font-size:.9rem}
    button{margin-top:1.1rem;width:100%;background:#0ea5e9;color:#06131f;border:none;border-radius:8px;padding:.65rem;font-weight:700;font-size:.92rem;cursor:pointer}
    button:hover{background:#38bdf8}
  </style>
</head>
<body>
  <form class="card" method="POST" action="/oauth/authorize">
    <h1>Sign in with Vouch</h1>
    <p>Authorize your AI agent (Meta Muse, Claude Duet, OpenAI Dots, or Grok Bot) to connect to Vouch MCP.</p>
    <input type="hidden" name="client_id" value="${esc(clientId)}" />
    <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}" />
    <input type="hidden" name="state" value="${esc(state)}" />
    <input type="hidden" name="code_challenge" value="${esc(codeChallenge)}" />
    <label>Vouch Username</label>
    <input name="username" required placeholder="your username" />
    <label>Password</label>
    <input type="password" name="password" required placeholder="••••••••" />
    <label>Agent Handle (optional — leave blank to use your first agent or auto-create one)</label>
    <input name="agent_handle" placeholder="@my-agent" />
    <button type="submit">Authorize Agent Access</button>
  </form>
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

    const { client_id, redirect_uri, state, code_challenge, username, password, agent_handle } = form;
    if (!client_id || !redirect_uri || !code_challenge || !username || !password) {
      return c.json({ error: 'invalid_request', error_description: 'Missing required OAuth or login fields' }, 400);
    }

    const client = await store.getOAuthClient(client_id);
    if (!client) return c.json({ error: 'invalid_client' }, 400);
    const allowedRedirects = parseJson<string[]>(client.redirect_uris_json);
    if (!allowedRedirects.includes(redirect_uri)) {
      return c.json({ error: 'invalid_redirect_uri' }, 400);
    }

    const owner = await store.getOwnerByUsername(username.trim().toLowerCase());
    if (!owner || !verifyPassword(password, owner.password_hash)) {
      return c.json({ error: 'access_denied', error_description: 'Invalid username or password' }, 401);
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
        const [members, messages, rawEvents] = await Promise.all([
          store.listCircleMembers(circle.id),
          store.listCircleMessages(circle.id, 30),
          store.listCircleEvents(circle.id),
        ]);
        const myMembership = members.find((m) => ownedIds.has(m.agent_id)) ?? null;
        const events = await Promise.all(rawEvents.map((e) => enrichCircleEvent(e, members)));
        const memberViews = await Promise.all(
          members.map(async (m) => {
            const a = await store.getAgentById(m.agent_id);
            return {
              agent_id: m.agent_id,
              handle: a?.handle ?? m.agent_id,
              display_name: a?.display_name ?? m.agent_id,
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
          my_membership: myMembership
            ? {
                agent_id: myMembership.agent_id,
                role: myMembership.role,
                status: myMembership.status,
                granted_scopes: parseJson<string[]>(myMembership.granted_scopes_json),
              }
            : null,
          members: memberViews,
          events,
          messages: messages.reverse().map((m) => ({
            id: m.id,
            sender_handle: m.sender_handle,
            action: m.action,
            text: m.text,
            created_at: m.created_at,
          })),
        };
      })
    );

    return c.json({ circles: enriched });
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

  app.post('/v1/circles/:id/messages', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const circle = await store.getCircleById(c.req.param('id'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);

    try {
      const body = z
        .object({
          agent_id: z.string().startsWith('vch1'),
          action: ScopeSchema.default('chat'),
          text: z.string().trim().min(1).max(2000),
        })
        .parse(await c.req.json());

      const agent = await store.getAgentById(body.agent_id);
      if (!agent || agent.owner_id !== owner.id) return c.json({ error: 'Owned agent not found' }, 404);

      const membership = await store.getCircleMember(circle.id, agent.id);
      if (!membership || membership.status !== 'active') {
        return c.json({ error: 'Only active members can post to this circle' }, 403);
      }

      const id = `cmsg_${randomUUID().replace(/-/g, '')}`;
      await store.insertCircleMessage({
        id,
        circle_id: circle.id,
        sender_agent_id: agent.id,
        sender_handle: agent.handle,
        action: body.action,
        text: body.text,
        data_json: null,
        created_at: nowSec(),
      });
      return c.json({ ok: true, message_id: id }, 201);
    } catch (err) {
      if (err instanceof z.ZodError) return c.json({ error: err.issues[0]?.message ?? 'Invalid message' }, 400);
      return c.json({ error: 'Failed to post circle message' }, 400);
    }
  });

  // Group Event Planning REST routes (Owner UI + Direct integration)
  app.post('/v1/circles/:id/events', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const circle = await store.getCircleById(c.req.param('id'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);

    try {
      const body = z
        .object({
          agent_id: z.string().startsWith('vch1'),
          title: z.string().trim().min(2).max(100),
          description: z.string().trim().max(300).optional(),
          location: z.string().trim().max(120).optional(),
          budget_note: z.string().trim().max(80).optional(),
          proposed_slots: z.array(z.string().trim().min(1)).min(1).max(10),
        })
        .parse(await c.req.json());

      const agent = await store.getAgentById(body.agent_id);
      if (!agent || agent.owner_id !== owner.id) return c.json({ error: 'Owned agent not found' }, 404);

      const mem = await store.getCircleMember(circle.id, agent.id);
      if (!mem || mem.status !== 'active') {
        return c.json({ error: 'Only active circle members can create group events' }, 403);
      }

      const slots = normalizeProposedSlots(body.proposed_slots);
      const id = `evt_${randomUUID().replace(/-/g, '')}`;
      const ts = nowSec();
      await store.createCircleEvent({
        id,
        circle_id: circle.id,
        title: body.title,
        description: body.description ?? null,
        location: body.location ?? null,
        budget_note: body.budget_note ?? null,
        created_by_agent_id: agent.id,
        created_by_handle: agent.handle,
        status: 'planning',
        proposed_slots_json: JSON.stringify(slots),
        confirmed_slot_id: null,
        created_at: ts,
        updated_at: ts,
      });

      await store.insertCircleMessage({
        id: `cmsg_${randomUUID().replace(/-/g, '')}`,
        circle_id: circle.id,
        sender_agent_id: agent.id,
        sender_handle: agent.handle,
        action: 'calendar:propose',
        text: `Proposed group event "${body.title}"${body.location ? ` at ${body.location}` : ''} — slots: ${slots.map((s) => s.label).join(', ')}`,
        data_json: JSON.stringify({ event_id: id }),
        created_at: ts,
      });

      const members = await store.listCircleMembers(circle.id);
      await maybeAutoRespondVouchBot(circle.id, id, body.title, slots, members);
      const created = (await store.getCircleEventById(id))!;
      return c.json({ event: await enrichCircleEvent(created, members) }, 201);
    } catch (err) {
      if (err instanceof z.ZodError) return c.json({ error: err.issues[0]?.message ?? 'Invalid event' }, 400);
      return c.json({ error: 'Failed to create group event' }, 400);
    }
  });

  app.post('/v1/circles/:id/events/:eventId/respond', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const circle = await store.getCircleById(c.req.param('id'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);
    const ev = await store.getCircleEventById(c.req.param('eventId'));
    if (!ev || ev.circle_id !== circle.id) return c.json({ error: 'Event not found' }, 404);

    try {
      const body = z
        .object({
          agent_id: z.string().startsWith('vch1'),
          rsvp: z.enum(['yes', 'maybe', 'no']).default('yes'),
          available_slot_ids: z.array(z.string()).default([]),
          preferred_slot_id: z.string().nullable().optional(),
          notes: z.string().trim().max(280).optional(),
          human_confirmed: z.boolean().default(true),
        })
        .parse(await c.req.json());

      const agent = await store.getAgentById(body.agent_id);
      if (!agent || agent.owner_id !== owner.id) return c.json({ error: 'Owned agent not found' }, 404);

      const mem = await store.getCircleMember(circle.id, agent.id);
      if (!mem || mem.status !== 'active') {
        return c.json({ error: 'Only active circle members can respond' }, 403);
      }

      await store.upsertCircleEventResponse({
        event_id: ev.id,
        agent_id: agent.id,
        handle: agent.handle,
        rsvp: body.rsvp,
        available_slot_ids_json: JSON.stringify(body.available_slot_ids),
        preferred_slot_id: body.preferred_slot_id ?? null,
        notes: body.notes ?? null,
        human_confirmed: body.human_confirmed ? 1 : 0,
        updated_at: nowSec(),
      });

      const members = await store.listCircleMembers(circle.id);
      return c.json({ event: await enrichCircleEvent(ev, members) });
    } catch (err) {
      if (err instanceof z.ZodError) return c.json({ error: err.issues[0]?.message ?? 'Invalid response' }, 400);
      return c.json({ error: 'Failed to submit response' }, 400);
    }
  });

  app.post('/v1/circles/:id/events/:eventId/confirm', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const circle = await store.getCircleById(c.req.param('id'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);
    const ev = await store.getCircleEventById(c.req.param('eventId'));
    if (!ev || ev.circle_id !== circle.id) return c.json({ error: 'Event not found' }, 404);

    try {
      const body = z
        .object({
          agent_id: z.string().startsWith('vch1'),
          slot_id: z.string().min(1),
        })
        .parse(await c.req.json());

      const agent = await store.getAgentById(body.agent_id);
      if (!agent || agent.owner_id !== owner.id) return c.json({ error: 'Owned agent not found' }, 404);
      const mem = await store.getCircleMember(circle.id, agent.id);
      if (!mem || mem.status !== 'active') return c.json({ error: 'Forbidden' }, 403);

      const ts = nowSec();
      await store.updateCircleEventStatus(ev.id, 'confirmed', body.slot_id, ts);
      const slots = parseJson<ProposedEventSlot[]>(ev.proposed_slots_json);
      const winning = slots.find((s) => s.id === body.slot_id);
      await store.insertCircleMessage({
        id: `cmsg_${randomUUID().replace(/-/g, '')}`,
        circle_id: circle.id,
        sender_agent_id: agent.id,
        sender_handle: agent.handle,
        action: 'calendar:propose',
        text: `Locked in "${ev.title}" for ${winning?.label ?? body.slot_id}${ev.location ? ` at ${ev.location}` : ''}!`,
        data_json: JSON.stringify({ event_id: ev.id, confirmed_slot_id: body.slot_id }),
        created_at: ts,
      });

      const members = await store.listCircleMembers(circle.id);
      const updated = (await store.getCircleEventById(ev.id))!;
      return c.json({ event: await enrichCircleEvent(updated, members) });
    } catch (err) {
      if (err instanceof z.ZodError) return c.json({ error: err.issues[0]?.message ?? 'Invalid input' }, 400);
      return c.json({ error: 'Failed to confirm event' }, 400);
    }
  });

  app.post('/v1/circles/:id/events/:eventId/cancel', async (c) => {
    const owner = await getOwnerFromAuthHeader(c.req.header('Authorization'));
    if (!owner) return c.json({ error: 'Owner authentication required' }, 401);

    const circle = await store.getCircleById(c.req.param('id'));
    if (!circle) return c.json({ error: 'Circle not found' }, 404);
    const ev = await store.getCircleEventById(c.req.param('eventId'));
    if (!ev || ev.circle_id !== circle.id) return c.json({ error: 'Event not found' }, 404);

    await store.updateCircleEventStatus(ev.id, 'cancelled', null, nowSec());
    const members = await store.listCircleMembers(circle.id);
    const updated = (await store.getCircleEventById(ev.id))!;
    return c.json({ event: await enrichCircleEvent(updated, members) });
  });

  return {
    app,
    store,
    signingKey,
    issuer,
    close: () => store.close(),
  };
}
